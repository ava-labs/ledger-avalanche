/*******************************************************************************
*   (c) 2024 Zondax AG
*
*  Licensed under the Apache License, Version 2.0 (the "License");
*  you may not use this file except in compliance with the License.
*  You may obtain a copy of the License at
*
*      http://www.apache.org/licenses/LICENSE-2.0
*
*  Unless required by applicable law or agreed to in writing, software
*  distributed under the License is distributed on an "AS IS" BASIS,
*  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*  See the License for the specific language governing permissions and
*  limitations under the License.
********************************************************************************/

use core::mem::{size_of, MaybeUninit};

use crate::constants::{BIP32_PATH_SUFFIX_DEPTH, SIGN_HASH_TX_SIZE};
use crate::handlers::avax::sign_hash::{Sign as SignHash, SignUI};
use crate::handlers::avax::signing::Sign;
use crate::parser::{parse_path_list, AvaxMessage, DisplayableItem, ObjectList, PathWrapper};
use crate::parser::{FromBytes, ParserError, Transaction};
use crate::ZxError;
use zemu_sys::{ViewError, Viewable};

pub mod context;
pub(crate) mod eth_tx;
pub mod ext_public_key;
pub mod nft_info;
pub mod public_key;
pub mod sign_hash;
pub mod wallet_id;
use context::{parser_context_t, Instruction};
use eth_tx::{get_eth_item, num_items_eth};

/// Size of `parser_buffer` in app/src/parser.c, the buffer C allocates and
/// hands over as `tx_obj.state`.
const PARSER_BUFFER_SIZE: usize = 256;

// Checked on the device only: pointers are 8 bytes on the host, where
// `Transaction` is larger and tests provide their own state buffer.
#[cfg(target_pointer_width = "32")]
const _: () = assert!(
    size_of::<Transaction>() <= PARSER_BUFFER_SIZE
        && size_of::<AvaxMessage>() <= PARSER_BUFFER_SIZE
);

/// Most items a review can hold. The Nano review adds the approve screen to
/// the item count in a uint8_t (zxlib view_nano.c, h_review_update_data; the
/// supported Nanos have no intro pages), so 255 items wrap it to 0 and the
/// approve screen can never be reached.
const MAX_REVIEW_ITEMS: u8 = u8::MAX - 1;

// `bolos::lazy_static` expands into the legacy `static mut` access pattern;
// the allow is scoped to the module the macro writes into.
#[allow(static_mut_refs)]
mod parsed_storage {
    use super::context::Instruction;
    use bolos::pic::PIC;

    /// What the last parse completed into `parser_buffer`: set only once a
    /// parse has fully succeeded, cleared before anything writes that buffer
    /// or the request bytes the object borrows. See `parsed_as`.
    #[bolos::lazy_static]
    pub(super) static mut PARSED: Option<Instruction> = None;
}

fn parsed() -> &'static mut Option<Instruction> {
    unsafe { crate::lock_mut!(parsed_storage::PARSED) }
}

/// Whether `parser_buffer` holds an object of `kind` that a parse completed.
///
/// A parse writes the object in place, so one that fails half way leaves a
/// partly built object behind (or a zeroed buffer, which C clears before
/// every parse). The review of the previous request is still on screen at
/// that point and keeps rendering, and reading that buffer as a `T` through
/// `assume_init_*` would follow null or dangling references. Every reader
/// of the buffer checks this first.
fn parsed_as(kind: Instruction) -> bool {
    *parsed() == Some(kind)
}

/// Forget the parsed object. Called at the start of every parse and when a
/// new request resets the bytes the object borrows.
pub(crate) fn forget_parsed() {
    *parsed() = None;
}

/// Forget the parsed object and return what it was.
pub(crate) fn take_parsed() -> Option<Instruction> {
    parsed().take()
}

/// Returns the buffer `tx_obj.state` points to as a `T`, provided it is not
/// null and is large enough and aligned for a `T`.
///
/// # Safety
///
/// `ctx` must be valid, and a non-null `tx_obj.state` must point to
/// `tx_obj.len` writable bytes that nothing else references. Before reading
/// it as an initialized `T`, the caller checks `parsed_as` for that `T`.
unsafe fn state_as<'a, T>(
    ctx: *const parser_context_t,
) -> Result<&'a mut MaybeUninit<T>, ParserError> {
    let state = (*ctx).tx_obj.state;

    if state.is_null() {
        return Err(ParserError::NoData);
    }

    if ((*ctx).tx_obj.len as usize) < size_of::<T>() || !state.cast::<T>().is_aligned() {
        return Err(ParserError::ParserContextMismatch);
    }

    Ok(&mut *state.cast::<MaybeUninit<T>>())
}

/// Renders item `display_idx` of an address, xpub or wallet id review for
/// zxlib, which ends a review when the item past the last one returns
/// zxerr_no_data. NoData is kept for that case only: an item in range that
/// fails to render, or renders no pages, must not look the same, or the Nano
/// review would skip it and jump to approval.
fn render_review_item(
    ui: &mut impl Viewable,
    display_idx: u8,
    key: &mut [u8],
    value: &mut [u8],
    page_idx: u8,
    page_count: &mut u8,
) -> ZxError {
    match ui.num_items() {
        Ok(n) if display_idx >= n => return ZxError::NoData,
        Ok(_) => {}
        Err(_) => return ZxError::Unknown,
    }

    match ui.render_item(display_idx, key, value, page_idx) {
        Ok(page) if page > 0 => {
            *page_count = page;
            ZxError::Ok
        }
        _ => ZxError::Unknown,
    }
}

// Innitialize internals for transaction processing
#[no_mangle]
pub unsafe extern "C" fn _parser_init(
    ctx: *mut parser_context_t,
    buffer: *const u8,
    len: usize,
    alloc_size: *mut u32,
) -> u32 {
    // C clears `parser_buffer` right after this returns
    forget_parsed();

    if ctx.is_null() || alloc_size.is_null() {
        return ParserError::ParserInitContextEmpty as u32;
    }

    let tx_type = (*ctx).ins;

    let Ok(ins) = Instruction::try_from(tx_type) else {
        return ParserError::InvalidTransactionType as u32;
    };

    // Lets the caller know how much memory we need for allocating
    // our global state
    let size = match ins {
        Instruction::SignAvaxTx => core::mem::size_of::<MaybeUninit<Transaction>>() as u32,
        // Instruction::SignEthTx => core::mem::size_of::<MaybeUninit<EthTransaction>>() as u32,
        Instruction::SignAvaxMsg => core::mem::size_of::<MaybeUninit<AvaxMessage>>() as u32,
        // Instruction::SignEthMsg => core::mem::size_of::<MaybeUninit<PersonalMsg>>() as u32,
        Instruction::SignAvaxHash => SIGN_HASH_TX_SIZE as u32,
        // Ingnore eth transactions as they would be handled by
        // either the app-ethereum application or full rust handler.
        _ => return ParserError::InvalidTransactionType as u32,
    };

    *alloc_size = size;

    parser_init_context(ctx, buffer, len) as u32
}

/// #Safety
/// Called after zb_allocate assign memory
/// to store the Transaction. This memory outlives
/// the parsed and is deallocated before signing
/// at such point the rust-parser is not used anymore
unsafe fn parser_init_context(
    ctx: *mut parser_context_t,
    buffer: *const u8,
    len: usize,
) -> ParserError {
    (*ctx).offset = 0;

    if len == 0 || buffer.is_null() {
        (*ctx).buffer = core::ptr::null_mut();
        (*ctx).buffer_len = 0;
        return ParserError::ParserInitContextEmpty;
    }

    (*ctx).buffer = buffer;
    // we are sure that len is less than u16::MAX
    (*ctx).buffer_len = len as u16;

    ParserError::ParserOk
}

/// Parses the transaction data from the provided context.
///
/// It interprets the transaction data based on the instruction type specified in the context
/// and performs the corresponding parsing operation.
///
/// # Safety
///
/// This function is unsafe because it performs raw pointer dereferencing and assumes the provided context pointer is valid.
/// The caller must ensure the context is properly initialized and that the memory pointed to remains valid for the duration of the function call.
///
/// # Arguments
///
/// * `ctx` - A pointer to the `parser_context_t` structure that contains the buffer and instruction type.
///
/// # Returns
///
/// Returns a `u32` indicating the result of the parse operation. The return value corresponds to values from the `ParserError` enum,
/// encoded as `u32`.
///
/// # Errors
///
/// Returns an error if:
/// * The context pointer is null.
/// * The instruction type is invalid or unsupported.
/// * Parsing the transaction type or specific transaction components fails.
#[no_mangle]
pub unsafe extern "C" fn _parser_read(ctx: *const parser_context_t) -> u32 {
    // Set again below only once the whole parse has succeeded
    forget_parsed();

    if ctx.is_null() {
        return ParserError::ParserContextMismatch as u32;
    };

    let data = core::slice::from_raw_parts((*ctx).buffer, (*ctx).buffer_len as _);

    let Ok(tx_type) = Instruction::try_from((*ctx).ins) else {
        return ParserError::InvalidTransactionType as u32;
    };

    match tx_type {
        Instruction::SignAvaxTx => {
            // then, get the change_path list.
            let mut path_list: MaybeUninit<ObjectList<PathWrapper<BIP32_PATH_SUFFIX_DEPTH>>> =
                MaybeUninit::uninit();

            let Ok(rem) = parse_path_list(&mut path_list, data) else {
                return ParserError::InvalidPath as u32;
            };

            let mut path_list = path_list.assume_init();

            let tx = match state_as::<Transaction>(ctx) {
                Ok(tx) => tx,
                Err(e) => return e as u32,
            };
            match Transaction::new_into(rem, tx) {
                Ok(_) => {
                    // now disable transaction outputs that match
                    // the change paths
                    let tx = tx.assume_init_mut();
                    // important to use the handlers::avax::signing::Sign module
                    let Ok(_) = Sign::disable_outputs(&mut path_list, tx) else {
                        return ParserError::InvalidPath as u32;
                    };

                    *parsed() = Some(Instruction::SignAvaxTx);
                    ParserError::ParserOk as u32
                }
                Err(e) => e as u32,
            }
        }

        Instruction::SignAvaxHash => {
            // parse_hash refuses a 44'/60' root unless blind signing is on
            // (BlindSignNotEnabled, which C answers with the blind-signing
            // error screen); a 44'/9000' root needs no setting.
            if let Err(e) = SignHash::parse_hash(data) {
                // This is the device's FIRST_MESSAGE path. A request that
                // fails to parse starts no session, and must not leave an
                // earlier one live.
                _ = crate::handlers::avax::sign_hash::cleanup_globals();
                return e as u32;
            }
            *parsed() = Some(Instruction::SignAvaxHash);
            ParserError::ParserOk as u32
        }

        Instruction::SignAvaxMsg => {
            // The root was stored by the INIT message (_set_root_path), which
            // accepts both of the app's coin types; messages take 9000' only.
            if Sign::verify_message_root().is_err() {
                return ParserError::InvalidPath as u32;
            }
            let tx = match state_as::<AvaxMessage>(ctx) {
                Ok(tx) => tx,
                Err(e) => return e as u32,
            };
            match AvaxMessage::from_bytes_into(data, tx) {
                Ok(_) => {
                    *parsed() = Some(Instruction::SignAvaxMsg);
                    ParserError::ParserOk as u32
                }
                Err(_) => ParserError::InvalidAvaxMessage as u32,
            }
        }
        // Ingnore eth transactions as they would be handled by
        // the app-ethereum application.
        _ => ParserError::InvalidTransactionType as u32,
    }
}

#[no_mangle]
pub unsafe extern "C" fn _getNumItems(ctx: *const parser_context_t, num_items: *mut u8) -> u32 {
    if num_items.is_null() || ctx.is_null() {
        return ParserError::NoData as u32;
    }

    let Ok(tx_type) = Instruction::try_from((*ctx).ins) else {
        return ParserError::InvalidTransactionType as u32;
    };

    let num_items = &mut *num_items;

    let err = if tx_type.is_avax() {
        num_items_avax(ctx, num_items)
    } else {
        num_items_eth(ctx, num_items)
    };

    if err == ParserError::ParserOk as u32 && *num_items > MAX_REVIEW_ITEMS {
        return ParserError::UnexpectedNumberItems as u32;
    }

    err
}

#[inline(never)]
unsafe fn num_items_avax(ctx: *const parser_context_t, num_items: &mut u8) -> u32 {
    let Ok(tx_type) = Instruction::try_from((*ctx).ins) else {
        return ParserError::InvalidTransactionType as u32;
    };

    // Only an object a parse completed is read, never a half-built one
    if !parsed_as(tx_type) {
        return ParserError::ParserContextMismatch as u32;
    }

    match tx_type {
        Instruction::SignAvaxTx => {
            let tx = match state_as::<Transaction>(ctx) {
                Ok(tx) => tx,
                Err(e) => return e as u32,
            };
            let obj = tx.assume_init_mut();
            match obj.num_items() {
                Ok(n) => {
                    *num_items = n;
                    ParserError::ParserOk as u32
                }
                Err(e) => ParserError::from(e) as u32,
            }
        }

        Instruction::SignAvaxHash => {
            *num_items = SignUI::NUM_ITEMS;
            ParserError::ParserOk as u32
        }

        Instruction::SignAvaxMsg => {
            let msg = match state_as::<AvaxMessage>(ctx) {
                Ok(msg) => msg,
                Err(e) => return e as u32,
            };
            let obj = msg.assume_init_mut();
            match obj.num_items() {
                Ok(n) => {
                    *num_items = n;
                    ParserError::ParserOk as u32
                }
                Err(e) => ParserError::from(e) as u32,
            }
        }
        _ => ParserError::InvalidTransactionType as u32,
    }
}

#[no_mangle]
pub unsafe extern "C" fn _getItem(
    ctx: *const parser_context_t,
    display_idx: u8,
    out_key: *mut i8,
    key_len: u16,
    out_value: *mut i8,
    out_len: u16,
    page_idx: u8,
    page_count: *mut u8,
) -> u32 {
    if ctx.is_null() {
        return ParserError::ParserContextMismatch as _;
    }

    if out_key.is_null() || out_value.is_null() || page_count.is_null() {
        return ParserError::NoData as _;
    }

    *page_count = 0u8;

    let page_count = &mut *page_count;

    let key = core::slice::from_raw_parts_mut(out_key as *mut u8, key_len as usize);
    let value = core::slice::from_raw_parts_mut(out_value as *mut u8, out_len as usize);

    let Ok(tx_type) = Instruction::try_from((*ctx).ins) else {
        return ParserError::InvalidTransactionType as u32;
    };

    if tx_type.is_avax() {
        get_avax_item(ctx, display_idx, key, value, page_idx, page_count)
    } else {
        get_eth_item(ctx, display_idx, key, value, page_idx, page_count)
    }
}

/// Converts the result of rendering a review item for C. A render error maps
/// to a non-zero error (see `From<ViewError> for ParserError`), and so does an
/// item that renders no pages, which zxlib would skip without telling the
/// user.
fn render_result(result: Result<u8, ViewError>, page_count: &mut u8) -> u32 {
    match result {
        Ok(0) => ParserError::UnexpectedError as u32,
        Ok(page) => {
            *page_count = page;
            ParserError::ParserOk as u32
        }
        Err(e) => ParserError::from(e) as u32,
    }
}

#[inline(never)]
unsafe fn get_avax_item(
    ctx: *const parser_context_t,
    display_idx: u8,
    key: &mut [u8],
    value: &mut [u8],
    page_idx: u8,
    page_count: &mut u8,
) -> u32 {
    *page_count = 0u8;

    let page_count = &mut *page_count;

    if ctx.is_null() {
        return ParserError::ParserContextMismatch as _;
    }

    let Ok(tx_type) = Instruction::try_from((*ctx).ins) else {
        return ParserError::InvalidTransactionType as u32;
    };

    // Only an object a parse completed is read, never a half-built one. Not
    // NoData: tx_getItem would turn that into the end of the review.
    if !parsed_as(tx_type) {
        return ParserError::ParserContextMismatch as u32;
    }

    match tx_type {
        Instruction::SignAvaxTx => {
            let tx = match state_as::<Transaction>(ctx) {
                Ok(tx) => tx,
                Err(e) => return e as u32,
            };
            let obj = tx.assume_init_mut();
            render_result(
                obj.render_item(display_idx, key, value, page_idx),
                page_count,
            )
        }

        Instruction::SignAvaxHash => {
            let state = (*ctx).tx_obj.state;

            if state.is_null() {
                return ParserError::NoData as u32;
            }

            let Ok(mut ui) = SignUI::from_session() else {
                return ParserError::NoData as _;
            };
            render_result(
                zemu_sys::Viewable::render_item(&mut ui, display_idx, key, value, page_idx),
                page_count,
            )
        }

        Instruction::SignAvaxMsg => {
            let msg = match state_as::<AvaxMessage>(ctx) {
                Ok(msg) => msg,
                Err(e) => return e as u32,
            };
            let obj = msg.assume_init_mut();
            render_result(
                obj.render_item(display_idx, key, value, page_idx),
                page_count,
            )
        }
        _ => ParserError::NoData as _,
    }
}

// Returns the offset at which transaction data starts.
// remember that this instruction comes with a list of change_path at the
// begining of the buffer. those paths needs to be ignored when
// computing transaction hash for signing.
// this is useful for avax transactions that takes a list of change paths.
#[no_mangle]
pub unsafe extern "C" fn _tx_data_offset(
    buffer: *const u8,
    buffer_len: u16,
    offset: *mut u16,
) -> u16 {
    if buffer.is_null() || offset.is_null() || buffer_len == 0 {
        return ZxError::NoData as _;
    }

    let data = core::slice::from_raw_parts(buffer, buffer_len as _);

    let mut path_list: MaybeUninit<ObjectList<PathWrapper<BIP32_PATH_SUFFIX_DEPTH>>> =
        MaybeUninit::uninit();

    let Ok(rem) = parse_path_list(&mut path_list, data) else {
        return ZxError::NoData as _;
    };

    if buffer_len < rem.len() as u16 {
        return ZxError::BufferTooSmall as _;
    }

    *offset = buffer_len - rem.len() as u16;

    ZxError::Ok as _
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use serial_test::file_serial;

    use super::context::{_set_root_path, parse_tx_t};
    use super::*;

    // Transfer transaction, same bytes as parser::transactions::tests::DATA
    const TRANSFER_TX: &str = "00000000000000000005ab68eb1ee142a05cfe768c36e11f0b596db5a3c6c77aabe665dad9e638ca94f7000000023d9bdac0ed1d761330cf680efdeb1a42159eb387d6d2950c96f7d28f61bbe2aa00000007000000003b9aca0000000000000000000000000100000001636fb961b8bce4d0038796f5db330fecc8e36f723d9bdac0ed1d761330cf680efdeb1a42159eb387d6d2950c96f7d28f61bbe2aa0000000700000000f44284800000000000000000000000010000000107fe53d8ed2b004df3ac75175a4e727a6dd461d8000000023be4ead93aa5e6396d1f2c6e9587c7642b30d52d605f917d8a402e6823f965f2000000003d9bdac0ed1d761330cf680efdeb1a42159eb387d6d2950c96f7d28f61bbe2aa000000050000000005e69ec0000000010000000095aff4ba72647c2a6a41802c047a9f3a3919b35aefcf7da843d4cc34980c7102000000003d9bdac0ed1d761330cf680efdeb1a42159eb387d6d2950c96f7d28f61bbe2aa00000005000000012a05f200000000010000000000000000";

    const CANARY: u8 = 0xAA;
    const STATE_SIZE: usize = 512;

    /// The C `parser_context_t` followed by a canary, so a write that lands
    /// on the context instead of the buffer `tx_obj.state` points to shows up.
    #[repr(C)]
    struct GuardedCtx {
        ctx: parser_context_t,
        canary: [u8; STATE_SIZE],
    }

    /// Stands in for `parser_buffer`, sized for the host `Transaction`.
    #[repr(C, align(8))]
    struct StateBuffer([u8; STATE_SIZE]);

    impl GuardedCtx {
        fn new(ins: Instruction, data: &[u8], state: &mut StateBuffer, len: usize) -> Self {
            Self {
                ctx: parser_context_t {
                    buffer: data.as_ptr(),
                    buffer_len: data.len() as u16,
                    offset: 0,
                    ins: ins as u8,
                    tx_obj: parse_tx_t {
                        state: state.0.as_mut_ptr(),
                        len: len as u32,
                    },
                },
                canary: [CANARY; STATE_SIZE],
            }
        }
    }

    fn set_avax_root_path() {
        // m/44'/9000'/0'
        let mut path = std::vec![3u8];
        for c in [0x8000_002c_u32, 0x8000_2328, 0x8000_0000] {
            path.extend_from_slice(&c.to_be_bytes());
        }
        let err = unsafe { _set_root_path(path.as_ptr(), path.len() as u16) };
        assert_eq!(err, ParserError::ParserOk as u32);
    }

    fn avax_tx_data() -> Vec<u8> {
        // no change paths, then the transaction
        let mut data = std::vec![0u8];
        data.extend(hex::decode(TRANSFER_TX).unwrap());
        data
    }

    /// `TRANSFER_TX` with its two outputs replaced by one output per entry of
    /// `addresses`, each with that many addresses.
    fn transfer_with_outputs(addresses: &[u32]) -> Vec<u8> {
        let tx = hex::decode(TRANSFER_TX).unwrap();
        // codec, type, network id and blockchain id; then the output count
        let (header, rest) = tx.split_at(42);
        let asset = &rest[4..36];
        // the two original outputs are 80 bytes each
        let inputs_and_memo = &rest[4 + 2 * 80..];

        let mut data = std::vec![0u8]; // no change paths
        data.extend_from_slice(header);
        data.extend((addresses.len() as u32).to_be_bytes());
        for (i, n) in addresses.iter().enumerate() {
            data.extend_from_slice(asset);
            data.extend(7u32.to_be_bytes()); // secp256k1 transfer output
            data.extend(1u64.to_be_bytes()); // amount
            data.extend(0u64.to_be_bytes()); // locktime
            data.extend(1u32.to_be_bytes()); // threshold
            data.extend(n.to_be_bytes());
            for a in 0..*n {
                let mut address = [0x11u8; 20];
                address[0] = i as u8;
                address[1] = a as u8;
                data.extend_from_slice(&address);
            }
        }
        data.extend_from_slice(inputs_and_memo);
        data
    }

    /// A transfer that renders exactly `target` items, found by varying how
    /// many outputs it has and how many addresses each carries.
    fn transfer_with_num_items(target: u8) -> Vec<u8> {
        for outputs in (1..=64usize).rev() {
            for addresses in 1..=8 {
                for extra in 0..=8 {
                    let mut per_output = std::vec![addresses; outputs];
                    per_output[0] += extra;
                    let data = transfer_with_outputs(&per_output);
                    // skip the empty change path list
                    let num_items = Transaction::new(&data[1..]).map(|tx| tx.num_items());
                    if let Ok(Ok(n)) = num_items {
                        if n == target {
                            return data;
                        }
                    }
                }
            }
        }
        panic!("no transfer renders {target} items");
    }

    fn avax_msg_data() -> Vec<u8> {
        let msg = b"Hello, Avalanche";
        let mut data = b"\x1AAvalanche Signed Message:\n".to_vec();
        data.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        data.extend_from_slice(msg);
        data
    }

    /// Renders every item, as `parser_validate` does.
    fn render_all(ctx: *const parser_context_t) {
        let mut num_items = 0u8;
        assert_eq!(
            unsafe { _getNumItems(ctx, &mut num_items) },
            ParserError::ParserOk as u32
        );
        assert!(num_items > 0);

        let mut key = [0i8; 40];
        let mut value = [0i8; 40];
        for idx in 0..num_items {
            let mut page_count = 0u8;
            let err = unsafe {
                _getItem(
                    ctx,
                    idx,
                    key.as_mut_ptr(),
                    key.len() as u16,
                    value.as_mut_ptr(),
                    value.len() as u16,
                    0,
                    &mut page_count,
                )
            };
            assert_eq!(err, ParserError::ParserOk as u32, "item {idx}");
            assert!(page_count > 0, "item {idx}");
        }
    }

    fn assert_parsed_into_state(ins: Instruction, data: &[u8], len: usize) {
        let mut state = StateBuffer([0; STATE_SIZE]);
        let state_ptr = state.0.as_mut_ptr();
        let mut guarded = GuardedCtx::new(ins, data, &mut state, len);
        let ctx: *mut parser_context_t = &mut guarded.ctx;

        assert_eq!(unsafe { _parser_read(ctx) }, ParserError::ParserOk as u32);

        // the context and whatever follows it are untouched
        assert_eq!(guarded.ctx.tx_obj.state, state_ptr);
        assert_eq!(guarded.ctx.tx_obj.len, len as u32);
        assert!(guarded.canary.iter().all(|b| *b == CANARY));

        render_all(ctx);

        // the object was written into the state buffer
        assert!(state.0[..len].iter().any(|b| *b != 0));
    }

    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn avax_tx_is_parsed_into_state_buffer() {
        set_avax_root_path();
        assert_parsed_into_state(
            Instruction::SignAvaxTx,
            &avax_tx_data(),
            size_of::<Transaction>(),
        );
    }

    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn avax_msg_is_parsed_into_state_buffer() {
        set_avax_root_path();
        assert_parsed_into_state(
            Instruction::SignAvaxMsg,
            &avax_msg_data(),
            size_of::<AvaxMessage>(),
        );
    }

    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn avax_msg_review_shows_the_whole_message() {
        set_avax_root_path();
        let text: Vec<u8> = (0..350).map(|i| b'a' + (i % 26) as u8).collect();
        let mut data = b"\x1AAvalanche Signed Message:\n".to_vec();
        data.extend_from_slice(&(text.len() as u32).to_be_bytes());
        data.extend_from_slice(&text);

        let expected = AvaxMessage::new(&data).unwrap().num_items().unwrap();
        assert!(expected > 2, "the message should span several items");

        let mut state = StateBuffer([0; STATE_SIZE]);
        let mut guarded = GuardedCtx::new(
            Instruction::SignAvaxMsg,
            &data,
            &mut state,
            size_of::<AvaxMessage>(),
        );
        let ctx: *mut parser_context_t = &mut guarded.ctx;
        assert_eq!(unsafe { _parser_read(ctx) }, ParserError::ParserOk as u32);

        let mut num_items = 0u8;
        assert_eq!(
            unsafe { _getNumItems(ctx, &mut num_items) },
            ParserError::ParserOk as u32
        );
        assert_eq!(num_items, expected);

        // every page of every item after the "Sign" one, put back together
        let mut shown = Vec::new();
        for idx in 1..num_items {
            let mut page_idx = 0;
            loop {
                let mut key = [0i8; 40];
                let mut value = [0i8; 40];
                let mut page_count = 0u8;
                let err = unsafe {
                    _getItem(
                        ctx,
                        idx,
                        key.as_mut_ptr(),
                        key.len() as u16,
                        value.as_mut_ptr(),
                        value.len() as u16,
                        page_idx,
                        &mut page_count,
                    )
                };
                assert_eq!(err, ParserError::ParserOk as u32, "item {idx}/{page_idx}");
                let value = unsafe { core::ffi::CStr::from_ptr(value.as_ptr()) };
                shown.extend_from_slice(value.to_bytes());

                page_idx += 1;
                if page_idx == page_count {
                    break;
                }
            }
        }
        assert_eq!(shown, text);
    }

    #[test]
    fn render_result_rejects_errors_and_empty_items() {
        let mut page_count = 0u8;
        assert_eq!(
            render_result(Ok(0), &mut page_count),
            ParserError::UnexpectedError as u32
        );
        for e in [ViewError::Unknown, ViewError::NoData, ViewError::Reject] {
            assert_eq!(
                render_result(Err(e), &mut page_count),
                ParserError::UnexpectedError as u32
            );
        }
        assert_eq!(page_count, 0);

        assert_eq!(
            render_result(Ok(2), &mut page_count),
            ParserError::ParserOk as u32
        );
        assert_eq!(page_count, 2);
    }

    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn eth_render_errors_are_not_reported_as_ok() {
        use crate::handlers::eth::personal_msg::Sign as EthSignMsg;

        const MSG: &[u8] = b"\x00\x00\x00\x05hello";
        EthSignMsg::start_parse(MSG).unwrap();

        let mut state = StateBuffer([0; STATE_SIZE]);
        let guarded = GuardedCtx::new(Instruction::SignEthMsg, &[], &mut state, 0);

        let mut key = [0i8; 40];
        let mut value = [0i8; 40];
        let mut page_count = 0u8;
        let mut get_item = |value: &mut [i8]| unsafe {
            _getItem(
                &guarded.ctx,
                0,
                key.as_mut_ptr(),
                key.len() as u16,
                value.as_mut_ptr(),
                value.len() as u16,
                0,
                &mut page_count,
            )
        };

        assert_eq!(get_item(&mut value), ParserError::ParserOk as u32);
        // no room for anything but the terminator: ViewError::Unknown
        assert_eq!(
            get_item(&mut value[..1]),
            ParserError::UnexpectedError as u32
        );
    }

    /// Item 0 renders, item 1 fails, item 2 renders no pages.
    struct ThreeItems;

    impl Viewable for ThreeItems {
        fn num_items(&mut self) -> Result<u8, ViewError> {
            Ok(3)
        }

        fn render_item(
            &mut self,
            idx: u8,
            _: &mut [u8],
            _: &mut [u8],
            _: u8,
        ) -> Result<u8, ViewError> {
            match idx {
                0 => Ok(1),
                1 => Err(ViewError::NoData),
                2 => Ok(0),
                _ => Err(ViewError::NoData),
            }
        }

        fn accept(&mut self, _: &mut [u8]) -> (usize, u16) {
            (0, 0)
        }

        fn reject(&mut self, _: &mut [u8]) -> (usize, u16) {
            (0, 0)
        }
    }

    #[test]
    fn address_review_errors_are_not_no_data() {
        let mut key = [0u8; 40];
        let mut value = [0u8; 40];
        let mut page_count = 0u8;
        let mut render = |idx| {
            render_review_item(
                &mut ThreeItems,
                idx,
                &mut key,
                &mut value,
                0,
                &mut page_count,
            )
        };

        assert_eq!(render(0), ZxError::Ok);
        assert_eq!(render(1), ZxError::Unknown);
        assert_eq!(render(2), ZxError::Unknown);
        // past the last item: how zxlib learns the review is over
        assert_eq!(render(3), ZxError::NoData);
    }

    #[test]
    fn wallet_id_render_error_is_not_no_data() {
        use crate::handlers::wallet_id::WalletIdUI;

        let mut ui = MaybeUninit::<WalletIdUI>::zeroed();
        let ui = ui.as_mut_ptr().cast::<u8>();
        let mut key = [0u8; 40];
        let mut value = [0u8; 40];
        let mut page_count = 0u8;
        let mut get_item = |idx, value: &mut [u8]| unsafe {
            wallet_id::_wallet_get_item(
                ui,
                idx,
                key.as_mut_ptr(),
                key.len() as u16,
                value.as_mut_ptr(),
                value.len() as u16,
                0,
                &mut page_count,
            )
        };

        assert_eq!(get_item(0, &mut value), ZxError::Ok as u16);
        // no room for anything but the terminator: ViewError::Unknown
        assert_eq!(get_item(0, &mut value[..1]), ZxError::Unknown as u16);
        assert_eq!(get_item(1, &mut value), ZxError::NoData as u16);
    }

    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn render_errors_are_not_reported_as_ok() {
        set_avax_root_path();
        let data = avax_msg_data();
        let mut state = StateBuffer([0; STATE_SIZE]);
        let mut guarded = GuardedCtx::new(
            Instruction::SignAvaxMsg,
            &data,
            &mut state,
            size_of::<AvaxMessage>(),
        );
        let ctx: *mut parser_context_t = &mut guarded.ctx;
        assert_eq!(unsafe { _parser_read(ctx) }, ParserError::ParserOk as u32);

        // no room for anything but the terminator: ViewError::Unknown
        let mut key = [0i8; 40];
        let mut value = [0i8; 1];
        let mut page_count = 0u8;
        let err = unsafe {
            _getItem(
                ctx,
                0,
                key.as_mut_ptr(),
                key.len() as u16,
                value.as_mut_ptr(),
                value.len() as u16,
                0,
                &mut page_count,
            )
        };
        assert_eq!(err, ParserError::UnexpectedError as u32);
    }

    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn get_item_checks_out_pointers() {
        set_avax_root_path();
        use core::ptr::{null, null_mut};

        let data = avax_msg_data();
        let mut state = StateBuffer([0; STATE_SIZE]);
        let mut guarded = GuardedCtx::new(
            Instruction::SignAvaxMsg,
            &data,
            &mut state,
            size_of::<AvaxMessage>(),
        );
        let ctx: *mut parser_context_t = &mut guarded.ctx;
        assert_eq!(unsafe { _parser_read(ctx) }, ParserError::ParserOk as u32);

        let mut key = [0i8; 40];
        let mut value = [0i8; 40];
        let mut page_count = 0u8;

        let get_item = |ctx: *const _, key: *mut i8, value: *mut i8, page_count: *mut u8| unsafe {
            _getItem(ctx, 0, key, 40, value, 40, 0, page_count)
        };

        assert_eq!(
            get_item(
                null(),
                key.as_mut_ptr(),
                value.as_mut_ptr(),
                &mut page_count
            ),
            ParserError::ParserContextMismatch as u32
        );
        assert_eq!(
            get_item(ctx, null_mut(), value.as_mut_ptr(), &mut page_count),
            ParserError::NoData as u32
        );
        assert_eq!(
            get_item(ctx, key.as_mut_ptr(), null_mut(), &mut page_count),
            ParserError::NoData as u32
        );
        assert_eq!(
            get_item(ctx, key.as_mut_ptr(), value.as_mut_ptr(), null_mut()),
            ParserError::NoData as u32
        );
        assert_eq!(
            get_item(ctx, key.as_mut_ptr(), value.as_mut_ptr(), &mut page_count),
            ParserError::ParserOk as u32
        );
    }

    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn state_buffer_is_checked() {
        set_avax_root_path();
        let data = avax_msg_data();
        let len = size_of::<AvaxMessage>();

        // too small
        let mut state = StateBuffer([0; STATE_SIZE]);
        let mut guarded = GuardedCtx::new(Instruction::SignAvaxMsg, &data, &mut state, len - 1);
        assert_eq!(
            unsafe { _parser_read(&guarded.ctx) },
            ParserError::ParserContextMismatch as u32
        );

        // misaligned
        guarded.ctx.tx_obj.state = unsafe { state.0.as_mut_ptr().add(1) };
        guarded.ctx.tx_obj.len = len as u32;
        assert_eq!(
            unsafe { _parser_read(&guarded.ctx) },
            ParserError::ParserContextMismatch as u32
        );

        // not allocated
        guarded.ctx.tx_obj.state = core::ptr::null_mut();
        assert_eq!(
            unsafe { _parser_read(&guarded.ctx) },
            ParserError::NoData as u32
        );
    }

    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn num_items_reports_errors() {
        set_avax_root_path();
        // 64 outputs of 3 addresses need more than 255 items
        let data = transfer_with_outputs(&[3; 64]);
        let mut state = StateBuffer([0; STATE_SIZE]);
        let mut guarded = GuardedCtx::new(
            Instruction::SignAvaxTx,
            &data,
            &mut state,
            size_of::<Transaction>(),
        );
        assert_eq!(
            unsafe { _parser_read(&guarded.ctx) },
            ParserError::ParserOk as u32
        );

        let mut num_items = 0u8;
        assert_ne!(
            unsafe { _getNumItems(&guarded.ctx, &mut num_items) },
            ParserError::ParserOk as u32
        );

        // and one that was never parsed
        guarded.ctx.tx_obj.state = core::ptr::null_mut();
        assert_eq!(
            unsafe { _getNumItems(&guarded.ctx, &mut num_items) },
            ParserError::NoData as u32
        );
    }

    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn num_items_is_capped_for_the_nano_review() {
        set_avax_root_path();

        for (items, expected) in [
            (MAX_REVIEW_ITEMS, ParserError::ParserOk),
            (MAX_REVIEW_ITEMS + 1, ParserError::UnexpectedNumberItems),
        ] {
            let data = transfer_with_num_items(items);
            let mut state = StateBuffer([0; STATE_SIZE]);
            let guarded = GuardedCtx::new(
                Instruction::SignAvaxTx,
                &data,
                &mut state,
                size_of::<Transaction>(),
            );
            assert_eq!(
                unsafe { _parser_read(&guarded.ctx) },
                ParserError::ParserOk as u32
            );

            let mut num_items = 0u8;
            assert_eq!(
                unsafe { _getNumItems(&guarded.ctx, &mut num_items) },
                expected as u32,
                "{items} items"
            );
        }
    }

    fn num_items_err(ctx: *const parser_context_t) -> u32 {
        let mut num_items = 0u8;
        unsafe { _getNumItems(ctx, &mut num_items) }
    }

    fn item_err(ctx: *const parser_context_t, idx: u8) -> u32 {
        let mut key = [0i8; 40];
        let mut value = [0i8; 40];
        let mut page_count = 0u8;
        unsafe {
            _getItem(
                ctx,
                idx,
                key.as_mut_ptr(),
                key.len() as u16,
                value.as_mut_ptr(),
                value.len() as u16,
                0,
                &mut page_count,
            )
        }
    }

    /// Neither getter reads the state buffer. Both fail, and not with NoData,
    /// which tx_getItem turns into the end of the review.
    fn assert_not_rendered(ctx: *const parser_context_t) {
        assert_eq!(
            num_items_err(ctx),
            ParserError::ParserContextMismatch as u32
        );
        assert_eq!(item_err(ctx, 0), ParserError::ParserContextMismatch as u32);
    }

    // Safety review #10: a second request that fails to parse leaves a
    // partly built transaction in the buffer the open review renders from.
    // The review must stop rendering it instead of reading it as complete.
    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn failed_reparse_of_a_tx_is_not_rendered() {
        set_avax_root_path();
        let good = avax_tx_data();
        // the same transaction cut short: it fails half way through
        let bad = good[..good.len() - 40].to_vec();

        let mut state = StateBuffer([0; STATE_SIZE]);
        let mut guarded = GuardedCtx::new(
            Instruction::SignAvaxTx,
            &good,
            &mut state,
            size_of::<Transaction>(),
        );
        let ctx: *mut parser_context_t = &mut guarded.ctx;
        assert_eq!(unsafe { _parser_read(ctx) }, ParserError::ParserOk as u32);
        render_all(ctx);

        // the next request is parsed into the same buffer, and fails
        unsafe {
            (*ctx).buffer = bad.as_ptr();
            (*ctx).buffer_len = bad.len() as u16;
        }
        assert_ne!(unsafe { _parser_read(ctx) }, ParserError::ParserOk as u32);
        assert_not_rendered(ctx);

        // a good one is rendered again
        unsafe {
            (*ctx).buffer = good.as_ptr();
            (*ctx).buffer_len = good.len() as u16;
        }
        assert_eq!(unsafe { _parser_read(ctx) }, ParserError::ParserOk as u32);
        render_all(ctx);
    }

    // The C side of the same: `_parser_init`, then C zeroes the buffer, then
    // the parse fails. The zeroed object is not read either.
    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn zeroed_state_of_a_failed_parse_is_not_rendered() {
        set_avax_root_path();
        let good = avax_msg_data();
        let mut bad = good.clone();
        bad[1] ^= 0xff; // not the AVAX message header

        let mut state = StateBuffer([0; STATE_SIZE]);
        let state_ptr = state.0.as_mut_ptr();
        let mut guarded = GuardedCtx::new(
            Instruction::SignAvaxMsg,
            &good,
            &mut state,
            size_of::<AvaxMessage>(),
        );
        let ctx: *mut parser_context_t = &mut guarded.ctx;
        assert_eq!(unsafe { _parser_read(ctx) }, ParserError::ParserOk as u32);
        render_all(ctx);

        let mut size = 0u32;
        assert_eq!(
            unsafe { _parser_init(ctx, bad.as_ptr(), bad.len(), &mut size) },
            ParserError::ParserOk as u32
        );
        // parser_allocate
        unsafe { core::ptr::write_bytes(state_ptr, 0, STATE_SIZE) };
        assert_not_rendered(ctx);

        assert_eq!(
            unsafe { _parser_read(ctx) },
            ParserError::InvalidAvaxMessage as u32
        );
        assert_not_rendered(ctx);
    }

    // An object parsed as one kind is never read as another.
    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn parsed_object_is_read_as_its_own_kind_only() {
        set_avax_root_path();
        let data = avax_msg_data();
        let mut state = StateBuffer([0; STATE_SIZE]);
        let mut guarded = GuardedCtx::new(
            Instruction::SignAvaxMsg,
            &data,
            &mut state,
            size_of::<Transaction>(),
        );
        let ctx: *mut parser_context_t = &mut guarded.ctx;
        assert_eq!(unsafe { _parser_read(ctx) }, ParserError::ParserOk as u32);

        unsafe { (*ctx).ins = Instruction::SignAvaxTx as u8 };
        assert_not_rendered(ctx);

        unsafe { (*ctx).ins = Instruction::SignAvaxMsg as u8 };
        render_all(ctx);
    }

    // P1_INIT of a new request resets the bytes the parsed object borrows,
    // before anything is parsed again.
    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn new_request_stops_the_parsed_object_being_read() {
        set_avax_root_path();
        let data = avax_tx_data();
        let mut state = StateBuffer([0; STATE_SIZE]);
        let guarded = GuardedCtx::new(
            Instruction::SignAvaxTx,
            &data,
            &mut state,
            size_of::<Transaction>(),
        );
        assert_eq!(
            unsafe { _parser_read(&guarded.ctx) },
            ParserError::ParserOk as u32
        );
        render_all(&guarded.ctx);

        // even with a root path that is refused
        let bad_path = [1u8, 0, 0, 0, 0];
        assert_ne!(
            unsafe { _set_root_path(bad_path.as_ptr(), bad_path.len() as u16) },
            ParserError::ParserOk as u32
        );
        assert_not_rendered(&guarded.ctx);
    }

    // Approval signs nothing unless a parse completed, and only once.
    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn approval_needs_a_completed_parse() {
        use super::context::_set_tx_hash;
        use super::sign_hash::_clean_up_hash;

        let hash = [0x42u8; 32];
        let approve = || unsafe { _set_tx_hash(hash.as_ptr(), hash.len() as u16) };
        let read = |data: &[u8]| {
            let mut state = StateBuffer([0; STATE_SIZE]);
            let guarded = GuardedCtx::new(
                Instruction::SignAvaxMsg,
                data,
                &mut state,
                size_of::<AvaxMessage>(),
            );
            unsafe { _parser_read(&guarded.ctx) }
        };

        unsafe { _clean_up_hash() };
        set_avax_root_path();
        let good = avax_msg_data();
        let mut bad = good.clone();
        bad[1] ^= 0xff;

        // a failed parse
        assert_eq!(read(&good), ParserError::ParserOk as u32);
        assert_ne!(read(&bad), ParserError::ParserOk as u32);
        assert_ne!(approve(), ZxError::Ok as u16);

        // a completed one, approved once
        set_avax_root_path();
        assert_eq!(read(&good), ParserError::ParserOk as u32);
        assert_eq!(approve(), ZxError::Ok as u16);
        assert_ne!(approve(), ZxError::Ok as u16);

        unsafe { _clean_up_hash() };
    }

    // An AVAX message is only signed under a 44'/9000' root. The INIT
    // message accepts a 44'/60' root too (C-Chain atomic transactions use
    // it), and the message review shows no path, so it used to lend the EVM
    // key to a review that looks like an X/P-Chain one.
    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn avax_message_needs_an_avax_root() {
        use super::context::_set_tx_hash;
        use super::sign_hash::_clean_up_hash;
        use crate::handlers::resources::PATH;
        use bolos::crypto::bip32::BIP32Path;

        let eth_root = [0x8000_002c_u32, 0x8000_003c, 0x8000_0000];
        let hash = [0x42u8; 32];
        let approve = || unsafe { _set_tx_hash(hash.as_ptr(), hash.len() as u16) };
        let read = |data: &[u8]| {
            let mut state = StateBuffer([0; STATE_SIZE]);
            let guarded = GuardedCtx::new(
                Instruction::SignAvaxMsg,
                data,
                &mut state,
                size_of::<AvaxMessage>(),
            );
            unsafe { _parser_read(&guarded.ctx) }
        };
        let data = avax_msg_data();

        unsafe { _clean_up_hash() };

        // the INIT message takes the 60' root, the message parse refuses it
        let mut raw = std::vec![3u8];
        for c in eth_root {
            raw.extend_from_slice(&c.to_be_bytes());
        }
        assert_eq!(
            unsafe { _set_root_path(raw.as_ptr(), raw.len() as u16) },
            ParserError::ParserOk as u32
        );
        assert_eq!(read(&data), ParserError::InvalidPath as u32);
        assert_ne!(approve(), ZxError::Ok as u16);

        // and approval checks the root again
        set_avax_root_path();
        assert_eq!(read(&data), ParserError::ParserOk as u32);
        unsafe {
            *crate::lock_mut!(PATH).lock(Sign) =
                Some(BIP32Path::new(eth_root.iter().copied()).unwrap());
        }
        assert_ne!(approve(), ZxError::Ok as u16);

        set_avax_root_path();
        assert_eq!(read(&data), ParserError::ParserOk as u32);
        assert_eq!(approve(), ZxError::Ok as u16);

        unsafe { _clean_up_hash() };
    }
}
