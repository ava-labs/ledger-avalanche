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

use crate::{
    constants::MAX_BIP32_PATH_DEPTH, handlers::avax::sign_hash::Sign, parser::ParserError, ZxError,
};

#[no_mangle]
pub unsafe extern "C" fn _get_hash(out: *mut u8, len: u16) -> u16 {
    if out.is_null() || len != Sign::SIGN_HASH_SIZE as u16 {
        return ZxError::BufferTooSmall as _;
    }

    let output = core::slice::from_raw_parts_mut(out, len as _);

    // Only a hash the user approved may be signed. The sign-hash flow stores
    // the requested hash before its review is answered.
    let Ok(hash) = Sign::get_approved_hash() else {
        return ZxError::NoData as _;
    };

    output.copy_from_slice(&hash[..]);

    ZxError::Ok as _
}

/// Called from the sign-hash review's approve callback: the hash stored when
/// the FIRST_MESSAGE was parsed (`_parser_read`) becomes signable.
#[no_mangle]
pub unsafe extern "C" fn _approve_sign_hash() -> u16 {
    if Sign::get_hash().is_err() {
        return ZxError::NoData as _;
    }
    crate::handlers::avax::sign_hash::mark_hash_approved();
    ZxError::Ok as _
}

#[no_mangle]
pub unsafe extern "C" fn _get_signing_info(
    out: *mut u32,
    len: u16,
    input: *const u8,
    in_len: u16,
) -> u16 {
    if out.is_null() || len > MAX_BIP32_PATH_DEPTH as u16 || input.is_null() {
        return ZxError::BufferTooSmall as _;
    }

    let raw_path_suffix = core::slice::from_raw_parts(input, in_len as _);

    // our output path, the one to use for signing this hash
    let output = core::slice::from_raw_parts_mut(out, len as _);

    let Ok(path) = Sign::get_signing_info(raw_path_suffix) else {
        return ZxError::NoData as _;
    };

    let components = path.components();

    output[..components.len()].copy_from_slice(components);

    ZxError::Ok as _
}

#[no_mangle]
pub unsafe extern "C" fn _clean_up_hash() {
    _ = crate::handlers::avax::sign_hash::cleanup_globals();
}

/// Release the ETH signing globals, including the streaming hash and the flag
/// that selects the blind-signing review.
///
/// The Rust `reject` for the ETH flow already does this, but nothing on the C
/// side calls it: a refused review goes through `app_reject`, which returns to
/// the host without telling the Rust handler. That left the streaming state
/// set, so the next ETH review rendered the previous hash while signing the
/// new transaction -- the same shape as the sign-hash leak, on the other
/// handler.
#[no_mangle]
pub unsafe extern "C" fn _clean_up_eth() {
    _ = crate::handlers::eth::signing::cleanup_globals();

    // and the refused review itself
    crate::lock_mut!(crate::handlers::resources::ETH_UI)
        .lock(crate::handlers::resources::EthAccessors::Tx)
        .take();
}

/// Not called by the C code: the device parses a sign-hash FIRST_MESSAGE
/// through `tx_avax_parse_hash` -> `_parser_read`, whose `SignAvaxHash` arm
/// applies the same cleanup on failure.
#[no_mangle]
pub unsafe extern "C" fn _parse_sign_hash_tx(input: *const u8, len: u16) -> u32 {
    let data = core::slice::from_raw_parts(input, len as _);
    if let Err(e) = Sign::parse_hash(data) {
        // A request that fails to parse starts no session, and must not leave
        // an earlier one live.
        _ = crate::handlers::avax::sign_hash::cleanup_globals();
        return e as _;
    }
    ParserError::ParserOk as _
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use bolos::crypto::bip32::BIP32Path;
    use serial_test::file_serial;

    use super::*;
    use crate::ffi::{
        _getItem, _getNumItems, _parser_read,
        context::{parse_tx_t, parser_context_t, Instruction},
    };

    /// m/44'/9000'/0' followed by `hash`, as INS_SIGN_HASH FIRST_MESSAGE sends it
    fn sign_hash_request(hash: &[u8; 32]) -> Vec<u8> {
        let mut data = std::vec![3u8];
        for c in [0x8000_002c_u32, 0x8000_2328, 0x8000_0000] {
            data.extend_from_slice(&c.to_be_bytes());
        }
        data.extend_from_slice(hash);
        data
    }

    fn get_hash() -> (u16, [u8; 32]) {
        let mut out = [0u8; 32];
        let err = unsafe { _get_hash(out.as_mut_ptr(), out.len() as u16) };
        (err, out)
    }

    #[test]
    // PATH and HASH are shared with the other ffi tests
    #[cfg_attr(not(miri), file_serial(path))]
    fn a_parsed_hash_is_not_signable_until_approved() {
        unsafe { _clean_up_hash() };
        let hash = [0x42u8; 32];
        let data = sign_hash_request(&hash);

        let err = unsafe { _parse_sign_hash_tx(data.as_ptr(), data.len() as u16) };
        assert_eq!(err, ParserError::ParserOk as u32);

        // the review is still on screen: a suffix request must not get the hash
        assert_eq!(get_hash().0, ZxError::NoData as u16);

        assert_eq!(unsafe { _approve_sign_hash() }, ZxError::Ok as u16);
        assert_eq!(get_hash(), (ZxError::Ok as u16, hash));

        // a new request withdraws the approval of the previous one
        let other = sign_hash_request(&[0x24u8; 32]);
        let err = unsafe { _parse_sign_hash_tx(other.as_ptr(), other.len() as u16) };
        assert_eq!(err, ParserError::ParserOk as u32);
        assert_eq!(get_hash().0, ZxError::NoData as u16);

        // and cleanup (reject, LAST_MESSAGE, errors) does too
        assert_eq!(unsafe { _approve_sign_hash() }, ZxError::Ok as u16);
        unsafe { _clean_up_hash() };
        assert_eq!(get_hash().0, ZxError::NoData as u16);
        assert_eq!(unsafe { _approve_sign_hash() }, ZxError::NoData as u16);
    }

    const ROOT: [u32; 3] = [0x8000_002c, 0x8000_2328, 0x8000_0000];

    fn hash_request_with_root(root: &[u32], hash_len: usize) -> Vec<u8> {
        let mut data = BIP32Path::<3>::new(root.iter().copied())
            .unwrap()
            .serialize();
        data.extend(core::iter::repeat_n(0x42, hash_len));
        data
    }

    fn hash_request(hash_len: usize) -> Vec<u8> {
        hash_request_with_root(&ROOT, hash_len)
    }

    fn hash_ctx(data: &[u8], state: *mut u8) -> parser_context_t {
        parser_context_t {
            buffer: data.as_ptr(),
            buffer_len: data.len() as u16,
            offset: 0,
            ins: Instruction::SignAvaxHash as u8,
            tx_obj: parse_tx_t { state, len: 0 },
        }
    }

    // What C sends for `80 04 01`: tx_avax_parse_hash -> _parser_read with
    // the SignAvaxHash instruction.
    fn parser_read_hash(data: &[u8]) -> u32 {
        let ctx = hash_ctx(data, core::ptr::null_mut());
        unsafe { _parser_read(&ctx) }
    }

    fn review_items(data: &[u8]) -> Vec<(std::string::String, std::string::String)> {
        // C allocates the state before parsing; the sign-hash arms only check
        // that it is there.
        let mut state = [0u8; 8];
        let ctx = hash_ctx(data, state.as_mut_ptr());
        assert_eq!(unsafe { _parser_read(&ctx) }, ParserError::ParserOk as u32);

        let mut num_items = 0;
        assert_eq!(
            unsafe { _getNumItems(&ctx, &mut num_items) },
            ParserError::ParserOk as u32
        );

        (0..num_items)
            .map(|i| {
                let mut key = [0u8; 64];
                let mut value = [0u8; 128];
                let mut pages = 0;
                let rc = unsafe {
                    _getItem(
                        &ctx,
                        i,
                        key.as_mut_ptr().cast(),
                        key.len() as u16,
                        value.as_mut_ptr().cast(),
                        value.len() as u16,
                        0,
                        &mut pages,
                    )
                };
                assert_eq!(rc, ParserError::ParserOk as u32, "item {i}");
                let text = |b: &[u8]| {
                    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                    std::string::String::from_utf8(b[..end].to_vec()).unwrap()
                };
                (text(&key), text(&value))
            })
            .collect()
    }

    // The review used to show only "Hash", nothing about which keys would
    // sign it: the root path, and with it the coin type, is now shown too.
    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn review_shows_root_path_and_hash() {
        let items = review_items(&hash_request(Sign::SIGN_HASH_SIZE));
        assert_eq!(items.len(), 2);
        assert_eq!(items[0], ("Path".into(), "m/44'/9000'/0'".into()));
        assert_eq!(items[1].0, "Hash: ");
        assert_eq!(items[1].1, "42".repeat(Sign::SIGN_HASH_SIZE));

        let items = review_items(&hash_request_with_root(&ETH_ROOT, Sign::SIGN_HASH_SIZE));
        assert_eq!(items[0], ("Path".into(), "m/44'/60'/0'".into()));

        _ = crate::handlers::avax::sign_hash::cleanup_globals();
    }

    const ETH_ROOT: [u32; 3] = [0x8000_002c, 0x8000_003c, 0x8000_0000];

    // Signing a hash under the 44'/60' root signs with the user's EVM keys,
    // so it is blind signing: refused unless the setting is on, and it starts
    // no session. The 44'/9000' root keeps working without the setting, with
    // the same review.
    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn only_the_evm_root_needs_blind_signing() {
        let suffix = BIP32Path::<2>::new([0u32, 0].into_iter())
            .unwrap()
            .serialize();
        let eth_request = hash_request_with_root(&ETH_ROOT, Sign::SIGN_HASH_SIZE);

        crate::utils::set_blind_sign_for_test(false);

        // an earlier session is ended by the refused request
        assert_eq!(
            parser_read_hash(&hash_request(Sign::SIGN_HASH_SIZE)),
            ParserError::ParserOk as u32
        );
        let refused = parser_read_hash(&eth_request);
        let refused_ffi =
            unsafe { _parse_sign_hash_tx(eth_request.as_ptr(), eth_request.len() as u16) };
        let avax_items = review_items(&hash_request(Sign::SIGN_HASH_SIZE));

        crate::utils::set_blind_sign_for_test(true);

        assert_eq!(refused, ParserError::BlindSignNotEnabled as u32);
        assert_eq!(refused_ffi, ParserError::BlindSignNotEnabled as u32);
        assert_eq!(avax_items.len(), 2);
        assert_eq!(avax_items[0], ("Path".into(), "m/44'/9000'/0'".into()));
        assert_eq!(avax_items[1].1, "42".repeat(Sign::SIGN_HASH_SIZE));

        // with the setting on, the EVM root is accepted
        assert_eq!(parser_read_hash(&eth_request), ParserError::ParserOk as u32);
        assert!(Sign::get_signing_info(&suffix).is_ok());

        _ = crate::handlers::avax::sign_hash::cleanup_globals();
    }

    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn a_refused_evm_root_ends_the_earlier_session() {
        let suffix = BIP32Path::<2>::new([0u32, 0].into_iter())
            .unwrap()
            .serialize();

        assert_eq!(
            parser_read_hash(&hash_request(Sign::SIGN_HASH_SIZE)),
            ParserError::ParserOk as u32
        );
        assert!(Sign::get_signing_info(&suffix).is_ok());

        crate::utils::set_blind_sign_for_test(false);
        let refused = parser_read_hash(&hash_request_with_root(&ETH_ROOT, Sign::SIGN_HASH_SIZE));
        crate::utils::set_blind_sign_for_test(true);

        assert_eq!(refused, ParserError::BlindSignNotEnabled as u32);
        assert!(Sign::get_hash().is_err());
        assert!(Sign::get_signing_info(&suffix).is_err());
    }

    // A FIRST_MESSAGE that fails to parse on the path the device runs used to
    // leave the previous (PATH, HASH) session live, so a following suffix
    // APDU still signed the earlier hash.
    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn failed_first_message_ends_earlier_session() {
        let suffix = BIP32Path::<2>::new([0u32, 0].into_iter())
            .unwrap()
            .serialize();

        assert_eq!(
            parser_read_hash(&hash_request(Sign::SIGN_HASH_SIZE)),
            ParserError::ParserOk as u32
        );
        assert!(Sign::get_hash().is_ok());
        assert!(Sign::get_signing_info(&suffix).is_ok());

        // same root, hash one byte short
        assert_ne!(
            parser_read_hash(&hash_request(Sign::SIGN_HASH_SIZE - 1)),
            ParserError::ParserOk as u32
        );
        assert!(Sign::get_hash().is_err());
        assert!(Sign::get_signing_info(&suffix).is_err());
    }
}
