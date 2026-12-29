use crate::checked_add;
use crate::parser::{
    chain_id::ChainId, nano_avax_to_fp_str, timestamp_to_date, timestamp_to_str_date,
    AddressedCallPayload, WarpMessage,
};
use crate::{
    handlers::handle_ui_message,
    parser::{
        proof_of_possession::{render_bls_signer, BLS_SIGNATURE_LEN},
        BaseTxFields, DisplayableItem, FromBytes, Header, ParserError, PvmOutput,
        PVM_REGISTER_L1_VALIDATOR, U64_FORMATTED_SIZE,
    },
    utils::hex_encode,
};
use core::{mem::MaybeUninit, ptr::addr_of_mut};
use nom::{
    bytes::complete::{tag, take},
    number::complete::{be_u32, be_u64},
};
use zemu_sys::ViewError;

// tx_info, node_id, weight, balance, subnet_id, signer, expiry, source
// chain, source address and fee.
pub const FIXED_FIELDS_LEN: u8 = 10;

/// Longest Warp source address shown: the validator manager is a contract,
/// whose address is 20 bytes on EVM chains.
pub const MAX_SOURCE_ADDRESS_LEN: usize = 32;
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
#[cfg_attr(test, derive(Debug))]
pub struct RegisterL1ValidatorTx<'b> {
    pub tx_header: Header<'b>,
    pub base_tx: BaseTxFields<'b, PvmOutput<'b>>,
    pub balance: u64,
    pub signer: &'b [u8; BLS_SIGNATURE_LEN],
    pub warp_message_size: u32,
    pub warp_message: WarpMessage<'b>,
}

impl<'b> FromBytes<'b> for RegisterL1ValidatorTx<'b> {
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        crate::sys::zemu_log_stack("RegisterL1ValidatorTx::from_bytes_into\x00");

        let (rem, _) = tag(PVM_REGISTER_L1_VALIDATOR.to_be_bytes())(input)?;

        let out = out.as_mut_ptr();

        // tx header
        let tx_header = unsafe { &mut *addr_of_mut!((*out).tx_header).cast() };
        let rem = Header::from_bytes_into(rem, tx_header)?;

        // base_tx
        let base_tx = unsafe { &mut *addr_of_mut!((*out).base_tx).cast() };
        let rem = BaseTxFields::<PvmOutput>::from_bytes_after(
            unsafe { tx_header.assume_init_ref() },
            rem,
            base_tx,
        )?;

        // balance
        let (rem, balance) = be_u64(rem)?;

        // signer
        let (rem, signer) = take(BLS_SIGNATURE_LEN)(rem)?;
        let signer = arrayref::array_ref!(signer, 0, BLS_SIGNATURE_LEN);

        // warp_message_size
        let (rem, warp_message_size) = be_u32(rem)?;

        // warp_message
        let warp_message_start = rem;
        // Bound the region to the declared size first. The previous check
        // compared warp_message_size against warp_message_start.len(), which is
        // "bytes to the end of the buffer" rather than "bytes this message
        // used", so inflating the declared size to match appended bytes
        // satisfied it. Slicing the region up front makes the declared size
        // load-bearing, and requiring the parse to account for all of it closes
        // the gap the old comparison left.
        let (rem, warp_region) = take(warp_message_size as usize)(warp_message_start)?;

        let warp_message = unsafe { &mut *addr_of_mut!((*out).warp_message).cast() };
        let leftover = WarpMessage::from_bytes_into(warp_region, warp_message)?;
        if !leftover.is_empty() {
            return Err(nom::Err::Error(ParserError::InvalidLength));
        }
        let warp = unsafe { warp_message.assume_init_ref() };

        // avalanchego only accepts a Warp message for the network it runs
        // on; one for another network would be shown as if it were this one.
        if warp.network_id != unsafe { tx_header.assume_init_ref() }.network_id {
            return Err(nom::Err::Error(ParserError::InvalidNetworkId));
        }

        // The review shows the source address and the expiry: refuse what
        // the screens cannot represent instead of failing to render later.
        if warp.payload.source_address.len() > MAX_SOURCE_ADDRESS_LEN {
            return Err(nom::Err::Error(ParserError::InvalidLength));
        }
        match warp.payload.payload {
            AddressedCallPayload::RegisterL1Validator(ref msg) => {
                timestamp_to_date(msg.expiry).map_err(|_| ParserError::InvalidTimestamp)?;
            }
            _ => return Err(nom::Err::Error(ParserError::InvalidTypeId)),
        }

        unsafe {
            addr_of_mut!((*out).warp_message_size).write(warp_message_size);
            addr_of_mut!((*out).balance).write(balance);
            addr_of_mut!((*out).signer).write(signer);
        }

        // Propagate the real remainder so Transaction::new_into's trailing-byte
        // check has something to act on.
        Ok(rem)
    }
}

impl<'b> RegisterL1ValidatorTx<'b> {
    /// The item index of the Fee screen in render_item: right after the
    /// base outputs, which start at item 9. Transaction replaces that
    /// screen where the network's AVAX asset id is not known.
    pub fn fee_item(&self) -> Result<u8, ViewError> {
        9u8.checked_add(self.base_tx.base_outputs_num_items()?)
            .ok_or(ViewError::Unknown)
    }

    pub fn disable_output_if(&mut self, address: &[u8]) {
        self.base_tx.disable_output_if(address);
    }

    // Info at https://github.com/ava-labs/avalanchejs/blob/master/src/utils/getBurnedAmountByTx.ts
    fn fee(&'b self) -> Result<u64, ParserError> {
        let sum_inputs = self.base_tx.sum_inputs_amount()?;

        let base_outputs = self.base_tx.sum_outputs_amount()?;

        let mut fee = sum_inputs
            .checked_sub(base_outputs)
            .ok_or(ParserError::OperationOverflows)?;

        fee = fee
            .checked_sub(self.balance)
            .ok_or(ParserError::OperationOverflows)?;

        Ok(fee)
    }
}

impl DisplayableItem for RegisterL1ValidatorTx<'_> {
    fn num_items(&self) -> Result<u8, ViewError> {
        // tx_info, node_id, weight, balance, subnet_id, signer, expiry,
        // source chain, source address, base outputs, fee,
        // remaining_balance_owner, disable_owner.
        // The base outputs were previously left out of the count entirely, so
        // where the transaction's change went was never on screen.
        if let crate::parser::AddressedCallPayload::RegisterL1Validator(ref msg) =
            self.warp_message.payload.payload
        {
            checked_add!(
                ViewError::Unknown,
                FIXED_FIELDS_LEN,
                self.base_tx.base_outputs_num_items()?,
                msg.remaining_balance_owner.num_items()?,
                msg.disable_owner.num_items()?
            )
        } else {
            Err(ViewError::NoData)
        }
    }

    fn render_item(
        &self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        use crate::sys::PIC;
        use bolos::pic_str;
        use itoa::Buffer;
        let mut itoa_buffer = Buffer::new();
        let mut buffer = [0; U64_FORMATTED_SIZE + 2];

        if let crate::parser::AddressedCallPayload::RegisterL1Validator(ref msg) =
            self.warp_message.payload.payload
        {
            let n_remain_items = msg.remaining_balance_owner.num_items()? as usize;
            let n_disable_items = msg.disable_owner.num_items()? as usize;

            // The base outputs sit between the Warp source address and the
            // fee, so the owner addresses no longer start at a fixed index.
            const START_OUTPUTS: u8 = 9;
            let output_items = self.base_tx.base_outputs_num_items()?;
            let end_outputs = START_OUTPUTS
                .checked_add(output_items)
                .ok_or(ViewError::Unknown)?;
            let start_remain = end_outputs as usize + 1;
            let start_disable = start_remain + n_remain_items;
            let end_disable = start_disable + n_disable_items;

            match item_n {
                0 => {
                    let label = pic_str!(b"RegisterL1Val");
                    title[..label.len()].copy_from_slice(label);
                    let content = pic_str!(b"Transaction");
                    handle_ui_message(content, message, page)
                }
                1 => msg.node_id.render_item(0, title, message, page),

                2 => {
                    let label = pic_str!(b"Weight");
                    title[..label.len()].copy_from_slice(label);
                    let buffer = itoa_buffer.format(msg.weight);
                    handle_ui_message(buffer.as_bytes(), message, page)
                }
                3 => {
                    let label = pic_str!(b"Balance (AVAX)");
                    title[..label.len()].copy_from_slice(label);

                    let balance_buff = nano_avax_to_fp_str(self.balance, &mut buffer[..])
                        .map_err(|_| ViewError::Unknown)?;

                    handle_ui_message(balance_buff, message, page)
                }
                // What the Warp message registers, and who sent it. Two
                // registrations that differ only in these used to review
                // identically.
                4 => msg.subnet_id.render_item(0, title, message, page),
                5 => render_bls_signer(msg.bls_pubkey, title, message, page),
                6 => {
                    let label = pic_str!(b"Expiry");
                    title[..label.len()].copy_from_slice(label);
                    let time = timestamp_to_str_date(msg.expiry).map_err(|_| ViewError::Unknown)?;
                    handle_ui_message(time.as_slice(), message, page)
                }
                7 => ChainId::new(self.warp_message.source_chain_id).render_with_label(
                    pic_str!(b"Source chain"),
                    title,
                    message,
                    page,
                ),
                8 => {
                    let label = pic_str!(b"Source address");
                    title[..label.len()].copy_from_slice(label);

                    let prefix = pic_str!(b"0x"!);
                    let mut out = [0; MAX_SOURCE_ADDRESS_LEN * 2 + 2];
                    let mut sz = prefix.len();
                    out[..prefix.len()].copy_from_slice(&prefix[..]);
                    sz += hex_encode(
                        self.warp_message.payload.source_address,
                        &mut out[prefix.len()..],
                    )
                    .map_err(|_| ViewError::Unknown)?;

                    handle_ui_message(&out[..sz], message, page)
                }
                // render base outputs
                x if (START_OUTPUTS..end_outputs).contains(&x) => {
                    let hrp = self.tx_header.hrp().map_err(|_| ViewError::Unknown)?;
                    self.base_tx.render_base_output_with_hrp(
                        hrp,
                        x - START_OUTPUTS,
                        title,
                        message,
                        page,
                    )
                }
                x if x == end_outputs => {
                    let label = pic_str!(b"Fee(AVAX)");
                    title[..label.len()].copy_from_slice(label);

                    let fee = self.fee().map_err(|_| ViewError::Unknown)?;
                    let fee_buff = nano_avax_to_fp_str(fee, &mut buffer[..])
                        .map_err(|_| ViewError::Unknown)?;

                    handle_ui_message(fee_buff, message, page)
                }
                // The owners are P-Chain addresses; they used to be shown as
                // raw hex key hashes, which no wallet displays or accepts.
                x if (start_remain..start_disable).contains(&(x as usize)) => {
                    let hrp = self.tx_header.hrp().map_err(|_| ViewError::Unknown)?;
                    msg.remaining_balance_owner.render_item_with_label(
                        hrp,
                        pic_str!(b"Rem Addr"),
                        pic_str!(b"Anyone (no owner)"),
                        (x as usize - start_remain) as u8,
                        title,
                        message,
                        page,
                    )
                }
                x if (start_disable..end_disable).contains(&(x as usize)) => {
                    let hrp = self.tx_header.hrp().map_err(|_| ViewError::Unknown)?;
                    msg.disable_owner.render_item_with_label(
                        hrp,
                        pic_str!(b"Disabler"),
                        pic_str!(b"Anyone"),
                        (x as usize - start_disable) as u8,
                        title,
                        message,
                        page,
                    )
                }
                _ => Err(ViewError::NoData),
            }
        } else {
            Err(ViewError::NoData)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::snapshots_common::ReducedPage;
    use std::prelude::v1::*;
    use zuit::Page;

    const DATA: &[u8] = &[];

    include!("testvectors/register_l1_validator.rs");
    #[test]
    fn parse_register_l1_validator() {
        let remaining_balance_owner_address = [
            0xdd, 0x91, 0x03, 0xb6, 0x86, 0x29, 0x92, 0x95, 0xf5, 0x18, 0xf3, 0x3e, 0xa3, 0xb6,
            0xe7, 0x67, 0xd0, 0x6e, 0xad, 0x89,
        ];

        let disable_owner_address = [
            0xdd, 0x91, 0x03, 0xb6, 0x86, 0x29, 0x92, 0x95, 0xf5, 0x18, 0xf3, 0x3e, 0xa3, 0xb6,
            0xe7, 0x67, 0xd0, 0x6e, 0xad, 0x89,
        ];
        let (_, tx) = RegisterL1ValidatorTx::from_bytes(REGISTER_L1_VALIDATOR_DATA).unwrap();
        if let crate::parser::AddressedCallPayload::RegisterL1Validator(ref msg) =
            tx.warp_message.payload.payload
        {
            assert_eq!(
                msg.remaining_balance_owner.addresses[0],
                remaining_balance_owner_address
            );
            assert_eq!(msg.disable_owner.addresses[0], disable_owner_address);
            assert_eq!(msg.weight, 1);
        } else {
            panic!("Expected RegisterL1Validator payload");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn ui_register_l1_validator() {
        let data = REGISTER_L1_VALIDATOR_DATA;
        println!("-------------------- Register L1 Validator TX ------------------------");
        let (_, tx) = RegisterL1ValidatorTx::from_bytes(data).unwrap();

        let items = tx.num_items().expect("Overflow?");

        let mut pages = Vec::<Page<18, 1024>>::with_capacity(items as usize);
        for i in 0..items {
            let mut page = Page::<18, 1024>::default();

            tx.render_item(i as _, &mut page.title, &mut page.message, 0)
                .unwrap();

            pages.push(page);
        }

        let reduced = pages.iter().map(ReducedPage::from).collect::<Vec<_>>();
        insta::assert_debug_snapshot!(reduced);
    }

    /// The owners are who gets the validator's remaining balance back and
    /// who may disable it. They have to be shown as the P-Chain addresses
    /// wallets use, not as raw key hashes.
    #[test]
    fn register_l1_validator_shows_owners_as_addresses() {
        use crate::parser::{Address, FromBytes, MAX_ADDRESS_ENCODED_LEN};

        let (_, tx) = RegisterL1ValidatorTx::from_bytes(REGISTER_L1_VALIDATOR_DATA).unwrap();
        let crate::parser::AddressedCallPayload::RegisterL1Validator(ref msg) =
            tx.warp_message.payload.payload
        else {
            panic!("Expected RegisterL1Validator payload");
        };
        let hrp = tx.tx_header.hrp().unwrap();

        let mut shown = Vec::new();
        for i in 0..tx.num_items().unwrap() {
            let mut page = Page::<18, 1024>::default();
            tx.render_item(i, &mut page.title, &mut page.message, 0)
                .unwrap();
            shown.push(format!("{:?}", ReducedPage::from(&page)));
        }

        for (label, owner) in [
            ("Rem Addr", &msg.remaining_balance_owner),
            ("Disabler", &msg.disable_owner),
        ] {
            assert!(!owner.addresses.is_empty());
            for raw in owner.addresses {
                let (_, address) = Address::from_bytes(&raw[..]).unwrap();
                let mut encoded = [0; MAX_ADDRESS_ENCODED_LEN];
                let len = address.encode_into(hrp, &mut encoded[..]).unwrap();
                let encoded = core::str::from_utf8(&encoded[..len]).unwrap();
                let expected = format!("{:?}: {:?}", label, encoded);
                assert!(
                    shown.contains(&expected),
                    "{} not in {:#?}",
                    expected,
                    shown
                );
            }
        }
    }

    /// The declared warp size is the only thing bounding that region, so a host
    /// must not be able to append bytes and increment the size so the two agree
    /// again: those bytes are covered by the signing hash and reach no screen.
    fn warp_size_offset(data: &[u8]) -> usize {
        // The warp message is the last field, so its size field is the u32 whose
        // value runs exactly to the end of the transaction.
        (0..data.len() - 4)
            .find(|&off| {
                let v = u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
                    as usize;
                v > 40 && off + 4 + v == data.len()
            })
            .expect("warp_message_size field not located")
    }

    #[test]
    fn register_l1_validator_rejects_bytes_smuggled_into_warp_region() {
        let data = REGISTER_L1_VALIDATOR_DATA;
        let off = warp_size_offset(data);
        let declared = u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);

        // Baseline: untouched vector still parses.
        assert!(RegisterL1ValidatorTx::from_bytes(data).is_ok());

        let mut tampered = Vec::from(data);
        tampered.push(0x01);
        tampered[off..off + 4].copy_from_slice(&(declared + 1).to_be_bytes());

        assert!(
            RegisterL1ValidatorTx::from_bytes(&tampered).is_err(),
            "a byte appended inside the warp region was accepted"
        );
    }

    #[test]
    fn register_l1_validator_rejects_warp_size_larger_than_the_region() {
        let data = REGISTER_L1_VALIDATOR_DATA;
        let off = warp_size_offset(data);
        let declared = u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);

        // Declared size overruns the buffer without any bytes being added.
        let mut tampered = Vec::from(data);
        tampered[off..off + 4].copy_from_slice(&(declared + 1).to_be_bytes());

        assert!(RegisterL1ValidatorTx::from_bytes(&tampered).is_err());
    }

    fn screens(data: &[u8]) -> Vec<String> {
        let (_, tx) = RegisterL1ValidatorTx::from_bytes(data).unwrap();
        (0..tx.num_items().unwrap())
            .map(|i| {
                let mut page = Page::<18, 1024>::default();
                tx.render_item(i, &mut page.title, &mut page.message, 0)
                    .unwrap();
                format!("{:?}", ReducedPage::from(&page))
            })
            .collect()
    }

    // Offset of `field` inside `data`, for fields borrowed from it.
    fn offset_of(data: &[u8], field: &[u8]) -> usize {
        field.as_ptr() as usize - data.as_ptr() as usize
    }

    /// The subnet, BLS key, expiry and Warp source chain and address are what
    /// the registration is for and who asked for it. Changing any of them
    /// used to leave the review unchanged.
    #[test]
    fn register_l1_validator_shows_what_the_warp_message_registers() {
        let data = REGISTER_L1_VALIDATOR_DATA;
        let (_, tx) = RegisterL1ValidatorTx::from_bytes(data).unwrap();
        let AddressedCallPayload::RegisterL1Validator(ref msg) = tx.warp_message.payload.payload
        else {
            panic!("Expected RegisterL1Validator payload");
        };

        let subnet_at = offset_of(data, &msg.node_id.node_id[..]) - 4 - 32;
        let fields = [
            ("SubnetID", subnet_at),
            ("Signer", offset_of(data, &msg.bls_pubkey[..])),
            ("Expiry", offset_of(data, &msg.bls_pubkey[..]) + 48 + 7),
            ("Source chain", offset_of(data, &tx.warp_message.source_chain_id[..])),
            (
                "Source address",
                offset_of(data, tx.warp_message.payload.source_address),
            ),
        ];

        let baseline = screens(data);
        for (label, at) in fields {
            assert!(
                baseline.iter().any(|s| s.contains(&format!("\"{label}\""))),
                "no {label} screen"
            );
            let mut tampered = Vec::from(data);
            tampered[at] ^= 0x01;
            let changed = screens(&tampered);
            assert_eq!(changed.len(), baseline.len());
            let diff: Vec<_> = baseline
                .iter()
                .zip(&changed)
                .filter(|(a, b)| a != b)
                .map(|(a, _)| a.clone())
                .collect();
            assert_eq!(diff.len(), 1, "{label}: {diff:?}");
            assert!(diff[0].contains(&format!("\"{label}\"")), "{label}: {diff:?}");
        }
    }

    /// avalanchego only accepts a Warp message for its own network.
    #[test]
    fn register_l1_validator_rejects_a_warp_message_for_another_network() {
        let data = REGISTER_L1_VALIDATOR_DATA;
        let (_, tx) = RegisterL1ValidatorTx::from_bytes(data).unwrap();
        let at = offset_of(data, &tx.warp_message.source_chain_id[..]) - 4;
        assert_eq!(
            u32::from_be_bytes(data[at..at + 4].try_into().unwrap()),
            tx.tx_header.network_id
        );

        let mut tampered = Vec::from(data);
        let other = if tx.tx_header.network_id == 1 { 5u32 } else { 1 };
        tampered[at..at + 4].copy_from_slice(&other.to_be_bytes());
        assert!(RegisterL1ValidatorTx::from_bytes(&tampered).is_err());
    }

    /// The expiry is shown as a date, so one the formatter cannot represent
    /// is refused when parsing, not when the screen is drawn.
    #[test]
    fn register_l1_validator_rejects_an_unrepresentable_expiry() {
        let data = REGISTER_L1_VALIDATOR_DATA;
        let (_, tx) = RegisterL1ValidatorTx::from_bytes(data).unwrap();
        let AddressedCallPayload::RegisterL1Validator(ref msg) = tx.warp_message.payload.payload
        else {
            panic!("Expected RegisterL1Validator payload");
        };
        let at = offset_of(data, &msg.bls_pubkey[..]) + 48;

        let mut tampered = Vec::from(data);
        tampered[at..at + 8].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(RegisterL1ValidatorTx::from_bytes(&tampered).is_err());
    }
}
