/*******************************************************************************
*   (c) 2018-2024 Zondax AG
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
use bolos::{pic_str, PIC};
use core::{mem::MaybeUninit, ptr::addr_of_mut};
use nom::bytes::complete::tag;
use nom::number::complete::be_u32;
use zemu_sys::ViewError;

use crate::{
    checked_add,
    handlers::handle_ui_message,
    parser::{
        nano_avax_to_fp_str, sum_amounts_in, BaseTxFields, DisplayableItem, FromBytes, Header, ObjectList,
        OutputIdx, ParserError, PvmOutput, SECPOutputOwners, Stake, TransferableOutput, Validator,
        PVM_ADD_DELEGATOR, U64_FORMATTED_SIZE,
    },
};

use avalanche_app_derive::match_ranges;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
#[cfg_attr(test, derive(Debug))]
pub struct AddDelegatorTx<'b> {
    pub tx_header: Header<'b>,
    pub base_tx: BaseTxFields<'b, PvmOutput<'b>>,
    pub validator: Validator<'b>,
    pub stake: ObjectList<'b, TransferableOutput<'b, PvmOutput<'b>>>,
    // a bit-wise idx that tells what stake outputs could be displayed
    // in the ui stage.
    // this is set during the parsing stage
    renderable_out: OutputIdx,
    pub rewards_owner: SECPOutputOwners<'b>,
}

impl<'b> FromBytes<'b> for AddDelegatorTx<'b> {
    #[inline(never)]
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        crate::sys::zemu_log_stack("AddDelegatorTx::from_bytes_into\x00");

        let (rem, _) = tag(PVM_ADD_DELEGATOR.to_be_bytes())(input)?;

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

        // validator
        let validator = unsafe { &mut *addr_of_mut!((*out).validator).cast() };
        let rem = Validator::<Stake>::from_bytes_into(rem, validator)?;

        // stake
        // check for the number of stake-outputs before parsing then as now
        // it has to be checked for the outputIdx capacity which is used
        // to tell if an output should be rendered or not.
        let (_, num_outputs) = be_u32(rem)?;
        if num_outputs > OutputIdx::BITS {
            return Err(ParserError::TooManyOutputs.into());
        }
        let stake = unsafe { &mut *addr_of_mut!((*out).stake).cast() };
        let rem = ObjectList::<TransferableOutput<PvmOutput>>::new_into(rem, stake)?;

        // valid pointers read as memory was initialized
        let staked_list = unsafe { &*stake.as_ptr() };

        let validator_stake = unsafe { (*validator.as_ptr()).stake() };

        // get locked outputs amount to check for invariant
        let stake = Self::sum_stake_outputs_amount(staked_list)?;

        // Check for invariant, the locked utxos must be equals to validators' stake
        if validator_stake != stake {
            return Err(ParserError::InvalidStakingAmount.into());
        }

        // rewards_owner
        let rewards_owner = unsafe { &mut *addr_of_mut!((*out).rewards_owner).cast() };
        let rem = SECPOutputOwners::from_bytes_into(rem, rewards_owner)?;
        unsafe {
            // by default all outputs are renderable
            addr_of_mut!((*out).renderable_out).write(OutputIdx::MAX);
        }

        Ok(rem)
    }
}

impl DisplayableItem for AddDelegatorTx<'_> {
    fn num_items(&self) -> Result<u8, ViewError> {
        // tx_info, base_tx items, validator_items(4),
        // rewards_to, stake items and fee
        //
        let validator_items = self.validator.num_items()?;
        let base_outputs = self.base_tx.base_outputs_num_items()?;
        let stake_items = self.num_stake_items()?;

        checked_add!(
            ViewError::Unknown,
            1u8,
            validator_items,
            base_outputs,
            stake_items,
            self.num_last_items()?
        )
    }

    fn render_item(
        &self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, zemu_sys::ViewError> {
        let validator_items = self.validator.num_items()?;
        let base_outputs_items = self.base_tx.base_outputs_num_items()?;
        let stake_outputs_items = self.num_stake_items()?;
        let last_items = self.num_last_items()?;

        match_ranges! {
            match item_n alias x {
                0x00 => {
                    let label = pic_str!(b"AddDelegator");
                    title[..label.len()].copy_from_slice(label);
                    let content = pic_str!(b"Transaction");
                    handle_ui_message(content, message, page)
                },
                until base_outputs_items => self.render_base_outputs(x, title, message, page),
                until validator_items => self.validator.render_item(x, title, message, page),
                until stake_outputs_items => self.render_stake_outputs(x, title, message, page),
                until last_items => self.render_last_items(x, title, message, page),
                _ => Err(ViewError::NoData),
            }
        }
    }
}

impl<'b> AddDelegatorTx<'b> {
    /// The item index of the validator's "Total stake" screen in
    /// render_item: item 3 of the validator, which follows the header and
    /// the base outputs. Transaction replaces that screen where the
    /// network's AVAX asset id is not known.
    pub fn total_stake_item(&self) -> Result<u8, ViewError> {
        4u8.checked_add(self.base_tx.base_outputs_num_items()?)
            .ok_or(ViewError::Unknown)
    }

    pub fn disable_output_if(&mut self, address: &[u8]) {
        // for this stake transaction, transfer information
        // is not important so even if there is only one
        // output, just hide it from the UI as long as
        // the change address match
        self.base_tx.force_disable_output(address);

        let mut idx = 0;
        let mut render = self.renderable_out;
        let avax = self.tx_header.avax_asset_id();

        // stake is defined as an Object List of TransferableOutputs,
        // when parsing transactions we ensure that it is not longer than
        // 64, as we use that value as a limit for the bitwise operation,
        // this ensures that 1 << idx never overflows.
        self.stake.iterate_with(|o| {
            if o.is_hideable_change(address, avax) {
                // clear the bit: toggling it would show the output
                // again when a second change path matched it too
                render &= !(1 << idx);
            }
            idx += 1;
        });
        self.renderable_out = render;
    }

    fn fee(&'b self) -> Result<u64, ParserError> {
        let sum_inputs = self.base_tx.sum_inputs_amount()?;

        let base_outputs = self.base_tx.sum_outputs_amount()?;
        // AVAX only, as the fee is paid in AVAX
        let stake_outputs = sum_amounts_in(&self.stake, self.tx_header.avax_asset_id())?;

        let total_outputs = base_outputs
            .checked_add(stake_outputs)
            .ok_or(ParserError::OperationOverflows)?;

        let fee = sum_inputs
            .checked_sub(total_outputs)
            .ok_or(ParserError::OperationOverflows)?;
        Ok(fee)
    }

    fn num_stake_items(&self) -> Result<u8, ViewError> {
        let mut items = 0;
        let mut idx = 0;

        // store an error during execution, specifically
        // if an overflows happens
        let mut err: Option<ViewError> = None;

        // stake is defined as an Object List of TransferableOutputs,
        // when parsing transactions we ensure that it is not longer than
        // 64, as we use that value as a limit for the bitwise operation,
        // this ensures that 1 << idx never overflows.
        self.stake.iterate_with(|o| {
            let render = self.renderable_out & (1 << idx);
            if render > 0 {
                match o
                    .num_items()
                    .and_then(|a| a.checked_add(items).ok_or(ViewError::Unknown))
                {
                    Ok(i) => items = i,
                    Err(_) => err = Some(ViewError::Unknown),
                }
            }

            idx += 1;
        });

        if err.is_some() {
            return Err(ViewError::Unknown);
        }
        Ok(items)
    }

    fn render_base_outputs(
        &self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        let (obj, item_idx) = self
            .base_tx
            .base_output_with_item(item_n)
            .map_err(|_| ViewError::NoData)?;

        // for base_outputs the header is Transfer
        let header = pic_str!(b"Transfer");

        self.render_output_with_header(&obj, item_idx, title, message, page, header)
    }

    fn render_stake_outputs(
        &self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        let (obj, item_idx) = self
            .stake_output_with_item(item_n)
            .map_err(|_| ViewError::NoData)?;

        // for staking the header is Stake
        let header = pic_str!(b"Stake");

        self.render_output_with_header(&obj, item_idx, title, message, page, header)
    }

    // helper function to render any TransferableOutput<PvmOutput>,
    // either locked or normal(comming as part of base_tx_fields)
    // the rendering is the same, the only difference is that
    // locked outputs are labeled with Stake
    fn render_output_with_header(
        &'b self,
        &obj: &TransferableOutput<'b, PvmOutput<'b>>,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
        header: &[u8],
    ) -> Result<u8, ViewError> {
        //  'Transfer' or 'Stake':
        //      '0.5 AVAX to
        //  Address:
        //      hrp + 1asxdpfsmah8wqr6m8ymfwse5e4pa9fwnvudmpn
        //  Funds locked:
        //      0.5 AVAX until 2021-05-31 21:28:00 UTC

        let hrp = self.tx_header.hrp().map_err(|_| ViewError::Unknown)?;
        let avax = self.tx_header.avax_asset_id();
        let res = obj.render_item_with_hrp(hrp, avax, item_n, title, message, page);

        // 'Transfer' or 'Stake' instead of 'Amount'
        if item_n == 0 {
            title.iter_mut().for_each(|v| *v = 0);
            title[..header.len()].copy_from_slice(header);
        }

        res
    }

    fn sum_stake_outputs_amount(
        stake: &'b ObjectList<'b, TransferableOutput<PvmOutput<'b>>>,
    ) -> Result<u64, ParserError> {
        stake
            .iter()
            .filter_map(|output| output.amount())
            .try_fold(0u64, |acc, x| acc.checked_add(x))
            .ok_or(ParserError::OperationOverflows)
    }

    // the rewards owner's screens: its addresses, the locktime and the
    // threshold where they apply
    fn render_rewards_to(
        &self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, zemu_sys::ViewError> {
        let label = pic_str!(b"Rewards to");
        let hrp = self.tx_header.hrp().map_err(|_| ViewError::Unknown)?;
        self.rewards_owner
            .render_item_with_label(hrp, label, item_n, title, message, page)
    }

    // rewards owner addresses and the fee
    fn num_last_items(&self) -> Result<u8, ViewError> {
        let rewards_items = self.rewards_owner.num_items()?;
        checked_add!(ViewError::Unknown, rewards_items, 1u8)
    }

    fn render_last_items(
        &self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, zemu_sys::ViewError> {

        let mut buffer = [0; U64_FORMATTED_SIZE + 2];
        let rewards_items = self.rewards_owner.num_items()?;

        match_ranges! {
            match item_n alias x {
                // render rewards
                until rewards_items => {
                    self.render_rewards_to(x, title, message, page)
                }
                until 1 => {
                    let label = pic_str!(b"Fee(AVAX)");
                    title[..label.len()].copy_from_slice(label);

                    let fee = self.fee().map_err(|_| ViewError::Unknown)?;
                    let fee_buff =
                        nano_avax_to_fp_str(fee, &mut buffer[..]).map_err(|_| ViewError::Unknown)?;
                    handle_ui_message(fee_buff, message, page)
                }
                _ => Err(ViewError::NoData),
            }
        }
    }

    // Gets the obj that contain the item_n, along with the index
    // of the item. Returns an error otherwise
    pub fn stake_output_with_item(
        &'b self,
        item_n: u8,
    ) -> Result<(TransferableOutput<'b, PvmOutput<'b>>, u8), ParserError> {
        let mut count = 0usize;
        let mut obj_item_n = 0;
        // index to check for renderable outputs.
        // we can omit this and be "fancy" with iterators but
        // they consume a lot of stack.
        // causing stack overflows in nanos
        let mut idx = 0;
        // gets the output that contains item_n
        // and its corresponding index
        let filter = |o: &TransferableOutput<'b, PvmOutput>| -> bool {
            let render = self.renderable_out & (1 << idx) > 0;
            idx += 1;
            if !render {
                return false;
            }

            let Ok(n) = o.num_items() else {
                return false;
            };

            for index in 0..n {
                count += 1;
                obj_item_n = index;
                if count == item_n as usize + 1 {
                    return true;
                }
            }
            false
        };

        let obj = self
            .stake
            .get_obj_if(filter)
            .ok_or(ParserError::DisplayIdxOutOfRange)?;
        Ok((obj, obj_item_n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &[u8] = &[
        0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x30, 0x39, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xdb,
        0xcf, 0x89, 0x0f, 0x77, 0xf4, 0x9b, 0x96, 0x85, 0x76, 0x48, 0xb7, 0x2b, 0x77, 0xf9, 0xf8,
        0x29, 0x37, 0xf2, 0x8a, 0x68, 0x70, 0x4a, 0xf0, 0x5d, 0xa0, 0xdc, 0x12, 0xba, 0x53, 0xf2,
        0xdb, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0xee, 0x5b, 0xe5, 0xc0, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0xda,
        0x2b, 0xee, 0x01, 0xbe, 0x82, 0xec, 0xc0, 0x0c, 0x34, 0xf3, 0x61, 0xed, 0xa8, 0xeb, 0x30,
        0xfb, 0x5a, 0x71, 0x5c, 0x00, 0x00, 0x00, 0x01, 0xdf, 0xaf, 0xbd, 0xf5, 0xc8, 0x1f, 0x63,
        0x5c, 0x92, 0x57, 0x82, 0x4f, 0xf2, 0x1c, 0x8e, 0x3e, 0x6f, 0x7b, 0x63, 0x2a, 0xc3, 0x06,
        0xe1, 0x14, 0x46, 0xee, 0x54, 0x0d, 0x34, 0x71, 0x1a, 0x15, 0x00, 0x00, 0x00, 0x01, 0xdb,
        0xcf, 0x89, 0x0f, 0x77, 0xf4, 0x9b, 0x96, 0x85, 0x76, 0x48, 0xb7, 0x2b, 0x77, 0xf9, 0xf8,
        0x29, 0x37, 0xf2, 0x8a, 0x68, 0x70, 0x4a, 0xf0, 0x5d, 0xa0, 0xdc, 0x12, 0xba, 0x53, 0xf2,
        0xdb, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x01, 0xd2, 0x97, 0xb5, 0x48, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe9, 0x09, 0x4f, 0x73, 0x69,
        0x80, 0x02, 0xfd, 0x52, 0xc9, 0x08, 0x19, 0xb4, 0x57, 0xb9, 0xfb, 0xc8, 0x66, 0xab, 0x80,
        0x00, 0x00, 0x00, 0x00, 0x5f, 0x21, 0xf3, 0x1d, 0x00, 0x00, 0x00, 0x00, 0x5f, 0x49, 0x7d,
        0xc6, 0x00, 0x00, 0x01, 0xd1, 0xa9, 0x4a, 0x20, 0x00, 0x00, 0x00, 0x00, 0x01, 0xdb, 0xcf,
        0x89, 0x0f, 0x77, 0xf4, 0x9b, 0x96, 0x85, 0x76, 0x48, 0xb7, 0x2b, 0x77, 0xf9, 0xf8, 0x29,
        0x37, 0xf2, 0x8a, 0x68, 0x70, 0x4a, 0xf0, 0x5d, 0xa0, 0xdc, 0x12, 0xba, 0x53, 0xf2, 0xdb,
        0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x01, 0xd1, 0xa9, 0x4a, 0x20, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x3c, 0xb7,
        0xd3, 0x84, 0x2e, 0x8c, 0xee, 0x6a, 0x0e, 0xbd, 0x09, 0xf1, 0xfe, 0x88, 0x4f, 0x68, 0x61,
        0xe1, 0xb2, 0x9c, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0xda, 0x2b, 0xee, 0x01, 0xbe, 0x82, 0xec,
        0xc0, 0x0c, 0x34, 0xf3, 0x61, 0xed, 0xa8, 0xeb, 0x30, 0xfb, 0x5a, 0x71, 0x5c,
    ];

    #[test]
    fn parse_add_delegator() {
        let (_, tx) = AddDelegatorTx::from_bytes(DATA).unwrap();
        assert_eq!(tx.validator.stake(), 2000000000000);
    }

    #[test]
    fn locked_change_and_stake_are_not_hidden() {
        use crate::parser::tx_builder::*;
        use std::prelude::v1::*;

        // 2100-01-01 00:00:00 UTC
        const YEAR_2100: u64 = 4_102_444_800;
        let ins = [input(1, &FUJI_AVAX, 100_000_000_000)];
        let rewards = || owners(0, 1, &[CHANGE]);

        let honest = add_delegator(
            &[out(89_999_000_000, CHANGE)],
            &ins,
            &[out(10_000_000_000, CHANGE)],
            rewards(),
        );
        // The lone change output stakeable-locked until 2100, and the stake
        // coming back time-locked until 2100: both used to be hidden as
        // change, so the review was the same as the honest one.
        let attack = add_delegator(
            &[transferable(
                &FUJI_AVAX,
                stakeable_locked(YEAR_2100, secp_out(89_999_000_000, 0, 1, &[CHANGE])),
            )],
            &ins,
            &[transferable(&FUJI_AVAX, secp_out(10_000_000_000, YEAR_2100, 1, &[CHANGE]))],
            rewards(),
        );

        let honest = screens(&honest, Some(CHANGE));
        let attack = screens(&attack, Some(CHANGE));
        assert!(!honest.iter().any(|s| s.contains("until")), "{:#?}", honest);
        assert_ne!(honest, attack);

        assert!(attack.contains(&"Transfer: 89.999 AVAX to ".to_string()), "{:#?}", attack);
        assert!(attack.contains(
            &"Funds locked: 89.999 AVAX until 2100-01-01 00:00:00 UTC".to_string()
        ));
        assert!(attack.contains(&"Stake: 10 AVAX to ".to_string()), "{:#?}", attack);
        assert!(attack.contains(&"Locked until: 2100-01-01 00:00:00 UTC".to_string()));
    }

    #[test]
    fn honest_delegation_hides_change_and_stake() {
        use crate::parser::tx_builder::*;
        use std::prelude::v1::*;

        // Change and stake both go back to the user. The rule that shows
        // every output when the filter hid them all is for transfers only;
        // here it would have re-shown both on every honest delegation.
        let ins = [input(1, &FUJI_AVAX, 100_000_000_000)];
        let tx = add_delegator(
            &[out(89_999_000_000, CHANGE)],
            &ins,
            &[out(10_000_000_000, CHANGE)],
            owners(0, 1, &[CHANGE]),
        );
        let shown = screens(&tx, Some(CHANGE));
        assert!(!shown.iter().any(|s| s.starts_with("Transfer: ")), "{:#?}", shown);
        assert!(!shown.iter().any(|s| s.starts_with("Stake: ")), "{:#?}", shown);
        // the amount staked is still on screen
        assert!(shown.contains(&"Total stake(AVAX): 10".to_string()), "{:#?}", shown);
    }

    #[test]
    fn match_ranges_guard_does_not_overflow() {
        // The guard of the second arm is x >= 200 && x < 200 + 100, which
        // overflowed u8 before match_ranges! widened its arithmetic.
        let (first, second) = (200u8, 100u8);
        let arm = |item: u8| -> u8 {
            match_ranges! {
                match item alias x {
                    until first => 0,
                    until second => x + 1,
                    _ => 0xff,
                }
            }
        };
        assert_eq!(arm(0), 0);
        assert_eq!(arm(199), 0);
        assert_eq!(arm(200), 1);
        assert_eq!(arm(255), 56);
    }

    #[test]
    fn many_items_render_without_overflow() {
        use crate::parser::tx_builder::*;
        use std::prelude::v1::*;

        // Two base outputs with 64 addresses each put the start of the last
        // range at item 137. The last arm was sized with the total item
        // count, and match_ranges! added the two in u8, so rendering item 137
        // panicked with "attempt to add with overflow".
        let many: Vec<[u8; 20]> = (0..64u8).map(|i| [i; 20]).collect();
        let outs = [
            transferable(&FUJI_AVAX, secp_out(1_000, 0, 1, &many)),
            transferable(&FUJI_AVAX, secp_out(2_000, 0, 1, &many)),
        ];
        let ins = [input(1, &FUJI_AVAX, 1_000_000_000)];
        let stake = [out(500_000_000, CHANGE)];
        let data = add_delegator(&outs, &ins, &stake, owners(0, 1, &[CHANGE]));

        let screens = screens(&data, None);
        assert!(screens.len() > 137);
        assert!(screens.last().unwrap().starts_with("Fee(AVAX): "));
    }
}
