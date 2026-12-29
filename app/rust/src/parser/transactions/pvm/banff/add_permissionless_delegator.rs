/*******************************************************************************
*   (c) 2023 Zondax AG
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
        OutputIdx, ParserError, PvmOutput, SECPOutputOwners, Stake, SubnetId, TransferableOutput,
        Validator, PVM_ADD_PERMISSIONLESS_DELEGATOR, U64_FORMATTED_SIZE
    },
};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
#[cfg_attr(test, derive(Debug))]
pub struct AddPermissionlessDelegatorTx<'b> {
    pub tx_header: Header<'b>,
    pub base_tx: BaseTxFields<'b, PvmOutput<'b>>,
    pub validator: Validator<'b>,
    pub subnet_id: SubnetId<'b>,

    pub stake: ObjectList<'b, TransferableOutput<'b, PvmOutput<'b>>>,
    // a bit-wise idx that tells what stake outputs could be displayed
    // in the ui stage.
    // this is set during the parsing stage
    renderable_out: OutputIdx,
    pub rewards_owner: SECPOutputOwners<'b>,
}

impl<'b> FromBytes<'b> for AddPermissionlessDelegatorTx<'b> {
    #[inline(never)]
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        crate::sys::zemu_log_stack("AddPermissionlessDelegatorTx::from_bytes_into\x00");

        let (rem, _) = tag(PVM_ADD_PERMISSIONLESS_DELEGATOR.to_be_bytes())(input)?;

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

        // SubnetId
        let subnet_id = unsafe { &mut *addr_of_mut!((*out).subnet_id).cast() };
        let rem = SubnetId::from_bytes_into(rem, subnet_id)?;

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

impl DisplayableItem for AddPermissionlessDelegatorTx<'_> {
    fn num_items(&self) -> Result<u8, ViewError> {
        // tx_info, base_tx items, validator_items(4),
        // subnet id, rewards_to,
        // stake items and fee
        let base_outputs = self.base_tx.base_outputs_num_items()?;
        let validator_items = self.validator.num_items()?;
        let owners = self.rewards_owner.num_items()?;
        let stake = self.num_stake_items()?;

        checked_add!(
            ViewError::Unknown,
            1u8, // tx header
            1u8, // Fee
            1u8, // SubnetID
            base_outputs,
            validator_items,
            owners,
            stake
        )
    }

    fn render_item(
        &self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, zemu_sys::ViewError> {
        let total_items = self.num_items()?;
        let validator_items = self.validator.num_items()?;
        let base_outputs_items = self.base_tx.base_outputs_num_items()?;
        let stake_outputs_items = self.num_stake_items()?;

        let start_base = 1;
        let end_base = start_base + base_outputs_items;

        let start_validator = end_base;
        let subnet_at = start_validator + 1;
        let continue_validator = subnet_at + 1;
        // substract the first validator items which was already rendered
        let end_validator = continue_validator + validator_items - 1;
        let start_stake = end_validator;
        let end_stake = start_stake + stake_outputs_items;

        match item_n {
            0 => {
                // 17 character limit for Nano S
                let label = pic_str!(b"AddPermlessDelega");
                title[..label.len()].copy_from_slice(label);
                let content = pic_str!(b"Transaction");
                handle_ui_message(content, message, page)
            }
            x if (start_base..end_base).contains(&x) => {
                // Adjust x to start from 0
                let i = x - start_base;
                self.render_base_outputs(i, title, message, page)
            }
            x if x == start_validator => self.validator.render_item(0, title, message, page),
            x if x == subnet_at => self.subnet_id.render_item(0, title, message, page),
            x if (continue_validator..end_validator).contains(&x) => {
                let i = x - continue_validator + 1;
                self.validator.render_item(i, title, message, page)
            }
            x if (start_stake..end_stake).contains(&x) => {
                // Adjust x for rendering stake outputs
                let i = x - start_stake;
                self.render_stake_outputs(i, title, message, page)
            }
            x if (end_stake..total_items).contains(&x) => {
                // Render last items, adjusting x accordingly
                let i = x - end_stake;
                self.render_last_items(i, title, message, page)
            }
            _ => Err(zemu_sys::ViewError::NoData),
        }
    }
}

impl<'b> AddPermissionlessDelegatorTx<'b> {
    /// The item index of the validator's "Total stake" screen in
    /// render_item: item 3 of the validator, which follows the header, the
    /// base outputs, and the subnet id shown after the validator's first
    /// item. Transaction replaces that screen where the network's AVAX
    /// asset id is not known.
    pub fn total_stake_item(&self) -> Result<u8, ViewError> {
        5u8.checked_add(self.base_tx.base_outputs_num_items()?)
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

    fn render_last_items(
        &self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, zemu_sys::ViewError> {

        let mut buffer = [0; U64_FORMATTED_SIZE + 2];
        let rewards_items = self.rewards_owner.num_items()?;

        match item_n {
            // render rewards
            x if (0..rewards_items).contains(&x) => {
                self.render_rewards_to(x, title, message, page)
            }
            x if x == rewards_items => {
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
        let filter = |o: &TransferableOutput<'b, PvmOutput<'b>>| -> bool {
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
    use std::prelude::v1::*;

    use crate::parser::snapshots_common::ReducedPage;
    use zuit::Page;

    use super::*;

    include!("testvectors/add_permissionless_delegator.rs");

    #[test]
    #[cfg_attr(miri, ignore)]
    fn total_stake_and_fee_are_where_transaction_expects_them() {
        use crate::parser::tx_builder::render_all;
        use crate::parser::Transaction;

        let mut on_custom = 0;
        for data in [SAMPLE, SIMPLE_ADD_PERMISSIONLESS_DELEGATOR, SIMPLE_ADD_SUBNET_PERMISSIONLESS_DELEGATOR] {
            let (_, tx) = AddPermissionlessDelegatorTx::from_bytes(data).unwrap();
            let title = |item: u8| {
                let mut page = Page::<18, 1024>::default();
                tx.render_item(item, &mut page.title, &mut page.message, 0)
                    .unwrap();
                let end = page.title.iter().position(|&b| b == 0).unwrap_or(18);
                String::from_utf8(page.title[..end].to_vec()).unwrap()
            };
            assert_eq!(title(tx.total_stake_item().unwrap()), "Total stake(AVAX)");
            assert_eq!(title(tx.num_items().unwrap() - 1), "Fee(AVAX)");

            // Where AVAX is not known Transaction replaces both screens
            let mut custom = std::vec![0u8, 0];
            custom.extend_from_slice(data);
            custom[6..10].copy_from_slice(&1337u32.to_be_bytes());
            if let Ok(tx) = Transaction::new(&custom) {
                on_custom += 1;
                let shown = render_all(&tx);
                assert!(shown.iter().any(|s| s.starts_with("Total stake: ")), "{:#?}", shown);
                assert!(shown.iter().any(|s| s.starts_with("Burned: ")), "{:#?}", shown);
                assert!(!shown.iter().any(|s| s.contains("AVAX")), "{:#?}", shown);
            }
        }
        assert!(on_custom > 0);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn ui_permissionless_delegator() {
        for (i, data) in [
            SAMPLE,
            SIMPLE_ADD_PERMISSIONLESS_DELEGATOR,
            // COMPLEX_ADD_PERMISSIONLESS_DELEGATOR, // sum of inputs overflows u64
            SIMPLE_ADD_SUBNET_PERMISSIONLESS_DELEGATOR,
            // COMPLEX_ADD_SUBNET_PERMISSIONLESS_DELEGATOR, // sum of inputs overflows u64
        ]
        .iter()
        .enumerate()
        {
            println!("-------------------- Add Permissionless Delegator TX #{i} ------------------------");
            let (_, tx) = AddPermissionlessDelegatorTx::from_bytes(data).unwrap();

            let items = tx.num_items().expect("Overflow!");

            let mut pages = Vec::<Page<18, 1024>>::with_capacity(items as usize);
            for i in 0..items {
                let mut page = Page::default();

                tx.render_item(i as _, &mut page.title, &mut page.message, 0)
                    .unwrap();

                pages.push(page);
            }

            let reduced = pages.iter().map(ReducedPage::from).collect::<Vec<_>>();
            insta::assert_debug_snapshot!(reduced);
        }
    }

    #[test]
    fn parse_add_permissionless_delegator() {
        let (_, tx) = AddPermissionlessDelegatorTx::from_bytes(SAMPLE).unwrap();
        assert_eq!(tx.validator.stake(), 2000000000000);
        assert_eq!(
            tx.subnet_id,
            SubnetId::new(&[
                243, 8, 109, 123, 252, 53, 190, 28, 104, 219, 102, 75, 169, 206, 97, 162, 6, 1, 38,
                176, 214, 180, 191, 176, 159, 215, 165, 251, 118, 120, 202, 218
            ])
        );

        let (_, tx) =
            AddPermissionlessDelegatorTx::from_bytes(SIMPLE_ADD_PERMISSIONLESS_DELEGATOR).unwrap();
        assert_eq!(tx.validator.stake(), 2000000000000);
        assert_eq!(tx.subnet_id, SubnetId::PRIMARY_NETWORK);
        assert_eq!(tx.rewards_owner.locktime, 0);

        let (_, tx) =
            AddPermissionlessDelegatorTx::from_bytes(COMPLEX_ADD_PERMISSIONLESS_DELEGATOR).unwrap();
        assert_eq!(tx.validator.stake(), 5000000000000);
        assert_eq!(tx.subnet_id, SubnetId::PRIMARY_NETWORK);
        assert_eq!(
            tx.stake
                .iter()
                .nth(1)
                .expect("2 stake outs")
                .output
                .output
                .secp_transfer()
                .expect("SECP transfer")
                .locktime,
            87654321
        );

        let subnet_id = SubnetId::new(&[
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
            0x17, 0x18, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x31, 0x32, 0x33, 0x34,
            0x35, 0x36, 0x37, 0x38,
        ]);

        let asset_id = &[
            0x99, 0x77, 0x55, 0x77, 0x11, 0x33, 0x55, 0x31, 0x99, 0x77, 0x55, 0x77, 0x11, 0x33,
            0x55, 0x31, 0x99, 0x77, 0x55, 0x77, 0x11, 0x33, 0x55, 0x31, 0x99, 0x77, 0x55, 0x77,
            0x11, 0x33, 0x55, 0x31,
        ];

        let (_, tx) =
            AddPermissionlessDelegatorTx::from_bytes(SIMPLE_ADD_SUBNET_PERMISSIONLESS_DELEGATOR)
                .unwrap();
        assert_eq!(tx.validator.stake(), 1);
        assert_eq!(tx.subnet_id, subnet_id);
        assert_eq!(
            tx.stake.iter().next().expect("1 stake out").asset_id().id(),
            asset_id
        );
        assert_eq!(tx.rewards_owner.locktime, 0);

        let (_, tx) =
            AddPermissionlessDelegatorTx::from_bytes(COMPLEX_ADD_SUBNET_PERMISSIONLESS_DELEGATOR)
                .unwrap();
        assert_eq!(tx.validator.stake(), 9);
        assert_eq!(tx.subnet_id, subnet_id);
        assert_eq!(
            tx.base_tx
                .outputs()
                .iter()
                .nth(2)
                .expect("3 outputs")
                .output
                .output
                .secp_transfer()
                .expect("secp transfer")
                .amount,
            0xfffffffffffffff0
        );
        assert_eq!(
            tx.stake
                .iter()
                .nth(1)
                .expect("2 stake outs")
                .asset_id()
                .id(),
            asset_id
        );
        assert_eq!(tx.rewards_owner.locktime, 0);
    }
}
