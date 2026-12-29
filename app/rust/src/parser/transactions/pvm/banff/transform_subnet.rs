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

use core::{mem::MaybeUninit, ptr::addr_of_mut};

use bolos::{pic::PIC, pic_str};
use nom::{
    bytes::complete::tag,
    number::complete::{be_u32, be_u64, be_u8},
};
use zemu_sys::ViewError;

use crate::{
    checked_add,
    handlers::handle_ui_message,
    parser::{
        intstr_to_fpstr_inplace, nano_avax_to_fp_str, u32_to_str, AssetId, BaseTxFields,
        DisplayableItem, FromBytes, Header, ParserError, PvmOutput, SubnetAuth, SubnetId,
        DELEGATION_FEE_DIGITS, PVM_TRANSFORM_SUBNET, U64_FORMATTED_SIZE,
    },
};

/// avalanchego's reward.PercentDenominator: consumption rates, the delegation
/// fee and the uptime requirement are in millionths, 1_000_000 being 100%.
pub const PERCENT_DENOMINATOR: u64 = 1_000_000;

/// The subnet parameters this transaction sets, shown after the fee.
const PARAMETER_ITEMS: u8 = 12;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
#[cfg_attr(test, derive(Debug))]
pub struct TransformSubnetTx<'b> {
    pub tx_header: Header<'b>,
    pub base_tx: BaseTxFields<'b, PvmOutput<'b>>,

    subnet_id: SubnetId<'b>,
    asset_id: AssetId<'b>,

    initial_supply: u64,
    maximum_supply: u64,

    min_consumption_rate: u64,
    max_consumption_rate: u64,

    min_validator_stake: u64,
    max_validator_stake: u64,

    min_stake_duration: u32,
    max_stake_duration: u32,

    min_delegation_fee: u32,
    min_delegator_stake: u64,

    max_validator_weight_factor: u8,

    uptime_requirement: u32,

    auth: SubnetAuth<'b>,
}

impl TransformSubnetTx<'_> {
    /// The subnet asset and how much of it the transaction burns: avalanchego
    /// requires maximum_supply - initial_supply of it to be consumed, as
    /// future staking rewards.
    pub fn reward_burn(&self) -> (&[u8; 32], u64) {
        (
            self.asset_id.id(),
            self.maximum_supply.saturating_sub(self.initial_supply),
        )
    }
}

impl<'b> FromBytes<'b> for TransformSubnetTx<'b> {
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        crate::sys::zemu_log_stack("TransformSubnetTx::from_bytes_into\x00");

        let (rem, _) = tag(PVM_TRANSFORM_SUBNET.to_be_bytes())(input)?;

        let out = out.as_mut_ptr();

        let tx_header = unsafe { &mut *addr_of_mut!((*out).tx_header).cast() };
        let rem = Header::from_bytes_into(rem, tx_header)?;

        let base_tx = unsafe { &mut *addr_of_mut!((*out).base_tx).cast() };
        let rem = BaseTxFields::<PvmOutput>::from_bytes_after(
            unsafe { tx_header.assume_init_ref() },
            rem,
            base_tx,
        )?;

        let subnet_id = unsafe { &mut *addr_of_mut!((*out).subnet_id).cast() };
        let rem = SubnetId::from_bytes_into(rem, subnet_id)?;

        let asset_id = unsafe { &mut *addr_of_mut!((*out).asset_id).cast() };
        let rem = AssetId::from_bytes_into(rem, asset_id)?;

        let (rem, initial_supply) = be_u64(rem)?;
        let (rem, maximum_supply) = be_u64(rem)?;

        let (rem, min_consumption_rate) = be_u64(rem)?;
        let (rem, max_consumption_rate) = be_u64(rem)?;

        let (rem, min_validator_stake) = be_u64(rem)?;
        let (rem, max_validator_stake) = be_u64(rem)?;

        let (rem, min_stake_duration) = be_u32(rem)?;
        let (rem, max_stake_duration) = be_u32(rem)?;

        let (rem, min_delegation_fee) = be_u32(rem)?;
        let (rem, min_delegator_stake) = be_u64(rem)?;

        let (rem, max_validator_weight_factor) = be_u8(rem)?;

        let (rem, uptime_requirement) = be_u32(rem)?;

        // The four percentages are shown as such, which only makes sense
        // within avalanchego's bounds; it refuses anything outside them.
        if min_consumption_rate > max_consumption_rate
            || max_consumption_rate > PERCENT_DENOMINATOR
            || u64::from(min_delegation_fee) > PERCENT_DENOMINATOR
            || u64::from(uptime_requirement) > PERCENT_DENOMINATOR
        {
            return Err(ParserError::ValueOutOfRange.into());
        }

        let auth = unsafe { &mut *addr_of_mut!((*out).auth).cast() };
        let rem = SubnetAuth::from_bytes_into(rem, auth)?;

        unsafe {
            addr_of_mut!((*out).initial_supply).write(initial_supply);
            addr_of_mut!((*out).maximum_supply).write(maximum_supply);

            addr_of_mut!((*out).min_consumption_rate).write(min_consumption_rate);
            addr_of_mut!((*out).max_consumption_rate).write(max_consumption_rate);

            addr_of_mut!((*out).min_validator_stake).write(min_validator_stake);
            addr_of_mut!((*out).max_validator_stake).write(max_validator_stake);

            addr_of_mut!((*out).min_stake_duration).write(min_stake_duration);
            addr_of_mut!((*out).max_stake_duration).write(max_stake_duration);

            addr_of_mut!((*out).min_delegation_fee).write(min_delegation_fee);
            addr_of_mut!((*out).min_delegator_stake).write(min_delegator_stake);

            addr_of_mut!((*out).max_validator_weight_factor).write(max_validator_weight_factor);

            addr_of_mut!((*out).uptime_requirement).write(uptime_requirement);
        }

        Ok(rem)
    }
}

impl TransformSubnetTx<'_> {
    /// The item index of the Fee screen in render_item: it follows the
    /// header, subnet id, asset id and base outputs. Transaction replaces
    /// that screen where the network's AVAX asset id is not known.
    pub fn fee_item(&self) -> Result<u8, ViewError> {
        3u8.checked_add(self.base_tx.base_outputs_num_items()?)
            .ok_or(ViewError::Unknown)
    }

    pub fn disable_output_if(&mut self, address: &[u8]) {
        self.base_tx.disable_output_if(address);
    }

    fn fee(&self) -> Result<u64, ParserError> {
        let sum_inputs = self.base_tx.sum_inputs_amount()?;

        let total_outputs = self.base_tx.sum_outputs_amount()?;

        let fee = sum_inputs
            .checked_sub(total_outputs)
            .ok_or(ParserError::OperationOverflows)?;
        Ok(fee)
    }

    /// A value in millionths (PERCENT_DENOMINATOR) as a percentage with four
    /// decimals, so every valid value is shown exactly.
    fn render_percent(value: u64, message: &mut [u8], page: u8) -> Result<u8, ViewError> {
        if value > PERCENT_DENOMINATOR {
            return Err(ViewError::Unknown);
        }
        let value = u32::try_from(value).map_err(|_| ViewError::Unknown)?;

        //+2 for 0. in case of decimals and +1 for %
        let mut buffer = [0; U64_FORMATTED_SIZE + 2];
        u32_to_str(value, &mut buffer[..]).map_err(|_| ViewError::Unknown)?;

        let len = intstr_to_fpstr_inplace(&mut buffer[..], DELEGATION_FEE_DIGITS)
            .map_err(|_| ViewError::Unknown)?
            .len();
        *buffer.get_mut(len).ok_or(ViewError::Unknown)? = b'%';

        handle_ui_message(&buffer[..len + 1], message, page)
    }

    fn render_parameter(
        &self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        use itoa::Buffer;

        let mut itoa_buffer = Buffer::new();

        match item_n {
            0 => {
                let label = pic_str!(b"Initial supply");
                title[..label.len()].copy_from_slice(label);

                let buffer = itoa_buffer.format(self.initial_supply);
                handle_ui_message(buffer.as_bytes(), message, page)
            }
            1 => {
                let label = pic_str!(b"Maximum supply");
                title[..label.len()].copy_from_slice(label);

                let buffer = itoa_buffer.format(self.maximum_supply);
                handle_ui_message(buffer.as_bytes(), message, page)
            }
            // Rates are in millionths: 1000000 used to be shown as is, not
            // as the 100% it means.
            2 => {
                let label = pic_str!(b"Min consumption");
                title[..label.len()].copy_from_slice(label);

                Self::render_percent(self.min_consumption_rate, message, page)
            }
            3 => {
                let label = pic_str!(b"Max consumption");
                title[..label.len()].copy_from_slice(label);

                Self::render_percent(self.max_consumption_rate, message, page)
            }
            4 => {
                let label = pic_str!(b"Min valid. stake");
                title[..label.len()].copy_from_slice(label);

                let buffer = itoa_buffer.format(self.min_validator_stake);
                handle_ui_message(buffer.as_bytes(), message, page)
            }
            5 => {
                let label = pic_str!(b"Max valid. stake");
                title[..label.len()].copy_from_slice(label);

                let buffer = itoa_buffer.format(self.max_validator_stake);
                handle_ui_message(buffer.as_bytes(), message, page)
            }
            6 => {
                let label = pic_str!(b"Min stake time");
                title[..label.len()].copy_from_slice(label);

                let buffer = itoa_buffer.format(self.min_stake_duration);
                handle_ui_message(buffer.as_bytes(), message, page)
            }
            7 => {
                let label = pic_str!(b"Max stake time");
                title[..label.len()].copy_from_slice(label);

                let buffer = itoa_buffer.format(self.max_stake_duration);
                handle_ui_message(buffer.as_bytes(), message, page)
            }
            8 => {
                let label = pic_str!(b"Min delegate fee");
                title[..label.len()].copy_from_slice(label);

                Self::render_percent(self.min_delegation_fee.into(), message, page)
            }
            9 => {
                let label = pic_str!(b"Min delega. stake");
                title[..label.len()].copy_from_slice(label);

                let buffer = itoa_buffer.format(self.min_delegator_stake);
                handle_ui_message(buffer.as_bytes(), message, page)
            }
            10 => {
                let label = pic_str!(b"Max weight fact.");
                title[..label.len()].copy_from_slice(label);

                // Determine how to display properly
                let buffer = itoa_buffer.format(self.max_validator_weight_factor);
                handle_ui_message(buffer.as_bytes(), message, page)
            }
            11 => {
                let label = pic_str!(b"Uptime req.");
                title[..label.len()].copy_from_slice(label);

                Self::render_percent(self.uptime_requirement.into(), message, page)
            }
            _ => Err(ViewError::NoData),
        }
    }
}

impl DisplayableItem for TransformSubnetTx<'_> {
    fn num_items(&self) -> Result<u8, ViewError> {
        // tx info, subnet id, asset id, base outputs, fee, then the subnet
        // parameters: init/max supply, min/max consumption rate, min/max
        // validator stake, min/max stake duration, min delegation fee, min
        // delegator stake, max validator weight factor, uptime requirement.
        // The parameters are what the transaction sets, so they are shown in
        // every mode; they used to be expert-only, and a normal-mode review
        // approved them unseen.
        // The base outputs were previously left out of the count entirely, so
        // where the transaction's change went was never on screen.
        checked_add!(
            ViewError::Unknown,
            2u8,
            self.subnet_id.num_items()?,
            self.asset_id.num_items()?,
            self.base_tx.base_outputs_num_items()?,
            PARAMETER_ITEMS
        )
    }

    fn render_item(
        &self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        const START_OUTPUTS: u8 = 3;
        let output_items = self.base_tx.base_outputs_num_items()?;
        let end_outputs = START_OUTPUTS
            .checked_add(output_items)
            .ok_or(ViewError::Unknown)?;

        match item_n {
            0 => {
                let label = pic_str!(b"TransformSubnet");
                title[..label.len()].copy_from_slice(label);

                let content = pic_str!(b"Transaction");
                handle_ui_message(content, message, page)
            }
            1 => self.subnet_id.render_item(0, title, message, page),
            2 => self.asset_id.render_item(0, title, message, page),
            // render base outputs
            x if (START_OUTPUTS..end_outputs).contains(&x) => {
                let hrp = self.tx_header.hrp().map_err(|_| ViewError::Unknown)?;
                self.base_tx
                    .render_base_output_with_hrp(hrp, x - START_OUTPUTS, title, message, page)
            }
            x if x == end_outputs => {
                let label = pic_str!(b"Fee(AVAX)");
                title[..label.len()].copy_from_slice(label);

                let fee = self.fee().map_err(|_| ViewError::Unknown)?;

                let mut buffer = [0; U64_FORMATTED_SIZE + 2];
                let fee_buff =
                    nano_avax_to_fp_str(fee, &mut buffer[..]).map_err(|_| ViewError::Unknown)?;
                handle_ui_message(fee_buff, message, page)
            }
            // the subnet parameters follow the fee
            x if x > end_outputs && x - end_outputs <= PARAMETER_ITEMS => {
                self.render_parameter(x - end_outputs - 1, title, message, page)
            }
            _ => Err(ViewError::NoData),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::prelude::v1::*;

    use crate::parser::snapshots_common::ReducedPage;
    use zuit::Page;

    use super::*;

    include!("testvectors/transform_subnet.rs");

    #[test]
    fn parse_transform_subnet_tx() {
        let (_, tx) = TransformSubnetTx::from_bytes(SAMPLE).unwrap();
        assert_eq!(tx.max_validator_weight_factor, 5);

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

        let (_, tx) = TransformSubnetTx::from_bytes(SIMPLE_TRANSFORM_SUBNET).unwrap();
        assert_eq!(tx.asset_id.id(), asset_id);
        assert_eq!(tx.subnet_id, subnet_id);
        assert_eq!(tx.min_consumption_rate, 1_000);
        assert_eq!(tx.uptime_requirement, 950_000);
        assert_eq!(tx.max_validator_weight_factor, 1);

        let (_, tx) = TransformSubnetTx::from_bytes(COMPLEX_TRANSFORM_SUBNET).unwrap();
        assert_eq!(
            tx.base_tx
                .outputs()
                .iter()
                .nth(1)
                .expect("2 outputs")
                .output
                .locktime
                .expect("locktime present"),
            876543210
        );
        assert_eq!(tx.asset_id.id(), asset_id);
        assert_eq!(tx.subnet_id, subnet_id);
        assert_eq!(tx.min_consumption_rate, 0);
        assert_eq!(tx.uptime_requirement, 0);
        assert_eq!(tx.max_validator_weight_factor, 255);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn ui_transform_subnet() {
        for (i, data) in [
            SAMPLE,
            SIMPLE_TRANSFORM_SUBNET,
            // COMPLEX_TRANSFORM_SUBNET, //sum of inputs overflows u64
        ]
        .iter()
        .enumerate()
        {
            println!("-------------------- Transform Subnet TX #{i} ------------------------");
            let (_, tx) = TransformSubnetTx::from_bytes(data).unwrap();

            let items = tx.num_items().expect("Overflow?");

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

    fn screens(tx: &TransformSubnetTx) -> Vec<String> {
        (0..tx.num_items().unwrap())
            .map(|i| {
                let mut page = Page::<18, 1024>::default();
                tx.render_item(i, &mut page.title, &mut page.message, 0)
                    .unwrap();
                format!("{:?}", ReducedPage::from(&page))
            })
            .collect()
    }

    /// The parameters are what TransformSubnet sets: a normal-mode review
    /// used to approve them without showing any.
    #[test]
    fn transform_subnet_shows_its_parameters_in_normal_mode() {
        use crate::utils::set_expert_for_test;

        let (_, tx) = TransformSubnetTx::from_bytes(SIMPLE_TRANSFORM_SUBNET).unwrap();

        set_expert_for_test(true);
        let expert = screens(&tx);
        set_expert_for_test(false);
        let normal = screens(&tx);
        set_expert_for_test(true);

        assert_eq!(normal, expert);
        for label in [
            "Initial supply",
            "Maximum supply",
            "Min consumption",
            "Max consumption",
            "Min valid. stake",
            "Max valid. stake",
            "Min stake time",
            "Max stake time",
            "Min delegate fee",
            "Min delega. stake",
            "Max weight fact.",
            "Uptime req.",
        ] {
            assert!(
                normal.iter().any(|s| s.contains(&format!("\"{label}\""))),
                "no {label} screen"
            );
        }
    }

    /// Rates, the delegation fee and the uptime requirement are millionths
    /// shown as percentages; avalanchego refuses them past 100%, and a
    /// minimum consumption rate above the maximum.
    #[test]
    fn transform_subnet_rejects_percentages_out_of_range() {
        let data = SIMPLE_TRANSFORM_SUBNET;
        let (_, tx) = TransformSubnetTx::from_bytes(data).unwrap();
        let params = tx.asset_id.id().as_ptr() as usize - data.as_ptr() as usize + 32;

        let min_rate = params + 16;
        let max_rate = params + 24;
        let delegation_fee = params + 56;
        let uptime = params + 69;

        let set_u64 = |at: usize, v: u64| {
            let mut d = Vec::from(data);
            d[at..at + 8].copy_from_slice(&v.to_be_bytes());
            d
        };
        let set_u32 = |at: usize, v: u32| {
            let mut d = Vec::from(data);
            d[at..at + 4].copy_from_slice(&v.to_be_bytes());
            d
        };

        // the offsets are right
        assert_eq!(
            TransformSubnetTx::from_bytes(&set_u64(max_rate, 1_000_000))
                .unwrap()
                .1
                .max_consumption_rate,
            1_000_000
        );

        for bad in [
            set_u64(max_rate, 1_000_001),
            set_u64(min_rate, tx.max_consumption_rate + 1),
            set_u32(delegation_fee, 1_000_001),
            set_u32(uptime, 1_000_001),
        ] {
            assert!(TransformSubnetTx::from_bytes(&bad).is_err());
        }
    }
}
