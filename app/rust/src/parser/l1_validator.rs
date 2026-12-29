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
use super::{pchain_owner::PchainOwner, proof_of_possession::ProofOfPossession, NodeId};
use crate::parser::{FromBytes, ParserError, NODE_ID_LEN};
use core::{mem::MaybeUninit, ptr::addr_of_mut};
use nom::number::complete::{be_u32, be_u64};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
#[cfg_attr(test, derive(Debug))]
pub struct L1Validator<'b> {
    pub node_id: NodeId<'b>,
    pub weight: u64,
    pub balance: u64,
    pub signer: ProofOfPossession<'b>,
    pub remaining_balance_owner: PchainOwner<'b>,
    pub deactivation_owner: PchainOwner<'b>,
}

impl<'b> FromBytes<'b> for L1Validator<'b> {
    #[inline(never)]
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        crate::sys::zemu_log_stack("L1Validator::from_bytes_into\x00");

        // The NodeID is a length-prefixed byte slice in avalanchego. The
        // prefix was skipped unread, so a length other than 20 misaligned
        // every field after it while the review showed a well-formed NodeID.
        let (rem, node_id_len) = be_u32(input)?;
        if node_id_len as usize != NODE_ID_LEN {
            return Err(ParserError::InvalidLength.into());
        }

        let out = out.as_mut_ptr();
        let node_id = unsafe { &mut *addr_of_mut!((*out).node_id).cast() };
        let rem = NodeId::from_bytes_into(rem, node_id)?;

        let (rem, weight) = be_u64(rem)?;
        let (rem, balance) = be_u64(rem)?;

        let signer = unsafe { &mut *addr_of_mut!((*out).signer).cast() };
        let rem = ProofOfPossession::from_bytes_into(rem, signer)?;

        let remaining_balance_owner =
            unsafe { &mut *addr_of_mut!((*out).remaining_balance_owner).cast() };
        let rem = PchainOwner::from_bytes_into(rem, remaining_balance_owner)?;

        let deactivation_owner = unsafe { &mut *addr_of_mut!((*out).deactivation_owner).cast() };
        let rem = PchainOwner::from_bytes_into(rem, deactivation_owner)?;

        unsafe {
            addr_of_mut!((*out).weight).write(weight);
            addr_of_mut!((*out).balance).write(balance);
        }

        Ok(rem)
    }
}

#[cfg(test)]
mod tests {
    use std::prelude::v1::*;

    use crate::parser::Transaction;

    /// The NodeID's length prefix has to say 20: any other value means the
    /// fields after it are not where the parser reads them.
    #[test]
    fn l1_validator_rejects_wrong_node_id_length() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/parser/testvectors/convert_subnet_to_l1_validators.json"
        );
        let data: Vec<u8> = serde_json::from_reader(std::fs::File::open(path).unwrap()).unwrap();
        assert!(Transaction::new(&data).is_ok());

        let node_id = hex::decode("00000014e9094f73698002fd52c90819b457b9fbc866ab80").unwrap();
        let at = data
            .windows(node_id.len())
            .position(|w| w == &node_id[..])
            .expect("validator NodeID in vector");

        for len in [0u32, 19, 21, 0xffff_ffff] {
            let mut tampered = data.clone();
            tampered[at..at + 4].copy_from_slice(&len.to_be_bytes());
            assert!(
                Transaction::new(&tampered).is_err(),
                "length {} accepted",
                len
            );
        }
    }
}
