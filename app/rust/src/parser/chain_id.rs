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
use crate::handlers::handle_ui_message;
use crate::sys::ViewError;
use core::{mem::MaybeUninit, ptr::addr_of_mut};
use nom::bytes::complete::take;

use crate::parser::{cb58_output_len, DisplayableItem, FromBytes, ParserError, CB58_CHECKSUM_LEN};
use crate::utils::bs58_encode;

pub const CHAIN_ID_LEN: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct ChainId<'b>(&'b [u8; CHAIN_ID_LEN]);

impl<'b> ChainId<'b> {
    pub fn new(id: &'b [u8; CHAIN_ID_LEN]) -> Self {
        Self(id)
    }
}

impl<'b> FromBytes<'b> for ChainId<'b> {
    #[inline(never)]
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        crate::sys::zemu_log_stack("ChainId::from_bytes_into\x00");

        let (rem, chain_id) = take(CHAIN_ID_LEN)(input)?;
        // This would not fail as previous line ensures we take
        // the right amount of bytes, also the alignemnt is correct
        let chain_id = arrayref::array_ref!(chain_id, 0, CHAIN_ID_LEN);

        //good ptr and no uninit reads
        let out = out.as_mut_ptr();
        unsafe {
            addr_of_mut!((*out).0).write(chain_id);
        }

        Ok(rem)
    }
}

impl DisplayableItem for ChainId<'_> {
    fn num_items(&self) -> Result<u8, ViewError> {
        Ok(1)
    }

    fn render_item(
        &self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        use bolos::{pic_str, PIC};

        if item_n != 0 {
            return Err(ViewError::NoData);
        }
        self.render_with_label(pic_str!(b"Chain ID"), title, message, page)
    }
}

impl ChainId<'_> {
    /// The chain ID in CB58 under `label`.
    pub fn render_with_label(
        &self,
        label: &[u8],
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        use bolos::hash::{Hasher, Sha256};

        title
            .get_mut(..label.len())
            .ok_or(ViewError::Unknown)?
            .copy_from_slice(label);

        // CB58, as avalanchego and the explorers print blockchain IDs
        // (ids.ID.String()), rather than 64 hex digits nothing else shows.
        let mut data = [0; CHAIN_ID_LEN + CB58_CHECKSUM_LEN];
        data[..CHAIN_ID_LEN].copy_from_slice(&self.0[..]);

        let checksum = Sha256::digest(&data[..CHAIN_ID_LEN]).map_err(|_| ViewError::Unknown)?;
        data[CHAIN_ID_LEN..].copy_from_slice(&checksum[(Sha256::DIGEST_LEN - CB58_CHECKSUM_LEN)..]);

        const MAX_SIZE: usize = cb58_output_len::<CHAIN_ID_LEN>();
        let mut encoded = [0; MAX_SIZE];

        let len = bs58_encode(data, &mut encoded[..]).map_err(|_| ViewError::Unknown)?;
        handle_ui_message(&encoded[..len], message, page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_id_is_cb58() {
        // The mainnet C-Chain ID, as avalanchego prints it.
        let raw: [u8; CHAIN_ID_LEN] = [
            0x04, 0x27, 0xd4, 0xb2, 0x2a, 0x2a, 0x78, 0xbc, 0xdd, 0xd4, 0x56, 0x74, 0x2c, 0xaf,
            0x91, 0xb5, 0x6b, 0xad, 0xbf, 0xf9, 0x85, 0xee, 0x19, 0xae, 0xf1, 0x45, 0x73, 0xe7,
            0x34, 0x3f, 0xd6, 0x52,
        ];
        let mut title = [0u8; 18];
        let mut message = [0u8; 128];
        ChainId::new(&raw)
            .render_item(0, &mut title, &mut message, 0)
            .unwrap();

        let end = |b: &[u8]| b.iter().position(|&c| c == 0).unwrap_or(b.len());
        assert_eq!(&title[..end(&title)], b"Chain ID");
        assert_eq!(
            core::str::from_utf8(&message[..end(&message)]).unwrap(),
            "2q9e4r6Mu3U68nU1fYjgbR6JvwrRx36CohpAX5UQxse55x1Q5"
        );
    }
}
