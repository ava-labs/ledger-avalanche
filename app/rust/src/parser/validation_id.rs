/*******************************************************************************
*   (c) 2026 Zondax AG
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
use bolos::hash::{Hasher, Sha256};
use zemu_sys::ViewError;

use crate::handlers::handle_ui_message;
use crate::parser::{cb58_output_len, DisplayableItem, CB58_CHECKSUM_LEN, VALIDATION_ID_LEN};
use crate::utils::bs58_encode;

/// The ID of an L1 validator: the hash of the message that registered it.
///
/// It names the validator a transaction acts on, so it is shown as
/// avalanchego and the wallets print it, in CB58, and under its own title
/// rather than the "Validator" title NodeIDs use.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct ValidationId<'b>(&'b [u8; VALIDATION_ID_LEN]);

impl<'b> ValidationId<'b> {
    pub fn new(id: &'b [u8; VALIDATION_ID_LEN]) -> Self {
        Self(id)
    }
}

impl DisplayableItem for ValidationId<'_> {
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

        let label = pic_str!(b"Validation ID");
        title[..label.len()].copy_from_slice(label);

        let mut data = [0; VALIDATION_ID_LEN + CB58_CHECKSUM_LEN];
        data[..VALIDATION_ID_LEN].copy_from_slice(&self.0[..]);

        let checksum =
            Sha256::digest(&data[..VALIDATION_ID_LEN]).map_err(|_| ViewError::Unknown)?;
        data[VALIDATION_ID_LEN..]
            .copy_from_slice(&checksum[(Sha256::DIGEST_LEN - CB58_CHECKSUM_LEN)..]);

        const MAX_SIZE: usize = cb58_output_len::<VALIDATION_ID_LEN>();
        let mut encoded = [0; MAX_SIZE];

        let len = bs58_encode(data, &mut encoded[..]).map_err(|_| ViewError::Unknown)?;
        handle_ui_message(&encoded[..len], message, page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_id_is_cb58() {
        // avalanchego ids.ID{1, 2, ..., 32}.String()
        let raw: [u8; VALIDATION_ID_LEN] = core::array::from_fn(|i| i as u8 + 1);
        let mut title = [0u8; 18];
        let mut message = [0u8; 128];
        ValidationId::new(&raw)
            .render_item(0, &mut title, &mut message, 0)
            .unwrap();

        let end = |b: &[u8]| b.iter().position(|&c| c == 0).unwrap_or(b.len());
        assert_eq!(&title[..end(&title)], b"Validation ID");
        assert_eq!(
            core::str::from_utf8(&message[..end(&message)]).unwrap(),
            "SkB92YpWm4Q2ijQHH34cqbKkCZWszsiQgHVjtNeFF2HdvDQU"
        );
    }
}
