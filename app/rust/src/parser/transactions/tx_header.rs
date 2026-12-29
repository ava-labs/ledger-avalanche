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
use core::{convert::TryFrom, mem::MaybeUninit, ptr::addr_of_mut};
use nom::{bytes::complete::take, number::complete::be_u32, sequence::tuple};

use crate::parser::{ChainId, FromBytes, NetworkId, NetworkInfo, ParserError};

pub const BLOCKCHAIN_ID_LEN: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct Header<'b> {
    pub network_id: u32,
    pub blockchain_id: &'b [u8; BLOCKCHAIN_ID_LEN],
}

impl Header<'_> {
    pub fn network_info(&self) -> Result<NetworkInfo, ParserError> {
        NetworkInfo::try_from((self.network_id, self.blockchain_id))
    }

    pub fn chain_id(&self) -> Result<ChainId, ParserError> {
        ChainId::try_from(self.blockchain_id)
    }

    pub fn network_id(&self) -> Result<NetworkId, ParserError> {
        NetworkId::try_from(self.network_id)
    }

    pub fn hrp(&self) -> Result<&'static str, ParserError> {
        let info = self.network_id()?;
        Ok(info.hrp())
    }

    /// The AVAX asset id on this transaction's network, if it is known.
    pub fn avax_asset_id(&self) -> Option<&'static [u8; 32]> {
        self.network_id().ok()?.avax_asset_id()
    }
}

impl<'b> FromBytes<'b> for Header<'b> {
    #[inline(never)]
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        crate::sys::zemu_log_stack("Header::from_bytes_into\x00");

        let (rem, (network_id, blockchain_id)) = tuple((be_u32, take(BLOCKCHAIN_ID_LEN)))(input)?;
        let blockchain_id = arrayref::array_ref!(blockchain_id, 0, BLOCKCHAIN_ID_LEN);

        //good ptr and no uninit reads
        let out = out.as_mut_ptr();
        unsafe {
            addr_of_mut!((*out).network_id).write(network_id);
            addr_of_mut!((*out).blockchain_id).write(blockchain_id);
        }

        Ok(rem)
    }
}

#[cfg(test)]
mod tests {
    use std::prelude::v1::*;

    use crate::parser::{DisplayableItem, NetworkId, ParserError, Transaction};

    // The Fuji X-Chain ID, as carried by the X-Chain vectors.
    const FUJI_X_CHAIN: &str = "ab68eb1ee142a05cfe768c36e11f0b596db5a3c6c77aabe665dad9e638ca94f7";
    const BLOCKCHAIN_ID_AT: usize = 2 + 4 + 4;

    fn vector(name: &str) -> Vec<u8> {
        let path = std::format!(
            "{}/src/parser/testvectors/{}",
            env!("CARGO_MANIFEST_DIR"),
            name
        );
        serde_json::from_reader(std::fs::File::open(path).unwrap()).unwrap()
    }

    fn with_blockchain_id(data: &[u8], id: &[u8]) -> Vec<u8> {
        let mut data = data.to_vec();
        data[BLOCKCHAIN_ID_AT..BLOCKCHAIN_ID_AT + super::BLOCKCHAIN_ID_LEN].copy_from_slice(id);
        data
    }

    fn screen(tx: &Transaction, item: u8) -> (String, String) {
        let mut title = [0u8; 18];
        let mut message = [0u8; 1024];
        tx.render_item(item, &mut title, &mut message, 0).unwrap();
        let end = |b: &[u8]| b.iter().position(|&c| c == 0).unwrap_or(b.len());
        (
            String::from_utf8(title[..end(&title)].to_vec()).unwrap(),
            String::from_utf8(message[..end(&message)].to_vec()).unwrap(),
        )
    }

    /// Off mainnet the network is named right after the transaction type;
    /// on mainnet there is no such screen.
    #[test]
    #[cfg(feature = "full")]
    #[cfg_attr(miri, ignore)]
    fn network_is_shown_off_mainnet() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/parser/testvectors");
        let mut seen_mainnet = false;
        let mut seen_other = false;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let data = vector(path.file_name().unwrap().to_str().unwrap());
            let tx = Transaction::new(&data).unwrap();
            let network_id = u32::from_be_bytes([data[6], data[7], data[8], data[9]]);
            let network = NetworkId::try_from(network_id).unwrap();

            let items = tx.num_items().unwrap();
            let titles = (0..items).map(|i| screen(&tx, i).0).collect::<Vec<_>>();
            let expected = match network {
                NetworkId::Mainnet => {
                    seen_mainnet = true;
                    assert!(!titles.contains(&"Network".into()), "{:?}", path);
                    continue;
                }
                NetworkId::Fuji => "Fuji",
                NetworkId::Local => "Local",
                NetworkId::Custom => "Custom",
                NetworkId::Devnet => "Devnet",
            };
            seen_other = true;
            assert_eq!(
                screen(&tx, 1),
                ("Network".into(), expected.into()),
                "{:?}",
                path
            );
        }
        assert!(seen_mainnet && seen_other);
    }

    /// P-Chain and X-Chain type IDs overlap, so a type only means what the
    /// app renders on the chain that defines it.
    #[test]
    #[cfg(feature = "full")]
    fn tx_type_is_bound_to_its_chain() {
        let fuji_x = hex::decode(FUJI_X_CHAIN).unwrap();

        // A P-Chain BaseTx on the X-Chain.
        let p_base = vector("p_base_tx.json");
        assert!(Transaction::new(&p_base).is_ok());
        assert_eq!(
            Transaction::new(&with_blockchain_id(&p_base, &fuji_x)).unwrap_err(),
            ParserError::InvalidChainId
        );

        // A PVM-only type on the X-Chain.
        let register = vector("register_l1_validator.json");
        assert!(Transaction::new(&register).is_ok());
        assert_eq!(
            Transaction::new(&with_blockchain_id(&register, &fuji_x)).unwrap_err(),
            ParserError::InvalidChainId
        );

        // An X-Chain BaseTx on the P-Chain.
        let transfer = vector("transfer.json");
        assert!(Transaction::new(&transfer).is_ok());
        assert_eq!(
            Transaction::new(&with_blockchain_id(&transfer, &[0; 32])).unwrap_err(),
            ParserError::InvalidChainId
        );
    }
}
