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
use core::{mem::MaybeUninit, ptr::addr_of_mut};
use nom::bytes::complete::take;

use crate::{
    constants::ASCII_HRP_MAX_SIZE,
    handlers::handle_ui_message,
    parser::{DisplayableItem, FromBytes, ParserError},
    utils::{hex_encode, ApduPanic},
};
use bolos::{pic_str, PIC};

use bech32::Variant;

use crate::sys::{bech32, hash::Ripemd160};
use crate::ViewError;

pub const ADDRESS_LEN: usize = Ripemd160::DIGEST_LEN;
pub const MAX_ADDRESS_ENCODED_LEN: usize = bech32::estimate_size(ASCII_HRP_MAX_SIZE, ADDRESS_LEN);

// Upper bound on address-list lengths (SECP/NFT outputs, P-chain owners,
// SECP transfer input indices). The cap keeps aggregate UI item counts
// well below `u8::MAX`, so downstream `addresses.len() as u8` casts are
// safe (cap * 64 outputs = 4096 — still detected by `checked_add!` at the
// transaction level). The cap also bounds the byte-length math used with
// `take(count * ADDRESS_LEN)`, so a malicious `u32` count cannot wrap on
// 32-bit targets.
pub const MAX_ADDRESSES: u32 = 64;

// ripemd160(sha256(compress(secp256k1.publicKey()))
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "derive-debug"), derive(Debug))]
pub struct Address<'b>(&'b [u8; ADDRESS_LEN]);

impl Address<'_> {
    // Get the address encoding
    pub fn encode_into(&self, hrp: &str, encoded: &mut [u8]) -> Result<usize, ParserError> {
        if hrp.len() > ASCII_HRP_MAX_SIZE {
            return Err(ParserError::InvalidAsciiValue);
        }

        let len = bech32::encode(hrp, self.0, encoded, Variant::Bech32)
            .map_err(|_| ParserError::UnexpectedBufferEnd)?;

        Ok(len)
    }

    pub fn raw_address(&self) -> &[u8; ADDRESS_LEN] {
        self.0
    }

    pub fn render_eth_address(&self, message: &mut [u8], page: u8) -> Result<u8, ViewError> {
        let prefix = pic_str!(b"0x"!);
        // prefix
        let mut out = [0; ADDRESS_LEN * 2 + 2];
        let mut sz = prefix.len();
        out[..prefix.len()].copy_from_slice(&prefix[..]);

        // address was previously check
        let address = self.raw_address();

        sz += hex_encode(address, &mut out[prefix.len()..]).map_err(|_| ViewError::Unknown)?;

        handle_ui_message(&out[..sz], message, page)
    }
}

impl<'b> FromBytes<'b> for Address<'b> {
    #[inline(never)]
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        let (rem, addr) = take(ADDRESS_LEN)(input)?;
        let addr = arrayref::array_ref!(addr, 0, ADDRESS_LEN);

        //good ptr and no uninit reads
        let out = out.as_mut_ptr();
        unsafe {
            addr_of_mut!((*out).0).write(addr);
        }

        Ok(rem)
    }
}

impl<'b> Address<'b> {
    /// Parse a Solidity ABI `address` argument: a 32-byte word holding the
    /// 20-byte address in its low bytes.
    ///
    /// The 12 high bytes must be zero. Solidity's decoder reverts on anything
    /// else, but the signature covers the whole word, so a word with dirty
    /// padding must not be shown as the address in its low bytes.
    pub fn from_abi_word_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        use crate::parser::ETH_ARG_LEN;

        let (rem, word) = take(ETH_ARG_LEN)(input)?;
        let (padding, address) = word.split_at(ETH_ARG_LEN - ADDRESS_LEN);
        if padding.iter().any(|b| *b != 0) {
            return Err(ParserError::InvalidAddress.into());
        }

        _ = Self::from_bytes_into(address, out)?;

        Ok(rem)
    }
}

impl Address<'_> {
    /// Render this address as bech32 under `hrp`, titled "Address".
    ///
    /// Callers that know the network must pass its HRP. Encoding with an empty
    /// one does not merely drop a prefix: the bech32 checksum covers the HRP,
    /// so the trailing characters change too and the result is a string no
    /// wallet can decode or match against what it displays.
    pub fn render_with_hrp(
        &self,
        hrp: &str,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        use bolos::{pic_str, PIC};

        let mut addr = [0; MAX_ADDRESS_ENCODED_LEN];

        let len = self
            .encode_into(hrp, &mut addr[..])
            .map_err(|_| ViewError::Unknown)?;

        let title_content = pic_str!(b"Address");
        title[..title_content.len()].copy_from_slice(title_content);

        handle_ui_message(&addr[..len], message, page)
    }
}

impl DisplayableItem for Address<'_> {
    fn num_items(&self) -> Result<u8, ViewError> {
        Ok(1)
    }

    #[inline(never)]
    fn render_item(
        &self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        if item_n != 0 {
            return Err(ViewError::NoData);
        }

        self.render_with_hrp("", title, message, page)
    }
}

// ripemd160(sha256(compress(secp256k1.publicKey()))
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct OwnedAddress([u8; ADDRESS_LEN]);

impl OwnedAddress {
    pub fn raw_address(&self) -> &[u8] {
        &self.0[..]
    }

    pub fn address(&self) -> Address<'_> {
        let mut address = MaybeUninit::uninit();
        _ = Address::from_bytes_into(&self.0[..], &mut address).apdu_unwrap();
        unsafe { address.assume_init() }
    }

    pub fn render_eth_address(&self, message: &mut [u8], page: u8) -> Result<u8, ViewError> {
        let address = self.address();
        address.render_eth_address(message, page)
    }
}

impl<'b> FromBytes<'b> for OwnedAddress {
    #[inline(never)]
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        let (rem, addr) = take(ADDRESS_LEN)(input)?;
        let addr = arrayref::array_ref!(addr, 0, ADDRESS_LEN);

        //good ptr and no uninit reads
        let out = out.as_mut_ptr();
        unsafe {
            (*out).0.copy_from_slice(addr);
        }

        Ok(rem)
    }
}
