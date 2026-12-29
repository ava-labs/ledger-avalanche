/*******************************************************************************
*   (c) 2022 Zondax AG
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

use bolos::{pic_str, PIC};
use nom::{bytes::complete::take, number::complete::be_u32};
use zemu_sys::ViewError;

use crate::{
    handlers::{
        eth::{u256, BorrowedU256},
        handle_ui_message,
    },
    parser::{
        coreth::native::bytes_to_u64, Address, DisplayableItem, FromBytes, ParserError,
        ADDRESS_LEN, AVAX_C_CHAIN_MAINNET_ID, ETH_ARG_LEN,
    },
};

/// Represents a ERC20-like contract call
///
/// # ERC20-like
/// What we define as ERC20-like is when the selector (and arguments)
/// could be interpreted as being a call of the ERC20 specification
///
/// Namely, the following Solidity signatures are considered ERC20-like:
/**
```solidity
function name() public view returns (string)
function symbol() public view returns (string)
function decimals() public view returns (uint8)
function totalSupply() public view returns (uint256)
function balanceOf(address _owner) public view returns (uint256 balance)
function transfer(address _to, uint256 _value) public returns (bool success)
function transferFrom(address _from, address _to, uint256 _value) public returns (bool success)
function approve(address _spender, uint256 _value) public returns (bool success)
function allowance(address _owner, address _spender) public view returns (uint256 remaining)
```
*/
/// # Exclusions
/// `public view` methods are excluded as those don't make sense to be called via a transaction
#[avalanche_app_derive::enum_init]
#[derive(Copy, Clone, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "derive-debug"), derive(Debug))]
pub enum ERC20<'b> {
    Transfer {
        contract_address: Address<'b>,
        to: Address<'b>,
        value: BorrowedU256<'b>,
    },
    TransferFrom {
        contract_address: Address<'b>,
        from: Address<'b>,
        to: Address<'b>,
        value: BorrowedU256<'b>,
    },
    Approve {
        contract_address: Address<'b>,
        spender: Address<'b>,
        value: BorrowedU256<'b>,
    },
}

impl Transfer<'_> {
    pub const SELECTOR: u32 = u32::from_be_bytes([0xa9, 0x05, 0x9c, 0xbb]);
}

impl<'b> FromBytes<'b> for Transfer<'b> {
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        crate::sys::zemu_log_stack("ERC20Transfer::from_bytes_into\x00");

        // get out pointer
        let out = out.as_mut_ptr();

        let to = unsafe { &mut *addr_of_mut!((*out).to).cast() };
        // the 12 high bytes of the word must be zero
        let rem = Address::from_abi_word_into(input, to)?;

        // value
        let (rem, value) = take(ETH_ARG_LEN)(rem)?;
        let value = BorrowedU256::new(value).ok_or(ParserError::InvalidEthMessage)?;

        // transfer(address,uint256) is strictly fixed-arity; any trailing
        // calldata would be covered by the signing hash without being
        // reflected in the review UI.
        if !rem.is_empty() {
            return Err(ParserError::UnexpectedData.into());
        }

        unsafe {
            addr_of_mut!((*out).value).write(value);
        }

        Ok(rem)
    }
}

impl TransferFrom<'_> {
    pub const SELECTOR: u32 = u32::from_be_bytes([0x23, 0xb8, 0x72, 0xdd]);
}

impl<'b> FromBytes<'b> for TransferFrom<'b> {
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        crate::sys::zemu_log_stack("ERC20TransferFrom::from_bytes_into\x00");

        // get out pointer
        let out = out.as_mut_ptr();

        let from = unsafe { &mut *addr_of_mut!((*out).from).cast() };
        // the 12 high bytes of the word must be zero
        let rem = Address::from_abi_word_into(input, from)?;

        let to = unsafe { &mut *addr_of_mut!((*out).to).cast() };
        // the 12 high bytes of the word must be zero
        let rem = Address::from_abi_word_into(rem, to)?;

        // do not waste gas
        let to = unsafe { &*to.as_ptr() };
        let from = unsafe { &*from.as_ptr() };
        if to == from {
            return Err(ParserError::InvalidAddress.into());
        }

        // value
        let (rem, value) = take(ETH_ARG_LEN)(rem)?;
        let value = BorrowedU256::new(value).ok_or(ParserError::InvalidEthMessage)?;

        // transferFrom(address,address,uint256) is strictly fixed-arity; any
        // trailing calldata would be covered by the signing hash without
        // being reflected in the review UI.
        if !rem.is_empty() {
            return Err(ParserError::UnexpectedData.into());
        }

        unsafe {
            addr_of_mut!((*out).value).write(value);
        }

        Ok(rem)
    }
}

impl Approve<'_> {
    pub const SELECTOR: u32 = u32::from_be_bytes([0x09, 0x5e, 0xa7, 0xb3]);
}

impl<'b> FromBytes<'b> for Approve<'b> {
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        crate::sys::zemu_log_stack("ERC20Approve::from_bytes_into\x00");

        // get out pointer
        let out = out.as_mut_ptr();

        let spender = unsafe { &mut *addr_of_mut!((*out).spender).cast() };
        // the 12 high bytes of the word must be zero
        let rem = Address::from_abi_word_into(input, spender)?;

        // value
        let (rem, value) = take(ETH_ARG_LEN)(rem)?;
        let value = BorrowedU256::new(value).ok_or(ParserError::InvalidEthMessage)?;

        // approve(address,uint256) is strictly fixed-arity; any trailing
        // calldata would be covered by the signing hash without being
        // reflected in the review UI.
        if !rem.is_empty() {
            return Err(ParserError::UnexpectedData.into());
        }

        unsafe {
            addr_of_mut!((*out).value).write(value);
        }

        Ok(rem)
    }
}

impl ERC20__Type {
    pub fn from_selector(selector: u32) -> Option<Self> {
        match selector {
            Transfer::SELECTOR => Some(Self::Transfer),
            TransferFrom::SELECTOR => Some(Self::TransferFrom),
            Approve::SELECTOR => Some(Self::Approve),
            _ => None,
        }
    }
}

impl<'b> ERC20<'b> {
    /// Whether `contract_address` is one of the allow-listed ERC-20 tokens
    /// on any chain.
    ///
    /// Only used to keep host NFT info from decoding such a contract as an
    /// ERC-721 collection; whether its amounts are labelled also depends on
    /// the chain (see [`ERC20::render_item_on_chain`]).
    pub fn is_known_token(contract_address: &Address) -> bool {
        get_token_info(contract_address.raw_address()).is_some()
    }

    pub fn method_name(&self) -> &'static [u8] {
        match self {
            ERC20::Transfer { .. } => pic_str!(b"transfer"!),
            ERC20::TransferFrom { .. } => pic_str!(b"transferFrom"!),
            ERC20::Approve { .. } => pic_str!(b"approve"!),
        }
    }

    pub fn parse_into(
        contract_address: &Address<'b>,
        data: &'b [u8],
        output: &mut MaybeUninit<Self>,
    ) -> Result<(), ParserError> {
        // a call data regarless the contract, consists of
        // - 4-bytes selector that are the first bytes
        // of the sha3("method_signature")
        // - a list or arguments, which can be empty,
        // each argument should be 32-bytes len.

        // get selector
        let (rem, selector) = be_u32(data)?;

        let ty = ERC20__Type::from_selector(selector).ok_or(ParserError::InvalidEthSelector)?;

        match ty {
            ERC20__Type::Transfer => {
                Self::init_as_transfer(
                    |item| {
                        let out = item.as_mut_ptr();

                        // Store contract address first
                        unsafe {
                            addr_of_mut!((*out).contract_address).write(*contract_address);
                        }

                        // Parse transfer data
                        Transfer::from_bytes_into(rem, item)
                    },
                    output,
                )
            }
            ERC20__Type::TransferFrom => {
                Self::init_as_transfer_from(
                    |item| {
                        let out = item.as_mut_ptr();

                        // Store contract address first
                        unsafe {
                            addr_of_mut!((*out).contract_address).write(*contract_address);
                        }

                        // Parse transfer_from data
                        TransferFrom::from_bytes_into(rem, item)
                    },
                    output,
                )
            }
            ERC20__Type::Approve => {
                Self::init_as_approve(
                    |item| {
                        let out = item.as_mut_ptr();

                        // Store contract address first
                        unsafe {
                            addr_of_mut!((*out).contract_address).write(*contract_address);
                        }

                        // Parse approve data
                        Approve::from_bytes_into(rem, item)
                    },
                    output,
                )
            }
        }?;

        Ok(())
    }

    fn render_transfer(
        &self,
        chain_id: &[u8],
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        let (contract_address, to, value) = match &self {
            Self::Transfer {
                contract_address,
                to,
                value,
            } => (contract_address, to, value),
            _ => return Err(ViewError::Unknown),
        };

        match item_n {
            0 => {
                let label = pic_str!(b"To");
                title[..label.len()].copy_from_slice(label);

                // should not panic as address was check
                to.render_eth_address(message, page)
            }
            1 => {
                let label = pic_str!(b"Amount");
                title[..label.len()].copy_from_slice(label);

                format_token_amount(value, contract_address, chain_id, message, page)
            }
            _ => Err(ViewError::NoData),
        }
    }

    fn render_transfer_from(
        &self,
        chain_id: &[u8],
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        let (contract_address, from, to, value) = match &self {
            Self::TransferFrom {
                contract_address,
                from,
                to,
                value,
            } => (contract_address, from, to, value),
            _ => return Err(ViewError::Unknown),
        };

        match item_n {
            0 => {
                let label = pic_str!(b"From");
                title[..label.len()].copy_from_slice(label);

                // should not panic as address was check
                from.render_eth_address(message, page)
            }
            1 => {
                let label = pic_str!(b"To");
                title[..label.len()].copy_from_slice(label);

                // should not panic as address was check
                to.render_eth_address(message, page)
            }
            2 => {
                let label = pic_str!(b"Amount");
                title[..label.len()].copy_from_slice(label);

                format_token_amount(value, contract_address, chain_id, message, page)
            }
            _ => Err(ViewError::NoData),
        }
    }

    fn render_approve(
        &self,
        chain_id: &[u8],
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        let (contract_address, spender, value) = match &self {
            Self::Approve {
                contract_address,
                spender,
                value,
            } => (contract_address, spender, value),
            _ => return Err(ViewError::Unknown),
        };

        match item_n {
            0 => {
                let label = pic_str!(b"To");
                title[..label.len()].copy_from_slice(label);

                // should not panic as address was check
                spender.render_eth_address(message, page)
            }
            1 => {
                let label = pic_str!(b"Amount");
                title[..label.len()].copy_from_slice(label);

                format_approve_amount(value, contract_address, chain_id, message, page)
            }
            _ => Err(ViewError::NoData),
        }
    }
}

impl ERC20<'_> {
    /// Render item `item_n` of a call made on the chain `chain_id` (its
    /// big-endian bytes).
    ///
    /// The token allow-list is keyed on the chain as well as the contract:
    /// the same address on another chain can hold any contract at all, so an
    /// amount is shown with the symbol and decimals of an allow-listed token
    /// only on the chain that entry is for. Anywhere else it is shown as the
    /// raw integer, next to the contract address.
    pub fn render_item_on_chain(
        &self,
        chain_id: &[u8],
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        match item_n {
            0 => {
                let title_content = pic_str!(b"ERC-20");
                title[..title_content.len()].copy_from_slice(title_content);

                handle_ui_message(self.method_name(), message, page)
            }
            _x @ 1.. => match &self {
                ERC20::Transfer { .. } => {
                    self.render_transfer(chain_id, item_n - 1, title, message, page)
                }
                ERC20::TransferFrom { .. } => {
                    self.render_transfer_from(chain_id, item_n - 1, title, message, page)
                }
                ERC20::Approve { .. } => {
                    self.render_approve(chain_id, item_n - 1, title, message, page)
                }
            },
        }
    }
}

impl DisplayableItem for ERC20<'_> {
    fn num_items(&self) -> Result<u8, ViewError> {
        let items = match self {
            ERC20::Transfer { .. } => 2,
            ERC20::TransferFrom { .. } => 3,
            ERC20::Approve { .. } => 2,
        };

        Ok(1 + items)
    }

    /// Render as a call on an unknown chain: no token label. Transactions
    /// render through [`ERC20::render_item_on_chain`] with their chain ID.
    fn render_item(
        &self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        self.render_item_on_chain(&[], item_n, title, message, page)
    }
}

/// The symbol and decimals of the allow-listed ERC-20 at `contract_address`
/// on the chain `chain_id` (its big-endian bytes), if there is one.
///
/// Every entry of [`get_token_info`] is a C-Chain mainnet contract, so no
/// other chain (Fuji, the local network, any other EVM chain) gets a label.
fn token_info(chain_id: &[u8], contract_address: &Address) -> Option<(&'static [u8], u8)> {
    match bytes_to_u64(chain_id) {
        Ok(id) if id == AVAX_C_CHAIN_MAINNET_ID => get_token_info(contract_address.raw_address()),
        _ => None,
    }
}

fn get_token_info(contract_bytes: &[u8; ADDRESS_LEN]) -> Option<(&'static [u8], u8)> {
    match contract_bytes {
        // USDC
        [0xB9, 0x7E, 0xF9, 0xEF, 0x87, 0x34, 0xC7, 0x19, 0x04, 0xD8, 0x00, 0x2F, 0x8B, 0x6B, 0xC6, 0x6D, 0xD9, 0xC4, 0x8A, 0x6E] => {
            Some((b"USDC", 6))
        }
        // USDC.e
        [0xA7, 0xD7, 0x07, 0x9b, 0x0F, 0xEA, 0xD9, 0x1F, 0x3E, 0x65, 0xF8, 0x6E, 0x89, 0x15, 0xCB, 0x59, 0xC1, 0xA4, 0xC6, 0x64] => {
            Some((b"USDC.e", 6))
        }
        // EURC
        [0xC8, 0x91, 0xEB, 0x4C, 0xBD, 0xEF, 0xF6, 0xE0, 0x73, 0xE8, 0x59, 0xE9, 0x87, 0x81, 0x5E, 0xD1, 0x50, 0x5C, 0x2A, 0xCD] => {
            Some((b"EURC", 6))
        }
        // USDT
        [0x97, 0x02, 0x23, 0x0A, 0x8E, 0xA5, 0x36, 0x01, 0xF5, 0xCD, 0x2D, 0xC0, 0x0F, 0xDB, 0xC1, 0x3D, 0x4D, 0xF4, 0xA8, 0xC7] => {
            Some((b"USDT", 6))
        }
        // USDT.e
        [0xC7, 0x19, 0x84, 0x37, 0x98, 0x0C, 0x04, 0x1C, 0x80, 0x5A, 0x1E, 0xDC, 0xBA, 0x50, 0xC1, 0xCE, 0x5D, 0xB9, 0x51, 0x18] => {
            Some((b"USDT.e", 6))
        }
        // 1INCH.e
        [0xD5, 0x01, 0x28, 0x15, 0x65, 0xBF, 0x77, 0x89, 0x22, 0x45, 0x23, 0x14, 0x4F, 0xE5, 0xD9, 0x8E, 0x8B, 0x28, 0xF2, 0x67] => {
            Some((b"1INCH.e", 18))
        }
        // AAVE.e
        [0x63, 0xA7, 0x28, 0x06, 0x09, 0x8B, 0xD3, 0xD9, 0x52, 0x0C, 0xC4, 0x33, 0x56, 0xDD, 0x78, 0xAF, 0xE5, 0xD3, 0x86, 0xD9] => {
            Some((b"AAVE.e", 18))
        }
        // ALPHA.e
        [0x21, 0x47, 0xEF, 0xFF, 0x67, 0x5E, 0x4A, 0x4E, 0xE1, 0xC2, 0xF9, 0x18, 0xD1, 0x81, 0xCD, 0xBD, 0x7A, 0x8E, 0x20, 0x8F] => {
            Some((b"ALPHA.e", 18))
        }
        // BAT.e
        [0x98, 0x44, 0x3B, 0x96, 0xEA, 0x4B, 0x08, 0x58, 0xFD, 0xF3, 0x21, 0x9C, 0xD1, 0x3E, 0x98, 0xC7, 0xA4, 0x69, 0x05, 0x88] => {
            Some((b"BAT.e", 18))
        }
        // BUSD.e
        [0x19, 0x86, 0x0C, 0xCB, 0x0A, 0x68, 0xFD, 0x42, 0x13, 0xAB, 0x9D, 0x82, 0x66, 0xF7, 0xBB, 0xF0, 0x5A, 0x8D, 0xDE, 0x98] => {
            Some((b"BUSD.e", 18))
        }
        // COMP.e
        [0xC3, 0x04, 0x8E, 0x19, 0xE7, 0x6C, 0xB9, 0xA3, 0xAA, 0x9D, 0x77, 0xD8, 0xC0, 0x3C, 0x29, 0xFC, 0x90, 0x6E, 0x24, 0x37] => {
            Some((b"COMP.e", 18))
        }
        // CRV.e
        [0x24, 0x98, 0x48, 0xBE, 0xCA, 0x43, 0xAC, 0x40, 0x5B, 0x81, 0x02, 0xEC, 0x90, 0xDD, 0x5F, 0x22, 0xCA, 0x51, 0x3C, 0x06] => {
            Some((b"CRV.e", 18))
        }
        // DAI.e
        [0xD5, 0x86, 0xE7, 0xF8, 0x44, 0xCE, 0xA2, 0xF8, 0x7F, 0x50, 0x15, 0x26, 0x65, 0xBC, 0xBC, 0x2C, 0x27, 0x9D, 0x8D, 0x70] => {
            Some((b"DAI.e", 18))
        }
        // GRT.e
        [0x8A, 0x0C, 0xAC, 0x13, 0xC7, 0xDA, 0x96, 0x5A, 0x31, 0x2F, 0x08, 0xEA, 0x42, 0x29, 0xC3, 0x78, 0x69, 0xE8, 0x5C, 0xB9] => {
            Some((b"GRT.e", 18))
        }
        // INFRA.e
        [0xA4, 0xFB, 0x4F, 0x0F, 0xF2, 0x43, 0x12, 0x62, 0xD2, 0x36, 0x77, 0x84, 0x95, 0x14, 0x5E, 0xCB, 0xC9, 0x75, 0xC3, 0x8B] => {
            Some((b"INFRA.e", 18))
        }
        // LINK.e
        [0x59, 0x47, 0xBB, 0x27, 0x5C, 0x52, 0x10, 0x40, 0x05, 0x1D, 0x82, 0x39, 0x61, 0x92, 0x18, 0x1B, 0x41, 0x32, 0x27, 0xA3] => {
            Some((b"LINK.e", 18))
        }
        // MKR.e
        [0x88, 0x12, 0x8F, 0xD4, 0xB2, 0x59, 0x55, 0x2A, 0x9A, 0x1D, 0x45, 0x7F, 0x43, 0x5A, 0x65, 0x27, 0xAA, 0xB7, 0x2D, 0x42] => {
            Some((b"MKR.e", 18))
        }
        // SHIB.e
        [0x02, 0xD9, 0x80, 0xA0, 0xD7, 0xAF, 0x3F, 0xB7, 0xCF, 0x7D, 0xF8, 0xCB, 0x35, 0xD9, 0xED, 0xBC, 0xF3, 0x55, 0xF6, 0x65] => {
            Some((b"SHIB.e", 18))
        }
        // SNX.e
        [0xBE, 0xC2, 0x43, 0xC9, 0x95, 0x40, 0x9E, 0x65, 0x20, 0xD7, 0xC4, 0x1E, 0x40, 0x4D, 0xA5, 0xDE, 0xBA, 0x4B, 0x20, 0x9B] => {
            Some((b"SNX.e", 18))
        }
        // SUSHI.e
        [0x37, 0xB6, 0x08, 0x51, 0x9F, 0x91, 0xF7, 0x0F, 0x2E, 0xEB, 0x0E, 0x5E, 0xD9, 0xAF, 0x40, 0x61, 0x72, 0x2E, 0x4F, 0x76] => {
            Some((b"SUSHI.e", 18))
        }
        // SWAP.e
        [0xC7, 0xB5, 0xD7, 0x2C, 0x83, 0x6E, 0x71, 0x8C, 0xDA, 0x88, 0x88, 0xEA, 0xF0, 0x37, 0x07, 0xFA, 0xEF, 0x67, 0x50, 0x79] => {
            Some((b"SWAP.e", 18))
        }
        // UMA.e
        [0x3B, 0xD2, 0xB1, 0xC7, 0xED, 0x8D, 0x39, 0x6D, 0xBB, 0x98, 0xDE, 0xD3, 0xAE, 0xBB, 0x41, 0x35, 0x0A, 0x5B, 0x23, 0x39] => {
            Some((b"UMA.e", 18))
        }
        // UNI.e
        [0x8E, 0xBA, 0xF2, 0x2B, 0x6F, 0x05, 0x3D, 0xFF, 0xEA, 0xF4, 0x6F, 0x4D, 0xD9, 0xEF, 0xA9, 0x5D, 0x89, 0xBA, 0x85, 0x80] => {
            Some((b"UNI.e", 18))
        }
        // WBTC.e
        [0x50, 0xB7, 0x54, 0x56, 0x27, 0xA5, 0x16, 0x2F, 0x82, 0xA9, 0x92, 0xC3, 0x3B, 0x87, 0xAD, 0xC7, 0x51, 0x87, 0xB2, 0x18] => {
            Some((b"WBTC.e", 8))
        }
        // WETH.e
        [0x49, 0xD5, 0xC2, 0xBD, 0xFF, 0xAC, 0x6C, 0xE2, 0xBF, 0xDB, 0x66, 0x40, 0xF4, 0xF8, 0x0F, 0x22, 0x6B, 0xC1, 0x0B, 0xAB] => {
            Some((b"WETH.e", 18))
        }
        // WOO.e
        [0xAB, 0xC9, 0x54, 0x7B, 0x53, 0x45, 0x19, 0xFF, 0x73, 0x92, 0x1B, 0x1F, 0xBA, 0x6E, 0x67, 0x2B, 0x5F, 0x58, 0xD0, 0x83] => {
            Some((b"WOO.e", 18))
        }
        // YFI.e
        [0x9E, 0xAA, 0xC1, 0xB2, 0x3D, 0x93, 0x53, 0x65, 0xBD, 0x7B, 0x54, 0x2F, 0xE2, 0x2C, 0xEE, 0xE2, 0x92, 0x2F, 0x52, 0xDC] => {
            Some((b"YFI.e", 18))
        }
        // ZRX.e
        [0x59, 0x6F, 0xA4, 0x70, 0x43, 0xF9, 0x9A, 0x4E, 0x0F, 0x12, 0x22, 0x43, 0xB8, 0x41, 0xE5, 0x53, 0x75, 0xCD, 0xE0, 0xD2] => {
            Some((b"ZRX.e", 18))
        }
        // WAVAX
        [0xB3, 0x1F, 0x66, 0xAA, 0x3C, 0x1E, 0x78, 0x53, 0x63, 0xF0, 0x87, 0x5A, 0x1B, 0x74, 0xE2, 0x7B, 0x85, 0xFD, 0x66, 0xC7] => {
            Some((b"WAVAX", 18))
        }
        _ => None,
    }
}

/// Longest symbol an allow-listed token may have (the longest today is 7)
const MAX_SYMBOL_LEN: usize = 16;

/// Room for any amount of an allow-listed token: every decimal digit of a
/// uint256, the decimal point, a space and the symbol, plus the spare byte
/// `apply_decimals` and `add_symbol` keep. With 64 bytes, any amount of 63
/// digits or more (approve(MAX - 1), say) could not be rendered at all.
const MAX_BUFFER_SIZE: usize = u256::FORMATTED_SIZE_DECIMAL + 2 + MAX_SYMBOL_LEN + 1;

fn is_max_u256(value: &BorrowedU256) -> bool {
    value.len() == 32 && value.iter().all(|&b| b == 0xff)
}

// Variant of `format_token_amount` used by `approve` only: when `value`
// is MAX_UINT256 (the conventional "infinite allowance" sentinel) the
// rendered amount becomes `Unlimited <SYMBOL>` (or just `Unlimited` for
// tokens not in the static allowlist for this chain). All other values
// fall through to the standard decimal rendering.
fn format_approve_amount(
    value: &BorrowedU256,
    contract_address: &Address,
    chain_id: &[u8],
    message: &mut [u8],
    page: u8,
) -> Result<u8, ViewError> {
    if is_max_u256(value) {
        let mut buf = [0u8; MAX_BUFFER_SIZE];
        let prefix = pic_str!(b"Unlimited"!);
        buf[..prefix.len()].copy_from_slice(prefix);
        let mut len = prefix.len();

        if let Some((symbol, _decimals)) = token_info(chain_id, contract_address) {
            // Today the longest symbol in `get_token_info` is 7 bytes
            // ("1INCH.e" / "ALPHA.e" / "SUSHI.e" / "INFRA.e"); worst-case
            // total is 17 bytes. Catch a future allowlist entry that would
            // overflow `buf` at test time rather than via the runtime panic.
            debug_assert!(symbol.len() <= MAX_SYMBOL_LEN);
            debug_assert!(len + 1 + symbol.len() <= buf.len());
            buf[len] = b' ';
            len += 1;
            buf[len..len + symbol.len()].copy_from_slice(symbol);
            len += symbol.len();
        }

        return handle_ui_message(&buf[..len], message, page);
    }

    format_token_amount(value, contract_address, chain_id, message, page)
}

// Helper function to format token amounts with decimals and symbols
pub fn format_token_amount(
    value: &BorrowedU256,
    contract_address: &Address,
    chain_id: &[u8],
    message: &mut [u8],
    page: u8,
) -> Result<u8, ViewError> {
    // Get token info directly
    if let Some((symbol, decimals)) = token_info(chain_id, contract_address) {
        debug_assert!(symbol.len() <= MAX_SYMBOL_LEN);
        return format_amount_with_token(value, symbol, decimals, message, page);
    }

    // Fallback to raw value if token not found
    let mut bytes = [0; u256::FORMATTED_SIZE_DECIMAL + 1];
    let bytes = value.as_u256().to_lexical(&mut bytes);
    handle_ui_message(bytes, message, page)
}

fn format_amount_with_token(
    value: &BorrowedU256,
    symbol: &[u8],
    decimals: u8,
    message: &mut [u8],
    page: u8,
) -> Result<u8, ViewError> {
    // Use separate buffers to avoid borrowing conflicts
    let mut lexical_buffer = [0u8; u256::FORMATTED_SIZE_DECIMAL];
    let mut format_buffer = [0u8; MAX_BUFFER_SIZE];
    let mut final_buffer = [0u8; MAX_BUFFER_SIZE];

    // Convert to string
    let raw_str = value.as_u256().to_lexical(&mut lexical_buffer);

    // Apply decimal formatting
    let formatted = apply_decimals(raw_str, decimals, &mut format_buffer)?;

    // Add symbol
    let final_str = add_symbol(formatted, symbol, &mut final_buffer)?;

    handle_ui_message(final_str, message, page)
}

fn apply_decimals<'a>(
    input: &'a [u8],
    decimals: u8,
    buffer: &'a mut [u8],
) -> Result<&'a [u8], ViewError> {
    if decimals == 0 {
        return Ok(input);
    }

    let input_len = input.len();
    let decimal_pos = decimals as usize;

    if input_len <= decimal_pos {
        // Add leading "0."
        let total_len = 2 + decimal_pos - input_len + input_len;
        if total_len >= buffer.len() {
            return Err(ViewError::Unknown);
        }

        buffer[0] = b'0';
        buffer[1] = b'.';

        // Add leading zeros
        for i in 0..(decimal_pos - input_len) {
            buffer[2 + i] = b'0';
        }

        // Copy original digits
        buffer[2 + decimal_pos - input_len..total_len].copy_from_slice(input);
        Ok(&buffer[..total_len])
    } else {
        // Insert decimal point
        let integer_len = input_len - decimal_pos;
        let total_len = input_len + 1;
        if total_len >= buffer.len() {
            return Err(ViewError::Unknown);
        }

        // Copy integer part
        buffer[..integer_len].copy_from_slice(&input[..integer_len]);
        buffer[integer_len] = b'.';
        buffer[integer_len + 1..total_len].copy_from_slice(&input[integer_len..]);

        Ok(&buffer[..total_len])
    }
}

fn add_symbol<'a>(
    formatted: &[u8],
    symbol: &[u8],
    buffer: &'a mut [u8],
) -> Result<&'a [u8], ViewError> {
    let total_len = formatted.len() + 1 + symbol.len();
    if total_len >= buffer.len() {
        return Err(ViewError::Unknown);
    }

    // Copy formatted number to beginning
    buffer[..formatted.len()].copy_from_slice(formatted);
    buffer[formatted.len()] = b' ';
    buffer[formatted.len() + 1..total_len].copy_from_slice(symbol);

    Ok(&buffer[..total_len])
}

#[cfg(test)]
mod tests {
    use super::*;

    // Build calldata args from hex, optionally appending extra bytes.
    fn args(hex_str: &str, trailing: &[u8]) -> std::vec::Vec<u8> {
        let mut v = hex::decode(hex_str).unwrap();
        v.extend_from_slice(trailing);
        v
    }

    // Selector arguments for transfer(address,uint256): padded to/value.
    const TRANSFER_ARGS: &str = concat!(
        "000000000000000000000000", "cccccccccccccccccccccccccccccccccccccccc",
        "0000000000000000000000000000000000000000000000000000000000000001",
    );

    // Selector arguments for transferFrom(address,address,uint256): from, to, value.
    const TRANSFER_FROM_ARGS: &str = concat!(
        "000000000000000000000000", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "000000000000000000000000", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "0000000000000000000000000000000000000000000000000000000000000001",
    );

    // Selector arguments for approve(address,uint256): spender/value.
    const APPROVE_ARGS: &str = concat!(
        "000000000000000000000000", "dddddddddddddddddddddddddddddddddddddddd",
        "0000000000000000000000000000000000000000000000000000000000000001",
    );

    #[test]
    fn erc20_transfer_exact_len_ok() {
        let data = args(TRANSFER_ARGS, &[]);
        let mut out = MaybeUninit::<Transfer>::uninit();
        assert!(Transfer::from_bytes_into(&data, &mut out).is_ok());
    }

    #[test]
    fn erc20_transfer_trailing_byte_rejected() {
        let data = args(TRANSFER_ARGS, &[0x01]);
        let mut out = MaybeUninit::<Transfer>::uninit();
        assert!(Transfer::from_bytes_into(&data, &mut out).is_err());
    }

    #[test]
    fn erc20_transfer_from_exact_len_ok() {
        let data = args(TRANSFER_FROM_ARGS, &[]);
        let mut out = MaybeUninit::<TransferFrom>::uninit();
        assert!(TransferFrom::from_bytes_into(&data, &mut out).is_ok());
    }

    #[test]
    fn erc20_transfer_from_trailing_byte_rejected() {
        let data = args(TRANSFER_FROM_ARGS, &[0x01]);
        let mut out = MaybeUninit::<TransferFrom>::uninit();
        assert!(TransferFrom::from_bytes_into(&data, &mut out).is_err());
    }

    #[test]
    fn erc20_approve_exact_len_ok() {
        let data = args(APPROVE_ARGS, &[]);
        let mut out = MaybeUninit::<Approve>::uninit();
        assert!(Approve::from_bytes_into(&data, &mut out).is_ok());
    }

    #[test]
    fn erc20_approve_trailing_byte_rejected() {
        let data = args(APPROVE_ARGS, &[0x01]);
        let mut out = MaybeUninit::<Approve>::uninit();
        assert!(Approve::from_bytes_into(&data, &mut out).is_err());
    }

    /// `args` with byte `at` of its 32-byte word `word` set to 0x01
    fn dirty(hex_str: &str, word: usize, at: usize) -> std::vec::Vec<u8> {
        let mut v = args(hex_str, &[]);
        v[word * ETH_ARG_LEN + at] = 0x01;
        v
    }

    // V-074: an ABI address word whose 12 high bytes are not zero is signed
    // as a whole, so it must not be shown as the address in its low bytes.
    #[test]
    fn erc20_dirty_address_padding_rejected() {
        type Parse = fn(&[u8]) -> Result<(), ParserError>;
        fn transfer(data: &[u8]) -> Result<(), ParserError> {
            let mut out = MaybeUninit::<Transfer>::uninit();
            Transfer::from_bytes_into(data, &mut out)
                .map(|_| ())
                .map_err(Into::into)
        }
        fn transfer_from(data: &[u8]) -> Result<(), ParserError> {
            let mut out = MaybeUninit::<TransferFrom>::uninit();
            TransferFrom::from_bytes_into(data, &mut out)
                .map(|_| ())
                .map_err(Into::into)
        }
        fn approve(data: &[u8]) -> Result<(), ParserError> {
            let mut out = MaybeUninit::<Approve>::uninit();
            Approve::from_bytes_into(data, &mut out)
                .map(|_| ())
                .map_err(Into::into)
        }

        // (name, parser, arguments, address words)
        let cases: [(&str, Parse, &str, &[usize]); 3] = [
            ("transfer", transfer, TRANSFER_ARGS, &[0]),
            ("transferFrom", transfer_from, TRANSFER_FROM_ARGS, &[0, 1]),
            ("approve", approve, APPROVE_ARGS, &[0]),
        ];

        for (name, parse, hex_str, words) in cases {
            assert_eq!(parse(&args(hex_str, &[])), Ok(()), "{name}");
            for &word in words {
                for at in [0, ETH_ARG_LEN - ADDRESS_LEN - 1] {
                    assert_eq!(
                        parse(&dirty(hex_str, word, at)),
                        Err(ParserError::InvalidAddress),
                        "{name}: word {word} byte {at}"
                    );
                }
            }
        }
    }

    // USDC.e contract address — present in `get_token_info`.
    const USDC_E_ADDR: [u8; ADDRESS_LEN] = [
        0xA7, 0xD7, 0x07, 0x9b, 0x0F, 0xEA, 0xD9, 0x1F, 0x3E, 0x65, 0xF8, 0x6E, 0x89, 0x15, 0xCB,
        0x59, 0xC1, 0xA4, 0xC6, 0x64,
    ];

    // USDC contract address — present in `get_token_info`.
    const USDC_ADDR: [u8; ADDRESS_LEN] = [
        0xB9, 0x7E, 0xF9, 0xEF, 0x87, 0x34, 0xC7, 0x19, 0x04, 0xD8, 0x00, 0x2F, 0x8B, 0x6B, 0xC6,
        0x6D, 0xD9, 0xC4, 0x8A, 0x6E,
    ];

    // EURC contract address — present in `get_token_info`.
    const EURC_ADDR: [u8; ADDRESS_LEN] = [
        0xC8, 0x91, 0xEB, 0x4C, 0xBD, 0xEF, 0xF6, 0xE0, 0x73, 0xE8, 0x59, 0xE9, 0x87, 0x81, 0x5E,
        0xD1, 0x50, 0x5C, 0x2A, 0xCD,
    ];

    // Arbitrary address NOT in `get_token_info`.
    const UNKNOWN_TOKEN_ADDR: [u8; ADDRESS_LEN] = [0xee; ADDRESS_LEN];

    // C-Chain mainnet ID (43114), the chain every allow-list entry is for
    const C_CHAIN: &[u8] = &[0xa8, 0x6a];

    fn make_address(bytes: &[u8; ADDRESS_LEN]) -> Address<'_> {
        let mut out = MaybeUninit::<Address>::uninit();
        Address::from_bytes_into(bytes, &mut out).unwrap();
        unsafe { out.assume_init() }
    }

    fn rendered(buf: &[u8]) -> &[u8] {
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        &buf[..len]
    }

    #[test]
    fn erc20_approve_max_uint256_known_token() {
        let value_bytes = [0xffu8; 32];
        let value = BorrowedU256::new(&value_bytes).unwrap();
        let address = make_address(&USDC_E_ADDR);

        let mut message = [0u8; MAX_BUFFER_SIZE];
        format_approve_amount(&value, &address, C_CHAIN, &mut message, 0).unwrap();

        assert_eq!(rendered(&message), b"Unlimited USDC.e");
    }

    #[test]
    fn erc20_approve_max_uint256_unknown_token() {
        let value_bytes = [0xffu8; 32];
        let value = BorrowedU256::new(&value_bytes).unwrap();
        let address = make_address(&UNKNOWN_TOKEN_ADDR);

        let mut message = [0u8; MAX_BUFFER_SIZE];
        format_approve_amount(&value, &address, C_CHAIN, &mut message, 0).unwrap();

        assert_eq!(rendered(&message), b"Unlimited");
    }

    // V-031: the allow-list holds C-Chain mainnet contracts. The same
    // address on another chain, Fuji and the local network included, can
    // hold any contract, so its amounts are not labelled there.
    #[test]
    fn erc20_token_label_only_on_its_chain() {
        let address = make_address(&USDC_ADDR);
        let max = [0xffu8; 32];
        let max = BorrowedU256::new(&max).unwrap();
        let one = [0x0f, 0x42, 0x40];
        let one = BorrowedU256::new(&one).unwrap();

        let render = |chain_id: &[u8], value: &BorrowedU256, approve: bool| {
            let mut message = [0u8; MAX_BUFFER_SIZE];
            let res = if approve {
                format_approve_amount(value, &address, chain_id, &mut message, 0)
            } else {
                format_token_amount(value, &address, chain_id, &mut message, 0)
            };
            assert_eq!(res, Ok(1));
            std::string::String::from_utf8(rendered(&message).to_vec()).unwrap()
        };

        assert_eq!(render(C_CHAIN, &one, false), "1.000000 USDC");
        assert_eq!(render(C_CHAIN, &max, true), "Unlimited USDC");
        // the same value with leading zero bytes
        assert_eq!(render(&[0, 0, 0xa8, 0x6a], &one, false), "1.000000 USDC");

        for chain_id in [
            &[0xa8, 0x69][..], // Fuji
            &[0xa8, 0x68],     // local
            &[1],              // Ethereum
            &[2],
            &[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa8, 0x6a], // 9 bytes
            &[],
        ] {
            assert_eq!(render(chain_id, &one, false), "1000000", "{chain_id:?}");
            assert_eq!(render(chain_id, &max, true), "Unlimited", "{chain_id:?}");
        }
    }

    #[test]
    fn erc20_approve_just_below_max_renders_normally() {
        // MAX_UINT256 - 1: trailing byte 0xfe instead of 0xff.
        let mut value_bytes = [0xffu8; 32];
        value_bytes[31] = 0xfe;
        let value = BorrowedU256::new(&value_bytes).unwrap();
        // Unknown-token address (fallback lexical path); the allow-listed
        // path is covered by `erc20_full_width_amounts_render`. The
        // assertion proves `is_max_u256` returns false for MAX-1, so the
        // "Unlimited" branch is not entered.
        let address = make_address(&UNKNOWN_TOKEN_ADDR);

        let mut message = [0u8; MAX_BUFFER_SIZE];
        format_approve_amount(&value, &address, C_CHAIN, &mut message, 0).unwrap();

        assert!(
            !rendered(&message).starts_with(b"Unlimited"),
            "MAX-1 must not render as Unlimited; got {:?}",
            rendered(&message)
        );
    }

    // V-107: an allow-listed token amount with all 78 digits of a uint256
    // must render, with its decimals and symbol, whatever the call.
    #[test]
    fn erc20_full_width_amounts_render() {
        const WAVAX_ADDR: [u8; ADDRESS_LEN] = [
            0xB3, 0x1F, 0x66, 0xAA, 0x3C, 0x1E, 0x78, 0x53, 0x63, 0xF0, 0x87, 0x5A, 0x1B, 0x74,
            0xE2, 0x7B, 0x85, 0xFD, 0x66, 0xC7,
        ];
        const ONE_INCH_E_ADDR: [u8; ADDRESS_LEN] = [
            0xD5, 0x01, 0x28, 0x15, 0x65, 0xBF, 0x77, 0x89, 0x22, 0x45, 0x23, 0x14, 0x4F, 0xE5,
            0xD9, 0x8E, 0x8B, 0x28, 0xF2, 0x67,
        ];
        const MAX: [u8; 32] = [0xff; 32];
        let mut max_minus_one = MAX;
        max_minus_one[31] = 0xfe;

        // approve(MAX - 1), transfer(MAX), the longest symbol
        let cases: [(&[u8; ADDRESS_LEN], &[u8; 32], bool, &str); 4] = [
            (
                &USDC_E_ADDR,
                &max_minus_one,
                true,
                "115792089237316195423570985008687907853269984665640564039457584007913129.639934 USDC.e",
            ),
            (
                &WAVAX_ADDR,
                &max_minus_one,
                true,
                "115792089237316195423570985008687907853269984665640564039457.584007913129639934 WAVAX",
            ),
            (
                &WAVAX_ADDR,
                &MAX,
                false,
                "115792089237316195423570985008687907853269984665640564039457.584007913129639935 WAVAX",
            ),
            (
                &ONE_INCH_E_ADDR,
                &MAX,
                false,
                "115792089237316195423570985008687907853269984665640564039457.584007913129639935 1INCH.e",
            ),
        ];

        for (contract, amount, approve, expected) in cases {
            let value = BorrowedU256::new(amount).unwrap();
            let address = make_address(contract);
            let mut message = [0u8; 128];
            let res = if approve {
                format_approve_amount(&value, &address, C_CHAIN, &mut message, 0)
            } else {
                format_token_amount(&value, &address, C_CHAIN, &mut message, 0)
            };
            assert_eq!(res, Ok(1), "{expected}");
            assert_eq!(rendered(&message), expected.as_bytes());
        }
    }

    #[test]
    fn erc20_approve_max_uint256_page_argument_threaded() {
        // Output is "Unlimited USDC.e" (16 bytes) — fits in a single
        // page on every supported device, so `handle_ui_message` takes
        // the single-chunk branch and ignores `page`. Documents the
        // current behavior so a future change to `handle_ui_message`'s
        // paging semantics can't silently regress this path.
        let value_bytes = [0xffu8; 32];
        let value = BorrowedU256::new(&value_bytes).unwrap();
        let address = make_address(&USDC_E_ADDR);

        let mut message = [0u8; MAX_BUFFER_SIZE];
        assert!(format_approve_amount(&value, &address, C_CHAIN, &mut message, 0).is_ok());
        assert!(format_approve_amount(&value, &address, C_CHAIN, &mut message, 1).is_ok());
        assert!(format_approve_amount(&value, &address, C_CHAIN, &mut message, 7).is_ok());
    }

    #[test]
    fn erc20_circle_assets_use_six_decimals() {
        // The scale in this table is what every rendered amount for these
        // contracts is divided by, so a wrong entry misstates the amount on
        // the review screen by orders of magnitude. Circle issues USDC, EURC
        // and USDT-equivalents with six decimals on C-Chain; pinned here so
        // the table is checked directly rather than only through a
        // hand-authored transaction vector.
        const CIRCLE_ASSETS: &[(&[u8; ADDRESS_LEN], &[u8])] = &[
            (&USDC_ADDR, b"USDC"),
            (&USDC_E_ADDR, b"USDC.e"),
            (&EURC_ADDR, b"EURC"),
        ];

        for (addr, symbol) in CIRCLE_ASSETS {
            let info = get_token_info(addr);
            assert!(info.is_some(), "{:?} missing from the table", symbol);
            let (found_symbol, decimals) = info.unwrap();
            assert_eq!(&found_symbol, symbol);
            assert_eq!(decimals, 6, "{:?} has the wrong decimal scale", symbol);
        }
    }
}
