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

use super::opaque_data::OpaqueData;
use crate::{
    checked_add,
    handlers::{handle_ui_message, resources::NFT_INFO},
    parser::{
        coreth::native::render_u256, Address, DisplayableItem, FromBytes, NftInfo, ParserError,
        ETH_ARG_LEN, U64_SIZE,
    },
};

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct ERC721Info;

impl ERC721Info {
    pub fn get_nft_info() -> Result<&'static NftInfo, ParserError> {
        match unsafe { crate::lock_mut!(NFT_INFO).acquire(Self) } {
            Ok(Some(some)) => Ok(some),
            _ => Err(ParserError::NftInfoNotProvided),
        }
    }

    /// The NFT info a review renders from.
    ///
    /// The parse checked it was there, but the review keeps reading it at
    /// every screen, while requests that arrive during the review can
    /// re-lock or clear the slot (INS_PROVIDE_NFT_INFORMATION, or an ETH
    /// request that resets the ETH state). That fails the render with an
    /// error the review shows, instead of aborting the device.
    fn nft_info_for_render() -> Result<&'static NftInfo, ViewError> {
        Self::get_nft_info().map_err(|_| ViewError::Unknown)
    }

    #[cfg(test)]
    pub fn set_info(info: NftInfo) -> Result<(), ParserError> {
        // store the information use to parse erc721 token
        unsafe {
            crate::lock_mut!(NFT_INFO).lock(Self).replace(info);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "derive-debug"), derive(Debug))]
pub struct BaseTransfer<'b> {
    to: Address<'b>,
    from: Address<'b>,
    token_id: &'b [u8; ETH_ARG_LEN],
}

/// Render an ERC-721 token ID, a uint256, in decimal
fn render_token_id(
    token_id: &[u8; ETH_ARG_LEN],
    title: &mut [u8],
    message: &mut [u8],
    page: u8,
) -> Result<u8, ViewError> {
    let label = pic_str!(b"TokenID");
    title[..label.len()].copy_from_slice(label);

    render_u256(token_id, 0, message, page)
}

impl DisplayableItem for BaseTransfer<'_> {
    fn num_items(&self) -> Result<u8, ViewError> {
        Ok(4)
    }

    fn render_item(
        &self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        let nft_info = ERC721Info::nft_info_for_render()?;

        match item_n {
            0 => {
                let label = pic_str!(b"From");
                title[..label.len()].copy_from_slice(label);

                // should not panic as address was check
                self.from.render_eth_address(message, page)
            }
            1 => {
                let label = pic_str!(b"To");
                title[..label.len()].copy_from_slice(label);

                // should not panic as address was check
                self.to.render_eth_address(message, page)
            }
            2 => {
                // the name is the host's unless Ledger signed it
                let verified = pic_str!(b"Collection Name");
                let unverified = pic_str!(b"NFT (unverified)");
                let label: &[u8] = if nft_info.verified() {
                    verified
                } else {
                    unverified
                };
                title[..label.len()].copy_from_slice(label);

                nft_info.render_collection_name(message, page)
            }
            3 => render_token_id(self.token_id, title, message, page),
            _ => Err(ViewError::NoData),
        }
    }
}

impl<'b> FromBytes<'b> for BaseTransfer<'b> {
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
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

        // token id
        let (rem, token_id) = take(ETH_ARG_LEN)(rem)?;
        let token_id: &[u8; ETH_ARG_LEN] = token_id
            .try_into()
            .map_err(|_| ParserError::UnexpectedError)?;

        unsafe {
            addr_of_mut!((*out).token_id).write(token_id);
        }

        Ok(rem)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "derive-debug"), derive(Debug))]
pub struct TransferFrom<'b> {
    base: BaseTransfer<'b>,
}

impl TransferFrom<'_> {
    pub const SELECTOR: u32 = u32::from_be_bytes([0x23, 0xb8, 0x72, 0xdd]);
}

impl<'b> FromBytes<'b> for TransferFrom<'b> {
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        crate::sys::zemu_log_stack("ERC721TransferFrom::from_bytes_into\x00");

        // get out pointer
        let out = out.as_mut_ptr();

        // base items
        let base = unsafe { &mut *addr_of_mut!((*out).base).cast() };
        let rem = BaseTransfer::from_bytes_into(input, base)?;

        // transferFrom(address,address,uint256) is strictly fixed-arity; any
        // trailing calldata would be covered by the signing hash without
        // being reflected in the review UI. The variable-length variant is
        // `safeTransferFrom(...,bytes)` and goes through a different parser.
        if !rem.is_empty() {
            return Err(ParserError::UnexpectedData.into());
        }

        Ok(rem)
    }
}

// SafeTrasnferFrom is an overloaded method,
// one variant holds a data field that is passed in the call.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "derive-debug"), derive(Debug))]
pub struct SafeTransferFrom<'b> {
    base: BaseTransfer<'b>,
    /// The decoded `bytes data`, empty for the 3-argument overload
    data: OpaqueData<'b>,
}

impl<'b> SafeTransferFrom<'b> {
    pub const SELECTOR: u32 = u32::from_be_bytes([0x42, 0x84, 0x2e, 0x0e]);
    pub const SELECTOR_DATA: u32 = u32::from_be_bytes([0xb8, 0x8d, 0x4f, 0xde]);

    /// Whether the call passes `bytes data` to the recipient's
    /// `onERC721Received` hook. The review shows only the length and hash of
    /// those bytes, not what they say, so signing such a call is blind
    /// signing.
    ///
    /// `data` holds the decoded bytes (see [`Self::parse_data`]): the
    /// canonical encoding of an empty `bytes` decodes to nothing and counts
    /// as no data, while any other encoding is refused by the parser and the
    /// call falls back to a generic contract call.
    pub fn carries_data(&self) -> bool {
        !self.data.data().is_empty()
    }

    // offset of the `bytes data` argument: after from, to, tokenId and the
    // offset word itself
    const DATA_OFFSET: u8 = 4 * ETH_ARG_LEN as u8;

    /// Parse the arguments of `safeTransferFrom(from, to, tokenId)`, or of
    /// `safeTransferFrom(from, to, tokenId, data)` when `with_data`.
    ///
    /// Every byte of the call must be accounted for: `data` is decoded as
    /// its standard ABI encoding, with nothing after it.
    fn parse_into(
        input: &'b [u8],
        with_data: bool,
        out: &mut MaybeUninit<Self>,
    ) -> Result<(), ParserError> {
        crate::sys::zemu_log_stack("ERC721SafeTransferFrom::parse_into\x00");

        // get out pointer
        let out = out.as_mut_ptr();

        // base items
        let base = unsafe { &mut *addr_of_mut!((*out).base).cast() };
        let rem = BaseTransfer::from_bytes_into(input, base)?;

        let data = if with_data {
            Self::parse_data(rem)?
        } else if rem.is_empty() {
            rem
        } else {
            return Err(ParserError::UnexpectedData);
        };

        // shown as its length and hash, like any other data the review
        // cannot decode
        let opaque = unsafe { &mut *addr_of_mut!((*out).data).cast() };
        OpaqueData::parse_into(data, opaque)
    }

    /// Decode the ABI encoding of the `bytes data` argument
    fn parse_data(input: &'b [u8]) -> Result<&'b [u8], ParserError> {
        let is_small = |word: &[u8]| word[..ETH_ARG_LEN - 1].iter().all(|b| *b == 0);

        let (rem, offset) = take::<_, _, ParserError>(ETH_ARG_LEN)(input)?;
        if !is_small(offset) || offset[ETH_ARG_LEN - 1] != Self::DATA_OFFSET {
            return Err(ParserError::UnexpectedData);
        }

        let (rem, len) = take::<_, _, ParserError>(ETH_ARG_LEN)(rem)?;
        if !len[..ETH_ARG_LEN - U64_SIZE].iter().all(|b| *b == 0) {
            return Err(ParserError::ValueOutOfRange);
        }
        let len = u64::from_be_bytes(
            len[ETH_ARG_LEN - U64_SIZE..]
                .try_into()
                .map_err(|_| ParserError::UnexpectedError)?,
        );
        let len = usize::try_from(len).map_err(|_| ParserError::ValueOutOfRange)?;

        let (padding, data) = take::<_, _, ParserError>(len)(rem)?;

        // zero padding up to the next word, and nothing after it
        if padding.len() != (ETH_ARG_LEN - len % ETH_ARG_LEN) % ETH_ARG_LEN
            || padding.iter().any(|b| *b != 0)
        {
            return Err(ParserError::UnexpectedData);
        }

        Ok(data)
    }

    fn num_items(&self) -> Result<u8, ViewError> {
        // data length and hash, when there is data
        let data_items = if self.carries_data() {
            OpaqueData::NUM_ITEMS
        } else {
            0
        };
        checked_add!(ViewError::Unknown, self.base.num_items()?, data_items)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "derive-debug"), derive(Debug))]
pub struct Approve<'b> {
    controller: Address<'b>,
    token_id: &'b [u8; ETH_ARG_LEN],
}

impl Approve<'_> {
    pub const SELECTOR: u32 = u32::from_be_bytes([0x09, 0x5e, 0xa7, 0xb3]);
}

impl<'b> FromBytes<'b> for Approve<'b> {
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        crate::sys::zemu_log_stack("ERC721Approve::from_bytes_into\x00");

        // get out pointer
        let out = out.as_mut_ptr();

        let spender = unsafe { &mut *addr_of_mut!((*out).controller).cast() };
        // the 12 high bytes of the word must be zero
        let rem = Address::from_abi_word_into(input, spender)?;

        // token id
        let (rem, token_id) = take(ETH_ARG_LEN)(rem)?;
        let token_id: &[u8; ETH_ARG_LEN] = token_id
            .try_into()
            .map_err(|_| ParserError::UnexpectedError)?;

        // approve(address,uint256) is strictly fixed-arity; any trailing
        // calldata would be covered by the signing hash without being
        // reflected in the review UI.
        if !rem.is_empty() {
            return Err(ParserError::UnexpectedData.into());
        }

        unsafe {
            addr_of_mut!((*out).token_id).write(token_id);
        }

        Ok(rem)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "derive-debug"), derive(Debug))]
pub struct ApprovalForAll<'b> {
    controller: Address<'b>,
    approve: bool,
}

impl ApprovalForAll<'_> {
    pub const SELECTOR: u32 = u32::from_be_bytes([0xa2, 0x2c, 0xb4, 0x65]);
}

impl<'b> FromBytes<'b> for ApprovalForAll<'b> {
    fn from_bytes_into(
        input: &'b [u8],
        out: &mut MaybeUninit<Self>,
    ) -> Result<&'b [u8], nom::Err<ParserError>> {
        crate::sys::zemu_log_stack("ERC721ApprovalForAll::from_bytes_into\x00");

        // get out pointer
        let out = out.as_mut_ptr();

        let spender = unsafe { &mut *addr_of_mut!((*out).controller).cast() };
        // the 12 high bytes of the word must be zero
        let rem = Address::from_abi_word_into(input, spender)?;

        // Get approval
        let (rem, approval) = take(ETH_ARG_LEN)(rem)?;

        // An ABI bool is a 32-byte word holding exactly 0 or 1, and Solidity's
        // decoder reverts on anything else. Read the whole word rather than
        // looking for a 0x01 byte anywhere in it: a byte-wise search reports
        // false for words like 0x00..02 and true for words like 0x00..0100,
        // either of which would put a label on the screen that does not match
        // what the word encodes. Words that are not a bool at all are refused
        // here instead of being shown as one.
        let (padding, flag) = approval.split_at(ETH_ARG_LEN - 1);
        if !padding.iter().all(|b| *b == 0) || flag[0] > 1 {
            return Err(ParserError::ValueOutOfRange.into());
        }
        let approve = flag[0] == 1;

        // setApprovalForAll(address,bool) is strictly fixed-arity; any
        // trailing calldata would be covered by the signing hash without
        // being reflected in the review UI.
        if !rem.is_empty() {
            return Err(ParserError::UnexpectedData.into());
        }

        unsafe {
            addr_of_mut!((*out).approve).write(approve);
        }

        Ok(rem)
    }
}

/// Represents a ERC721-like contract call
///
/// # ERC721-like
/// What we define as ERC721-like is when the selector (and arguments)
/// could be interpreted as being a call of the ERC721 specification
///
/// Namely, the following Solidity signatures are considered ERC721-like:
/**
```solidity
    event Transfer(address indexed _from, address indexed _to, uint256 indexed _tokenId);
    function safeSafeTransferFrom(address _from, address _to, uint256 _tokenId, bytes data) external payable;
    function safeSafeTransferFrom(address _from, address _to, uint256 _tokenId) external payable;
    function transferFrom(address _from, address _to, uint256 _tokenId) external payable;
    function approve(address _approved, uint256 _tokenId) external payable;
    function setApprovalForAll(address _operator, bool _approved) external;
    function getApproved(uint256 _tokenId) external view returns (address);
```
*/
/// # Exclusions
/// `public view` methods are excluded as those don't make sense to be called via a transaction
#[derive(Copy, Clone, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "derive-debug"), derive(Debug))]
#[avalanche_app_derive::enum_init]
pub enum ERC721<'b> {
    TransferFrom(TransferFrom<'b>),
    SafeTransferFrom(SafeTransferFrom<'b>),
    Approve(Approve<'b>),
    ApprovalForAll(ApprovalForAll<'b>),
}

impl ERC721__Type {
    pub fn from_selector(selector: u32) -> Option<Self> {
        match selector {
            TransferFrom::SELECTOR => Some(Self::TransferFrom),
            SafeTransferFrom::SELECTOR | SafeTransferFrom::SELECTOR_DATA => {
                Some(Self::SafeTransferFrom)
            }
            Approve::SELECTOR => Some(Self::Approve),
            ApprovalForAll::SELECTOR => Some(Self::ApprovalForAll),
            _ => None,
        }
    }
}

impl<'b> ERC721<'b> {
    pub fn method_name(&self) -> &'static [u8] {
        match self {
            ERC721::TransferFrom(_) => pic_str!(b"transferFrom"!),
            ERC721::SafeTransferFrom(_) => pic_str!(b"SafeTransferFrom"!),
            ERC721::Approve(_) => pic_str!(b"approve"!),
            ERC721::ApprovalForAll(_) => pic_str!(b"approvalForAll"!),
        }
    }

    /// Whether the review leaves signed bytes off the screen: the `bytes
    /// data` of a `safeTransferFrom` (see [`SafeTransferFrom::carries_data`]).
    /// Every other call is decoded and shown in full.
    pub fn requires_blind_signing(&self) -> bool {
        match self {
            ERC721::SafeTransferFrom(call) => call.carries_data(),
            ERC721::TransferFrom(_) | ERC721::Approve(_) | ERC721::ApprovalForAll(_) => false,
        }
    }

    /// Whether `data` is a call ERC-721 shares with ERC-20 (`approve`,
    /// `transferFrom`) to the contract named by NFT info Ledger did not sign.
    ///
    /// Those bytes read as a token call or as an NFT call, and only the NFT
    /// info says which. Unsigned info is whatever the host chose, so it must
    /// not make that choice: a token `approve(spender, amount)` would be
    /// reviewed as the approval of one NFT. Such a call is reviewed as a
    /// generic contract call instead. `safeTransferFrom` and
    /// `setApprovalForAll` have no ERC-20 reading and stay decoded.
    pub fn is_unverified_shared_call(contract_address: &Address<'_>, data: &[u8]) -> bool {
        let Ok(nft_info) = ERC721Info::get_nft_info() else {
            return false;
        };
        if nft_info.verified() || contract_address != &nft_info.address() {
            return false;
        }

        matches!(
            be_u32::<_, ParserError>(data),
            Ok((_, TransferFrom::SELECTOR | Approve::SELECTOR))
        )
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

        // Check the required information to parse this data was provided
        let nft_info = ERC721Info::get_nft_info()?;

        if contract_address != &nft_info.address() {
            return Err(ParserError::InvalidContractAddress);
        }

        // get selector
        let (rem, selector) = be_u32(data)?;

        let ty = ERC721__Type::from_selector(selector).ok_or(ParserError::InvalidEthSelector)?;

        match ty {
            ERC721__Type::TransferFrom => {
                let out = output.as_mut_ptr() as *mut TransferFrom__Variant;
                let item = unsafe { &mut *addr_of_mut!((*out).1).cast() };

                _ = TransferFrom::from_bytes_into(rem, item)?;

                //no invalid ptrs
                unsafe {
                    addr_of_mut!((*out).0).write(ERC721__Type::TransferFrom);
                }
            }
            ERC721__Type::SafeTransferFrom => {
                let out = output.as_mut_ptr() as *mut SafeTransferFrom__Variant;
                let item = unsafe { &mut *addr_of_mut!((*out).1).cast() };

                // safeTransferFrom(address,address,uint256) is strictly
                // fixed-arity: bytes past its arguments would be signed
                // without being shown, so parse_into refuses them. Only the
                // overload taking `bytes data` carries more.
                let with_data = selector == SafeTransferFrom::SELECTOR_DATA;
                SafeTransferFrom::parse_into(rem, with_data, item)?;

                //no invalid ptrs
                unsafe {
                    addr_of_mut!((*out).0).write(ERC721__Type::SafeTransferFrom);
                }
            }
            ERC721__Type::Approve => {
                let out = output.as_mut_ptr() as *mut Approve__Variant;
                let item = unsafe { &mut *addr_of_mut!((*out).1).cast() };

                _ = Approve::from_bytes_into(rem, item)?;

                //no invalid ptrs
                unsafe {
                    addr_of_mut!((*out).0).write(ERC721__Type::Approve);
                }
            }
            ERC721__Type::ApprovalForAll => {
                let out = output.as_mut_ptr() as *mut ApprovalForAll__Variant;
                let item = unsafe { &mut *addr_of_mut!((*out).1).cast() };

                _ = ApprovalForAll::from_bytes_into(rem, item)?;

                //no invalid ptrs
                unsafe {
                    addr_of_mut!((*out).0).write(ERC721__Type::ApprovalForAll);
                }
            }
        }

        Ok(())
    }

    fn render_transfer_from(
        this: &TransferFrom<'_>,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        this.base.render_item(item_n, title, message, page)
    }

    fn render_safe_transfer_from(
        this: &SafeTransferFrom<'_>,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        let base_items = this.base.num_items()?;

        match item_n {
            x if x < base_items => this.base.render_item(item_n, title, message, page),
            x if x < this.num_items()? => {
                this.data.render_item(x - base_items, title, message, page)
            }
            _ => Err(ViewError::NoData),
        }
    }

    fn render_approve(
        this: &Approve<'_>,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        let nft_info = ERC721Info::nft_info_for_render()?;

        match item_n {
            0 => {
                let label = pic_str!(b"Allow");
                title[..label.len()].copy_from_slice(label);

                // should not panic as address was check
                this.controller.render_eth_address(message, page)
            }
            1 => {
                // the name is the host's unless Ledger signed it
                let verified = pic_str!(b"To Manage your");
                let unverified = pic_str!(b"NFT (unverified)");
                let label: &[u8] = if nft_info.verified() {
                    verified
                } else {
                    unverified
                };
                title[..label.len()].copy_from_slice(label);
                nft_info.render_collection_name(message, page)
            }
            2 => render_token_id(this.token_id, title, message, page),
            _ => Err(ViewError::NoData),
        }
    }

    fn render_approval_for_all(
        this: &ApprovalForAll<'_>,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        let nft_info = ERC721Info::nft_info_for_render()?;

        match item_n {
            0 => {
                let allow = pic_str!(b"Allow");
                let revoke = pic_str!(b"Revoke");
                if this.approve {
                    title[..allow.len()].copy_from_slice(allow);
                } else {
                    title[..revoke.len()].copy_from_slice(revoke);
                };

                // should not panic as address was check
                this.controller.render_eth_address(message, page)
            }
            1 => {
                // the name is the host's unless Ledger signed it
                let verified = pic_str!(b"To Manage ALL");
                let unverified = pic_str!(b"ALL (unverified)");
                let label: &[u8] = if nft_info.verified() {
                    verified
                } else {
                    unverified
                };
                title[..label.len()].copy_from_slice(label);
                nft_info.render_collection_name(message, page)
            }
            _ => Err(ViewError::NoData),
        }
    }
}

impl DisplayableItem for ERC721<'_> {
    fn num_items(&self) -> Result<u8, ViewError> {
        let items = match self {
            ERC721::TransferFrom(t) => t.base.num_items()?,
            ERC721::SafeTransferFrom(t) => t.num_items()?,
            ERC721::Approve(_) => 3,
            ERC721::ApprovalForAll(_) => 2,
        };

        checked_add!(ViewError::Unknown, 1u8, items)
    }

    fn render_item(
        &self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        match item_n {
            0 => {
                let title_content = pic_str!(b"ERC-721");
                title[..title_content.len()].copy_from_slice(title_content);

                handle_ui_message(self.method_name(), message, page)
            }
            _x @ 1.. => match &self {
                ERC721::TransferFrom(call) => {
                    Self::render_transfer_from(call, item_n - 1, title, message, page)
                }
                ERC721::SafeTransferFrom(call) => {
                    Self::render_safe_transfer_from(call, item_n - 1, title, message, page)
                }
                ERC721::Approve(call) => {
                    Self::render_approve(call, item_n - 1, title, message, page)
                }
                ERC721::ApprovalForAll(call) => {
                    Self::render_approval_for_all(call, item_n - 1, title, message, page)
                }
            },
        }
    }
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

    // transferFrom(address,address,uint256): from, to, token_id.
    const TRANSFER_FROM_ARGS: &str = concat!(
        "000000000000000000000000", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "000000000000000000000000", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "0000000000000000000000000000000000000000000000000000000000000001",
    );

    // approve(address,uint256): spender, token_id.
    const APPROVE_ARGS: &str = concat!(
        "000000000000000000000000", "dddddddddddddddddddddddddddddddddddddddd",
        "0000000000000000000000000000000000000000000000000000000000000001",
    );

    // setApprovalForAll(address,bool): operator, approved.
    const APPROVAL_FOR_ALL_ARGS: &str = concat!(
        "000000000000000000000000", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        "0000000000000000000000000000000000000000000000000000000000000001",
    );

    #[test]
    fn erc721_transfer_from_exact_len_ok() {
        let data = args(TRANSFER_FROM_ARGS, &[]);
        let mut out = MaybeUninit::<TransferFrom>::uninit();
        assert!(TransferFrom::from_bytes_into(&data, &mut out).is_ok());
    }

    #[test]
    fn erc721_transfer_from_trailing_byte_rejected() {
        let data = args(TRANSFER_FROM_ARGS, &[0x01]);
        let mut out = MaybeUninit::<TransferFrom>::uninit();
        assert!(TransferFrom::from_bytes_into(&data, &mut out).is_err());
    }

    #[test]
    fn erc721_approve_exact_len_ok() {
        let data = args(APPROVE_ARGS, &[]);
        let mut out = MaybeUninit::<Approve>::uninit();
        assert!(Approve::from_bytes_into(&data, &mut out).is_ok());
    }

    #[test]
    fn erc721_approve_trailing_byte_rejected() {
        let data = args(APPROVE_ARGS, &[0x01]);
        let mut out = MaybeUninit::<Approve>::uninit();
        assert!(Approve::from_bytes_into(&data, &mut out).is_err());
    }

    #[test]
    fn erc721_approval_for_all_exact_len_ok() {
        let data = args(APPROVAL_FOR_ALL_ARGS, &[]);
        let mut out = MaybeUninit::<ApprovalForAll>::uninit();
        assert!(ApprovalForAll::from_bytes_into(&data, &mut out).is_ok());
    }

    #[test]
    fn erc721_approval_for_all_trailing_byte_rejected() {
        let data = args(APPROVAL_FOR_ALL_ARGS, &[0x01]);
        let mut out = MaybeUninit::<ApprovalForAll>::uninit();
        assert!(ApprovalForAll::from_bytes_into(&data, &mut out).is_err());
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
    fn erc721_dirty_address_padding_rejected() {
        type Parse = fn(&[u8]) -> Result<(), ParserError>;
        fn transfer_from(data: &[u8]) -> Result<(), ParserError> {
            let mut out = MaybeUninit::<TransferFrom>::uninit();
            TransferFrom::from_bytes_into(data, &mut out)
                .map(|_| ())
                .map_err(Into::into)
        }
        fn safe_transfer_from(data: &[u8]) -> Result<(), ParserError> {
            let mut out = MaybeUninit::<SafeTransferFrom>::uninit();
            SafeTransferFrom::parse_into(data, false, &mut out)
        }
        fn safe_transfer_from_data(data: &[u8]) -> Result<(), ParserError> {
            // followed by the canonical encoding of empty bytes
            let mut data = data.to_vec();
            data.extend_from_slice(&[0; 2 * ETH_ARG_LEN]);
            data[4 * ETH_ARG_LEN - 1] = SafeTransferFrom::DATA_OFFSET;
            let mut out = MaybeUninit::<SafeTransferFrom>::uninit();
            SafeTransferFrom::parse_into(&data, true, &mut out)
        }
        fn approve(data: &[u8]) -> Result<(), ParserError> {
            let mut out = MaybeUninit::<Approve>::uninit();
            Approve::from_bytes_into(data, &mut out)
                .map(|_| ())
                .map_err(Into::into)
        }
        fn approval_for_all(data: &[u8]) -> Result<(), ParserError> {
            let mut out = MaybeUninit::<ApprovalForAll>::uninit();
            ApprovalForAll::from_bytes_into(data, &mut out)
                .map(|_| ())
                .map_err(Into::into)
        }

        // (name, parser, arguments, address words)
        let cases: [(&str, Parse, &str, &[usize]); 5] = [
            ("transferFrom", transfer_from, TRANSFER_FROM_ARGS, &[0, 1]),
            (
                "safeTransferFrom",
                safe_transfer_from,
                TRANSFER_FROM_ARGS,
                &[0, 1],
            ),
            (
                "safeTransferFrom(bytes)",
                safe_transfer_from_data,
                TRANSFER_FROM_ARGS,
                &[0, 1],
            ),
            ("approve", approve, APPROVE_ARGS, &[0]),
            (
                "setApprovalForAll",
                approval_for_all,
                APPROVAL_FOR_ALL_ARGS,
                &[0],
            ),
        ];

        for (name, parse, hex_str, words) in cases {
            assert_eq!(parse(&args(hex_str, &[])), Ok(()), "{name}");
            for &word in words {
                for at in [0, ETH_ARG_LEN - crate::parser::ADDRESS_LEN - 1] {
                    assert_eq!(
                        parse(&dirty(hex_str, word, at)),
                        Err(ParserError::InvalidAddress),
                        "{name}: word {word} byte {at}"
                    );
                }
            }
        }
    }

    // setApprovalForAll(address,bool) with an arbitrary 32-byte `approved` word.
    fn approval_for_all_with(approved: &str) -> std::vec::Vec<u8> {
        let mut hex_str = std::string::String::from(concat!(
            "000000000000000000000000",
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
        ));
        hex_str.push_str(approved);
        args(&hex_str, &[])
    }

    fn parse_approval_for_all(approved: &str) -> Result<bool, ()> {
        let data = approval_for_all_with(approved);
        let mut out = MaybeUninit::<ApprovalForAll>::uninit();
        ApprovalForAll::from_bytes_into(&data, &mut out).map_err(|_| ())?;
        Ok(unsafe { out.assume_init() }.approve)
    }

    #[test]
    fn erc721_approval_for_all_canonical_words_decode() {
        assert_eq!(
            parse_approval_for_all(
                "0000000000000000000000000000000000000000000000000000000000000000"
            ),
            Ok(false)
        );
        assert_eq!(
            parse_approval_for_all(
                "0000000000000000000000000000000000000000000000000000000000000001"
            ),
            Ok(true)
        );
    }

    #[test]
    fn erc721_approval_for_all_non_canonical_words_rejected() {
        // Words a byte-wise search would read as `false` and label "Revoke",
        // while a decoder that treats any non-zero value as true grants the
        // operator. Refused rather than displayed.
        for word in [
            "0000000000000000000000000000000000000000000000000000000000000002",
            "0202020202020202020202020202020202020202020202020202020202020202",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ] {
            assert_eq!(
                parse_approval_for_all(word),
                Err(()),
                "word {} accepted",
                word
            );
        }

        // Words containing a 0x01 byte outside the low position, which a
        // byte-wise search would read as `true` and label "Allow".
        for word in [
            "0000000000000000000000000000000000000000000000000000000000000100",
            "0100000000000000000000000000000000000000000000000000000000000000",
        ] {
            assert_eq!(
                parse_approval_for_all(word),
                Err(()),
                "word {} accepted",
                word
            );
        }
    }
}
