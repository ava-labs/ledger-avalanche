/*******************************************************************************
*   (c) 2024 Zondax AG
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

use bolos_common::bip32::BIP32Path;

use crate::{
    handlers::{
        avax::{sign_hash::Sign as SignHash, signing::Sign, verify_avax_root_path},
        resources::{HASH, PATH},
    },
    parser::ParserError,
    ZxError,
};
// typedef struct {
//     const uint8_t *buffer;
//     uint16_t bufferLen;
//     uint16_t offset;
//     instruction_t ins;
//     parser_tx_t tx_obj;
// } parser_context_t;
// Mirrors the C layout in app/include/parser.h; name kept in C convention
// for ABI compatibility.
#[repr(C)]
pub struct parser_context_t {
    pub buffer: *const u8,
    pub buffer_len: u16,
    pub offset: u16,
    pub ins: u8,
    pub tx_obj: parse_tx_t,
}

// typedef struct {
//     uint8_t *state;
//     uint32_t len;
// } parser_tx_t;
// Mirrors the C layout in app/include/parser.h; name kept in C convention
// for ABI compatibility.
#[repr(C)]
pub struct parse_tx_t {
    pub state: *mut u8,
    pub len: u32,
}

// typedef enum {
//     SignAvaxTx = 0x00,
//     SignEthTx,
//     SignAvaxMsg,
//     SignEthMsg,
//     SignAvaxHash
//     EthAddr,
// } instruction_t;
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum Instruction {
    SignAvaxTx = 0x00,
    SignEthTx,
    SignAvaxMsg,
    SignEthMsg,
    SignAvaxHash,
    EthAddr,
}

impl Instruction {
    pub fn is_avax(&self) -> bool {
        matches!(
            self,
            Instruction::SignAvaxTx | Instruction::SignAvaxMsg | Instruction::SignAvaxHash
        )
    }
}

impl TryFrom<u8> for Instruction {
    type Error = ParserError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Instruction::SignAvaxTx),
            1 => Ok(Instruction::SignEthTx),
            2 => Ok(Instruction::SignAvaxMsg),
            3 => Ok(Instruction::SignEthMsg),
            4 => Ok(Instruction::SignAvaxHash),
            5 => Ok(Instruction::EthAddr),
            _ => Err(ParserError::InvalidTransactionType),
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn _set_root_path(raw_path: *const u8, path_len_bytes: u16) -> u32 {
    // This is P1_INIT of a new request, and C has just reset the buffer the
    // parsed object borrows from: whatever review is still on screen must
    // not re-read it, valid path or not.
    super::forget_parsed();

    let path = core::slice::from_raw_parts(raw_path, path_len_bytes as usize);
    // read root path and store it in ram as during the
    // signing process and diseabling outputs we use it
    // to get a full path: root_path + path_suffix
    let Ok(root_path) = BIP32Path::read(path) else {
        return ParserError::InvalidPath as u32;
    };
    // This is the entry the C signing flow uses, so the same root-path rules
    // the Rust handlers apply have to hold here too: 44' purpose, a 9000' or
    // 60' coin type, three hardened components. A depth check alone would let
    // a foreign-coin or unhardened root through on the path that actually
    // ships.
    if verify_avax_root_path(&root_path).is_err() {
        return ParserError::InvalidPath as u32;
    }

    // important to use avax::signing::Sign
    let path_lock = crate::lock_mut!(PATH).lock(Sign);
    *path_lock = Some(root_path);
    ParserError::ParserOk as u32
}

#[no_mangle]
pub unsafe extern "C" fn _set_tx_hash(hash: *const u8, hash_len_bytes: u16) -> u16 {
    // This is the approval of an AVAX transaction or message review. It
    // answers that review whatever happens next, so the parsed object is
    // forgotten here, and there has to be one: approving a review whose
    // object a later request failed to replace must not sign anything.
    match super::take_parsed() {
        Some(Instruction::SignAvaxTx) => {}
        // Checked again here: the root is a separate global from the parsed
        // message, and only a 44'/9000' root may sign one.
        Some(Instruction::SignAvaxMsg) => {
            if Sign::verify_message_root().is_err() {
                return ZxError::NoData as u16;
            }
        }
        _ => return ZxError::NoData as u16,
    }

    if hash_len_bytes != Sign::SIGN_HASH_SIZE as u16 {
        return ZxError::OutOfBounds as u16;
    }

    let Ok(hash) = core::slice::from_raw_parts(hash, hash_len_bytes as usize).try_into() else {
        return ZxError::Unknown as u16;
    };

    // In this step the transaction has not been signed
    // so store the hash for the next steps
    let hash_lock = crate::lock_mut!(HASH).lock(Sign);
    *hash_lock = Some(hash);

    // next step requires SignHash handler to have
    // access to the path and hash resources that this handler just updated
    crate::lock_mut!(PATH).lock(SignHash);
    crate::lock_mut!(HASH).lock(SignHash);
    // C calls this from the review's approve callback (app_sign)
    crate::handlers::avax::sign_hash::mark_hash_approved();
    ZxError::Ok as u16
}
