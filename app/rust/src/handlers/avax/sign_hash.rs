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
use bolos::{
    crypto::{bip32::BIP32Path, ecfp256::ECCInfo},
    hash::Sha256,
};
use core::mem::MaybeUninit;
use zemu_sys::{Show, ViewError, Viewable};

use crate::{
    constants::{
        ApduError as Error, BIP32_PATH_ROOT_COIN_ETH, BIP32_PATH_SUFFIX_DEPTH, FIRST_MESSAGE,
        LAST_MESSAGE, MAX_BIP32_PATH_DEPTH,
    },
    crypto::{Curve, ECCInfoFlags},
    dispatcher::ApduHandler,
    handlers::{
        avax::verify_avax_root_path,
        handle_ui_message,
        resources::{HASHAccessors, HASH, HASH_APPROVED, PATH},
    },
    parser::{FromBytes, ParserError, PathWrapper},
    sys,
    utils::{convert_der_to_rs, ApduBufferRead},
};

// HASH alone is not proof of approval: the sign-hash flow stores the
// requested hash as soon as FIRST_MESSAGE parses, so the review can show it.
// Every signature must check HASH_APPROVED, which only an approve callback
// sets and every new request or cleanup clears. It is a lazy_static resource
// like HASH: a plain Rust static is not placed where the app expects.

/// Record that the user approved the hash stored in HASH.
pub fn mark_hash_approved() {
    unsafe { *crate::lock_mut!(HASH_APPROVED).lock(HASHAccessors::SignHash) = true };
}

/// Forget any approval, before HASH changes or once it is released.
pub fn clear_hash_approval() {
    unsafe { *crate::lock_mut!(HASH_APPROVED).lock(HASHAccessors::SignHash) = false };
}

fn hash_approved() -> bool {
    unsafe { *crate::lock_mut!(HASH_APPROVED).lock(HASHAccessors::SignHash) }
}

pub struct Sign;

impl Sign {
    // For avax transactions which includes P, C, X chains,
    // sha256 is used
    pub const SIGN_HASH_SIZE: usize = Sha256::DIGEST_LEN;

    fn get_derivation_info() -> Result<&'static BIP32Path<MAX_BIP32_PATH_DEPTH>, Error> {
        match unsafe { crate::lock_mut!(PATH).acquire(Self) } {
            Ok(Some(some)) => Ok(some),
            _ => Err(Error::ApduCodeConditionsNotSatisfied),
        }
    }

    /// The stored hash, approved or not: what the review displays.
    pub fn get_hash() -> Result<&'static [u8; Self::SIGN_HASH_SIZE], Error> {
        match unsafe { crate::lock_mut!(HASH).acquire(Self) } {
            Ok(Some(some)) => Ok(some),
            _ => Err(Error::ApduCodeConditionsNotSatisfied),
        }
    }

    /// The stored hash, only once the user approved it: what may be signed.
    pub fn get_approved_hash() -> Result<&'static [u8; Self::SIGN_HASH_SIZE], Error> {
        if !hash_approved() {
            return Err(Error::ApduCodeConditionsNotSatisfied);
        }
        Self::get_hash()
    }

    //(actual_size, [u8; MAX_SIGNATURE_SIZE])
    #[inline(never)]
    pub fn sign(
        path: &BIP32Path<MAX_BIP32_PATH_DEPTH>,
        data: &[u8],
    ) -> Result<(ECCInfoFlags, usize, [u8; 100]), Error> {
        let sk = Curve.to_secret(path);

        let mut out = [0; 100];
        let (flags, sz) = sk
            .sign(data, &mut out[..])
            .map_err(|_| Error::ExecutionError)?;

        Ok((flags, sz, out))
    }

    /// Whether signing a hash under this (already verified) root needs the
    /// blind-signing setting: only the EVM root, 44'/60', does.
    pub fn root_requires_blind_sign<const LEN: usize>(root_path: &BIP32Path<LEN>) -> bool {
        root_path.components().get(1) == Some(&BIP32_PATH_ROOT_COIN_ETH)
    }

    #[inline(never)]
    pub fn parse_hash(data: &[u8]) -> Result<(), ParserError> {
        // the data contains root_path + 32-byte hash
        let mut path = MaybeUninit::uninit();
        let rem =
            PathWrapper::from_bytes_into(data, &mut path).map_err(|_| ParserError::InvalidPath)?;
        let root_path = unsafe { path.assume_init().path() };
        // Must be a canonical AVAX signing root (m/44'/9000'/account').
        verify_avax_root_path(&root_path).map_err(|_| ParserError::InvalidPath)?;

        // Validate the whole request before touching the stored state.
        // Replacing PATH first let a FIRST_MESSAGE with a bad hash length swap
        // the root under a HASH left over from an earlier review.
        if rem.len() != Self::SIGN_HASH_SIZE {
            return Err(ParserError::ValueOutOfRange);
        }

        // Under the 44'/60' root the keys are the user's EVM keys, and a
        // signed digest can be any EVM transaction or message: that is blind
        // signing, refused unless the user enabled it. Checking the setting
        // also arms zxlib's blind-signing warning for the review. The
        // 44'/9000' root keeps the classic sign-hash flow hosts rely on: no
        // setting needed and no warning page, but the same review (title,
        // path, hash) and the same approval before anything is signed.
        if Self::root_requires_blind_sign(&root_path) && !crate::utils::is_app_mode_blind_sign() {
            return Err(ParserError::BlindSignNotEnabled);
        }

        let mut unsigned_hash = [0; Self::SIGN_HASH_SIZE];
        unsigned_hash.copy_from_slice(rem);

        // The hash is stored now so the review can show it, but it is not
        // approved: nothing may sign it until the user accepts the review.
        clear_hash_approval();
        unsafe {
            crate::lock_mut!(PATH).lock(Self).replace(root_path);
            crate::lock_mut!(HASH).lock(Self).replace(unsigned_hash);
        }

        Ok(())
    }

    #[inline(never)]
    pub fn start_sign(data: &[u8], flags: &mut u32) -> Result<usize, Error> {
        // the data contains root_path + 32-byte hash
        let mut path = MaybeUninit::uninit();
        let rem = PathWrapper::from_bytes_into(data, &mut path).map_err(|_| Error::Unknown)?;
        let root_path = unsafe { path.assume_init().path() };
        // Must be a canonical AVAX signing root (m/44'/9000'/account').
        verify_avax_root_path(&root_path)?;

        // Same ordering as parse_hash: check the length before replacing PATH.
        if rem.len() != Self::SIGN_HASH_SIZE {
            return Err(Error::WrongLength);
        }

        unsafe {
            crate::lock_mut!(PATH).lock(Self).replace(root_path);
        }

        let mut unsigned_hash = [0; Self::SIGN_HASH_SIZE];
        unsigned_hash.copy_from_slice(rem);

        let ui = SignUI {
            hash: unsigned_hash,
            root_path,
        };

        crate::show_ui!(unsafe { ui.show(flags) })
    }

    pub fn get_signing_info(data: &[u8]) -> Result<BIP32Path<MAX_BIP32_PATH_DEPTH>, Error> {
        // The stored prefix must still be a canonical AVAX signing root
        // (m/44'/9000'/account'); re-check on every continuation APDU.
        let path_prefix = Self::get_derivation_info()?;
        verify_avax_root_path(path_prefix)?;

        let suffix: BIP32Path<BIP32_PATH_SUFFIX_DEPTH> =
            BIP32Path::read(data).map_err(|_| Error::DataInvalid)?;

        //We expect a path suffix of the form x/x
        if suffix.components().len() != BIP32_PATH_SUFFIX_DEPTH {
            return Err(Error::WrongLength);
        }

        let path_iter = path_prefix
            .components()
            .iter()
            .chain(suffix.components().iter())
            .copied();

        let full_path: BIP32Path<MAX_BIP32_PATH_DEPTH> =
            BIP32Path::new(path_iter).map_err(|_| Error::DataInvalid)?;

        Ok(full_path)
    }
}

pub(crate) struct SignUI {
    hash: [u8; Sign::SIGN_HASH_SIZE],
    root_path: BIP32Path<MAX_BIP32_PATH_DEPTH>,
}

impl SignUI {
    /// Root path, then hash.
    pub const NUM_ITEMS: u8 = 2;

    /// The review for the session `parse_hash` stored.
    pub fn from_session() -> Result<Self, Error> {
        Ok(Self {
            hash: *Sign::get_hash()?,
            root_path: *Sign::get_derivation_info()?,
        })
    }
}

impl Viewable for SignUI {
    fn num_items(&mut self) -> Result<u8, ViewError> {
        Ok(Self::NUM_ITEMS)
    }

    #[inline(never)]
    fn render_item(
        &mut self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        use crate::utils::{bip32_to_str, hex_encode, BIP32_PATH_STR_MAX_LEN};
        use bolos::{pic_str, PIC};

        match item_n {
            // The root every signature of this session is derived under: the
            // coin type says which chain's keys will sign the hash.
            0 => {
                let title_content = pic_str!(b"Path");
                title[..title_content.len()].copy_from_slice(title_content);

                let mut path = [0; BIP32_PATH_STR_MAX_LEN];
                let size = bip32_to_str(self.root_path.components(), &mut path)
                    .map_err(|_| ViewError::Unknown)?;

                handle_ui_message(&path[..size], message, page)
            }
            1 => {
                let title_content = pic_str!(b"Hash: ");
                title[..title_content.len()].copy_from_slice(title_content);

                let mut hex = [0; Sign::SIGN_HASH_SIZE * 2];

                let size = hex_encode(self.hash, &mut hex[..]).map_err(|_| ViewError::Unknown)?;

                handle_ui_message(&hex[..size], message, page)
            }
            _ => Err(ViewError::NoData),
        }
    }

    fn accept(&mut self, _out: &mut [u8]) -> (usize, u16) {
        let tx = 0;

        // In this step the msg has not been signed
        // so store the hash for the next steps
        unsafe {
            crate::lock_mut!(HASH).lock(Sign).replace(self.hash);
        }
        mark_hash_approved();

        (tx, Error::Success as _)
    }

    fn reject(&mut self, _: &mut [u8]) -> (usize, u16) {
        let _ = cleanup_globals();
        (0, Error::CommandNotAllowed as _)
    }
}

impl ApduHandler for Sign {
    #[inline(never)]
    fn handle(flags: &mut u32, tx: &mut u32, buffer: ApduBufferRead<'_>) -> Result<(), Error> {
        sys::zemu_log_stack("SignHash::handle\x00");

        *tx = 0;

        let p1 = buffer.p1();
        let cdata = buffer.payload().map_err(|_| Error::DataInvalid)?;

        // this first message contain the hash which must be reviewed
        // following messages are part of the signing process, and is used
        // either for signing transactions, messages or a hash all of them,
        // previously reviewed.
        if p1 == FIRST_MESSAGE {
            let result = Self::start_sign(cdata, flags).map(|_| ());
            // A refused FIRST_MESSAGE starts no session, and must not leave
            // an earlier one live either.
            if result.is_err() {
                let _ = cleanup_globals();
            }
            return result;
        }

        let result = Self::sign_with_suffix(buffer, tx);

        // LAST_MESSAGE is the host telling us it is done, and a host is free
        // never to send it -- so it cannot be the only thing that releases the
        // reviewed hash. A failure here ends the session just as definitively:
        // whatever the host sent was refused, or the signature could not be
        // produced, and in both cases leaving (PATH, HASH) live lets a later
        // APDU still sign a hash that was reviewed for an earlier request.
        if result.is_err() || p1 == LAST_MESSAGE {
            let _ = cleanup_globals();
        }

        result
    }
}

impl Sign {
    #[inline(never)]
    fn sign_with_suffix(buffer: ApduBufferRead<'_>, tx: &mut u32) -> Result<(), Error> {
        let mut offset = 0;
        let cdata = buffer.payload().map_err(|_| Error::DataInvalid)?;

        // retrieve signing info
        let path_prefix = Sign::get_signing_info(cdata)?;
        let hash = Self::get_approved_hash()?;

        let (flags, sig_size, mut sig) = Sign::sign(&path_prefix, hash)?;
        let out = buffer.write();

        //write signature as RSV
        //write V, which is the oddity of the signature
        let v = flags.contains(ECCInfo::ParityOdd) as u8;

        //set to 0x30 for the DER conversion
        sig[0] = 0x30;
        {
            let mut r = [0; 33];
            let mut s = [0; 33];

            //write as R S (V written earlier)
            // this will write directly to buffer
            match convert_der_to_rs(&sig[..sig_size], &mut r, &mut s) {
                Ok((_, _)) => {
                    //format R and S by only having 32 bytes each,
                    // skipping the first byte if necessary
                    // if we have less than 32 bytes we just have 0s at the start
                    // this is consistent with the fact that in `convert_der_to_rs`
                    // we put the bytes at the end of the buffer first
                    let r = &r[1..];
                    let s = &s[1..];

                    out[offset..][..32].copy_from_slice(r);
                    offset += 32;

                    out[offset..][..32].copy_from_slice(s);
                    offset += 32;
                }
                Err(_) => return Err(Error::ExecutionError as _),
            }
        }
        // write V at the end
        out[offset] = v;
        offset += 1;

        *tx = offset as _;
        Ok(())
    }
}

pub fn cleanup_globals() -> Result<(), Error> {
    clear_hash_approval();
    unsafe {
        if let Ok(path) = crate::lock_mut!(PATH).acquire(Sign) {
            path.take();

            //let's release the lock for the future
            let _ = crate::lock_mut!(PATH).release(Sign);
        }

        if let Ok(hash) = crate::lock_mut!(HASH).acquire(Sign) {
            hash.take();

            //let's release the lock for the future
            let _ = crate::lock_mut!(HASH).release(Sign);
        }
    }
    //if we failed to aquire then someone else is using it anyways

    Ok(())
}
