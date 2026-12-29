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

use zemu_sys::{Show, ViewError, Viewable};

use crate::{
    constants::{ApduError as Error, MAX_BIP32_PATH_DEPTH},
    crypto,
    dispatcher::ApduHandler,
    handlers::handle_ui_message,
    sys::{
        self,
        crypto::{bip32::BIP32Path, CHAIN_CODE_LEN},
        PIC,
    },
    utils::{bip32_to_str, ApduBufferRead, ApduPanic, BIP32_PATH_STR_MAX_LEN},
};

use super::{AddrUI, AddrUIInitError, AddrUIInitializer, GetPublicKey};

pub struct GetExtendedPublicKey;

impl GetExtendedPublicKey {
    pub fn initialize_ui(
        hrp: &[u8],
        chain_id: &[u8],
        path: BIP32Path<MAX_BIP32_PATH_DEPTH>,
        ui: &mut MaybeUninit<ExtendedPubkeyUI>,
    ) -> Result<(), Error> {
        if path.components().len() < 2 {
            return Err(Error::DataInvalid);
        }

        let mut initializer = ExtendedPubkeyUIInitializer::new(ui);
        initializer.initialize_inner(path, chain_id, hrp)?;

        initializer.finalize().map_err(|_| Error::ExecutionError)
    }

    pub fn fill(
        tx: &mut u32,
        buffer: ApduBufferRead<'_>,
        addr_ui: *mut u8,
        addr_ui_len: u16,
    ) -> Result<(), Error> {
        sys::zemu_log_stack("GetExtendedPublicKey::fill_address\x00");

        // This function writes an ExtendedPubkeyUI, so that is the size the
        // caller's buffer has to cover. Measuring AddrUI instead accepted a
        // buffer smaller than what gets written; it held only because the one
        // C caller happens to pass the larger size.
        if addr_ui.is_null()
            || addr_ui_len < core::mem::size_of::<MaybeUninit<ExtendedPubkeyUI>>() as u16
        {
            return Err(Error::DataInvalid);
        }

        *tx = 0;

        let mut cdata = buffer.payload().map_err(|_| Error::DataInvalid)?;

        let hrp = GetPublicKey::get_hrp(&mut cdata)?;
        let chainid = GetPublicKey::get_chainid(&mut cdata)?;

        let bip32_path = sys::crypto::bip32::BIP32Path::<MAX_BIP32_PATH_DEPTH>::read(cdata)
            .map_err(|_| Error::DataInvalid)?;

        // In this step we initialized and store in memory(allocated from C) our
        // UI object for later address visualization
        let ui = unsafe { &mut *addr_ui.cast::<MaybeUninit<ExtendedPubkeyUI>>() };
        Self::initialize_ui(hrp, chainid, bip32_path, ui)?;

        //safe since it's all initialized now
        let ui = unsafe { ui.assume_init_mut() };

        //we don't need to show so we execute the "accept" already
        // this way the "formatting" to `buffer` is all in the ui code
        let (sz, code) = ui.accept(buffer.write());

        if code != Error::Success as u16 {
            Err(Error::try_from(code).map_err(|_| Error::ExecutionError)?)
        } else {
            *tx = sz as u32;
            Ok(())
        }
    }
}

impl ApduHandler for GetExtendedPublicKey {
    #[inline(never)]
    fn handle(flags: &mut u32, tx: &mut u32, buffer: ApduBufferRead<'_>) -> Result<(), Error> {
        sys::zemu_log_stack("GetExtendedPublicKey::handle\x00");

        *tx = 0;

        let req_confirmation = buffer.p1() >= 1;

        let mut cdata = buffer.payload().map_err(|_| Error::DataInvalid)?;

        let hrp = GetPublicKey::get_hrp(&mut cdata)?;
        let chainid = GetPublicKey::get_chainid(&mut cdata)?;

        let bip32_path = sys::crypto::bip32::BIP32Path::<MAX_BIP32_PATH_DEPTH>::read(cdata)
            .map_err(|_| Error::DataInvalid)?;

        let mut ui = MaybeUninit::uninit();
        Self::initialize_ui(hrp, chainid, bip32_path, &mut ui)?;

        //safe since it's all initialized now
        let mut ui = unsafe { ui.assume_init() };

        if req_confirmation {
            crate::show_ui!(unsafe { ui.show(flags) }, tx)
        } else {
            //we don't need to show so we execute the "accept" already
            // this way the "formatting" to `buffer` is all in the ui code
            let (sz, code) = ui.accept(buffer.write());

            if code != Error::Success as u16 {
                Err(Error::try_from(code).map_err(|_| Error::ExecutionError)?)
            } else {
                *tx = sz as u32;
                Ok(())
            }
        }
    }
}

pub struct ExtendedPubkeyUI {
    addr_ui: AddrUI,
}

impl ExtendedPubkeyUI {
    pub fn key_with_chain_code(&self) -> Result<(crypto::PublicKey, [u8; CHAIN_CODE_LEN]), Error> {
        let mut out = [0; CHAIN_CODE_LEN];
        self.addr_ui.pkey(Some(&mut out)).map(|key| (key, out))
    }
}

pub struct ExtendedPubkeyUIInitializer<'ui> {
    ui: &'ui mut MaybeUninit<ExtendedPubkeyUI>,
    inner_ui_init: bool,
    // chain_code_init: bool,
}

impl<'ui> ExtendedPubkeyUIInitializer<'ui> {
    pub fn new(ui: &'ui mut MaybeUninit<ExtendedPubkeyUI>) -> Self {
        Self {
            ui,
            inner_ui_init: false,
            // chain_code_init: false,
        }
    }

    fn addr_ui_initializer(&mut self) -> AddrUIInitializer<'ui> {
        let ui = self.ui.as_mut_ptr();

        //get `addr_ui` *mut,
        // cast to MaybeUninit *mut
        //SAFE: `as_mut` it to &mut MaybeUninit (safe because it's MaybeUninit)
        // unwrap the option as it's guarantee valid pointer
        let inner_ui = unsafe {
            addr_of_mut!((*ui).addr_ui)
                .cast::<MaybeUninit<AddrUI>>()
                .as_mut()
        }
        .apdu_unwrap();

        AddrUIInitializer::new(inner_ui)
    }

    pub fn initialize_inner(
        &mut self,
        path: BIP32Path<MAX_BIP32_PATH_DEPTH>,
        chain_id: &[u8],
        hrp: &[u8],
    ) -> Result<&mut Self, AddrUIInitError> {
        let mut initializer = self.addr_ui_initializer();
        initializer
            .with_path(path)
            .with_chain(chain_id)?
            .with_hrp(hrp)?;
        initializer.finalize().map_err(|(_, err)| err)?;

        self.inner_ui_init = true;
        Ok(self)
    }

    pub fn finalize(self) -> Result<(), Self> {
        if self.inner_ui_init {
            Ok(())
        } else {
            Err(self)
        }
    }
}

impl Viewable for ExtendedPubkeyUI {
    const IS_ADDRESS: bool = true;

    fn num_items(&mut self) -> Result<u8, ViewError> {
        Ok(2)
    }

    fn render_item(
        &mut self,
        item_n: u8,
        title: &mut [u8],
        message: &mut [u8],
        page: u8,
    ) -> Result<u8, ViewError> {
        use bolos::pic_str;

        match item_n {
            0 => self.addr_ui.render_item(0, title, message, page),
            1 => {
                let title_content = pic_str!(b"Path");
                title[..title_content.len()].copy_from_slice(title_content);

                // The path the key is exported for, not a fixed account-0
                // path: any path under the allowed roots can be requested.
                let path = self.addr_ui.path().map_err(|_| ViewError::Unknown)?;
                let mut path_str = [0; BIP32_PATH_STR_MAX_LEN];
                let len = bip32_to_str(path.components(), &mut path_str)
                    .map_err(|_| ViewError::Unknown)?;

                handle_ui_message(&path_str[..len], message, page)
            }
            _ => Err(ViewError::NoData),
        }
    }

    fn accept(&mut self, out: &mut [u8]) -> (usize, u16) {
        let (pkey, cc) = match self.key_with_chain_code() {
            Ok(ok) => ok,
            Err(e) => return (0, e as _),
        };

        let pkey_bytes = pkey.as_ref();
        let mut tx = 0;

        out[tx] = pkey_bytes.len() as u8;
        tx += 1;

        out[tx..][..pkey_bytes.len()].copy_from_slice(pkey_bytes);
        tx += pkey_bytes.len();

        out[tx..][..cc.len()].copy_from_slice(&cc);
        tx += cc.len();

        (tx, Error::Success as _)
    }

    fn reject(&mut self, _: &mut [u8]) -> (usize, u16) {
        (0, Error::CommandNotAllowed as _)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::file_serial;
    use std::string::String;

    fn rendered_path(path: &[u32]) -> String {
        let path = BIP32Path::<MAX_BIP32_PATH_DEPTH>::new(path.iter().copied()).unwrap();
        let mut ui = MaybeUninit::uninit();
        GetExtendedPublicKey::initialize_ui(b"avax", &[0; 32], path, &mut ui).unwrap();
        let mut ui = unsafe { ui.assume_init() };

        let mut title = [0u8; 32];
        let mut message = [0u8; 128];
        ui.render_item(1, &mut title, &mut message, 0).unwrap();

        assert_eq!(&title[..4], b"Path");
        let end = message.iter().position(|&c| c == 0).unwrap();
        String::from_utf8(message[..end].to_vec()).unwrap()
    }

    // The review used to show a fixed m/44'/9000'/0' (or m/44'/60'/0') for
    // whatever path was exported.
    #[test]
    #[cfg_attr(not(miri), file_serial(path))]
    fn xpub_review_shows_exported_path() {
        assert_eq!(
            rendered_path(&[0x8000_002c, 0x8000_2328, 0x8000_0005, 1]),
            "m/44'/9000'/5'/1"
        );
        assert_eq!(
            rendered_path(&[0x8000_002c, 0x8000_003c, 0x8000_0002]),
            "m/44'/60'/2'"
        );
    }
}
