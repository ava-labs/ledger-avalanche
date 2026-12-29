/*******************************************************************************
 *   (c) 2018 - 2023 Zondax AG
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
#pragma once

#include <os_io_seproxyhal.h>
#include <stdint.h>

#include "apdu_codes.h"
#include "app_main.h"
#include "app_mode.h"
#include "coin.h"
#include "crypto.h"
#include "cx.h"
#include "rslib.h"
#include "tx.h"
#include "zxerror.h"

extern uint16_t action_addrResponseLen;
extern uint16_t action_txResponseLen;
extern uint16_t G_error_message_offset;

// Address-review replies are staged in a copy taken when the review starts.
// The reply sent on approval, and the ed25519 address screen, are read from
// that copy, never from G_io_apdu_buffer: the app keeps handling APDUs while a
// review is up, and each one is written into that buffer (and may change
// action_addrResponseLen), so anything left there can be replaced behind the
// screen the user is verifying. The copy has its own buffer and length, written
// only when an address review starts, so no other request can reach it.
//
// Largest reply: AVAX secp256k1, 1 + 65 (public key) + 20 (key hash) + 114
// (AddrUI::MAX_ADDR_SIZE: chain ID in CB58, '-', bech32 address) = 200. ETH
// with chain code (139), xpub (98), ed25519 (70) and wallet id (6) are smaller.
#define ACTION_ADDR_REPLY_MAX 200
extern uint8_t action_addr_staged_reply[ACTION_ADDR_REPLY_MAX];
extern uint16_t action_addr_staged_len;

// Every terminal callback below ends its review here. It drops zxlib's
// blindsign_required flag, which nothing else resets: once set by a blind
// review (or by enabling the setting), every later review showed the
// blind-signing warning, clear-signed ones included. Flows that are blind set
// it again while parsing, through app_mode_blindsign().
__Z_INLINE void review_finish(void) { app_mode_skip_blindsign_ui(); }

__Z_INLINE void clean_up_hash_globals() { _clean_up_hash(); }

__Z_INLINE void clean_up_eth_globals() { _clean_up_eth(); }

__Z_INLINE void app_sign_hash(uint8_t curve_type, uint32_t rx) {
    zemu_log("app_sign_hash\n");

    // The signature is written over G_io_apdu_buffer, so read P1 first.
    const uint8_t p1 = G_io_apdu_buffer[OFFSET_P1];

    uint32_t path[HDPATH_LEN_DEFAULT] = {0};
    uint8_t hash[CX_SHA256_SIZE] = {0};

    zxerr_t err = zxerr_ok;

    // get the hash, the path and pass it to our crypto signing function
    // we should not use the global hdPath variable here as it is just the path
    // prefix.
    err = _get_hash(hash, CX_SHA256_SIZE);

    // Every exit below that ends the session releases (PATH, HASH), not only a
    // successful LAST_MESSAGE. A refused suffix is just as terminal, and
    // leaving the reviewed hash live let a later suffix APDU still sign it.
    if (err != zxerr_ok) {
        zemu_log("Error getting hash\n");
        clean_up_hash_globals();
        set_code(G_io_apdu_buffer, 0, APDU_CODE_EXECUTION_ERROR);
        io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, 2);
        return;
    }

    // The path suffix is read from the APDU buffer, which still holds the
    // bytes of earlier APDUs past what this one carried. Only read what was
    // received: the APDU must hold its path length byte, Lc must match the
    // bytes received, and the path must fill them exactly.
    if (rx < OFFSET_DATA + 1 || (rx - OFFSET_DATA) != G_io_apdu_buffer[OFFSET_DATA_LEN] ||
        (rx - OFFSET_DATA) != 1 + (uint32_t)G_io_apdu_buffer[OFFSET_DATA] * sizeof(uint32_t)) {
        zemu_log("Wrong path suffix length\n");
        clean_up_hash_globals();
        set_code(G_io_apdu_buffer, 0, APDU_CODE_WRONG_LENGTH);
        io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, 2);
        return;
    }

    // Do a partial parsing of the received path suffix
    uint8_t path_len = G_io_apdu_buffer[OFFSET_DATA];
    uint8_t len_bytes = (uint8_t)(rx - OFFSET_DATA);

    {
        char data[100];
        snprintf(data, sizeof(data), "Path len: %d\n", path_len);
        zemu_log(data);
    }

    // include 1-bytes for len
    err = _get_signing_info(path, HDPATH_LEN_DEFAULT, &G_io_apdu_buffer[OFFSET_DATA], len_bytes);

    if (err != zxerr_ok) {
        zemu_log("Error getting signing info\n");
        clean_up_hash_globals();
        set_code(G_io_apdu_buffer, 0, APDU_CODE_EXECUTION_ERROR);
        io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, 2);
        return;
    }

    err = crypto_sign_avax(G_io_apdu_buffer, IO_APDU_BUFFER_SIZE - 3, hash, CX_SHA256_SIZE, path, HDPATH_LEN_DEFAULT,
                           curve_type);

    if (err != zxerr_ok) {
        clean_up_hash_globals();
        set_code(G_io_apdu_buffer, 0, APDU_CODE_EXECUTION_ERROR);
        io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, 2);
    } else {
        // ensure we clean paths and hashes
        if (p1 == LAST_MESSAGE) {
            clean_up_hash_globals();
        }

        if (curve_type == CURVE_ED25519) {
            set_code(G_io_apdu_buffer, ED25519_SIGNATURE_SIZE, APDU_CODE_OK);
            io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, ED25519_SIGNATURE_SIZE + 2);
        } else {
            set_code(G_io_apdu_buffer, SECP256K1_PK_LEN, APDU_CODE_OK);
            io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, SECP256K1_PK_LEN + 2);
        }
    }
}

__Z_INLINE void app_sign(uint16_t offset) {
    zemu_log_stack("app_sign");

    // needs to remove the change_path list
    const uint8_t *data = tx_get_buffer();
    const uint16_t data_len = tx_get_buffer_length();

    uint8_t message[CX_SHA256_SIZE];

    cx_hash_sha256(data + offset, data_len - offset, message, CX_SHA256_SIZE);

    // Set hash in Rust side for the next stage:
    zxerr_t err = _set_tx_hash(message, CX_SHA256_SIZE);

    if (err != zxerr_ok) {
        set_code(G_io_apdu_buffer, 0, APDU_CODE_EXECUTION_ERROR);
        io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, 2);
    } else {
        // we are just returning the CODE_OK
        // the signature would be returned in the next stage.
        set_code(G_io_apdu_buffer, 0, APDU_CODE_OK);
        io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, 2);
    }
}

__Z_INLINE void app_sign_tx() {
    zemu_log_stack("app_sign_tx");
    review_finish();

    // needs to remove the change_path list
    const uint8_t *data = tx_get_buffer();
    const uint16_t data_len = tx_get_buffer_length();

    uint16_t offset = 0;

    // This is necessary so we skip the change_path list
    if (_tx_data_offset(data, data_len, &offset) != zxerr_ok) {
        zemu_log_stack("TX_DATA_OFFSET error\n");
        set_code(G_io_apdu_buffer, 0, APDU_CODE_EXECUTION_ERROR);
        io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, 2);
        return;
    }

    app_sign(offset);
}

__Z_INLINE void app_sign_msg() {
    zemu_log_stack("app_sign");
    review_finish();

    // no change paths list at the begining
    app_sign(0);
}

// no change paths list at the begining
__Z_INLINE void app_sign_hash_review() {
    zemu_log_stack("app_sign_hash_review");
    review_finish();

    // The hash was stored when the request was parsed, so the review could
    // show it; only the user's approval here makes it signable.
    if (_approve_sign_hash() != zxerr_ok) {
        clean_up_hash_globals();
        set_code(G_io_apdu_buffer, 0, APDU_CODE_EXECUTION_ERROR);
        io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, 2);
        return;
    }

    // we are just returning the CODE_OK
    // the hash signature would be returned in the next stage.
    set_code(G_io_apdu_buffer, 0, APDU_CODE_OK);
    io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, 2);
}

__Z_INLINE void app_reject() {
    review_finish();

    // Drop any path/hash the sign-hash flow stored while preparing this
    // review. That flow records them when the request is parsed, before the
    // user answers, so releasing them here is what makes a following
    // INS_SIGN_HASH message report an error instead of returning a signature
    // over the hash that was just refused. Flows that do not own these
    // resources are untouched -- the cleanup only clears them while the
    // sign-hash handler holds the lock.
    clean_up_hash_globals();

    // Same reasoning for the ETH handler: a refused review must not leave the
    // streaming hash and its blind-signing flag behind for the next one.
    clean_up_eth_globals();

    MEMZERO(G_io_apdu_buffer, IO_APDU_BUFFER_SIZE);
    set_code(G_io_apdu_buffer, 0, APDU_CODE_COMMAND_NOT_ALLOWED);
    io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, 2);
}

// Stage the reply the fill step left in G_io_apdu_buffer, before its review
// is shown. Throws when it does not fit, so the review never starts.
__Z_INLINE void action_stage_addr_reply(volatile uint32_t *tx) {
    if (action_addrResponseLen > sizeof(action_addr_staged_reply)) {
        action_addrResponseLen = 0;
        *tx = 0;
        THROW(APDU_CODE_OUTPUT_BUFFER_TOO_SMALL);
    }
    MEMZERO(action_addr_staged_reply, sizeof(action_addr_staged_reply));
    MEMCPY(action_addr_staged_reply, G_io_apdu_buffer, action_addrResponseLen);
    action_addr_staged_len = action_addrResponseLen;
}

__Z_INLINE void action_reply_staged_addr() {
    MEMCPY(G_io_apdu_buffer, action_addr_staged_reply, action_addr_staged_len);
    set_code(G_io_apdu_buffer, action_addr_staged_len, APDU_CODE_OK);
    io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, action_addr_staged_len + 2);
}

__Z_INLINE void app_reply_address() {
    review_finish();
    action_reply_staged_addr();
}

__Z_INLINE void wallet_reply() {
    review_finish();
    action_reply_staged_addr();
}

__Z_INLINE void app_reply_error() {
    review_finish();
    // Use the stored offset to place the error code after the error message
    set_code(G_io_apdu_buffer, G_error_message_offset, APDU_CODE_DATA_INVALID);
    io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, G_error_message_offset + 2);
}

__Z_INLINE void app_sign_eth() {
    zemu_log_stack("app_sign_eth");
    review_finish();

    uint16_t ret = _accept_eth_tx(&action_txResponseLen, G_io_apdu_buffer, IO_APDU_BUFFER_SIZE);

    // We expect a signature
    if (action_txResponseLen != SECP256K1_PK_LEN) {
        zemu_log("Invalid response length\n");
        set_code(G_io_apdu_buffer, 0, APDU_CODE_DATA_INVALID);
        io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, 2);
        return;
    }

    if (ret != APDU_CODE_OK) {
        set_code(G_io_apdu_buffer, 0, ret);
        io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, 2);
        return;
    }

    set_code(G_io_apdu_buffer, SECP256K1_PK_LEN, APDU_CODE_OK);
    io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, SECP256K1_PK_LEN + 2);
}

__Z_INLINE void app_eth_configuration() {
    MEMZERO(G_io_apdu_buffer, IO_APDU_BUFFER_SIZE);

    uint16_t replyLen = 4;

    G_io_apdu_buffer[0] = 0x02;  // needs external data for ERC20 tokens
    G_io_apdu_buffer[1] = APPVERSION_M;
    G_io_apdu_buffer[2] = APPVERSION_N;
    G_io_apdu_buffer[3] = APPVERSION_P;

    set_code(G_io_apdu_buffer, replyLen, APDU_CODE_OK);
    io_exchange(CHANNEL_APDU | IO_RETURN_AFTER_TX, replyLen + 2);
}
