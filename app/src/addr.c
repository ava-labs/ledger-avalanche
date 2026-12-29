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

#include <stdio.h>

#include "actions.h"
#include "app_mode.h"
#include "coin.h"
#include "crypto.h"
#include "keys_def.h"
#include "os.h"
#include "rslib.h"
#include "zxerror.h"
#include "zxformat.h"
#include "zxmacros.h"

#define ASCII_HRP_MAX_SIZE 24
#define MAX_CHAIN_CB58_LEN 50
#define CHAIN_ID_CHECKSUM_SIZE 4
#define CHAIN_CODE_LEN 32
#define ADDR_UI_MAX_SIZE 61
#define PATH_MAX_SIZE 300
#define PATH_MAX_SIZE_ED25519 80

// Use to hold the addr_ui object, used by rust to display the address
// File-local: wallet_id.c defines a same-named buffer of a different size,
// and the link accepts that today only because -z muldefs keeps whichever
// object the linker sees first. Internal linkage removes the collision
// instead of relying on that ordering.
static uint8_t addr_ui_obj[ADDR_UI_MAX_SIZE] = {0};

// The path the ed25519 review shows, copied when the review starts. hdPath is
// rewritten by any later request that carries a path (an AVAX sign request, or
// a failed ed25519 address request, which can leave hdPath_len out of range),
// while the address itself is staged with the reply (common/actions.h).
static uint32_t ed25519_review_path[HDPATH_LEN_DEFAULT] = {0};
static uint8_t ed25519_review_path_len = 0;

void addr_stage_ed25519_review(void) {
    MEMZERO(ed25519_review_path, sizeof(ed25519_review_path));
    ed25519_review_path_len = 0;
    if (hdPath_len > HDPATH_LEN_DEFAULT) {
        return;
    }
    MEMCPY(ed25519_review_path, hdPath, sizeof(uint32_t) * hdPath_len);
    ed25519_review_path_len = (uint8_t)hdPath_len;
}

zxerr_t app_fill_ed25519_address(uint8_t *buffer, uint16_t buffer_len, uint16_t *addr_len) {
    return crypto_fill_ed25519_address(buffer, buffer_len, addr_len);
}

zxerr_t fill_address(__Z_UNUSED uint32_t *flags, uint32_t *tx, uint32_t rx, uint8_t *buffer, uint16_t buffer_len,
                     uint8_t curve_type) {
    zemu_log("fill_address\n");
    zxerr_t err = zxerr_ok;
    if (curve_type == CURVE_ED25519) {
        err = app_fill_ed25519_address(buffer, buffer_len, &action_addrResponseLen);
        *tx = action_addrResponseLen;
    } else {
        err = _app_fill_address(tx, rx, buffer, buffer_len, addr_ui_obj, ADDR_UI_MAX_SIZE);
        action_addrResponseLen = *tx;
    }

    if (err != zxerr_ok) {
        action_addrResponseLen = 0;
    }

    return err;
}

zxerr_t addr_getNumItems(uint8_t *num_items) {
    if (num_items == NULL) {
        return zxerr_no_data;
    }
    return _addr_num_items(addr_ui_obj, num_items);
}

zxerr_t addr_getItem(uint8_t displayIdx, char *outKey, uint16_t outKeyLen, char *outVal, uint16_t outValLen, uint8_t pageIdx,
                     uint8_t *pageCount) {
    return _addr_get_item(addr_ui_obj, displayIdx, (uint8_t *)outKey, outKeyLen, (uint8_t *)outVal, outValLen, pageIdx,
                          pageCount);
}

zxerr_t addr_getNumItemsEd25519(uint8_t *num_items) {
    if (num_items == NULL) {
        return zxerr_no_data;
    }
    zemu_log_stack("addr_getNumItems");
    *num_items = 1;
    if (app_mode_expert()) {
        *num_items = 2;
    }
    return zxerr_ok;
}

zxerr_t addr_getItemEd25519(uint8_t displayIdx, char *outKey, uint16_t outKeyLen, char *outVal, uint16_t outValLen,
                            uint8_t pageIdx, uint8_t *pageCount) {
    ZEMU_LOGF(50, "[addr_getItem] %d/%d\n", displayIdx, pageIdx)

    switch (displayIdx) {
        case 0:
            snprintf(outKey, outKeyLen, "Address");

            // Read the copy staged when the review started: G_io_apdu_buffer
            // is overwritten by any APDU the host sends while this is shown.
            if (action_addr_staged_len < 1 + PK_LEN_ED25519 + ADDRESS_BUFFER_LEN + ADDRESS_CHECKSUM_LEN) {
                return zxerr_no_data;
            }
            char buf[PATH_MAX_SIZE_ED25519] = {0};
            array_to_hexstr(buf, sizeof(buf), action_addr_staged_reply + 1 + PK_LEN_ED25519,
                            ADDRESS_BUFFER_LEN + ADDRESS_CHECKSUM_LEN);
            pageString(outVal, outValLen, buf, pageIdx, pageCount);
            return zxerr_ok;
        case 1: {
            if (!app_mode_expert()) {
                return zxerr_no_data;
            }

            snprintf(outKey, outKeyLen, "Your Path");
            char buffer[PATH_MAX_SIZE] = {0};
            bip32_to_str(buffer, sizeof(buffer), ed25519_review_path, ed25519_review_path_len);
            pageString(outVal, outValLen, buffer, pageIdx, pageCount);
            return zxerr_ok;
        }
        default:
            return zxerr_no_data;
    }
}
