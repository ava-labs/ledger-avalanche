/** ******************************************************************************
 *  (c) 2020 Zondax GmbH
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
 ******************************************************************************* */

import Zemu, { ButtonKind, TouchNavigation, isTouchDevice } from '@zondax/zemu'
import { ROOT_PATH, defaultOptions, models } from './common'
import AvalancheApp, { LedgerError } from '@zondax/ledger-avalanche-app'
import { SIMPLE_TRANSFER_DATA } from './common_sign_vectors'

const sha256 = require('js-sha256').sha256

const REJECTION_REGRESSION_MODELS = models.filter(({ name }) => name === 'nanox' || name === 'stax')

const pathSuffix = (account: number, index: number) => {
  const out = Buffer.alloc(9)
  out.writeUInt8(2, 0)
  out.writeUInt32BE(account, 1)
  out.writeUInt32BE(index, 5)
  return out
}

const rejectCurrentReview = async (sim: Zemu, model: (typeof models)[number], isBlindSigning = false) => {
  if (!isTouchDevice(model.name)) {
    await sim.navigateUntilText('.', 'unused', 'REJECT', true, false)
    return
  }

  // A blind-signing review opens on a warning page; its button at the reject
  // position continues to the review (see Zemu's navigateUntilText).
  const buttons = isBlindSigning
    ? [ButtonKind.RejectButton, ButtonKind.RejectButton, ButtonKind.ConfirmYesButton]
    : [ButtonKind.RejectButton, ButtonKind.ConfirmYesButton]
  const nav = new TouchNavigation(model.name, buttons)
  await sim.navigate('.', 'unused', nav.schedule, true, false)
}

// Approve the review on screen without taking snapshots, the same navigation
// compareSnapshotsAndApprove performs. A blind-signing review (sign-hash under
// the 44'/60' root) opens on a warning page first.
const approveReview = async (sim: Zemu, isBlindSigning = false) => {
  await sim.navigateUntilText('.', 'unused', sim.startOptions.approveKeyword, true, false, 0, 15000, true, true, isBlindSigning)
}

// @ts-ignore
import secp256k1 from 'secp256k1/elliptic'
// @ts-ignore
import crypto from 'crypto'

const SIGN_TEST_DATA = [
  {
    name: 'simple_transfer',
    op: SIMPLE_TRANSFER_DATA,
    filter: false,
  },
  // {
  //   name: 'simple_transfer_hide_output',
  //   op: SIMPLE_TRANSFER_DATA ,
  //   filter: true,
  // },
]

jest.setTimeout(200000)

describe.each(models)('Transfer [%s]; sign', function (m) {
  test.concurrent.each(SIGN_TEST_DATA)('sign basic transactions', async function ({ name, op, filter }) {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const app = new AvalancheApp(sim.getTransport())
      const msg = op

      const testcase = `${m.prefix.toLowerCase()}-sign-${name}`

      const currentScreen = await sim.snapshot()
      const signers = ['0/0', '5/8']
      let change_path = undefined
      if (filter === true) {
        change_path = ['0/1', '1/100']
      }
      const respReq = app.sign(ROOT_PATH, signers, msg, change_path)

      await sim.waitUntilScreenIsNot(currentScreen)

      await sim.compareSnapshotsAndApprove('.', testcase)

      const resp = await respReq

      console.log(resp, m.name, name)

      expect(resp.returnCode).toEqual(0x9000)
      expect(resp.errorMessage).toEqual('No errors')
      expect(resp).toHaveProperty('signatures')
      expect(resp.signatures?.size).toEqual(signers.length)

      const hash = crypto.createHash('sha256')
      const msgHash = Uint8Array.from(hash.update(msg).digest())

      for (const signer of signers) {
        const path = `${ROOT_PATH}/${signer}`
        const resp_addr = await app.getAddressAndPubKey(path, false)
        const pk = Uint8Array.from(resp_addr.publicKey)
        const signatureRS = Uint8Array.from(resp.signatures?.get(signer)!).slice(0, -1)

        const signatureOk = secp256k1.ecdsaVerify(signatureRS, msgHash, pk)
        expect(signatureOk).toEqual(true)
      }
    } finally {
      await sim.close()
    }
  })
})

describe.each(models)('signHash [%s]', function (m) {
  test.concurrent('signhash', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const app = new AvalancheApp(sim.getTransport())
      // A 44'/9000' root needs no blind-signing setting and shows no warning.
      const message = 'AvalancheApp'
      const msg = Buffer.from(sha256(message), 'hex')

      const testcase = `${m.prefix.toLowerCase()}-sign-hash`

      const signing_list = ['0/0', '4/8']
      const respReq = app.signHash(ROOT_PATH, signing_list, msg)

      await sim.waitUntilScreenIsNot(sim.getMainMenuSnapshot())

      await sim.compareSnapshotsAndApprove('.', testcase)

      const resp = await respReq

      console.log(resp, m.name, 'signHash')

      expect(resp.returnCode).toEqual(0x9000)
      expect(resp.errorMessage).toEqual('No errors')
      expect(resp).toHaveProperty('signatures')
      expect(resp.signatures?.size).toEqual(signing_list.length)

      for (const signer of signing_list) {
        const path = `${ROOT_PATH}/${signer}`
        const resp_addr = await app.getAddressAndPubKey(path, false)
        const pk = Uint8Array.from(resp_addr.publicKey)
        const signatureRS = Uint8Array.from(resp.signatures?.get(signer)!).slice(0, -1)

        const signatureOk = secp256k1.ecdsaVerify(signatureRS, msg, pk)
        expect(signatureOk).toEqual(true)
      }
    } finally {
      await sim.close()
    }
  })

  test.concurrent('signMsg', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const app = new AvalancheApp(sim.getTransport())
      const message =
        'Welcome to OpenSea!\n\nClick to sign in and accept the OpenSea Terms of Service: https://opensea.io/tos\n\nThis request will not trigger a blockchain transaction or cost any gas fees.\n\nYour authentication status will reset after 24 hours.\n\nWallet address:\n0x9858effd232b4033e47d90003d41ec34ecaeda94\n\nNonce:\n2b02c8a0-f74f-4554-9821-a28054dc9121'

      const testcase = `${m.prefix.toLowerCase()}-sign-msg`

      const signing_list = ['0/0', '4/8']
      const respReq = app.signMsg(ROOT_PATH, signing_list, message)

      await sim.waitUntilScreenIsNot(sim.getMainMenuSnapshot())

      await sim.compareSnapshotsAndApprove('.', testcase)

      const resp = await respReq

      console.log(resp, m.name, 'signMsg')

      expect(resp.returnCode).toEqual(0x9000)
      expect(resp.errorMessage).toEqual('No errors')
      expect(resp).toHaveProperty('signatures')
      expect(resp.signatures?.size).toEqual(signing_list.length)

      const hash = crypto.createHash('sha256')
      const header = Buffer.from('\x1AAvalanche Signed Message:\n', 'utf8')
      const content = Buffer.from(message, 'utf8')
      let msgSize = Buffer.alloc(4)
      msgSize.writeUInt32BE(content.length, 0)
      const avax_msg = Buffer.from(`${header}${msgSize}${content}`, 'utf8')
      const msgHash = Uint8Array.from(hash.update(avax_msg).digest())

      for (const signer of signing_list) {
        const path = `${ROOT_PATH}/${signer}`
        const resp_addr = await app.getAddressAndPubKey(path, false)
        const pk = Uint8Array.from(resp_addr.publicKey)
        const signatureRS = Uint8Array.from(resp.signatures?.get(signer)!).slice(0, -1)

        const signatureOk = secp256k1.ecdsaVerify(signatureRS, msgHash, pk)
        expect(signatureOk).toEqual(true)
      }
    } finally {
      await sim.close()
    }
  })
})

describe.each(REJECTION_REGRESSION_MODELS)('signHash rejection [%s]', function (m) {
  test('cannot sign the rejected hash through a suffix APDU', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const app = new AvalancheApp(sim.getTransport())
      const hash = Buffer.from(sha256('Rejected Avalanche hash'), 'hex')

      const reviewRequest = app.signHash(ROOT_PATH, ['0/0'], hash)
      await sim.waitUntilScreenIsNot(sim.getMainMenuSnapshot())
      await rejectCurrentReview(sim, m)

      const rejection = await reviewRequest
      expect(rejection.returnCode).toEqual(LedgerError.TransactionRejected)

      await expect(sim.getTransport().send(0x80, 0x04, 0x02, 0x00, pathSuffix(0, 0))).rejects.toMatchObject({
        statusCode: LedgerError.ExecutionError,
      })
    } finally {
      await sim.close()
    }
  })
})

const AVAX_COIN = 0x80002328 // 9000'
const ETH_COIN = 0x8000003c // 60'

// m/44'/<coin>'/0' (m/44'/9000'/0' by default), serialized the way the SDK
// sends the signing root
const signingRoot = (coin = AVAX_COIN) => {
  const out = Buffer.alloc(13)
  out.writeUInt8(3, 0)
  out.writeUInt32BE(0x8000002c, 1)
  out.writeUInt32BE(coin, 5)
  out.writeUInt32BE(0x80000000, 9)
  return out
}

describe.each(REJECTION_REGRESSION_MODELS)('signHash refused suffix [%s]', function (m) {
  // Goes through the real dispatcher (INS_SIGN_HASH -> app_sign_hash in C).
  // A suffix the app refuses must end the session: before, the error exits in
  // app_sign_hash returned without releasing (PATH, HASH), so a following
  // valid suffix still signed the hash approved for the earlier request.
  test('a refused suffix releases the reviewed hash', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const transport = sim.getTransport()
      const hash = Buffer.from(sha256('Refused suffix Avalanche hash'), 'hex')

      const review = transport.send(0x80, 0x04, 0x01, 0x00, Buffer.concat([signingRoot(), hash]))
      await sim.waitUntilScreenIsNot(sim.getMainMenuSnapshot())
      await approveReview(sim)
      await review

      // Depth 3 where the app expects a two-component suffix.
      const badSuffix = Buffer.alloc(13)
      badSuffix.writeUInt8(3, 0)
      await expect(transport.send(0x80, 0x04, 0x03, 0x00, badSuffix)).rejects.toMatchObject({
        statusCode: LedgerError.ExecutionError,
      })

      await expect(transport.send(0x80, 0x04, 0x02, 0x00, pathSuffix(0, 0))).rejects.toMatchObject({
        statusCode: LedgerError.ExecutionError,
      })
    } finally {
      await sim.close()
    }
  })
})

describe.each(REJECTION_REGRESSION_MODELS)('signHash suffix during the review [%s]', function (m) {
  // INS_SIGN_HASH stores the requested hash when FIRST_MESSAGE parses, so the
  // review can show it. A suffix APDU sent while that review is still on screen
  // used to be signed straight away. A client transport serialises requests,
  // so the racing APDU goes to Speculos' REST API directly.
  test('a hash is not signed before the user approves it', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const apduUrl = `http://127.0.0.1:${(sim as any).speculosApiPort}/apdu`
      const sendRaw = (p1: number, data: Buffer): Promise<string> =>
        fetch(apduUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ data: Buffer.concat([Buffer.from([0x80, 0x04, p1, 0x00, data.length]), data]).toString('hex') }),
        })
          .then(r => r.json())
          .then(r => r.data as string)

      const hash = Buffer.from(sha256('Unapproved Avalanche hash'), 'hex')
      const review = sendRaw(0x01, Buffer.concat([signingRoot(), hash]))
      await sim.waitUntilScreenIsNot(sim.getMainMenuSnapshot())

      // nobody touched the device: no signature. Since API level 27 the SDK
      // refuses any command while a reply is pending (SWO_COMMAND_NOT_ACCEPTED);
      // the app's own approval check would answer 0x6400 behind it.
      const suffixReply = await sendRaw(0x03, pathSuffix(0, 0))
      expect(suffixReply).toEqual('6901')

      await review
    } finally {
      await sim.close()
    }
  })
})

describe.each(REJECTION_REGRESSION_MODELS)('signHash last suffix [%s]', function (m) {
  // The signature is written over the APDU buffer, and app_sign_hash used to
  // read P1 back from it afterwards, so the LAST_MESSAGE suffix did not
  // reliably end the session and further suffixes kept signing the hash.
  test('the last suffix releases the reviewed hash', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const transport = sim.getTransport()
      const hash = Buffer.from(sha256('Last suffix Avalanche hash'), 'hex')

      const review = transport.send(0x80, 0x04, 0x01, 0x00, Buffer.concat([signingRoot(), hash]))
      await sim.waitUntilScreenIsNot(sim.getMainMenuSnapshot())
      await approveReview(sim)
      await review

      // LAST_MESSAGE suffix: signs and ends the session
      const signature = await transport.send(0x80, 0x04, 0x02, 0x00, pathSuffix(0, 0))
      expect(signature.length).toEqual(65 + 2)

      await expect(transport.send(0x80, 0x04, 0x03, 0x00, pathSuffix(0, 1))).rejects.toMatchObject({
        statusCode: LedgerError.ExecutionError,
      })
    } finally {
      await sim.close()
    }
  })
})

describe.each(REJECTION_REGRESSION_MODELS)('signHash failed first message [%s]', function (m) {
  // A FIRST_MESSAGE that fails to parse must end any earlier session. Before,
  // the cleanup for that case lived only in Rust code the device never runs,
  // so the (PATH, HASH) approved for the earlier request stayed live and a
  // following suffix still signed it.
  test('a refused first message releases the earlier session', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const transport = sim.getTransport()
      const hash = Buffer.from(sha256('Earlier Avalanche hash'), 'hex')

      const review = transport.send(0x80, 0x04, 0x01, 0x00, Buffer.concat([signingRoot(), hash]))
      await sim.waitUntilScreenIsNot(sim.getMainMenuSnapshot())
      await approveReview(sim)
      await review

      // The session is live: a suffix signs.
      const signature = await transport.send(0x80, 0x04, 0x03, 0x00, pathSuffix(0, 0))
      expect(signature.length).toEqual(65 + 2)

      // New request, hash one byte short: refused while parsing
      // (APDU_CODE_DATA_INVALID, 0x6984).
      await expect(
        transport.send(0x80, 0x04, 0x01, 0x00, Buffer.concat([signingRoot(), hash.subarray(0, 31)])),
      ).rejects.toMatchObject({ statusCode: 0x6984 })

      await expect(transport.send(0x80, 0x04, 0x02, 0x00, pathSuffix(0, 0))).rejects.toMatchObject({
        statusCode: LedgerError.ExecutionError,
      })
    } finally {
      await sim.close()
    }
  })
})

describe.each(models)('signHash blind signing off [%s]', function (m) {
  // The device cannot tell what a sign-hash digest is the hash of. Under the
  // 44'/60' root it can be any EVM transaction or message signed with the
  // user's Ethereum key, so that is blind signing: with the setting off the
  // request must be refused with the blind-signing error, and no session may
  // start. (A 44'/9000' root needs no setting: see the tests above.)
  test.concurrent('sign-hash under 44\'/60\' is refused unless blind signing is enabled', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m)) // blind signing OFF
      const transport = sim.getTransport()
      const hash = Buffer.from(sha256('Blind signing off'), 'hex')

      const review = transport.send(0x80, 0x04, 0x01, 0x00, Buffer.concat([signingRoot(ETH_COIN), hash]))
      review.catch(() => {}) // asserted below, once the error screen is dismissed

      // Touch devices render "This transaction cannot be clear-signed"; Nano
      // devices render "Blind signing must be enabled in Settings".
      const warning = isTouchDevice(m.name) ? /clear-signed/i : /Blind signing must be/i
      await sim.waitForText(warning, 20000)

      // Dismiss it: the reply is only sent then (app_reply_error).
      if (m.name === 'apex_p') {
        // "Reject Transaction" sits at y~370 on Apex P's 300x400 screen;
        // zemu 0.69's ConfirmNoButton for Apex P still has Stax coordinates
        // (y 630, off screen). NoSwipe is direction 0.
        await sim.fingerTouch({ x: 150, y: 370, delay: 0.25, direction: 0 } as any)
      } else if (isTouchDevice(m.name)) {
        // "Reject Transaction", the choice's lower button
        const nav = new TouchNavigation(m.name, [ButtonKind.ConfirmNoButton])
        await sim.navigate('.', 'unused', nav.schedule, true, false)
      } else {
        await sim.clickBoth()
      }

      // APDU_CODE_DATA_INVALID, after the "Blind signing not enabled" message
      await expect(review).rejects.toMatchObject({ statusCode: 0x6984 })

      // No session was started: a suffix has no hash to sign.
      await expect(transport.send(0x80, 0x04, 0x02, 0x00, pathSuffix(0, 0))).rejects.toMatchObject({
        statusCode: LedgerError.ExecutionError,
      })
    } finally {
      await sim.close()
    }
  })
})

describe.each(REJECTION_REGRESSION_MODELS)('signHash 44\'/60\' blind signing on [%s]', function (m) {
  // With the setting on, a 44'/60' sign-hash opens the blind-signing warning,
  // then the review; once approved, a suffix signs with the EVM key.
  test('sign-hash under 44\'/60\' works with blind signing enabled', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const transport = sim.getTransport()
      await sim.toggleBlindSigning()
      const hash = Buffer.from(sha256('EVM root Avalanche hash'), 'hex')

      const review = transport.send(0x80, 0x04, 0x01, 0x00, Buffer.concat([signingRoot(ETH_COIN), hash]))
      await sim.waitUntilScreenIsNot(sim.getMainMenuSnapshot())
      await approveReview(sim, true)
      await review

      const signature = await transport.send(0x80, 0x04, 0x02, 0x00, pathSuffix(0, 0))
      expect(signature.length).toEqual(65 + 2)
    } finally {
      await sim.close()
    }
  })
})
