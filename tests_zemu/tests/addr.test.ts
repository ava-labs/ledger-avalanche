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

import Zemu from '@zondax/zemu'
import { APP_DERIVATION, defaultOptions as commonOpts, models } from './common'
import AvalancheApp from '@zondax/ledger-avalanche-app'
import bs58 from 'bs58'

const defaultOptions = (model: any) => {
  return commonOpts(model, true)
}

const EXPECTED_PUBLIC_KEY = '02c6f477ff8e7136de982f898f6bfe93136bbe8dada6c17d0cd369acce90036ac4'
const EXPECTED_ED25519_PUBLIC_KEY = '06c30ab08db43f87f7cd123aa29312f3e111f5a5c7406171b0078938c16ce029'
const EXPECTED_ED25519_ADDRESS = '008c714fe97a4b0e52ff0209506e71367e269aef0b8960b2ce32200877889a089959b548ac'

jest.setTimeout(200000)

describe.each(models)('StandardPubKey [%s] - pubkey', function (m) {
  test('getPubkeyAddr', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const app = new AvalancheApp(sim.getTransport())
      const resp = await app.getAddressAndPubKey(APP_DERIVATION, false)

      console.log(resp, m.name)

      expect(resp.returnCode).toEqual(0x9000)
      expect(resp.errorMessage).toEqual('No errors')
      expect(resp).toHaveProperty('publicKey')
      expect(resp).toHaveProperty('hash')
      expect(resp).toHaveProperty('address')
      expect(resp.publicKey.toString('hex')).toEqual(EXPECTED_PUBLIC_KEY)
      expect(resp.address).toEqual('P-avax1tlq4m9js4ckqvz9umfz7tjxna3yysm79r2jz8e')
    } finally {
      await sim.close()
    }
  })

  test('ShowAddr', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const app = new AvalancheApp(sim.getTransport())
      const respReq = app.getAddressAndPubKey(APP_DERIVATION, true)

      await sim.waitUntilScreenIsNot(sim.getMainMenuSnapshot())
      await sim.compareSnapshotsAndApprove('.', `${m.prefix.toLowerCase()}-addr`)

      const resp = await respReq
      console.log(resp, m.name)

      expect(resp.returnCode).toEqual(0x9000)
      expect(resp.errorMessage).toEqual('No errors')
      expect(resp).toHaveProperty('publicKey')
      expect(resp).toHaveProperty('hash')
      expect(resp).toHaveProperty('address')
    } finally {
      await sim.close()
    }
  })

  test('hrpChainIDAddr', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const app = new AvalancheApp(sim.getTransport())
      const resp = await app.getAddressAndPubKey(APP_DERIVATION, false, 'zemu', bs58.encode(Buffer.alloc(32, 42)))

      console.log(resp, m.name)

      expect(resp.returnCode).toEqual(0x9000)
      expect(resp.errorMessage).toEqual('No errors')
      expect(resp).toHaveProperty('publicKey')
      expect(resp).toHaveProperty('hash')
      expect(resp).toHaveProperty('address')
      expect(resp.address).toEqual('Ka3NKcnfs8d67EZYU5mbTCVY7Znnd2YQAYjbBfb4XmeWJuCGa' + '-zemu1tlq4m9js4ckqvz9umfz7tjxna3yysm79zy94y7')
    } finally {
      await sim.close()
    }
  })

  test('show custom hrp & chainID addr', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const app = new AvalancheApp(sim.getTransport())
      const respReq = app.getAddressAndPubKey(APP_DERIVATION, true, 'zemu', bs58.encode(Buffer.alloc(32, 42)))

      await sim.waitUntilScreenIsNot(sim.getMainMenuSnapshot())
      await sim.compareSnapshotsAndApprove('.', `${m.prefix.toLowerCase()}-zemu-addr`)

      const resp = await respReq
      console.log(resp, m.name)

      expect(resp.returnCode).toEqual(0x9000)
      expect(resp.errorMessage).toEqual('No errors')
      expect(resp).toHaveProperty('publicKey')
      expect(resp).toHaveProperty('hash')
      expect(resp).toHaveProperty('address')
    } finally {
      await sim.close()
    }
  })
 test('getPubkeyAddr-ed25519', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const app = new AvalancheApp(sim.getTransport())
      const resp = await app.getAddressAndPubKey(APP_DERIVATION, false, undefined, undefined, 1)

      console.log(resp, m.name)
      console.log(resp.address)
      expect(resp.returnCode).toEqual(0x9000)
      expect(resp.errorMessage).toEqual('No errors')
      expect(resp).toHaveProperty('publicKey')
      expect(resp).toHaveProperty('hash')
      expect(resp).toHaveProperty('address')
      expect(resp.publicKey.toString('hex')).toEqual(EXPECTED_ED25519_PUBLIC_KEY)
      expect(resp.address).toEqual(EXPECTED_ED25519_ADDRESS)
    } finally {
      await sim.close()
    }
  })

  test('ShowAddr-ed25519', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const app = new AvalancheApp(sim.getTransport())
      const respReq = app.getAddressAndPubKey(APP_DERIVATION, true, undefined, undefined, 1)

      await sim.waitUntilScreenIsNot(sim.getMainMenuSnapshot())
      await sim.compareSnapshotsAndApprove('.', `${m.prefix.toLowerCase()}-addr-ed25519`)

      const resp = await respReq
      console.log(resp, m.name)

      expect(resp.returnCode).toEqual(0x9000)
      expect(resp.errorMessage).toEqual('No errors')
      expect(resp).toHaveProperty('publicKey')
      expect(resp).toHaveProperty('hash')
      expect(resp).toHaveProperty('address')
    } finally {
      await sim.close()
    }
  })
})

// The app keeps handling APDUs while an address review is up, and each one is
// written into G_io_apdu_buffer. The ed25519 address screen used to be drawn
// from that buffer, so the injected bytes replaced the address the user was
// verifying (Nano S+/X draw lazily, on each button press), and the failed
// request below also left hdPath_len out of range for the path screen. Both
// now come from copies staged when the review starts: the screens must match
// the untouched golden.
//
// The approved reply is staged the same way, but Speculos cannot show that:
// it hands the injected APDU's error reply to the exchange still waiting for
// the original request, and the approved reply that follows is dropped. So
// only the screens are asserted here.
const INJECTION_MODELS = models.filter(({ name }) => ['nanox', 'nanosp', 'stax'].includes(name))

async function injectApdu(sim: Zemu, apdu: Buffer): Promise<string> {
  const url = `http://${(sim as any).host}:${sim.speculosApiPort}/apdu`
  const resp = await fetch(url, {
    method: 'POST',
    body: JSON.stringify({ data: apdu.toString('hex') }),
    headers: { 'Content-Type': 'application/json' },
  })
  const body: any = await resp.json()
  return body.data
}

describe.each(INJECTION_MODELS)('StandardPubKey [%s] - injection', function (m) {
  test('ShowAddr-ed25519 screens ignore an APDU injected during review', async function () {
    const sim = new Zemu(m.path)
    try {
      await sim.start(defaultOptions(m))
      const app = new AvalancheApp(sim.getTransport())
      // Settled by Speculos with the injected request's error, see above.
      const respReq = app.getAddressAndPubKey(APP_DERIVATION, true, undefined, undefined, 1).catch(() => undefined)

      await sim.waitUntilScreenIsNot(sim.getMainMenuSnapshot())

      // 80 02 00 01 with 75 bytes of 0xab: an ed25519 address request whose
      // path length (0xab) is refused, after the bytes have overwritten the
      // address the screen used to read.
      const injected = Buffer.concat([Buffer.from([0x80, 0x02, 0x00, 0x01, 75]), Buffer.alloc(75, 0xab)])
      await injectApdu(sim, injected)

      await sim.compareSnapshotsAndApprove('.', `${m.prefix.toLowerCase()}-addr-ed25519`)
      await respReq
    } finally {
      await sim.close()
    }
  })
})
