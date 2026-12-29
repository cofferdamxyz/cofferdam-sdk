// A sign-in that also asks the passkey for its PRF output: whole sign-ins with
// a software passkey against a stand-in chain. No node, no network.

import { describe, expect, it } from 'vitest'
import { AbiCoder } from 'ethers'

import {
  COFFERDAM_PRF_SALT,
  Cofferdam,
  DeterministicPasskeySigner,
  NativeAccountProvider,
  SoftwareDeviceKeySigner,
  WebAuthnPasskeySigner,
  base64urlToBytes,
  bytesToBase64url,
  decodeAndVerifySessionAttestation,
  decodeAndVerifySessionAttestationV2,
  jwkThumbprint,
  softwareWebAuthnAuthenticator,
  softwareWebAuthnPublicKey,
  type PasskeySigner,
  type SignInResponse,
  type SignInSessionRequest,
  type WebAuthnAuthenticator,
} from '../src/index.js'

const ACCOUNT = '0x00000000000000000000000000000000000000C0'
const PRIV = new Uint8Array(32).fill(7)
// Computed with Python's hmac and hashlib, not with this code: the software
// passkey 07 x 32 over SHA-256("WebAuthn PRF" || 00 || SHA-256("cofferdam-prf-salt-v1")).
const KEY_HEX = 'af8a6aed0eef15d9c8c2ddd04b512a1975c9ff685394d53e14fa235d080cbe20'

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex')

/** The software passkey, counting its prompts and what each was asked. */
function passkey(change?: (a: Awaited<ReturnType<WebAuthnAuthenticator['authenticate']>>) => unknown) {
  const software = softwareWebAuthnAuthenticator(PRIV)
  const prompts: unknown[][] = []
  const answers: Uint8Array[] = []
  const signer = new WebAuthnPasskeySigner(softwareWebAuthnPublicKey(PRIV), {
    authenticate: async (...args) => {
      prompts.push(args)
      const answer = await software.authenticate(...args)
      if (answer.extensions?.prf) answers.push(answer.extensions.prf.first)
      return (change ? change(answer) : answer) as typeof answer
    },
  })
  return { signer, prompts, answers }
}

function nativeProvider(signer: PasskeySigner) {
  const provider = new NativeAccountProvider({
    scope: 'test',
    rpcUrl: 'http://127.0.0.1:1',
    chainId: 84532,
    contracts: {
      factory: '0x00000000000000000000000000000000000000f1',
      passkeyModule: '0x00000000000000000000000000000000000000d1',
    },
    userId: 'cofferdam-1',
    signer,
  })
  // The stand-in chain: the factory names the account, which has no code yet.
  ;(provider as unknown as { chainProvider: unknown }).chainProvider = {
    provider: null,
    call: async () => AbiCoder.defaultAbiCoder().encode(['address'], [ACCOUNT]),
    getCode: async () => '0x',
  }
  return provider
}

async function session(over: Partial<SignInSessionRequest> = {}): Promise<SignInSessionRequest> {
  return { tier: 'fast', deviceKey: SoftwareDeviceKeySigner.generate(), prf: { first: COFFERDAM_PRF_SALT }, ...over }
}

/** The response as text, with the bytes inside its tokens decoded, in every encoding the key could hide in. */
function expectNoKey(response: unknown) {
  const text = JSON.stringify(response, (_k, v: unknown) => (v instanceof Uint8Array ? hex(v) : v))
  const tokens = [...text.matchAll(/"(?:csa1:|native\.)([A-Za-z0-9_-]+)/g)].map((m) => m[1]!)
  expect(tokens).toHaveLength(2)
  const key = Buffer.from(KEY_HEX, 'hex')
  for (const part of [text, ...tokens.map((t) => Buffer.from(base64urlToBytes(t)).toString('latin1'))]) {
    expect(part.toLowerCase()).not.toContain(KEY_HEX)
    expect(part).not.toContain(bytesToBase64url(key))
    expect(part).not.toContain(key.toString('base64'))
    expect(part).not.toContain(key.toString('latin1'))
    expect(part).not.toContain([...key].join(','))
  }
}

/** A device-bound token that verifies for the account and the device key. */
async function expectSession(response: SignInResponse, request: SignInSessionRequest) {
  const att = decodeAndVerifySessionAttestationV2(response.attestation, { expect: { accountAddress: ACCOUNT } })
  expect(att.tier).toBe(request.tier)
  expect(att.cnf.jkt).toBe(jwkThumbprint(await request.deviceKey.publicKey()))
}

describe('NativeAccountProvider.signIn with a PRF request', () => {
  it('returns the key beside the session, from one prompt, and never inside it', async () => {
    const { signer, prompts } = passkey()
    const request = await session()
    const response = await nativeProvider(signer).signIn({ session: request })

    expect(hex(response.prf!.first)).toBe(KEY_HEX)
    expect(prompts).toHaveLength(1)
    await expectSession(response, request)
    const { prf: _prf, ...rest } = response
    expectNoKey(rest)
  })

  it('hands over the only copy, so the caller can overwrite it', async () => {
    const { signer, answers } = passkey()
    const response = await nativeProvider(signer).signIn({ session: await session() })
    response.prf!.first.fill(0)
    expect(answers.map(hex)).toEqual(['00'.repeat(32)])
  })

  it('without the request asks the passkey for nothing and returns no key', async () => {
    const { signer, prompts } = passkey()
    const request = await session({ prf: undefined })
    const response = await nativeProvider(signer).signIn({ session: request })
    expect(response).not.toHaveProperty('prf')
    expect(prompts.map((p) => p.length)).toEqual([1])
    await expectSession(response, request)
  })

  it('without a session signs a v1 token as before', async () => {
    const { signer, prompts } = passkey()
    const response = await nativeProvider(signer).signIn({})
    expect(response).not.toHaveProperty('prf')
    expect(prompts.map((p) => p.length)).toEqual([1])
    expect(decodeAndVerifySessionAttestation(response.attestation).accountAddress).toBe(ACCOUNT)
  })

  it('a slow session never asks', async () => {
    const { signer, prompts } = passkey()
    const request = await session({ tier: 'slow' })
    const response = await nativeProvider(signer).signIn({ session: request })
    expect(response).not.toHaveProperty('prf')
    expect(prompts.map((p) => p.length)).toEqual([1])
    await expectSession(response, request)
  })

  it.each([
    ['nothing', undefined],
    ['an empty extension result', {}],
    ['an empty prf result', { prf: {} }],
    ['an empty output', { prf: { first: new Uint8Array(0) } }],
    ['an output of the wrong length', { prf: { first: new Uint8Array(31).fill(1) } }],
  ])('a phone that answers %s signs in without a key, in one prompt', async (_name, extensions) => {
    const { signer, prompts } = passkey((a) => ({ ...a, extensions }))
    const request = await session()
    const response = await nativeProvider(signer).signIn({ session: request })
    expect(response).not.toHaveProperty('prf')
    expect(prompts).toHaveLength(1)
    await expectSession(response, request)
  })

  it('a signer without the method signs in without a key', async () => {
    const signer: PasskeySigner = new DeterministicPasskeySigner('cofferdam-1')
    expect('signWithPrf' in signer).toBe(false)
    const request = await session()
    const response = await nativeProvider(signer).signIn({ session: request })
    expect(response).not.toHaveProperty('prf')
    await expectSession(response, request)
  })

  it('a refused prompt fails once and is not retried without the request', async () => {
    let prompts = 0
    const signer = new WebAuthnPasskeySigner(softwareWebAuthnPublicKey(PRIV), {
      authenticate: async () => {
        prompts++
        throw new Error('cancelled')
      },
    })
    await expect(nativeProvider(signer).signIn({ session: await session() })).rejects.toThrow('cancelled')
    expect(prompts).toBe(1)
  })
})

describe('Cofferdam.signIn with a PRF request', () => {
  it('returns and keeps the session without the key, and overwrites it', async () => {
    const { signer, answers } = passkey()
    const cofferdam = new Cofferdam({
      scope: 'test',
      scopeDisplayName: 'Test',
      network: 'testnet',
      provider: nativeProvider(signer),
    })
    const request = await session()
    const response = await cofferdam.signIn({ policy: { session: request } })

    // The passkey did answer, so the absence below is the wrapper's doing.
    expect(answers.map(hex)).toEqual(['00'.repeat(32)])
    for (const kept of [response, cofferdam.getSession()!]) {
      expect(kept).not.toHaveProperty('prf')
      expectNoKey(kept)
      await expectSession(kept, request)
    }
  })
})
