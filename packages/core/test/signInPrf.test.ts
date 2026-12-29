// A sign-in that also asks the passkey for its PRF output: whole sign-ins with
// a software passkey against a stand-in chain. No node, no network.

import { runInNewContext } from 'node:vm'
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
  type CofferdamProvider,
  type PasskeySignatureScheme,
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

function nativeProvider(signer: PasskeySigner, over: { accountAddress?: string } = {}) {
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
    ...over,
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
    ['32 characters of text', { prf: { first: 'k'.repeat(32) } }],
    ['a list of 32 numbers', { prf: { first: Array.from({ length: 32 }, () => 1) } }],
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

  it.each([
    ['of the wrong length', () => new Uint8Array(31).fill(1)],
    ["from another JavaScript realm", () => runInNewContext('new Uint8Array(32).fill(1)') as Uint8Array],
  ])('an output %s is refused and overwritten', async (_name, make) => {
    const first = make()
    const { signer } = passkey((a) => ({ ...a, extensions: { prf: { first } } }))
    const response = await nativeProvider(signer).signIn({ session: await session() })
    expect(response).not.toHaveProperty('prf')
    expect([...first].every((b) => b === 0)).toBe(true)
  })

  it('reads the output once, so what it checked is what it returns', async () => {
    const good = new Uint8Array(32).fill(1)
    let reads = 0
    const base = passkey().signer
    const signer: PasskeySigner = {
      scheme: 'webauthn',
      publicKey: () => base.publicKey(),
      sign: (digest) => base.sign(digest),
      signWithPrf: async (digest) => ({
        signature: await base.sign(digest),
        prf: {
          get first() {
            return reads++ === 0 ? good : new Uint8Array(5)
          },
        },
      }),
    }
    const response = await nativeProvider(signer).signIn({ session: await session() })
    expect(response.prf!.first).toBe(good)
  })

  it.each([
    ['fast', 'slow'],
    ['slow', 'fast'],
  ] as const)('a request that turns from %s to %s while the public key is on its way stays what it was', async (from, to) => {
    const request = await session({ tier: from, ttlMs: 60_000 })
    const { signer, prompts } = passkey()
    const late: PasskeySigner = {
      scheme: 'webauthn',
      publicKey: async () => {
        await Promise.resolve()
        request.tier = to
        return signer.publicKey()
      },
      sign: (digest) => signer.sign(digest),
      signWithPrf: (digest, prf) => signer.signWithPrf(digest, prf),
    }
    // A pinned account: the public key is first read for the token.
    const response = await nativeProvider(late, { accountAddress: ACCOUNT }).signIn({ session: request })
    expect(request.tier).toBe(to)
    await expectSession(response, { ...request, tier: from })
    expect(prompts.map((p) => p.length)).toEqual([from === 'fast' ? 2 : 1])
    expect('prf' in response).toBe(from === 'fast')
  })

  it('names the scheme the signer settled on while signing, with the request as without', async () => {
    for (const prf of [undefined, { first: COFFERDAM_PRF_SALT }]) {
      const base = passkey().signer
      let scheme: PasskeySignatureScheme = 'p256'
      const settled = <T,>(answer: T): T => {
        scheme = 'webauthn'
        return answer
      }
      const signer: PasskeySigner = {
        get scheme() {
          return scheme
        },
        publicKey: () => base.publicKey(),
        sign: async (digest) => settled(await base.sign(digest)),
        signWithPrf: async (digest, request) => settled(await base.signWithPrf(digest, request)),
      }
      const request = await session({ prf })
      const response = await nativeProvider(signer).signIn({ session: request })
      await expectSession(response, request)
      expect(decodeAndVerifySessionAttestationV2(response.attestation).alg).toBe('webauthn')
    }
  })

  it('overwrites the output when the sign-in fails after the signature', async () => {
    const { signer, answers } = passkey()
    const failing: PasskeySigner = {
      get scheme(): PasskeySignatureScheme {
        throw new Error('no scheme')
      },
      publicKey: () => signer.publicKey(),
      sign: (digest) => signer.sign(digest),
      signWithPrf: (digest, prf) => signer.signWithPrf(digest, prf),
    }
    const error = (await nativeProvider(failing)
      .signIn({ session: await session() })
      .catch((e: unknown) => e)) as Error
    expect(error.message).toBe('no scheme')
    expect(answers.map(hex)).toEqual(['00'.repeat(32)])
  })
})

describe('Cofferdam.signIn with a PRF request', () => {
  const wrap = (provider: CofferdamProvider) =>
    new Cofferdam({ scope: 'test', scopeDisplayName: 'Test', network: 'testnet', provider })

  it('does not ask the passkey, and leaves the caller’s request as it was', async () => {
    const { signer, prompts, answers } = passkey()
    const cofferdam = wrap(nativeProvider(signer))
    const request = await session({ audience: 'someone', ttlMs: 60_000 })
    const before = { ...request }
    const response = await cofferdam.signIn({ policy: { session: request } })

    expect(prompts.map((p) => p.length)).toEqual([1])
    expect(answers).toEqual([])
    expect(request).toEqual(before)
    for (const kept of [response, cofferdam.getSession()!]) {
      expect(kept).not.toHaveProperty('prf')
      const att = decodeAndVerifySessionAttestationV2(kept.attestation, { audience: 'someone' })
      expect(att.expiresAt - att.issuedAt).toBe(60_000)
      expect(att.cnf.jkt).toBe(jwkThumbprint(await request.deviceKey.publicKey()))
    }
  })

  it('removes and overwrites an output that a provider answers anyway', async () => {
    const { signer, answers } = passkey()
    const native = nativeProvider(signer)
    const request = await session()
    const cofferdam = wrap({ mode: 'testnet', signIn: () => native.signIn({ session: request }) })
    const response = await cofferdam.signIn()

    expect(answers.map(hex)).toEqual(['00'.repeat(32)])
    for (const kept of [response, cofferdam.getSession()!]) {
      expect(kept).not.toHaveProperty('prf')
      expectNoKey(kept)
      await expectSession(kept, request)
    }
  })

  it('hands on a provider’s own object when there is no output in it', async () => {
    class Answer {
      appPseudonym = 'pseudo'
      accountAddress = ACCOUNT
      verified = false
      verifiedClaims = null
      scopeKey = 'scope'
      get sessionToken() {
        return 'token'
      }
      get attestation() {
        return 'attested'
      }
    }
    const answer: SignInResponse = new Answer()
    const cofferdam = wrap({ mode: 'testnet', signIn: async () => answer })
    const response = await cofferdam.signIn()
    expect(response).toBe(answer)
    expect(cofferdam.getSession()).toBe(answer)
    expect([response.sessionToken, response.attestation]).toEqual(['token', 'attested'])
  })
})
