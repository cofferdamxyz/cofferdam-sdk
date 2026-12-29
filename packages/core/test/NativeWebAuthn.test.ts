// Tests for the WebAuthn passkey path: the SDK's WebAuthn assertion encoding +
// NativeAccountProvider driving a real-passkey-shaped account on-chain.
//
// Unit tests run anywhere. The integration block needs base-anvil at :8545
// with the ERC-4337 stack + WebAuthnPasskeyAuthority deployed (yarn
// deploy:local). It skips gracefully if not.

import * as fs from 'node:fs'
import * as path from 'node:path'
import { runInNewContext } from 'node:vm'
import { describe, expect, it, beforeAll } from 'vitest'
import { p256 } from '@noble/curves/p256'
import { keccak256, toUtf8Bytes, getBytes } from 'ethers'
import { JsonRpcProvider, Wallet as EthWallet, Contract as EthContract } from 'ethers'

import {
  NativeAccountProvider,
  WebAuthnPasskeySigner,
  softwareWebAuthnAuthenticator,
  softwareWebAuthnPublicKey,
  encodeWebAuthnInnerSignature,
  verifyWebAuthnAssertion,
  p256PublicKeyFromDer,
  derSignatureToRS,
  encodePasskeyConfig,
} from '../src/index.js'
import { NO_PERMISSION, PERMISSION_TUPLE } from '../src/index.js'

const RPC_URL = 'http://127.0.0.1:8545'
const CHAIN_ID = 31337
const DEPLOYER_PK = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80'

// ── Unit ─────────────────────────────────────────────────────────────────────

describe('WebAuthn assertion encoding', () => {
  const priv = p256.utils.randomPrivateKey()

  it('softwareWebAuthnPublicKey matches p256.getPublicKey coordinates', () => {
    const pub = softwareWebAuthnPublicKey(priv)
    const raw = p256.getPublicKey(priv, false)
    expect(pub.qx).toBe('0x' + Buffer.from(raw.slice(1, 33)).toString('hex'))
    expect(pub.qy).toBe('0x' + Buffer.from(raw.slice(33, 65)).toString('hex'))
  })

  it('encodes a synthesised assertion into a decodable WebAuthnAuth blob', async () => {
    const authn = softwareWebAuthnAuthenticator(priv)
    const challenge = getBytes(keccak256(toUtf8Bytes('digest-1')))
    const assertion = await authn.authenticate(challenge)
    const inner = encodeWebAuthnInnerSignature(assertion)
    // 6-field ABI tuple: r, s, challengeIndex, typeIndex, authenticatorData, clientDataJSON.
    expect(inner.startsWith('0x')).toBe(true)
    expect(inner.length).toBeGreaterThan(2 + 6 * 64)
    // clientDataJSON must embed the base64url challenge so the indices are valid.
    const json = typeof assertion.clientDataJSON === 'string' ? assertion.clientDataJSON : ''
    expect(json).toContain('"type":"webauthn.get"')
    expect(json).toContain('"challenge":"')
  })

  it('derSignatureToRS yields low-s 32-byte r/s', async () => {
    const authn = softwareWebAuthnAuthenticator(priv)
    const assertion = await authn.authenticate(getBytes(keccak256(toUtf8Bytes('d2'))))
    const { r, s } = derSignatureToRS(assertion.signature)
    expect(r).toMatch(/^0x[0-9a-f]{64}$/)
    expect(s).toMatch(/^0x[0-9a-f]{64}$/)
    expect(BigInt(s) <= p256.CURVE.n / 2n).toBe(true)
  })

  it('p256PublicKeyFromDer round-trips a DER SPKI public key', () => {
    // Build a DER SPKI: fixed P-256 prefix + uncompressed point.
    const point = p256.getPublicKey(priv, false) // 0x04 || X || Y
    const SPKI_PREFIX = Uint8Array.from([
      0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
      0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ])
    const der = new Uint8Array(SPKI_PREFIX.length + point.length)
    der.set(SPKI_PREFIX, 0)
    der.set(point, SPKI_PREFIX.length)
    const pub = p256PublicKeyFromDer(der)
    expect(pub).toEqual(softwareWebAuthnPublicKey(priv))
  })

  // Computed with Python's hmac and hashlib, not with this code:
  // HMAC(HMAC(07 x 32, "cofferdam-software-prf-v1"), SHA-256("WebAuthn PRF" || 00 || 11 x 32)).
  const PRF_VECTOR = 'fd0fdafb93e054bebf42d961cd3bae42063b62b33d0970288e10bcdec7f8c863'

  it('the software passkey answers the PRF extension only when asked, by the WebAuthn construction', async () => {
    const authn = softwareWebAuthnAuthenticator(new Uint8Array(32).fill(7))
    const challenge = getBytes(keccak256(toUtf8Bytes('d3')))
    const asked = await authn.authenticate(challenge, { prf: { first: new Uint8Array(32).fill(0x11) } })
    expect(Buffer.from(asked.extensions!.prf!.first).toString('hex')).toBe(PRF_VECTOR)
    expect(await authn.authenticate(challenge)).not.toHaveProperty('extensions')
    expect(await authn.authenticate(challenge, {})).not.toHaveProperty('extensions')
  })

  it('the encoded signature ignores the extensions', async () => {
    const assertion = await softwareWebAuthnAuthenticator(priv).authenticate(getBytes(keccak256(toUtf8Bytes('d4'))))
    const withPrf = { ...assertion, extensions: { prf: { first: new Uint8Array(32).fill(0xa5) } } }
    expect(encodeWebAuthnInnerSignature(withPrf)).toBe(encodeWebAuthnInnerSignature(assertion))
  })

  it('WebAuthnPasskeySigner.sign asks for no extension; signWithPrf asks once and returns both', async () => {
    const calls: unknown[][] = []
    const inner = softwareWebAuthnAuthenticator(priv)
    const signer = new WebAuthnPasskeySigner(softwareWebAuthnPublicKey(priv), {
      authenticate: (...args) => {
        calls.push(args)
        return inner.authenticate(...args)
      },
    })
    const digest = getBytes(keccak256(toUtf8Bytes('d5')))
    await signer.sign(digest)
    expect(calls).toEqual([[digest]])

    const first = new Uint8Array(32).fill(0x11)
    const out = await signer.signWithPrf(digest, { first })
    expect(calls).toHaveLength(2)
    expect(calls[1]).toEqual([digest, { prf: { first } }])
    expect(verifyWebAuthnAssertion(out.signature, digest, softwareWebAuthnPublicKey(priv))).toBe(true)
    expect(out.prf!.first).toHaveLength(32)
  })

  it('signWithPrf overwrites an output it cannot return, and its error does not carry it', async () => {
    const digest = getBytes(keccak256(toUtf8Bytes('d6')))
    const answer = await softwareWebAuthnAuthenticator(priv).authenticate(digest)
    const first = new Uint8Array(32).fill(0xa5)
    const second = new Uint8Array(32).fill(0xa6)
    const signer = (over: object) =>
      new WebAuthnPasskeySigner(softwareWebAuthnPublicKey(priv), {
        authenticate: async () => ({ ...answer, extensions: { prf: { first, second } }, ...over }),
      })

    // `second` was never asked for: it goes nowhere.
    const out = await signer({}).signWithPrf(digest, { first: new Uint8Array(32) })
    expect(out.prf).toEqual({ first })
    expect(out.prf!.first).toBe(first)
    expect(second).toEqual(new Uint8Array(32))

    const error = (await signer({ clientDataJSON: '{}' })
      .signWithPrf(digest, { first: new Uint8Array(32) })
      .catch((e: unknown) => e)) as Error
    expect(error.message).toContain('clientDataJSON missing')
    expect(String(error.stack)).not.toContain('a5'.repeat(32))
    expect(first).toEqual(new Uint8Array(32))
  })

  /** What `signWithPrf` returns for these extension results. */
  async function withPrf(prf: object) {
    const digest = getBytes(keccak256(toUtf8Bytes('d7')))
    const answer = await softwareWebAuthnAuthenticator(priv).authenticate(digest)
    const signer = new WebAuthnPasskeySigner(softwareWebAuthnPublicKey(priv), {
      authenticate: async () => ({ ...answer, extensions: { prf } }) as typeof answer,
    })
    return signer.signWithPrf(digest, { first: new Uint8Array(32) })
  }

  it('overwriting an unasked second output never touches the bytes it returns', async () => {
    const same = new Uint8Array(32).fill(0xa5)
    expect((await withPrf({ first: same, second: same })).prf!.first).toEqual(new Uint8Array(32).fill(0xa5))

    // first, then second: [firstAt, firstAt + 32) and [secondAt, secondAt + 32) of one buffer of 64.
    for (const [firstAt, secondAt] of [[0, 16], [16, 0], [0, 32], [32, 0]] as const) {
      const all = new Uint8Array(64).fill(0xa5)
      const first = all.subarray(firstAt, firstAt + 32)
      const second = all.subarray(secondAt, secondAt + 32)
      expect((await withPrf({ first, second })).prf!.first).toBe(first)
      const expected = Array.from({ length: 64 }, (_, i) =>
        i >= secondAt && i < secondAt + 32 && !(i >= firstAt && i < firstAt + 32) ? 0 : 0xa5,
      )
      expect([...all]).toEqual(expected)
    }

    // A view inside the output and one around it.
    const around = new Uint8Array(64).fill(0xa5)
    const middle = around.subarray(16, 48)
    await withPrf({ first: middle, second: middle.subarray(8, 16) })
    expect([...around]).toEqual(Array.from({ length: 64 }, () => 0xa5))
    await withPrf({ first: middle, second: around })
    expect([...around]).toEqual(Array.from({ length: 64 }, (_, i) => (i >= 16 && i < 48 ? 0xa5 : 0)))
  })

  it('signWithPrf returns only 32 bytes of its own realm, and overwrites any other byte view', async () => {
    const foreign = runInNewContext('new Uint8Array(32).fill(1)') as Uint8Array
    for (const first of [new Uint8Array(31).fill(1), foreign]) {
      expect(await withPrf({ first })).not.toHaveProperty('prf')
      expect([...first].every((b) => b === 0)).toBe(true)
    }
    expect(await withPrf({ first: 'k'.repeat(32) })).not.toHaveProperty('prf')
  })

  it('a view whose buffer was transferred away is no answer, never an error', async () => {
    const gone = <T extends ArrayBufferView>(view: T): T => {
      structuredClone(view.buffer, { transfer: [view.buffer as ArrayBuffer] })
      return view
    }
    const good = new Uint8Array(32).fill(0xa5)
    for (const view of [() => new Uint8Array(32).fill(1), () => new DataView(new ArrayBuffer(32))]) {
      expect(await withPrf({ first: gone(view()) })).not.toHaveProperty('prf')
      expect((await withPrf({ first: good, second: gone(view()) })).prf!.first).toBe(good)
    }
  })

  it('an output that was already overwritten and is answered again is no answer', async () => {
    const first = new Uint8Array(32).fill(0xa5)
    expect((await withPrf({ first })).prf!.first).toBe(first)
    first.fill(0)
    expect(await withPrf({ first })).not.toHaveProperty('prf')
    first[31] = 1
    expect((await withPrf({ first })).prf!.first).toBe(first)
  })

  it('signWithPrf overwrites the output when reading the second one throws', async () => {
    const first = new Uint8Array(32).fill(0xa5)
    const prf = {
      first,
      get second(): Uint8Array {
        throw new Error('no second')
      },
    }
    await expect(withPrf(prf)).rejects.toThrow('no second')
    expect(first).toEqual(new Uint8Array(32))
  })
})

// ── Integration ───────────────────────────────────────────────────────────────

interface NativeWebAuthnDeployment {
  factory: string
  paymaster: string
  webauthnModule: string
}

function loadDeployment(): NativeWebAuthnDeployment | null {
  const p = path.resolve(
    new URL(import.meta.url).pathname,
    '..', '..', '..', '..', '..',
    'base-contracts', 'deployments', 'localhost.json',
  )
  if (!fs.existsSync(p)) return null
  const raw = JSON.parse(fs.readFileSync(p, 'utf8'))
  const factory = raw.CofferdamAccountFactory4337?.address
  const paymaster = raw.CofferdamPaymaster?.address
  const webauthnModule = raw.WebAuthnPasskeyAuthority?.address
  if (!factory || !paymaster || !webauthnModule) return null
  return { factory, paymaster, webauthnModule }
}

async function nodeReachable(): Promise<boolean> {
  try {
    const r = await fetch(RPC_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', method: 'eth_chainId', params: [], id: 1 }),
    })
    const body = (await r.json()) as { result?: string }
    return body.result?.toLowerCase() === '0x' + CHAIN_ID.toString(16)
  } catch {
    return false
  }
}

const FORCE = process.env.COFFERDAM_LOCAL_INTEGRATION === '1'
const FACTORY_ABI: string[] = [
  `function getAddress(address initialModule, bytes initialConfig, ${PERMISSION_TUPLE} initialPermission, bytes32 salt) view returns (address)`,
]

describe('NativeAccountProvider with WebAuthn passkey (integration)', () => {
  let dep: NativeWebAuthnDeployment
  let skip = false

  beforeAll(async () => {
    const d = loadDeployment()
    const node = await nodeReachable()
    if (!d || !node) {
      skip = true
      const reason = !node
        ? `base-anvil not reachable at ${RPC_URL}`
        : 'WebAuthn ERC-4337 stack missing from localhost.json — run yarn deploy:local'
      if (FORCE) throw new Error(`[NativeWebAuthn integration] ${reason}`)
      console.warn(`[NativeWebAuthn integration] skipping: ${reason}`)
      return
    }
    dep = d
  })

  function mkProvider(userId: string) {
    // Deterministic P-256 key per user so the counterfactual is stable.
    const priv = getBytes(keccak256(toUtf8Bytes(`webauthn-test-key:${userId}`)))
    const signer = new WebAuthnPasskeySigner(
      softwareWebAuthnPublicKey(priv),
      softwareWebAuthnAuthenticator(priv),
    )
    const provider = new NativeAccountProvider({
      scope: 'offshoresync',
      rpcUrl: RPC_URL,
      chainId: CHAIN_ID,
      contracts: {
        factory: dep.factory,
        paymaster: dep.paymaster,
        passkeyModule: dep.webauthnModule,
      },
      userId,
      signer,
      deployerPrivateKey: DEPLOYER_PK,
      usePaymaster: true,
    })
    return { provider, priv }
  }

  it('counterfactual matches the factory for the WebAuthn module + pubkey config', async () => {
    if (skip) return
    const userId = `wa-cf-${Date.now()}`
    const { provider, priv } = mkProvider(userId)
    const addr = await provider.getAccountAddress()

    const salt = keccak256(toUtf8Bytes(`cofferdam-native-account|${userId}`))
    const config = encodePasskeyConfig(softwareWebAuthnPublicKey(priv))
    const chain = new JsonRpcProvider(RPC_URL)
    const factory = new EthContract(dep.factory, FACTORY_ABI as unknown as string[], chain)
    const onchain: string = await factory.getFunction('getAddress')(dep.webauthnModule, config, NO_PERMISSION, salt)
    expect(addr.toLowerCase()).toBe(onchain.toLowerCase())
  }, 30_000)

  it('deploys + runs a WebAuthn-authorised paymaster-sponsored tx from zero balance', async () => {
    if (skip) return
    const { provider } = mkProvider(`wa-send-${Date.now()}`)
    const session = await provider.signIn({})
    expect(session.authority).toEqual({ kind: 'passkey', tier: 'high' })

    const accountAddress = session.accountAddress
    await provider.ensureDeployed()
    expect(await provider.isDeployed()).toBe(true)

    const chain = new JsonRpcProvider(RPC_URL)
    const deployer = new EthWallet(DEPLOYER_PK, chain)
    await (await deployer.sendTransaction({ to: dep.paymaster, value: 1_000_000_000_000_000_000n })).wait()

    expect(await chain.getBalance(accountAddress)).toBe(0n)
    const receipt = await provider.sendTransaction({ to: accountAddress, value: 0n })
    expect(receipt.status).toBe(1)
    expect(await chain.getBalance(accountAddress)).toBe(0n)
  }, 90_000)
})
