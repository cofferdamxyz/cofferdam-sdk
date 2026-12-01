import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { computeAddress, hexlify, id, TypedDataEncoder, verifyTypedData } from 'ethers'
import { describe, expect, it } from 'vitest'
import {
  checkRampLink,
  HANDLE_ANCHOR_DOMAIN_NAME,
  HANDLE_REGISTRY_DOMAIN_NAME,
  HANDLE_REGISTRY_TYPES,
  handleRegistryDomain,
  handshakeDomain,
  RAMP_LINK_DOMAIN_NAME,
  RAMP_LINK_TYPES,
  rampLinkDigest,
  rampLinkDomain,
  rampLinkSigners,
  signRampLink,
  verifyStealthRegistration,
  type RampLink,
} from '../src/index.js'
import { buildRampLinkFixture, RAMP_FIXTURE_CHAIN_ID, rampFixtureKeys } from './fixtures/buildRampLinkFixture.js'
import { FIXTURE_ONE_TIME_FACTORY } from './fixtures/oneTimeFactory.js'

// The ramp-link statement (workspace decision 0100 rule 5), proposed.
// Rewrite the shared fixture with: WRITE_RAMP_LINK_FIXTURE=1 yarn test rampLink
const PATH = fileURLToPath(new URL('./fixtures/rampLink.json', import.meta.url))
const built = buildRampLinkFixture()
if (process.env.WRITE_RAMP_LINK_FIXTURE === '1') writeFileSync(PATH, JSON.stringify(built, null, 2) + '\n')

const { keys, other, ephemeral } = rampFixtureKeys()
const link = built.link
const sign = (l: RampLink, chainId = RAMP_FIXTURE_CHAIN_ID) =>
  signRampLink({ chainId, link: l, handlePrivateKey: keys.handleKey.privateKey, ephemeralPrivateKey: ephemeral })

describe('rampLink.json', () => {
  it('is what the SDK builds today', () => {
    expect(existsSync(PATH)).toBe(true)
    expect(JSON.parse(readFileSync(PATH, 'utf8'))).toEqual(JSON.parse(JSON.stringify(built)))
  })

  it('pins the type, the domain and the digest as ethers computes them', () => {
    expect(built.type.typeHash).toBe(id(built.type.typeString))
    expect(built.type.typeString).toBe(TypedDataEncoder.from({ RampLink: [...RAMP_LINK_TYPES.RampLink] }).encodeType('RampLink'))
    expect(built.digest).toBe(TypedDataEncoder.hash(rampLinkDomain(8453), RAMP_LINK_TYPES, link))
  })

  it('names an address of the meta-address, signed by its handle and ephemeral keys', () => {
    expect(verifyStealthRegistration({ account: link.account, metaAddress: link.metaAddress, sharedSecretHash: Buffer.from(link.sharedSecretHash.slice(2), 'hex'), factory: FIXTURE_ONE_TIME_FACTORY })).toBe(true)
    expect(rampLinkSigners(8453, link, built.signatures)).toEqual({ handle: keys.handleKey.address, ephemeral: computeAddress(hexlify(ephemeral)) })
    expect(verifyTypedData(rampLinkDomain(8453), RAMP_LINK_TYPES, link, built.signatures.handleSignature)).toBe(keys.handleKey.address)
  })
})

describe('the statement', () => {
  it('binds every field and the chain', () => {
    const changed: Record<keyof RampLink, unknown> = {
      account: '0x1111111111111111111111111111111111111111',
      ephemeralPublicKey: hexlify(other.handleKey.publicKey),
      sharedSecretHash: '0x' + '11'.repeat(32),
      metaAddress: hexlify(other.metaAddress),
      handleId: '0x' + '22'.repeat(32),
      serial: 2,
      person: '0x' + '33'.repeat(32),
      provider: 'pods',
      providerRef: '00000000-0000-4000-8000-000000000000',
      nonce: '0x' + '44'.repeat(32),
      expiresAt: 1_900_000_001,
    }
    expect(Object.keys(changed).sort()).toEqual(RAMP_LINK_TYPES.RampLink.map((x) => x.name).sort())
    const digests = new Set([built.digest, rampLinkDigest(84532, link)])
    for (const [k, v] of Object.entries(changed)) digests.add(rampLinkDigest(8453, { ...link, [k]: v }))
    expect(digests.size).toBe(2 + Object.keys(changed).length)
    // A signature over one proves nothing of another.
    expect(rampLinkSigners(84532, link, built.signatures).handle).not.toBe(keys.handleKey.address)
  })

  it('replays as no other message: its domain and type are its own', () => {
    expect(new Set([RAMP_LINK_DOMAIN_NAME, HANDLE_ANCHOR_DOMAIN_NAME, HANDLE_REGISTRY_DOMAIN_NAME, handshakeDomain(8453).name]).size).toBe(4)
    expect(Object.keys(HANDLE_REGISTRY_TYPES)).not.toContain('RampLink')
    expect(TypedDataEncoder.hashDomain(rampLinkDomain(8453))).not.toBe(TypedDataEncoder.hashDomain(handleRegistryDomain(8453)))
  })

  it('signs only with the ephemeral key it names', () => {
    expect(() => signRampLink({ chainId: 8453, link, handlePrivateKey: keys.handleKey.privateKey, ephemeralPrivateKey: other.handleKey.privateKey })).toThrow(/ephemeral key/)
    expect(sign(link)).toEqual(built.signatures)
  })

  it('refuses another shape by field, never by value', () => {
    const bad: [string, unknown][] = [
      ['account', '0x12'], ['ephemeralPublicKey', '0x04' + '11'.repeat(64)], ['sharedSecretHash', '0x'], ['metaAddress', '0x02'],
      ['handleId', 'ana'], ['serial', -1], ['serial', 1.5], ['serial', 1n << 64n], ['serial', '1'], ['person', ''], ['provider', 'CDP Onramp'],
      ['provider', ''], ['providerRef', 'has space'], ['providerRef', 'x'.repeat(129)], ['nonce', '0x11'], ['expiresAt', undefined],
    ]
    for (const [k, v] of bad) expect(() => checkRampLink({ ...link, [k]: v } as RampLink)).toThrow(new RegExp(`^rampLink: bad ${k}$`))
    expect(() => checkRampLink({ ...link, extra: 1 } as RampLink)).toThrow(/unknown field/)
    for (const id of [0, -1, 1.5, NaN]) expect(() => rampLinkDomain(id)).toThrow(/chainId/)
  })

  it('answers null for a malformed signature', () => {
    expect(rampLinkSigners(8453, link, { handleSignature: '0x', ephemeralSignature: '0x' + '00'.repeat(65) })).toEqual({ handle: null, ephemeral: null })
  })
})
