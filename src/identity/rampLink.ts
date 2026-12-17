// The ramp-link statement (workspace decision 0100 rule 5). PROPOSED: the
// type is not frozen, and nothing live depends on it.
//
// Before a ramp (Pods, Coinbase Onramp) sends money to a one-time funding
// address, the person proves the address is theirs. Two keys sign one EIP-712
// message: the handle key, and the address's own ephemeral key r (decision
// 0083 rule 3 as 0086 amends it for a self-derived address). The plane checks
// P = S + h·G from the signed meta-address and h. It cannot check that h is the
// hash of r·V (no viewing key leaves the device), so the ephemeral signature
// alone ties nothing to the address, nor that the signer holds the spending
// key: the statement proves an address under the handle's published
// meta-address. `signRampLink` checks h and the account itself, since phrase
// recovery derives h again and could not find an address made from another.
//
// The domain is its own (`CofferdamRampLink`), on the chain the money lands
// on, so the statement replays as no other Cofferdam message (`RegisterAddress`
// and the handshake among them) and none replays as it. `providerRef` is the
// reference as sent to the provider, so a test order's never proves a live one.
//
// `person` is the plane's keyed commitment to the account's Work pseudonym for
// this provider: it hands the commitment over and recomputes it. `anchor` and
// `handleChainId` name the handle registry the handle is in, since a serial
// alone does not survive an anchor's redeploy.

import { getAddress, hexlify, recoverAddress, SigningKey, TypedDataEncoder, ZeroAddress, type TypedDataDomain, type TypedDataField } from 'ethers'
import { generateStealthAddress, secp256k1Address, type OneTimeAccountFactory } from './stealth.js'

/** The EIP-712 domain name of the statement, and its version. */
export const RAMP_LINK_DOMAIN_NAME = 'CofferdamRampLink'
export const RAMP_LINK_DOMAIN_VERSION = '1'

const f = (name: string, type: string): TypedDataField => ({ name, type })

/** The statement's one primary type. */
export const RAMP_LINK_TYPES = Object.freeze({
  RampLink: [
    f('role', 'string'),
    f('account', 'address'),
    f('ephemeralPublicKey', 'bytes'),
    f('sharedSecretHash', 'bytes32'),
    f('metaAddress', 'bytes'),
    f('handleChainId', 'uint64'),
    f('anchor', 'address'),
    f('handleId', 'bytes32'),
    f('serial', 'uint64'),
    f('person', 'bytes32'),
    f('provider', 'string'),
    f('providerRef', 'string'),
    f('test', 'bool'),
    f('nonce', 'bytes32'),
    f('expiresAt', 'uint64'),
  ],
} satisfies Record<string, TypedDataField[]>)

/** What both keys sign. */
export interface RampLink {
  /** What the address is for: `funding`, the one role there is. */
  role: string
  /** The one-time funding address. */
  account: string
  /** R, 33 bytes compressed, 0x hex. */
  ephemeralPublicKey: string
  /** h, 32 bytes, 0x hex. */
  sharedSecretHash: string
  /** The handle's current meta-address, 66 bytes, 0x hex. */
  metaAddress: string
  /** The chain the handle's anchor is on, and the anchor. */
  handleChainId: bigint | number
  anchor: string
  handleId: string
  serial: bigint | number
  /** The plane's commitment to the account's Work pseudonym for this provider, 32 bytes, 0x hex. */
  person: string
  /** The ramp, e.g. `cdp-onramp`. */
  provider: string
  /** The provider's reference for this person, as sent to it. */
  providerRef: string
  /** Whether the order charges nobody. */
  test: boolean
  /** 32 random bytes, 0x hex, taken once. */
  nonce: string
  /** Seconds since the epoch, at most ten minutes ahead. */
  expiresAt: bigint | number
}

/** The two signatures of a statement, 65 bytes each, 0x hex. */
export interface RampLinkSignatures {
  handleSignature: string
  ephemeralSignature: string
}

const FIELDS = RAMP_LINK_TYPES.RampLink.map((x) => x.name)
// Lower-case hex, the form the plane reads; an address in either of its forms.
const SHAPE: Record<string, RegExp> = {
  role: /^funding$/,
  ephemeralPublicKey: /^0x0[23][0-9a-f]{64}$/,
  sharedSecretHash: /^0x[0-9a-f]{64}$/,
  metaAddress: /^0x0[23][0-9a-f]{64}0[23][0-9a-f]{64}$/,
  handleId: /^0x[0-9a-f]{64}$/,
  person: /^0x[0-9a-f]{64}$/,
  provider: /^[a-z0-9-]{1,32}$/,
  providerRef: /^[A-Za-z0-9._-]{1,128}$/,
  nonce: /^0x[0-9a-f]{64}$/,
}
const ADDRESSES = ['account', 'anchor']

function isAddressValue(v: unknown): boolean {
  // ethers' own error for a bad checksum quotes the address.
  try {
    return typeof v === 'string' && /^0x[0-9a-fA-F]{40}$/.test(v) && getAddress(v) !== ZeroAddress
  } catch {
    return false
  }
}

const MAX_UINT64 = (1n << 64n) - 1n

/** Throws on a statement of another shape, naming the field and never its value. */
export function checkRampLink(link: RampLink): void {
  const fields = link as unknown as Record<string, unknown>
  for (const key of Object.keys(fields)) if (!FIELDS.includes(key)) throw new Error('rampLink: an unknown field')
  for (const name of FIELDS) {
    const value = Object.prototype.hasOwnProperty.call(fields, name) ? fields[name] : undefined
    const shape = SHAPE[name]
    const ok = ADDRESSES.includes(name)
      ? isAddressValue(value)
      : name === 'test'
        ? typeof value === 'boolean'
        : shape
          ? typeof value === 'string' && shape.test(value)
          : (typeof value === 'bigint' || (typeof value === 'number' && Number.isSafeInteger(value))) && BigInt(value) >= 0n && BigInt(value) <= MAX_UINT64
    if (!ok) throw new Error(`rampLink: bad ${name}`)
  }
}

/**
 * The statement's domain.
 *
 * @param chainId - The chain the money lands on, whatever chain the session is on.
 */
export function rampLinkDomain(chainId: number): TypedDataDomain {
  if (!Number.isSafeInteger(chainId) || chainId <= 0) throw new Error('rampLink: bad chainId')
  return { name: RAMP_LINK_DOMAIN_NAME, version: RAMP_LINK_DOMAIN_VERSION, chainId }
}

/** The EIP-712 digest both keys sign, 0x-prefixed 32 bytes. */
export function rampLinkDigest(chainId: number, link: RampLink): string {
  checkRampLink(link)
  return TypedDataEncoder.hash(rampLinkDomain(chainId), RAMP_LINK_TYPES, link)
}

/**
 * Sign a statement with the handle key and the address's ephemeral key
 * (`deriveSelfEphemeralKey`). It signs nothing blind: the handle key is
 * `owner`'s, and the statement's R, h and account are what this ephemeral key
 * derives from its meta-address under `factory`.
 *
 * @throws When any of them is not, naming which and never a value.
 */
export function signRampLink(input: {
  chainId: number
  link: RampLink
  /** The handle's owner, as the anchor records it. */
  owner: string
  factory: OneTimeAccountFactory
  handlePrivateKey: Uint8Array
  ephemeralPrivateKey: Uint8Array
}): RampLinkSignatures {
  const { link, chainId } = input
  const digest = rampLinkDigest(chainId, link)
  if (secp256k1Address(input.handlePrivateKey).toLowerCase() !== input.owner.toLowerCase()) throw new Error('rampLink: the handle key is not the owner')
  const derived = generateStealthAddress(link.metaAddress, input.factory, input.ephemeralPrivateKey)
  if (hexlify(derived.ephemeralPublicKey) !== link.ephemeralPublicKey) throw new Error("rampLink: the ephemeral key is not the statement's")
  if (hexlify(derived.sharedSecretHash) !== link.sharedSecretHash) throw new Error("rampLink: the shared secret's hash is not this key's")
  if (derived.account.toLowerCase() !== link.account.toLowerCase()) throw new Error('rampLink: the account is not the one derived')
  return {
    handleSignature: new SigningKey(hexlify(input.handlePrivateKey)).sign(digest).serialized,
    ephemeralSignature: new SigningKey(hexlify(input.ephemeralPrivateKey)).sign(digest).serialized,
  }
}

/**
 * The addresses that signed a statement, each null for a malformed signature.
 * Alone they prove nothing: the caller compares them with the anchor's owner
 * and with the address of the statement's ephemeral public key.
 */
export function rampLinkSigners(chainId: number, link: RampLink, signatures: RampLinkSignatures): { handle: string | null; ephemeral: string | null } {
  const digest = rampLinkDigest(chainId, link)
  const recover = (signature: string): string | null => {
    try {
      return recoverAddress(digest, signature)
    } catch {
      return null
    }
  }
  return { handle: recover(signatures.handleSignature), ephemeral: recover(signatures.ephemeralSignature) }
}
