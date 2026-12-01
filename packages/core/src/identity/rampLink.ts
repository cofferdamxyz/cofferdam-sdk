// The ramp-link statement (workspace decision 0100 rule 5). PROPOSED: the
// type is not frozen, and nothing live depends on it.
//
// Before a ramp (Pods, Coinbase Onramp) sends money to a one-time funding
// address, the person proves the address is theirs. Two keys sign one EIP-712
// message: the handle key, and the address's own ephemeral key r (decision
// 0083 rule 3 as 0086 amends it for a self-derived address). The plane checks
// P = S + h·G from the signed meta-address and h; that h is the hash of r·V
// it cannot check, since no viewing key leaves the device, and a wrong h only
// hides the address from its owner's own scan.
//
// The domain is its own (`CofferdamRampLink`), on the chain the money lands
// on, so the statement replays as no other Cofferdam message (`RegisterAddress`
// and the handshake among them) and none replays as it. `providerRef` is the
// reference as sent to the provider, so a test order's never proves a live one.
//
// `person` is the plane's commitment to the account's Work pseudonym, which
// the plane keeps: it hands the commitment over and recomputes it.

import { hexlify, recoverAddress, SigningKey, TypedDataEncoder, type TypedDataDomain, type TypedDataField } from 'ethers'

/** The EIP-712 domain name of the statement, and its version. */
export const RAMP_LINK_DOMAIN_NAME = 'CofferdamRampLink'
export const RAMP_LINK_DOMAIN_VERSION = '1'

const f = (name: string, type: string): TypedDataField => ({ name, type })

/** The statement's one primary type. */
export const RAMP_LINK_TYPES = Object.freeze({
  RampLink: [
    f('account', 'address'),
    f('ephemeralPublicKey', 'bytes'),
    f('sharedSecretHash', 'bytes32'),
    f('metaAddress', 'bytes'),
    f('handleId', 'bytes32'),
    f('serial', 'uint64'),
    f('person', 'bytes32'),
    f('provider', 'string'),
    f('providerRef', 'string'),
    f('nonce', 'bytes32'),
    f('expiresAt', 'uint64'),
  ],
} satisfies Record<string, TypedDataField[]>)

/** What both keys sign. */
export interface RampLink {
  /** The one-time funding address. */
  account: string
  /** R, 33 bytes compressed, 0x hex. */
  ephemeralPublicKey: string
  /** h, 32 bytes, 0x hex. */
  sharedSecretHash: string
  /** The handle's current meta-address, 66 bytes, 0x hex. */
  metaAddress: string
  handleId: string
  serial: bigint | number
  /** The plane's commitment to the account's Work pseudonym, 32 bytes, 0x hex. */
  person: string
  /** The ramp, e.g. `cdp-onramp`. */
  provider: string
  /** The provider's reference for this person, as sent to it. */
  providerRef: string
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
const SHAPE: Record<string, RegExp> = {
  account: /^0x[0-9a-fA-F]{40}$/,
  ephemeralPublicKey: /^0x0[23][0-9a-fA-F]{64}$/,
  sharedSecretHash: /^0x[0-9a-fA-F]{64}$/,
  metaAddress: /^0x0[23][0-9a-fA-F]{64}0[23][0-9a-fA-F]{64}$/,
  handleId: /^0x[0-9a-fA-F]{64}$/,
  person: /^0x[0-9a-fA-F]{64}$/,
  provider: /^[a-z0-9-]{1,32}$/,
  providerRef: /^[A-Za-z0-9._-]{1,128}$/,
  nonce: /^0x[0-9a-fA-F]{64}$/,
}
const MAX_UINT64 = (1n << 64n) - 1n

/** Throws on a statement of another shape, naming the field and never its value. */
export function checkRampLink(link: RampLink): void {
  const fields = link as unknown as Record<string, unknown>
  for (const key of Object.keys(fields)) if (!FIELDS.includes(key)) throw new Error('rampLink: an unknown field')
  for (const name of FIELDS) {
    const value = Object.prototype.hasOwnProperty.call(fields, name) ? fields[name] : undefined
    const shape = SHAPE[name]
    const ok = shape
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
 * (`deriveSelfEphemeralKey`). Refuses an ephemeral key that is not the one the
 * statement names.
 */
export function signRampLink(input: { chainId: number; link: RampLink; handlePrivateKey: Uint8Array; ephemeralPrivateKey: Uint8Array }): RampLinkSignatures {
  const digest = rampLinkDigest(input.chainId, input.link)
  const ephemeral = new SigningKey(hexlify(input.ephemeralPrivateKey))
  if (ephemeral.compressedPublicKey.toLowerCase() !== input.link.ephemeralPublicKey.toLowerCase()) {
    throw new Error('rampLink: the ephemeral key is not the statement\'s')
  }
  return {
    handleSignature: new SigningKey(hexlify(input.handlePrivateKey)).sign(digest).serialized,
    ephemeralSignature: ephemeral.sign(digest).serialized,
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
