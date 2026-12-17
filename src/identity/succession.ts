// Copyright (c) 2026 Cofferdam Inc.
// SPDX-License-Identifier: Apache-2.0

/**
 * The succession statement (workspace decisions 0025 (3) and 0114, Q2): the
 * user's previous-generation account says, with its High passkey through
 * ERC-1271, that an account of the current generation succeeds it. The plane
 * re-points what it keys on the account (the handles map) from it, and
 * checks that the successor carries the same genesis passkey: the current
 * factory's `getAddress(module, config, no permission, salt)` for the
 * signing authority's module and config and the statement's salt must be
 * `successor`. Signed off-chain; nothing on-chain changes.
 *
 *   domain  EIP712Domain(name "Cofferdam Succession", version "1", chainId)
 *   message AccountSuccession(address previous, address successor,
 *           address successorFactory, bytes32 salt, uint256 authorityId,
 *           uint48 issuedAt)
 *
 * The previous account signs the digest the way it signs any ERC-1271 hash:
 * its authority signs `replaySafeHash(digest)`, the digest wrapped in
 * `CofferdamAccountMessage(bytes32 hash)` under the account's own domain
 * ("Cofferdam Account", "1", chainId, the account), and the signature is
 * `abi.encodePacked(uint256 authorityId, authoritySignature)`.
 */
import { getAddress, isHexString, TypedDataEncoder, type TypedDataField } from 'ethers'

export const SUCCESSION_DOMAIN_NAME = 'Cofferdam Succession'
export const SUCCESSION_DOMAIN_VERSION = '1'
export const SUCCESSION_PRIMARY_TYPE = 'AccountSuccession'

export const SUCCESSION_TYPES: Readonly<Record<typeof SUCCESSION_PRIMARY_TYPE, readonly TypedDataField[]>> = Object.freeze({
  AccountSuccession: Object.freeze([
    { name: 'previous', type: 'address' },
    { name: 'successor', type: 'address' },
    { name: 'successorFactory', type: 'address' },
    { name: 'salt', type: 'bytes32' },
    { name: 'authorityId', type: 'uint256' },
    { name: 'issuedAt', type: 'uint48' },
  ]),
})

export interface AccountSuccession {
  readonly previous: string
  readonly successor: string
  readonly successorFactory: string
  /** The CREATE2 salt both generations derive from (`keccak256("cofferdam-native-account|" + userId)`). */
  readonly salt: string
  /** The previous account's authority that signs: a High passkey, the genesis one for the same-passkey check. */
  readonly authorityId: bigint
  /** Unix seconds. */
  readonly issuedAt: number
}

/** The statement's EIP-712 digest. Throws on a malformed field. */
export function successionDigest(chainId: number, s: AccountSuccession): string {
  if (!isHexString(s.salt, 32)) throw new TypeError('[cofferdam-sdk] succession: salt is 32 bytes')
  if (!Number.isSafeInteger(s.issuedAt) || s.issuedAt < 0 || s.issuedAt >= 2 ** 48) {
    throw new RangeError('[cofferdam-sdk] succession: issuedAt is uint48 seconds')
  }
  if (s.authorityId < 0n) throw new RangeError('[cofferdam-sdk] succession: authorityId is a uint256')
  return TypedDataEncoder.hash(
    { name: SUCCESSION_DOMAIN_NAME, version: SUCCESSION_DOMAIN_VERSION, chainId },
    SUCCESSION_TYPES as unknown as Record<string, TypedDataField[]>,
    {
      previous: getAddress(s.previous),
      successor: getAddress(s.successor),
      successorFactory: getAddress(s.successorFactory),
      salt: s.salt,
      authorityId: s.authorityId,
      issuedAt: s.issuedAt,
    },
  )
}

/**
 * `CofferdamAccount4337.replaySafeHash(digest)` computed off-chain: the hash an
 * account's authority signs for ERC-1271.
 */
export function accountReplaySafeHash(chainId: number, account: string, digest: string): string {
  if (!isHexString(digest, 32)) throw new TypeError('[cofferdam-sdk] replaySafeHash: digest is 32 bytes')
  return TypedDataEncoder.hash(
    { name: 'Cofferdam Account', version: '1', chainId, verifyingContract: getAddress(account) },
    { CofferdamAccountMessage: [{ name: 'hash', type: 'bytes32' }] },
    { hash: digest },
  )
}

/** JSON wire form: the authority id as a decimal string. */
export interface AccountSuccessionJson {
  previous: string
  successor: string
  successorFactory: string
  salt: string
  authorityId: string
  issuedAt: number
}

export function serializeSuccession(s: AccountSuccession): AccountSuccessionJson {
  return {
    previous: getAddress(s.previous),
    successor: getAddress(s.successor),
    successorFactory: getAddress(s.successorFactory),
    salt: s.salt,
    authorityId: s.authorityId.toString(),
    issuedAt: s.issuedAt,
  }
}
