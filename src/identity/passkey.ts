// P-256 (secp256r1) passkey signing for the Base ERC-4337 Account
// Abstraction stack.
//
// The on-chain `PasskeyAuthority` module (contracts/v2/auth/authorities/
// PasskeyAuthority.sol) is a High-tier authority that verifies a RAW P-256
// signature over a 32-byte digest:
//   - config    = abi.encode(bytes32 qx, bytes32 qy)  — the public key.
//   - signature = 64 bytes r || s, with s normalised to the lower half-order
//                 (OpenZeppelin `P256.verify` rejects high-s per EIP-2).
//
// This module mirrors that scheme exactly so a signature produced here verifies
// on-chain. The `PasskeySigner` interface is the extensibility seam: today the
// default is a deterministic, software-held key (PoC parity with
// `LocalChainProvider`'s deterministic EOA), and a real platform/WebAuthn
// authenticator (Secure Enclave / StrongBox via `react-native-passkeys`, or
// `navigator.credentials` in the browser) drops in behind the same interface
// without the provider or contracts changing.

import { hmac } from '@noble/hashes/hmac'
import { sha256 } from '@noble/hashes/sha256'
import { utf8ToBytes } from '@noble/hashes/utils'
import { p256 } from '@noble/curves/p256'
import { AbiCoder, concat, getBytes, hexlify } from 'ethers'

const abi = AbiCoder.defaultAbiCoder()

/** A P-256 public key as two 0x-prefixed 32-byte hex coordinates. */
export interface P256PublicKey {
  /** Affine x coordinate (`qx`). */
  qx: string
  /** Affine y coordinate (`qy`). */
  qy: string
}

/**
 * Discriminates the byte format of a `PasskeySigner.sign()` output so verifiers
 * know how to check it:
 *   - `'p256'`     — a bare 64-byte `r || s` signature (this module's default,
 *                    verified by the on-chain `PasskeyAuthority`).
 *   - `'webauthn'` — an `abi.encode(WebAuthn.WebAuthnAuth)` assertion blob (what
 *                    `WebAuthnPasskeySigner` returns, verified by the on-chain
 *                    `WebAuthnPasskeyAuthority` / off-chain `verifyWebAuthnAssertion`).
 */
export type PasskeySignatureScheme = 'p256' | 'webauthn'

/** Input of the WebAuthn PRF extension: what the passkey evaluates in the same prompt that signs. */
export interface PasskeyPrfRequest {
  /**
   * `extensions.prf.eval.first`: the caller's fixed salt. Public, not a secret.
   * A `Uint8Array` of the SDK's own JavaScript realm; its length is not checked.
   */
  first: Uint8Array
}

/**
 * Output of the WebAuthn PRF extension. SECRET: key material only the passkey
 * can reproduce. Never put it in a token, a log, an error text or a stored
 * session; overwrite it (`first.fill(0)`) once the key derived from it is in use.
 */
export interface PasskeyPrfOutput {
  /** `clientExtensionResults.prf.results.first`: 32 bytes. */
  first: Uint8Array
}

/**
 * The one check for a PRF output: 32 bytes in a `Uint8Array` of this JavaScript
 * realm, not all zero. Why an output is zero cannot be known here (it may be an
 * array that was already overwritten), but a key derived from zeros is one
 * anybody can compute, so they are refused. Whether the array is a fresh one is
 * not checked.
 */
export function isPrfOutput(value: unknown): value is Uint8Array {
  return value instanceof Uint8Array && value.length === 32 && value.some((byte) => byte !== 0)
}

/**
 * Overwrite a PRF output nobody will receive. Takes whatever an authenticator
 * answered: a byte view is cleared, anything else (a string, a list of numbers,
 * a bare `ArrayBuffer`) is left as it is. Bytes that `keep` shares with the view
 * stay, because a caller still receives those. Sharing is recognised only when
 * both views are on the same buffer object, so outputs in shared memory
 * (`SharedArrayBuffer`) are not supported.
 */
export function wipeBytes(value: unknown, keep?: Uint8Array): void {
  if (!ArrayBuffer.isView(value)) return
  let bytes: Uint8Array
  try {
    bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
  } catch {
    return // a detached buffer: its bytes were transferred away, there is nothing here
  }
  const shared = keep?.buffer === value.buffer
  const from = shared ? Math.max(0, keep.byteOffset - value.byteOffset) : 0
  const to = shared ? Math.max(0, keep.byteOffset + keep.byteLength - value.byteOffset) : 0
  bytes.subarray(0, from).fill(0)
  bytes.subarray(to).fill(0)
}

/** What `PasskeySigner.signWithPrf` answers. */
export interface PasskeySignatureWithPrf {
  /** A signature over the digest in the format `sign()` returns. */
  signature: string
  /** Absent when the authenticator gave no usable PRF output: not an error. */
  prf?: PasskeyPrfOutput | undefined
}

/**
 * The signing seam for the native AA passkey authority. Implementations hold
 * (or gate access to) a P-256 private key and produce raw `r || s` signatures
 * over the account's transaction digest.
 */
export interface PasskeySigner {
  /**
   * The P-256 public key, used to build the on-chain authority `config`.
   *
   * A session token keeps the object returned here and is written with every
   * enumerable field on it. Return an object that holds the public key only,
   * and never the one `signWithPrf` answers with. The SDK does not check this.
   */
  publicKey(): Promise<P256PublicKey>
  /**
   * Sign a 32-byte `digest`, returning a 0x-prefixed 64-byte `r || s` hex
   * string with low-s normalisation (as `PasskeyAuthority` requires).
   */
  sign(digest: Uint8Array): Promise<string>
  /**
   * Sign `digest` as `sign()` does and evaluate the WebAuthn PRF extension in
   * the same prompt. Optional: a signer without it signs in without a PRF output.
   *
   * Rules the SDK does not check: answer with an object of its own, never the
   * one `publicKey()` returned, and with a fresh array each time, because the
   * SDK or the caller overwrites it. Outputs in shared memory
   * (`SharedArrayBuffer`) are not supported.
   */
  signWithPrf?(digest: Uint8Array, prf: PasskeyPrfRequest): Promise<PasskeySignatureWithPrf>
  /**
   * Format of `sign()`'s output, so callers that persist a signature (e.g. the
   * session attestation) can record how to verify it. Absent ⇒ treat as `'p256'`.
   */
  readonly scheme?: PasskeySignatureScheme
}

/** `abi.encode(bytes32 qx, bytes32 qy)` — the `PasskeyAuthority` config blob. */
export function encodePasskeyConfig(pub: P256PublicKey): string {
  return abi.encode(['bytes32', 'bytes32'], [pub.qx, pub.qy])
}

/** Derive the uncompressed P-256 public key coordinates from a private scalar. */
export function p256PublicKey(privateKey: Uint8Array): P256PublicKey {
  const pub = p256.getPublicKey(privateKey, false) // 0x04 || x(32) || y(32)
  return { qx: hexlify(pub.slice(1, 33)), qy: hexlify(pub.slice(33, 65)) }
}

/**
 * Produce a 64-byte `r || s` P-256 signature over a 32-byte digest, with s
 * forced into the lower half-order. We normalise s explicitly rather than rely
 * on a library default so the output is correct regardless of the bundled
 * `@noble/curves` build (matches contracts/test/helpers/authority.ts).
 */
export function signP256Digest(privateKey: Uint8Array, digest: Uint8Array): string {
  const sig = p256.sign(digest, privateKey)
  const n = p256.CURVE.n
  let s = sig.s
  if (s > n / 2n) s = n - s
  const r = sig.r.toString(16).padStart(64, '0')
  const sHex = s.toString(16).padStart(64, '0')
  return '0x' + r + sHex
}

/**
 * Verify a raw 64-byte `r || s` P-256 signature (as produced by
 * `signP256Digest`) over a 32-byte `digest` against `pub`. The inverse
 * predicate of `signP256Digest`; mirrors the on-chain `PasskeyAuthority` check.
 * Returns false (never throws) on any malformed input.
 */
export function verifyP256Digest(
  pub: P256PublicKey,
  digest: Uint8Array,
  signature: string,
): boolean {
  try {
    const sig = getBytes(signature)
    const point = getBytes(concat(['0x04', pub.qx, pub.qy]))
    return p256.verify(sig, digest, point)
  } catch {
    return false
  }
}

/**
 * Deterministic, software-held P-256 signer. PoC-only: the private key is
 * derived as HMAC-SHA256(seed, userId) so a given (seed, userId) always yields
 * the same passkey — keeping counterfactual addresses and fixtures byte-stable
 * across runs, exactly like `LocalChainProvider`'s deterministic EOA.
 *
 * SECURITY: predictable to anyone who knows `seed` + `userId`. Never use for an
 * account holding real funds; swap in a hardware/WebAuthn `PasskeySigner` for
 * anything beyond local PoC.
 */
export class DeterministicPasskeySigner implements PasskeySigner {
  readonly scheme: PasskeySignatureScheme = 'p256'

  private cached: Uint8Array | null = null

  constructor(
    private readonly userId: string,
    private readonly seed = 'cofferdam-native-passkey-v1',
  ) {}

  private async privateKey(): Promise<Uint8Array> {
    if (!this.cached) {
      this.cached = await hmacSha256(this.seed, this.userId)
    }
    return this.cached
  }

  async publicKey(): Promise<P256PublicKey> {
    return p256PublicKey(await this.privateKey())
  }

  async sign(digest: Uint8Array): Promise<string> {
    return signP256Digest(await this.privateKey(), getBytes(digest))
  }
}

async function hmacSha256(salt: string, input: string): Promise<Uint8Array> {
  return hmac(sha256, utf8ToBytes(salt), utf8ToBytes(input))
}
