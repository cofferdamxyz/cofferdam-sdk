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
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import { utf8ToBytes } from '@noble/hashes/utils';
import { p256 } from '@noble/curves/p256';
import { AbiCoder, concat, getBytes, hexlify } from 'ethers';
const abi = AbiCoder.defaultAbiCoder();
/**
 * The one check for a PRF output: 32 bytes in a `Uint8Array` of this JavaScript
 * realm, not all zero. Why an output is zero cannot be known here (it may be an
 * array that was already overwritten), but a key derived from zeros is one
 * anybody can compute, so they are refused. Whether the array is a fresh one is
 * not checked.
 */
export function isPrfOutput(value) {
    return value instanceof Uint8Array && value.length === 32 && value.some((byte) => byte !== 0);
}
/**
 * Overwrite a PRF output nobody will receive. Takes whatever an authenticator
 * answered: a byte view is cleared, anything else (a string, a list of numbers,
 * a bare `ArrayBuffer`) is left as it is. Bytes that `keep` shares with the view
 * stay, because a caller still receives those. Sharing is recognised only when
 * both views are on the same buffer object, so outputs in shared memory
 * (`SharedArrayBuffer`) are not supported.
 */
export function wipeBytes(value, keep) {
    if (!ArrayBuffer.isView(value))
        return;
    let bytes;
    try {
        bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    }
    catch {
        return; // a detached buffer: its bytes were transferred away, there is nothing here
    }
    const shared = keep?.buffer === value.buffer;
    const from = shared ? Math.max(0, keep.byteOffset - value.byteOffset) : 0;
    const to = shared ? Math.max(0, keep.byteOffset + keep.byteLength - value.byteOffset) : 0;
    bytes.subarray(0, from).fill(0);
    bytes.subarray(to).fill(0);
}
/** `abi.encode(bytes32 qx, bytes32 qy)` — the `PasskeyAuthority` config blob. */
export function encodePasskeyConfig(pub) {
    return abi.encode(['bytes32', 'bytes32'], [pub.qx, pub.qy]);
}
/** Derive the uncompressed P-256 public key coordinates from a private scalar. */
export function p256PublicKey(privateKey) {
    const pub = p256.getPublicKey(privateKey, false); // 0x04 || x(32) || y(32)
    return { qx: hexlify(pub.slice(1, 33)), qy: hexlify(pub.slice(33, 65)) };
}
/**
 * Produce a 64-byte `r || s` P-256 signature over a 32-byte digest, with s
 * forced into the lower half-order. We normalise s explicitly rather than rely
 * on a library default so the output is correct regardless of the bundled
 * `@noble/curves` build (matches contracts/test/helpers/authority.ts).
 */
export function signP256Digest(privateKey, digest) {
    const sig = p256.sign(digest, privateKey);
    const n = p256.CURVE.n;
    let s = sig.s;
    if (s > n / 2n)
        s = n - s;
    const r = sig.r.toString(16).padStart(64, '0');
    const sHex = s.toString(16).padStart(64, '0');
    return '0x' + r + sHex;
}
/**
 * Verify a raw 64-byte `r || s` P-256 signature (as produced by
 * `signP256Digest`) over a 32-byte `digest` against `pub`. The inverse
 * predicate of `signP256Digest`; mirrors the on-chain `PasskeyAuthority` check.
 * Returns false (never throws) on any malformed input.
 */
export function verifyP256Digest(pub, digest, signature) {
    try {
        const sig = getBytes(signature);
        const point = getBytes(concat(['0x04', pub.qx, pub.qy]));
        return p256.verify(sig, digest, point);
    }
    catch {
        return false;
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
export class DeterministicPasskeySigner {
    userId;
    seed;
    scheme = 'p256';
    cached = null;
    constructor(userId, seed = 'cofferdam-native-passkey-v1') {
        this.userId = userId;
        this.seed = seed;
    }
    async privateKey() {
        if (!this.cached) {
            this.cached = await hmacSha256(this.seed, this.userId);
        }
        return this.cached;
    }
    async publicKey() {
        return p256PublicKey(await this.privateKey());
    }
    async sign(digest) {
        return signP256Digest(await this.privateKey(), getBytes(digest));
    }
}
async function hmacSha256(salt, input) {
    return hmac(sha256, utf8ToBytes(salt), utf8ToBytes(input));
}
//# sourceMappingURL=passkey.js.map