import { type P256PublicKey, type PasskeyPrfRequest, type PasskeySignatureWithPrf, type PasskeySigner, type PasskeySignatureScheme } from './passkey.js';
/** A single WebAuthn assertion, as returned by a platform authenticator. Each
 *  field may be a base64url string (the raw `react-native-passkeys` / browser
 *  shape) or already-decoded bytes; `clientDataJSON` may also be the raw JSON. */
export interface WebAuthnAssertion {
    /** `response.authenticatorData` — base64url string or bytes. */
    authenticatorData: string | Uint8Array;
    /** `response.clientDataJSON` — base64url string, raw JSON string, or bytes. */
    clientDataJSON: string | Uint8Array;
    /** `response.signature` — ASN.1 DER ECDSA, base64url string or bytes. */
    signature: string | Uint8Array;
}
/** Extension inputs for one assertion. */
export interface WebAuthnAuthenticateOptions {
    /** Evaluate the PRF extension over `first` (raw bytes; the adapter encodes them for its platform). */
    prf?: PasskeyPrfRequest | undefined;
}
/**
 * An assertion and what its extensions answered. `extensions` stands beside
 * the signed fields, and `encodeWebAuthnInnerSignature` never reads it: a PRF
 * output belongs there and in no other field.
 */
export type WebAuthnAssertionWithExtensions = WebAuthnAssertion & {
    /** `prf` holds `clientExtensionResults.prf.results` as bytes. SECRET, see `PasskeyPrfOutput`. */
    extensions?: {
        prf?: {
            first: Uint8Array;
            second?: Uint8Array | undefined;
        } | undefined;
    } | undefined;
};
/**
 * The injected ceremony seam. An implementation performs a WebAuthn assertion
 * (`get`) over `challenge` (the 32-byte tx digest) and returns the response.
 * The browser/native adapter is responsible for selecting the right credential
 * and prompting the user (biometric). When `opts.prf` is given it requests the
 * PRF extension in the same assertion and returns the output in `extensions`;
 * an authenticator that ignores `opts`, or a platform without PRF, leaves
 * `extensions` out. The output must be a `Uint8Array` of the SDK's own
 * JavaScript realm (a subclass such as Node's `Buffer` is one), 32 bytes long
 * and not all zero: anything else counts as no answer.
 *
 * Rules for an adapter that the SDK does not check:
 *   - Answer with a fresh array each time: the SDK or the caller overwrites it.
 *   - Do not answer in shared memory (`SharedArrayBuffer`). The SDK recognises
 *     bytes that `first` and `second` share only when both views are on the same
 *     buffer object; otherwise clearing `second` can change `first`.
 *   - Answer no extension that was not asked for: `sign()` does not look for
 *     one and does not overwrite one.
 *   - Clear what the output was decoded from (strings aside), and an output that
 *     cannot be handed over: when reading `first` throws, the SDK does not
 *     reach `second`.
 */
export interface WebAuthnAuthenticator {
    authenticate(challenge: Uint8Array, opts?: WebAuthnAuthenticateOptions): Promise<WebAuthnAssertionWithExtensions>;
}
/** Decode a base64url (or base64) string to bytes. Portable: no atob/Buffer. */
export declare function base64urlToBytes(input: string): Uint8Array;
/** Encode bytes to base64url (no padding). Portable. */
export declare function bytesToBase64url(bytes: Uint8Array): string;
/**
 * Recover `{qx, qy}` from a DER-encoded SubjectPublicKeyInfo (the
 * `response.publicKey` a platform returns at registration for an ES256 key).
 * For P-256 the uncompressed point `0x04 || X(32) || Y(32)` is the trailing 65
 * bytes of the SPKI; we extract and validate it on-curve via @noble.
 */
export declare function p256PublicKeyFromDer(der: string | Uint8Array): P256PublicKey;
/** Parse an ASN.1 DER ECDSA signature into low-s-normalised 32-byte r and s. */
export declare function derSignatureToRS(der: string | Uint8Array): {
    r: string;
    s: string;
};
/**
 * Encode a WebAuthn assertion into the `abi.encode(WebAuthn.WebAuthnAuth)` blob
 * the on-chain authority decodes. Computes `typeIndex` / `challengeIndex` from
 * the clientDataJSON and DER-decodes the signature to low-s r/s.
 */
export declare function encodeWebAuthnInnerSignature(assertion: WebAuthnAssertion): string;
/** A decoded `WebAuthn.WebAuthnAuth` blob (the inverse of `encodeWebAuthnInnerSignature`). */
export interface DecodedWebAuthnAuth {
    r: string;
    s: string;
    challengeIndex: number;
    typeIndex: number;
    authenticatorData: Uint8Array;
    clientDataJSON: string;
}
/** Decode an `abi.encode(WebAuthn.WebAuthnAuth)` blob back into its fields. */
export declare function decodeWebAuthnInnerSignature(blob: string): DecodedWebAuthnAuth;
/**
 * Off-chain mirror of the on-chain `WebAuthnPasskeyAuthority` check: verify that
 * `blob` is a WebAuthn assertion by `pub` over `expectedChallenge` (the 32-byte
 * digest). Confirms `type == "webauthn.get"`, the embedded `challenge` equals
 * `base64url(expectedChallenge)`, and the P-256 signature over
 * `sha256(authenticatorData || sha256(clientDataJSON))` validates against `pub`.
 * Returns false (never throws) on any malformed input or mismatch.
 */
export declare function verifyWebAuthnAssertion(blob: string, expectedChallenge: Uint8Array, pub: P256PublicKey): boolean;
/**
 * A `PasskeySigner` backed by a real WebAuthn authenticator. The public key is
 * captured once at enrolment (`p256PublicKeyFromDer(create().response.publicKey)`)
 * and stored as the account's authority config; `sign()` performs an assertion
 * over the tx digest and returns the `WebAuthnAuth` blob the
 * `WebAuthnPasskeyAuthority` expects as `innerSignature`.
 *
 * Note the returned `sign()` value is NOT a bare 64-byte r||s (as in the
 * software `DeterministicPasskeySigner`) — it is the full ABI-encoded assertion.
 * `NativeAccountProvider` is agnostic: it wraps whatever bytes the signer
 * returns as `abi.encode(authorityId, innerSignature)`.
 */
export declare class WebAuthnPasskeySigner implements PasskeySigner {
    private readonly pubKey;
    private readonly authenticator;
    readonly scheme: PasskeySignatureScheme;
    constructor(pubKey: P256PublicKey, authenticator: WebAuthnAuthenticator);
    publicKey(): Promise<P256PublicKey>;
    sign(digest: Uint8Array): Promise<string>;
    /**
     * One assertion that signs `digest` and evaluates the PRF extension: one
     * prompt for both. A byte view that was read and that the caller does not
     * receive is overwritten: a refused `first`, `second` outside the bytes it
     * shares with the returned `first`, and both when the encoding fails. Not
     * overwritten: a string, a list of numbers or a bare `ArrayBuffer`, and a
     * `second` that was never read because reading `first` threw.
     */
    signWithPrf(digest: Uint8Array, prf: PasskeyPrfRequest): Promise<PasskeySignatureWithPrf>;
}
/** Convenience: the account authority config for a WebAuthn pubkey. */
export declare function webAuthnConfig(pub: P256PublicKey): string;
/**
 * A software `WebAuthnAuthenticator` that synthesises a valid assertion with a
 * held P-256 key, in the format a hardware authenticator emits. For tests and
 * local PoC only: there is no biometric gate and the key is in memory.
 *
 * `flags` defaults to UP|UV|BE|BS (0x1d): a synced platform passkey that did UV.
 *
 * Asked for the PRF extension, it answers like a client over CTAP2 hmac-secret:
 * `HMAC-SHA-256(secret, SHA-256("WebAuthn PRF" || 0x00 || first))`, where the
 * secret is derived from `privateKey`, so the same passkey always answers the same.
 */
export declare function softwareWebAuthnAuthenticator(privateKey: Uint8Array, opts?: {
    rpId?: string;
    origin?: string;
    flags?: number;
}): WebAuthnAuthenticator;
/** Derive `{qx, qy}` directly from a P-256 private scalar (software-key helper). */
export declare function softwareWebAuthnPublicKey(privateKey: Uint8Array): P256PublicKey;
//# sourceMappingURL=webauthn.d.ts.map