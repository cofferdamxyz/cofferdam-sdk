import { type TypedDataDomain, type TypedDataField } from 'ethers';
import { type OneTimeAccountFactory } from './stealth.js';
/** The EIP-712 domain name of the statement, and its version. */
export declare const RAMP_LINK_DOMAIN_NAME = "CofferdamRampLink";
export declare const RAMP_LINK_DOMAIN_VERSION = "1";
/** The statement's one primary type. */
export declare const RAMP_LINK_TYPES: Readonly<{
    RampLink: TypedDataField[];
}>;
/** What both keys sign. */
export interface RampLink {
    /** What the address is for: `funding`, the one role there is. */
    role: string;
    /** The one-time funding address. */
    account: string;
    /** R, 33 bytes compressed, 0x hex. */
    ephemeralPublicKey: string;
    /** h, 32 bytes, 0x hex. */
    sharedSecretHash: string;
    /** The handle's current meta-address, 66 bytes, 0x hex. */
    metaAddress: string;
    /** The chain the handle's anchor is on, and the anchor. */
    handleChainId: bigint | number;
    anchor: string;
    handleId: string;
    serial: bigint | number;
    /** The plane's commitment to the account's Work pseudonym for this provider, 32 bytes, 0x hex. */
    person: string;
    /** The ramp, e.g. `cdp-onramp`. */
    provider: string;
    /** The provider's reference for this person, as sent to it. */
    providerRef: string;
    /** Whether the order charges nobody. */
    test: boolean;
    /** 32 random bytes, 0x hex, taken once. */
    nonce: string;
    /** Seconds since the epoch, at most ten minutes ahead. */
    expiresAt: bigint | number;
}
/** The two signatures of a statement, 65 bytes each, 0x hex. */
export interface RampLinkSignatures {
    handleSignature: string;
    ephemeralSignature: string;
}
/** Throws on a statement of another shape, naming the field and never its value. */
export declare function checkRampLink(link: RampLink): void;
/**
 * The statement's domain.
 *
 * @param chainId - The chain the money lands on, whatever chain the session is on.
 */
export declare function rampLinkDomain(chainId: number): TypedDataDomain;
/** The EIP-712 digest both keys sign, 0x-prefixed 32 bytes. */
export declare function rampLinkDigest(chainId: number, link: RampLink): string;
/**
 * Sign a statement with the handle key and the address's ephemeral key
 * (`deriveSelfEphemeralKey`). It signs nothing blind: the handle key is
 * `owner`'s, and the statement's R, h and account are what this ephemeral key
 * derives from its meta-address under `factory`.
 *
 * @throws When any of them is not, naming which and never a value.
 */
export declare function signRampLink(input: {
    chainId: number;
    link: RampLink;
    /** The handle's owner, as the anchor records it. */
    owner: string;
    factory: OneTimeAccountFactory;
    handlePrivateKey: Uint8Array;
    ephemeralPrivateKey: Uint8Array;
}): RampLinkSignatures;
/**
 * The addresses that signed a statement, each null for a malformed signature.
 * Alone they prove nothing: the caller compares them with the anchor's owner
 * and with the address of the statement's ephemeral public key.
 */
export declare function rampLinkSigners(chainId: number, link: RampLink, signatures: RampLinkSignatures): {
    handle: string | null;
    ephemeral: string | null;
};
//# sourceMappingURL=rampLink.d.ts.map