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
import { type TypedDataField } from 'ethers';
export declare const SUCCESSION_DOMAIN_NAME = "Cofferdam Succession";
export declare const SUCCESSION_DOMAIN_VERSION = "1";
export declare const SUCCESSION_PRIMARY_TYPE = "AccountSuccession";
export declare const SUCCESSION_TYPES: Readonly<Record<typeof SUCCESSION_PRIMARY_TYPE, readonly TypedDataField[]>>;
export interface AccountSuccession {
    readonly previous: string;
    readonly successor: string;
    readonly successorFactory: string;
    /** The CREATE2 salt both generations derive from (`keccak256("cofferdam-native-account|" + userId)`). */
    readonly salt: string;
    /** The previous account's authority that signs: a High passkey, the genesis one for the same-passkey check. */
    readonly authorityId: bigint;
    /** Unix seconds. */
    readonly issuedAt: number;
}
/** The statement's EIP-712 digest. Throws on a malformed field. */
export declare function successionDigest(chainId: number, s: AccountSuccession): string;
/**
 * `CofferdamAccount4337.replaySafeHash(digest)` computed off-chain: the hash an
 * account's authority signs for ERC-1271.
 */
export declare function accountReplaySafeHash(chainId: number, account: string, digest: string): string;
/** JSON wire form: the authority id as a decimal string. */
export interface AccountSuccessionJson {
    previous: string;
    successor: string;
    successorFactory: string;
    salt: string;
    authorityId: string;
    issuedAt: number;
}
export declare function serializeSuccession(s: AccountSuccession): AccountSuccessionJson;
//# sourceMappingURL=succession.d.ts.map