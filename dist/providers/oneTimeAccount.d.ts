/**
 * ERC-4337 (EntryPoint v0.9) + ERC-1271 helpers for `CofferdamOneTimeAccount`
 * and `CofferdamOneTimeAccountFactory` (workspace decisions 0059, 0063, 0083
 * rule 4, 0086 rule 5, 0139).
 *
 * The SDK holds no address table (`rules/cofferdam-sdk.md`): callers pass the
 * factory (`OneTimeAccountFactory`), EntryPoint, and optional paymaster from
 * their own configuration.
 */
import { type Provider } from 'ethers';
import { type OneTimeAccountFactory } from '../identity/stealth.js';
import { type PackedUserOperation } from './userOpRelay.js';
/** Signature kind prefix for `validateUserOp`: primary secp256k1 stealth signer. */
export declare const ONE_TIME_SIG_KIND_SIGNER: "0x00";
/** Signature kind prefix for `validateUserOp`: single-target P-256 escrow delegate (decision 0063). */
export declare const ONE_TIME_SIG_KIND_DELEGATE: "0x01";
export declare const ONE_TIME_FACTORY_ABI: readonly ["function createAccount(address signer) external returns (address account)", "function getAddress(address signer) external view returns (address)"];
export declare const ONE_TIME_ACCOUNT_ABI: readonly ["function execute(address target, uint256 value, bytes calldata data) external", "function executeBatch(address[] calldata targets, uint256[] calldata values, bytes[] calldata data) external", "function setDelegate(bytes32 qx, bytes32 qy, address target, uint48 expiry, bytes4[] calldata selectors) external", "function revokeDelegate() external"];
/** One call executed by a `CofferdamOneTimeAccount`. */
export interface OneTimeAccountCall {
    target: string;
    value?: bigint | undefined;
    data: string;
}
/** One one-time address and its available token balance, as input to `selectOneTimeSources`. */
export interface OneTimeBalanceSource {
    account: string;
    balance: bigint;
}
/** One selected source and the exact amount to spend from it. */
export interface OneTimeSourceSplit {
    account: string;
    amount: bigint;
}
/** A pure coin-selection plan across one-time addresses (workspace decision 0059 rule 4). */
export interface OneTimeSourcePlan {
    splits: OneTimeSourceSplit[];
    total: bigint;
    /** True when more than one one-time address is combined (warn the user before confirming). */
    linksAddresses: boolean;
}
/**
 * Pure coin-selection planner across one-time accounts (workspace decision 0059 rule 4):
 *   1. Prefer a single address that covers `targetAmount` (smallest sufficient balance;
 *      an exact match wins immediately, `linksAddresses: false`).
 *   2. Otherwise, check for an exact two-address sum (minimum inputs, zero leftover dust).
 *   3. Otherwise, take largest balances first for the fewest linked inputs, spending
 *      a partial amount from the last selected address (`linksAddresses: true`).
 *
 * Returns `null` when total available balance is less than `targetAmount`.
 */
export declare function selectOneTimeSources(sources: readonly OneTimeBalanceSource[], targetAmount: bigint): OneTimeSourcePlan | null;
/** Gas and fee overrides for a one-time account UserOperation. */
export interface OneTimeAccountGasConfig {
    verificationGasLimit?: bigint | undefined;
    callGasLimit?: bigint | undefined;
    preVerificationGas?: bigint | undefined;
    maxFeePerGas?: bigint | undefined;
    maxPriorityFeePerGas?: bigint | undefined;
    paymasterVerificationGasLimit?: bigint | undefined;
    paymasterPostOpGasLimit?: bigint | undefined;
}
/**
 * `initCode` for `CofferdamOneTimeAccountFactory`: factory address (20 bytes)
 * followed by `createAccount(signer)` calldata.
 */
export declare function buildOneTimeAccountInitCode(factoryAddress: string, signer: string): string;
/** Encode a single `execute(target, value, data)` call on `CofferdamOneTimeAccount`. */
export declare function encodeOneTimeAccountExecute(target: string, value: bigint, data: string): string;
/** Encode a batch `executeBatch(targets, values, data)` call on `CofferdamOneTimeAccount`. */
export declare function encodeOneTimeAccountExecuteBatch(calls: readonly OneTimeAccountCall[]): string;
/** Encode `setDelegate(qx, qy, target, expiry, selectors)` for decision 0063. */
export declare function encodeOneTimeAccountSetDelegate(input: {
    qx: string;
    qy: string;
    target: string;
    expiry: number | bigint;
    selectors: readonly string[];
}): string;
/** Encode `revokeDelegate()` for decision 0063. */
export declare function encodeOneTimeAccountRevokeDelegate(): string;
/**
 * Sign a 32-byte `userOpHash` with the stealth signer's private key in
 * `CofferdamOneTimeAccount`'s format: `0x00 || 65-byte ECDSA (r || s || v)`.
 */
export declare function signOneTimeUserOp(userOpHash: string, stealthPrivateKey: Uint8Array): string;
/**
 * Sign a 32-byte digest for `CofferdamOneTimeAccount.isValidSignature`
 * (ERC-1271): raw 65-byte ECDSA `r || s || v`, no kind prefix.
 */
export declare function signOneTimeERC1271(digest: string, stealthPrivateKey: Uint8Array): string;
export interface BuildOneTimeUserOpOptions {
    /** The stealth signer's 32-byte private key `p = s_spend + h mod n`. Caller wipes it in `finally`. */
    stealthPrivateKey: Uint8Array;
    /** The `CofferdamOneTimeAccountFactory` configuration. */
    factory: OneTimeAccountFactory;
    /** EntryPoint v0.9 address pinned by the factory. */
    entryPoint: string;
    /** One or more calls to execute from the one-time account. */
    calls: readonly OneTimeAccountCall[];
    /** Provider used to read code, nonce, fee data, and `getUserOpHash`. */
    provider: Provider;
    /** Optional paymaster sponsoring the op (e.g. `CofferdamRelayPaymaster` for `CLONE_RUNTIME_CODE_HASH`). */
    paymaster?: string | undefined;
    /** Optional gas and fee overrides. */
    gas?: OneTimeAccountGasConfig | undefined;
}
export interface BuiltOneTimeUserOp {
    account: string;
    signer: string;
    userOp: PackedUserOperation;
    userOpHash: string;
    needsDeploy: boolean;
}
/**
 * Build and sign a `PackedUserOperation` for a `CofferdamOneTimeAccount`.
 * Automatically attaches `initCode` when the counterfactual clone has no code
 * on chain yet, so the first spend deploys the clone atomically.
 */
export declare function buildOneTimeAccountUserOp(opts: BuildOneTimeUserOpOptions): Promise<BuiltOneTimeUserOp>;
export interface SpendFromOneTimeAccountOptions extends BuildOneTimeUserOpOptions {
    /** Plane base URL (`POST /v1/aa/user-operation`). */
    relayerUrl: string;
    /** Optional chainId sent to the plane (Base Sepolia when omitted). */
    chainId?: number | undefined;
    fetchImpl?: typeof fetch | undefined;
}
export interface SpendFromOneTimeAccountResult {
    account: string;
    signer: string;
    txHash: string;
    userOpHash: string;
    needsDeploy: boolean;
}
/**
 * Build, sign, relay, and confirm a spend from a `CofferdamOneTimeAccount`.
 * Resolves only after `UserOperationEvent.success == true` is confirmed on chain.
 */
export declare function spendFromOneTimeAccount(opts: SpendFromOneTimeAccountOptions): Promise<SpendFromOneTimeAccountResult>;
//# sourceMappingURL=oneTimeAccount.d.ts.map