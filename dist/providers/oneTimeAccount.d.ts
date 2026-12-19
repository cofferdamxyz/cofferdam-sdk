import { type Provider } from 'ethers';
import { type OneTimeAccountFactory, type StealthAddressKind, type StealthGenerationFactory } from '../identity/stealth.js';
import { type ConfirmUserOperationOptions, type FindUserOperationOptions } from './userOpOutcome.js';
import { type PackedUserOperation } from './userOpRelay.js';
/** Signature kind prefix for `validateUserOp`: primary secp256k1 stealth signer. */
export declare const ONE_TIME_SIG_KIND_SIGNER: "0x00";
/** Signature kind prefix for `validateUserOp`: single-target P-256 escrow delegate (decision 0063). */
export declare const ONE_TIME_SIG_KIND_DELEGATE: "0x01";
/** Signature kind prefix for `validateUserOp`: OT2 multi-source native payment mode (decision 0141). */
export declare const ONE_TIME_SIG_KIND_PAYMENT: "0x02";
/** EntryPoint v0.9 47-bit timestamp ceiling (bit 47 is `BLOCK_RANGE_FLAG`). */
export declare const ONE_TIME_MAX_VALID_TIMESTAMP = 140737488355327n;
/** Canonical ERC-5564 announcer singleton address. */
export declare const ERC5564_ANNOUNCER_SINGLETON: "0x55649E01B5Df198D18D95b5cc5051630cfD45564";
/** Canonical ERC-5564 ERC-20 metadata length: `viewTag (1) || 0xa9059cbb (4) || token (20) || amount (32)`. */
export declare const ERC5564_ERC20_METADATA_BYTES = 57;
/** ERC-20 `transfer(address,uint256)` 4-byte function selector used in canonical ERC-5564 ERC-20 metadata. */
export declare const ERC20_TRANSFER_SELECTOR: "0xa9059cbb";
/** `IAccountExecute.executeUserOp` 4-byte selector pinned by OT2 payment mode. */
export declare const OT2_EXECUTE_USER_OP_SELECTOR: "0x8dd7712f";
/** Candidate on-chain peer ceiling per OT2 payment operation (`CofferdamOT2Account.MAX_PEERS`). */
export declare const OT2_MAX_PEERS = 32;
/** EIP-712 domain name for OT2 peer contribution signatures. */
export declare const OT2_CONTRIBUTION_DOMAIN_NAME: "Cofferdam Contribution";
/** EIP-712 domain version for OT2 peer contribution signatures. */
export declare const OT2_CONTRIBUTION_DOMAIN_VERSION: "1";
/** EIP-712 typed-data schema for OT2 peer contribution signatures (`CofferdamOT2Account.CONTRIBUTION_TYPEHASH`). */
export declare const OT2_CONTRIBUTION_TYPES: {
    readonly Contribution: readonly [{
        readonly name: "userOpHash";
        readonly type: "bytes32";
    }, {
        readonly name: "lead";
        readonly type: "address";
    }, {
        readonly name: "token";
        readonly type: "address";
    }, {
        readonly name: "recipient";
        readonly type: "address";
    }, {
        readonly name: "amount";
        readonly type: "uint256";
    }];
};
export declare const ONE_TIME_FACTORY_ABI: readonly ["function createAccount(address signer) external returns (address account)", "function getAddress(address signer) external view returns (address)"];
export declare const OT2_FACTORY_ABI: readonly ["function createAccount(address signer) external returns (address account)", "function getAddress(address signer) external view returns (address)", "function ENTRY_POINT() external view returns (address)", "function IMPLEMENTATION() external view returns (address)", "function TOKEN() external view returns (address)", "function ANNOUNCER() external view returns (address)", "function INIT_CODE_HASH() external view returns (bytes32)", "function CLONE_RUNTIME_CODE_HASH() external view returns (bytes32)"];
export declare const ONE_TIME_ACCOUNT_ABI: readonly ["function execute(address target, uint256 value, bytes calldata data) external", "function executeBatch(address[] calldata targets, uint256[] calldata values, bytes[] calldata data) external", "function setDelegate(bytes32 qx, bytes32 qy, address target, uint48 expiry, bytes4[] calldata selectors) external", "function revokeDelegate() external"];
export declare const OT2_ACCOUNT_ABI: readonly ["function execute(address target, uint256 value, bytes calldata data) external", "function executeBatch(address[] calldata targets, uint256[] calldata values, bytes[] calldata data) external", "function setDelegate(bytes32 qx, bytes32 qy, address target, uint48 expiry, bytes4[] calldata selectors) external", "function revokeDelegate() external", "function executeUserOp((address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature) userOp, bytes32 userOpHash) external", "function contribute(address recipient, uint256 amount, bytes calldata signature) external", "function activePaymentHash() external view returns (bytes32)", "function signer() external view returns (address)", "function delegate() external view returns (bytes32 qx, bytes32 qy, bytes32 selectors, address target, uint48 expiry, uint8 selectorCount)", "function delegateSelectors() external view returns (bytes4[])", "function eip712Domain() external view returns (bytes1 fields, string name, string version, uint256 chainId, address verifyingContract, bytes32 salt, uint256[] extensions)"];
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
/**
 * Encode 1-byte view-tag-only ERC-5564 scheme-1 announcement metadata (`[viewTag]`),
 * accepted by `CofferdamOT2Account._settle` under Option A.
 */
export declare function encodeStealthViewTagMetadata(viewTag: number): string;
/**
 * Encode canonical 57-byte ERC-5564 ERC-20 announcement metadata:
 * `viewTag (1B) || 0xa9059cbb (4B) || token (20B) || total (32B)`.
 */
export declare function encodeStealthErc20Metadata(viewTag: number, token: string, total: bigint): string;
/**
 * Check whether `metadata` satisfies `CofferdamOT2Account._settle`'s Option A
 * ERC-5564 metadata rule: either 1 byte (`[viewTag]`) or canonical 57 bytes
 * (`viewTag || 0xa9059cbb || token || total`).
 */
export declare function isValidOT2AnnouncementMetadata(metadata: string, expected: {
    viewTag?: number | undefined;
    token: string;
    total: bigint;
}): boolean;
/** One-time account protocol family. */
export type OneTimeProtocolVersion = 'ot1' | 'ot2';
/** Counterfactual clone address derivation scheme. */
export type OneTimeDerivationVersion = 'signer-salt-erc1167-v1';
/** Payment execution wire encoding version. */
export type OneTimeEncodingVersion = 'ot1-execute-v1' | 'ot2-payment-v1';
/** Capabilities of one immutable one-time account generation. */
export interface OneTimeGenerationCapabilities {
    /** Whether new handle or escrow receipts may be issued under this generation. */
    readonly issueReceipts: boolean;
    /** Whether `0x02` multi-source native settlement (`executeUserOp` + `contribute`) is supported. */
    readonly multiSourceSettlement: boolean;
    /** Whether single-target expiring P-256 escrow delegates (`0x01`) are supported. */
    readonly escrowDelegate: boolean;
}
/**
 * Append-only per-chain descriptor for one immutable one-time account generation
 * (`one-time-account-protocol.md` §3). Supplied by caller configuration; the SDK
 * embeds no address table.
 */
export interface OneTimeGenerationDescriptor {
    readonly id: string;
    readonly chainId: number;
    readonly protocol: OneTimeProtocolVersion;
    readonly derivationVersion: OneTimeDerivationVersion;
    readonly encodingVersion: OneTimeEncodingVersion;
    readonly factory: string;
    readonly implementation: string;
    readonly initCodeHash: string;
    readonly cloneRuntimeCodeHash: string;
    readonly deploymentBlock: number;
    readonly entryPoint: string;
    readonly token: string;
    readonly announcer: string;
    readonly paymaster: string;
    readonly capabilities: OneTimeGenerationCapabilities;
}
/** Options for validating a `OneTimeGenerationDescriptor`. */
export interface ValidateOneTimeGenerationOptions {
    /** Reject descriptors targeting any chain other than `expectedChainId`. */
    expectedChainId?: number | undefined;
    /** Reject descriptors whose `capabilities.issueReceipts` is `false`. */
    requireIssuanceEnabled?: boolean | undefined;
    /** Allow a non-canonical ERC-5564 announcer address (tests and local forks only). */
    allowCustomAnnouncer?: boolean | undefined;
}
/**
 * Validate a `OneTimeGenerationDescriptor` offline: rejects missing/partial
 * fields, zero addresses, test fixture placeholders, wrong chains, non-v0.9
 * EntryPoints, mismatched ERC-1167 init/runtime hashes, and inconsistent
 * protocol/capability flags.
 */
export declare function validateOneTimeGenerationDescriptor(descriptor: OneTimeGenerationDescriptor, opts?: ValidateOneTimeGenerationOptions): OneTimeGenerationDescriptor;
/**
 * Verify a `OneTimeGenerationDescriptor` against live chain state before
 * enabling new receipts: checks chain ID, deployed bytecode on all pinned
 * addresses, factory immutables, and paymaster runtime-hash pins.
 */
export declare function verifyOneTimeGenerationOnChain(descriptor: OneTimeGenerationDescriptor, provider: Provider, opts?: ValidateOneTimeGenerationOptions): Promise<OneTimeGenerationDescriptor>;
/** Convert a validated `OneTimeGenerationDescriptor` into a `StealthGenerationFactory`. */
export declare function oneTimeFactoryFromGeneration(descriptor: OneTimeGenerationDescriptor, opts?: {
    allowCustomAnnouncer?: boolean | undefined;
}): StealthGenerationFactory;
/** One classified stealth receipt and its current token balance. */
export interface OneTimeReceiptBalance {
    readonly account: string;
    readonly signer: string;
    readonly balance: bigint;
    readonly kind: StealthAddressKind;
    /** Matching generation id when `kind === 'account'`, or `null` for raw EOA / unresolved rows. */
    readonly generationId: string | null;
}
/** One source selected for a generation-scoped payment, carrying both clone address and signer. */
export interface OneTimeGenerationSourceSplit {
    readonly account: string;
    readonly signer: string;
    readonly amount: bigint;
}
/** Outcome of planning a spend within one one-time account generation. */
export interface OneTimeGenerationSpendPlan {
    readonly generationId: string;
    readonly protocol: OneTimeProtocolVersion;
    /** Sum of positive balances eligible to spend in `generation`. */
    readonly eligibleBalance: bigint;
    /** Sum of positive clone balances belonging to other generations (for example OT1). */
    readonly legacyAccountBalance: bigint;
    /** Sum of positive raw scheme-1 EOA balances (`kind: 'eoa'`, never mixed into clone payments). */
    readonly eoaBalance: bigint;
    /** Sum of positive unresolved account balances (`generationId: null`). */
    readonly unresolvedBalance: bigint;
    /** Maximum amount payable in a single operation under `generation` and `maxPeers`. */
    readonly maxPayableInOneOp: bigint;
    readonly status: 'ok' | 'insufficient_eligible_funds' | 'exceeds_max_sources';
    readonly lead: OneTimeGenerationSourceSplit | null;
    /** Peers sorted strictly ascending by numeric `uint160(signer)` for OT2. */
    readonly peers: readonly OneTimeGenerationSourceSplit[];
    readonly total: bigint;
    readonly linksAddresses: boolean;
}
/**
 * Plan a spend strictly within one `OneTimeGenerationDescriptor`, separating
 * legacy-generation clones, raw scheme-1 EOAs (`kind: 'eoa'`), and unresolved
 * rows so they are never mixed into an OT2 peer array or hidden from balance
 * reporting (`decision 0141`).
 */
export declare function planOneTimeGenerationSpend(receipts: readonly OneTimeReceiptBalance[], targetAmount: bigint, generation: OneTimeGenerationDescriptor, opts?: {
    maxPeers?: number | undefined;
    allowCustomAnnouncer?: boolean | undefined;
}): OneTimeGenerationSpendPlan;
/** One peer source in an OT2 payment plan (`(address signer, uint256 amount)`). */
export interface OT2PaymentPeer {
    readonly signer: string;
    readonly amount: bigint;
}
/** Input fields for `encodeOT2PaymentCallData` (`one-time-account-protocol.md` §2). */
export interface OT2PaymentPlanInput {
    readonly token: string;
    readonly recipient: string;
    readonly total: bigint;
    readonly leadAmount: bigint;
    readonly validUntil: number | bigint;
    readonly peers: readonly OT2PaymentPeer[];
    readonly ephemeralKey?: string | undefined;
    readonly metadata?: string | undefined;
}
/** EIP-712 domain for one OT2 peer clone's `Contribution` signature. */
export interface OT2ContributionDomain {
    readonly name: typeof OT2_CONTRIBUTION_DOMAIN_NAME;
    readonly version: typeof OT2_CONTRIBUTION_DOMAIN_VERSION;
    readonly chainId: bigint;
    readonly verifyingContract: string;
}
/** EIP-712 `Contribution` struct signed by each OT2 peer clone's stealth signer. */
export interface OT2ContributionMessage {
    readonly userOpHash: string;
    readonly lead: string;
    readonly token: string;
    readonly recipient: string;
    readonly amount: bigint;
}
/**
 * Encode `CofferdamOT2Account.executeUserOp` payment `callData`:
 * `0x8dd7712f || abi.encode(token, recipient, total, leadAmount, validUntil, peers, ephemeralKey, metadata)`.
 * Enforces strictly increasing `uint160(peer.signer)`, exact sum, bit-47
 * `validUntil` ceiling, and Option A ERC-5564 metadata rules before returning bytes.
 */
export declare function encodeOT2PaymentCallData(input: OT2PaymentPlanInput): string;
/** Build the EIP-712 domain for one OT2 peer clone (`verifyingContract = peerAccount`). */
export declare function ot2ContributionDomain(chainId: number | bigint, peerAccount: string): OT2ContributionDomain;
/** Compute the EIP-712 digest that an OT2 peer clone verifies in `contribute(...)`. */
export declare function ot2ContributionDigest(domain: {
    chainId: number | bigint;
    verifyingContract: string;
}, message: OT2ContributionMessage): string;
/** Sign one OT2 peer `Contribution` digest with the peer's 32-byte stealth private key (65-byte ECDSA). */
export declare function signOT2Contribution(domain: {
    chainId: number | bigint;
    verifyingContract: string;
}, message: OT2ContributionMessage, peerPrivateKey: Uint8Array): string;
/**
 * Pack the OT2 mode `0x02` `UserOperation.signature` envelope:
 * `0x02 || leadSig65 || peerSig65...` in strictly ascending peer signer order.
 */
export declare function packOT2PaymentSignature(userOpHash: string, leadPrivateKey: Uint8Array, peerSignatures: readonly string[]): string;
/** One peer private key and contribution amount for `buildOT2PaymentUserOp`. */
export interface OT2PeerSigningInput {
    /** Peer stealth private key `p = s_spend + h mod n`. Caller wipes it in `finally`. */
    readonly privateKey: Uint8Array;
    readonly amount: bigint;
}
/** Options for building and signing one atomic OT2 `PackedUserOperation`. */
export interface BuildOT2PaymentUserOpOptions {
    readonly generation: OneTimeGenerationDescriptor;
    /** Lead stealth private key `p = s_spend + h mod n`. Caller wipes it in `finally`. */
    readonly leadPrivateKey: Uint8Array;
    readonly leadAmount: bigint;
    readonly peers?: readonly OT2PeerSigningInput[] | undefined;
    readonly recipient: string;
    readonly validUntil: number | bigint;
    /** Optional handle-payment ERC-5564 announcement (Option A metadata enforced). */
    readonly announcement?: {
        readonly ephemeralPublicKey: Uint8Array | string;
        readonly metadata: string;
    } | undefined;
    readonly provider: Provider;
    /** Set `false` to build an unsponsored self-funded op instead of using `generation.paymaster`. */
    readonly usePaymaster?: boolean | undefined;
    readonly gas?: OneTimeAccountGasConfig | undefined;
    /** Allow a non-canonical ERC-5564 announcer in `generation` (tests and local forks only). */
    readonly allowCustomAnnouncer?: boolean | undefined;
}
/** Signed OT2 multi-source `PackedUserOperation` and derived metadata. */
export interface BuiltOT2PaymentUserOp {
    readonly leadAccount: string;
    readonly leadSigner: string;
    readonly peers: readonly OneTimeGenerationSourceSplit[];
    readonly total: bigint;
    readonly userOp: PackedUserOperation;
    readonly userOpHash: string;
    readonly needsDeploy: boolean;
}
/**
 * Build and sign one atomic EntryPoint v0.9 `PackedUserOperation` in OT2
 * payment mode (`0x02`), sorting peers strictly ascending by `uint160(signer)`,
 * enforcing Option A announcement metadata and 52-byte zero-`postOp` paymaster
 * data, and signing both the lead and every peer's EIP-712 `Contribution`.
 */
export declare function buildOT2PaymentUserOp(opts: BuildOT2PaymentUserOpOptions): Promise<BuiltOT2PaymentUserOp>;
/**
 * Deterministic fingerprint for a previewed one-time spend plan (`0141` rule 1):
 * locks the exact `(chainId, token, recipient, splits)` so a balance refresh that
 * changes the selected sources forces fresh user confirmation before signing.
 */
export declare function ot2PlanFingerprint(input: {
    readonly chainId: number;
    readonly token: string;
    readonly recipient: string;
    readonly splits: readonly {
        readonly account: string;
        readonly amount: bigint;
    }[];
}): string;
/** Minimal receipt shape accepted by `reconcileOT2PaymentReceipt`. */
export interface OT2ReceiptLike {
    readonly hash: string;
    readonly blockNumber: number;
    readonly status: number | null;
    readonly logs: readonly {
        readonly address: string;
        readonly topics: readonly string[];
        readonly data: string;
    }[];
}
/** Expected settlement outcome for one OT2 `UserOperation`. */
export interface OT2PaymentExpectation {
    readonly chainId: number;
    readonly entryPoint: string;
    readonly userOpHash: string;
    readonly lead: string;
    /** Ordered `[lead, ...peers]` or all source contributions summing to `total`. */
    readonly contributions: readonly {
        readonly account: string;
        readonly amount: bigint;
    }[];
    readonly token: string;
    readonly recipient: string;
    readonly total: bigint;
    /** Expected ERC-5564 announcer (defaults to canonical `ERC5564_ANNOUNCER_SINGLETON`). */
    readonly announcer?: string | undefined;
    /** Non-null when this payment must emit one scheme-1 handle announcement. */
    readonly announcement?: {
        readonly stealthAddress: string;
        readonly ephemeralPublicKey: Uint8Array | string;
        readonly metadata: Uint8Array | string;
    } | null | undefined;
}
export type OT2SettlementMismatchReason = 'receipt_reverted' | 'transfer_mismatch' | 'announcement_mismatch' | 'chain_mismatch';
/** Result of reconciling one OT2 payment against a mined transaction receipt. */
export type OT2PaymentReconciliation = {
    readonly status: 'settled';
    readonly txHash: string;
    readonly blockNumber: number;
    readonly total: bigint;
    readonly announced: boolean;
} | {
    readonly status: 'reverted';
    readonly txHash: string;
    readonly stage: 'execution' | 'postOp' | 'prefund';
    readonly revertData: string;
} | {
    readonly status: 'missing';
    readonly txHash: string;
} | {
    readonly status: 'settlement_mismatch';
    readonly txHash: string;
    readonly reason: OT2SettlementMismatchReason;
};
/** Thrown when a UserOperation succeeded on the EntryPoint but its token transfers or announcement did not match. */
export declare class OT2SettlementError extends Error {
    readonly reason: OT2SettlementMismatchReason;
    readonly userOpHash: string;
    readonly txHash: string;
    constructor(reason: OT2SettlementMismatchReason, userOpHash: string, txHash: string);
}
/**
 * Reconcile one OT2 `UserOperation` against a mined receipt (`0141` rule 3,
 * `one-time-account-protocol.md` §2.5):
 * - Isolates the log slice strictly belonging to `expected.userOpHash` (never
 *   summing `Transfer` or `Announcement` logs from unrelated UserOps sharing
 *   the same `handleOps` transaction).
 * - Checks `UserOperationEvent.success == true`.
 * - Verifies exact listed-token `Transfer(source -> recipient, amount)` logs
 *   matching every expected contribution and summing to `expected.total`.
 * - Verifies the required scheme-1 ERC-5564 `Announcement` (with Option A
 *   metadata validation) when `expected.announcement` is provided, or verifies
 *   zero scheme-1 announcements by `lead` for a direct transfer.
 */
export declare function reconcileOT2PaymentReceipt(receipt: OT2ReceiptLike, expected: OT2PaymentExpectation): OT2PaymentReconciliation;
/**
 * Wait for `txHash`, verify provider chain ID matches `expected.chainId`, confirm
 * `expected.userOpHash` on `expected.entryPoint`, and verify exact OT2 token
 * transfers and announcement inside that operation's log slice.
 */
export declare function confirmOT2PaymentUserOp(opts: ConfirmUserOperationOptions & {
    readonly provider: ConfirmUserOperationOptions['provider'] & Pick<Provider, 'getNetwork'>;
    readonly expected: OT2PaymentExpectation;
}): Promise<Extract<OT2PaymentReconciliation, {
    status: 'settled';
}>>;
/**
 * Look up a pending OT2 `UserOperation` by hash across recent blocks, verify
 * chain ID, and reconcile its exact token transfers and announcement before any
 * retry or re-sign (`0141` rule 3).
 */
export declare function findOT2PaymentUserOp(opts: FindUserOperationOptions & {
    readonly provider: FindUserOperationOptions['provider'] & Pick<Provider, 'getNetwork'>;
    readonly expected: OT2PaymentExpectation;
}): Promise<Extract<OT2PaymentReconciliation, {
    status: 'settled';
}>>;
//# sourceMappingURL=oneTimeAccount.d.ts.map