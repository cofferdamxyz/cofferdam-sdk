import { type Log, type Provider } from 'ethers';
import { type HandleEpochKeys } from '../identity/handleRoot.js';
import { type OT2PaymentReconciliation, type OT2ReceiptLike, type OneTimeGenerationDescriptor } from './oneTimeAccount.js';
/** Self-derived scoped one-time account for an escrow funder or worker receive address. */
export interface ScopedOneTimeAccount {
    readonly slot: number;
    readonly index: number;
    readonly generationId: string;
    readonly account: string;
    readonly signer: string;
    readonly ephemeralPublicKey: Uint8Array;
    readonly sharedSecretHash: Uint8Array;
    readonly viewTag: number;
}
/**
 * Derive a fresh index-derived one-time account `(slot, index)` under a validated
 * `OneTimeGenerationDescriptor` (`0083`, `0086` rule 1). Never requires an ERC-5564
 * announcement for phrase recovery (`walkSelfDerivedAddresses`).
 */
export declare function deriveScopedOneTimeAccount(input: {
    readonly epoch: Pick<HandleEpochKeys, 'selfDerivationSeed' | 'metaAddress'>;
    readonly generation: OneTimeGenerationDescriptor;
    readonly slot: number;
    readonly index: number;
    readonly allowCustomAnnouncer?: boolean | undefined;
}): ScopedOneTimeAccount;
/**
 * Derive the stealth private key for a self-derived scoped account `(slot, index)`,
 * verify it maps to the expected account address, run `work`, and wipe the private
 * key buffer in `finally`.
 */
export declare function withScopedOneTimePrivateKey<T>(input: {
    readonly epoch: Pick<HandleEpochKeys, 'selfDerivationSeed' | 'metaAddress' | 'spendingKey' | 'viewingKey'>;
    readonly generation: OneTimeGenerationDescriptor;
    readonly slot: number;
    readonly index: number;
    readonly allowCustomAnnouncer?: boolean | undefined;
}, work: (derived: {
    readonly privateKey: Uint8Array;
    readonly signer: string;
    readonly account: string;
}) => Promise<T>): Promise<T>;
/**
 * Whether a self-derived scoped account `(slot, index)` has ever been used on chain,
 * for `walkSelfDerivedAddresses` gap recovery (`one-time-account-protocol.md` §3).
 *
 * An empty current token balance is NOT proof of no prior use: after Stage 2 moves
 * `150 USDC` into an active escrow, `balanceOf(fundingAccount) == 0` while its clone
 * bytecode is already deployed (`code !== '0x'`) and a later refund may still land.
 */
export declare function isScopedAccountUsedOnChain(input: {
    readonly provider: Pick<Provider, 'getCode' | 'call'>;
    readonly token: string;
    readonly account: string;
    /** Optional historical transfer check for undeployed accounts that received and never deployed. */
    readonly hasTransferHistory?: ((account: string) => boolean | Promise<boolean>) | undefined;
}): Promise<boolean>;
/** Canonical recovery states shared across SDK, plane, app, and bot lanes (`0141`). */
export type TwoStageFundingStatus = 'stage1_pending' | 'stage1_failed' | 'funds_ready_job_not_funded' | 'insufficient_funding_balance' | 'stage2_pending' | 'uncertain_outcome' | 'funds_recovered' | 'job_funded';
/** Owner-authorized recovery actions available for the current state. */
export type TwoStageRecoveryAction = 'reconcile_stage1' | 'reconcile_stage2' | 'reconcile_recovery' | 'inspect_outcome' | 'retry_stage2' | 'recover_funds';
/**
 * Model-safe status summary with zero addresses, hashes, amounts, or schedule timestamps
 * (handoff rule 4).
 *
 * `fundingVerified` is strictly a financial fact (whether Stage 2 escrow creation and
 * exact token transfer were verified on chain). It is a necessary precondition for Work
 * offer waves, NOT complete authorization to dispatch offer waves; Work's own hirer
 * authorization, Assignment state, and private busy-check gates still govern waves, and
 * bots never authorize offer waves.
 */
export interface TwoStageModelSafeSummary {
    readonly status: TwoStageFundingStatus;
    /** Financial fact only: true iff Stage 2 creation + exact token transfer were verified on chain. */
    readonly fundingVerified: boolean;
    /** True in every state other than `'job_funded'`; prevents premature offer waves before Stage 2 settles. */
    readonly blocksOfferWaves: boolean;
}
/** Extracted Stage-2 factory creation event (supplied by the caller's Work factory codec). */
export interface CreatedEscrowEvent {
    readonly escrow: string;
    readonly funder: string;
    readonly termsHash: string;
    readonly total: bigint;
}
/** Expected Stage-2 `approve + createAndFund` outcome for one UserOperation. */
export interface Stage2CreationExpectation {
    readonly chainId: number;
    readonly entryPoint: string;
    readonly userOpHash: string;
    readonly fundingAccount: string;
    readonly token: string;
    readonly quotedTotal: bigint;
    readonly termsHash: string;
    /** Extracts the Work escrow creation event strictly from this UserOp's isolated log slice. */
    readonly extractCreatedEscrow: (opLogs: readonly Pick<Log, 'address' | 'topics' | 'data'>[]) => CreatedEscrowEvent | null;
}
export type Stage2CreationMismatchReason = 'receipt_reverted' | 'missing_creation_event' | 'terms_mismatch' | 'transfer_mismatch';
export type Stage2CreationReconciliation = {
    readonly status: 'funded';
    readonly txHash: string;
    readonly blockNumber: number;
    readonly userOpHash: string;
    readonly escrow: string;
    readonly total: bigint;
} | {
    readonly status: 'reverted';
    readonly txHash: string;
    readonly userOpHash: string;
    readonly stage: 'execution' | 'postOp' | 'prefund';
    readonly revertData: string;
} | {
    readonly status: 'missing';
    readonly txHash: string;
    readonly userOpHash: string;
} | {
    readonly status: 'creation_mismatch';
    readonly txHash: string;
    readonly userOpHash: string;
    readonly reason: Stage2CreationMismatchReason;
};
/**
 * Reconcile Stage 2 (`0x00` `executeBatch([approve, createAndFund])`) strictly
 * inside `expected.userOpHash`'s EntryPoint log slice (`0141` rule 3):
 * - Verifies outer receipt status and `UserOperationEvent.success == true`.
 * - Verifies the factory emitted a matching escrow-created event (`funder`, `termsHash`, `total`).
 * - Verifies exact ERC-20 `Transfer(fundingAccount -> escrow, quotedTotal)` inside the same op slice.
 */
export declare function reconcileStage2CreationReceipt(receipt: OT2ReceiptLike, expected: Stage2CreationExpectation): Stage2CreationReconciliation;
/** Expected outcome for an owner's private fund recovery (`fundingAccount -> recoveryAccount`). */
export interface OwnerRecoveryExpectation {
    readonly chainId: number;
    readonly entryPoint: string;
    readonly userOpHash: string;
    readonly fundingAccount: string;
    readonly recoveryAccount: string;
    readonly token: string;
    readonly amount: bigint;
}
export type OwnerRecoveryMismatchReason = 'receipt_reverted' | 'invalid_expectation' | 'transfer_mismatch';
export type OwnerRecoveryReconciliation = {
    readonly status: 'settled';
    readonly txHash: string;
    readonly blockNumber: number;
    readonly userOpHash: string;
    readonly recoveryAccount: string;
    readonly amount: bigint;
} | {
    readonly status: 'reverted';
    readonly txHash: string;
    readonly userOpHash: string;
    readonly stage: 'execution' | 'postOp' | 'prefund';
    readonly revertData: string;
} | {
    readonly status: 'missing';
    readonly txHash: string;
    readonly userOpHash: string;
} | {
    readonly status: 'recovery_mismatch';
    readonly txHash: string;
    readonly userOpHash: string;
    readonly reason: OwnerRecoveryMismatchReason;
};
/**
 * Reconcile an owner's private fund recovery `UserOperation` strictly inside
 * `expected.userOpHash`'s EntryPoint log slice:
 * - Verifies outer receipt status and `UserOperationEvent.success == true`.
 * - Verifies exact ERC-20 `Transfer(fundingAccount -> recoveryAccount, amount)`.
 * - Rejects any unexpected outgoing token transfer from `fundingAccount` to another recipient.
 */
export declare function reconcileOwnerRecoveryReceipt(receipt: OT2ReceiptLike, expected: OwnerRecoveryExpectation): OwnerRecoveryReconciliation;
/** Persisted minimal record of a two-stage private job funding attempt with durable block anchors. */
export interface TwoStageFundingRecord {
    readonly chainId: number;
    readonly generationId: string;
    readonly entryPoint: string;
    readonly token: string;
    readonly fundingAccount: string;
    readonly fundingSlot?: number | undefined;
    readonly fundingIndex?: number | undefined;
    readonly quotedTotal: bigint;
    readonly termsHash: string;
    readonly stage1Lead: string;
    readonly stage1Contributions: readonly {
        readonly account: string;
        readonly amount: bigint;
    }[];
    readonly stage1PlanFingerprint?: string | undefined;
    readonly stage1UserOpHash: string;
    /** Durable block height recorded when Stage 1 was signed/persisted (enables recovery past 120s). */
    readonly stage1SubmittedBlock: number;
    readonly stage2UserOpHash?: string | null | undefined;
    /** Durable block height recorded when Stage 2 was signed/persisted. */
    readonly stage2SubmittedBlock?: number | null | undefined;
    readonly recoveryUserOpHash?: string | null | undefined;
    /** Durable block height recorded when owner recovery was signed/persisted. */
    readonly recoverySubmittedBlock?: number | null | undefined;
    readonly recoveryAccount?: string | null | undefined;
    readonly recoveryAmount?: bigint | null | undefined;
}
/**
 * Fields that uniquely identify the current persisted funding attempt snapshot.
 * Any newly persisted `stage2UserOpHash` or `recoveryUserOpHash` (or term/account change)
 * changes `twoStageAttemptFingerprint`, invalidating any previously computed recovery view.
 */
export type TwoStageAttemptIdentity = Pick<TwoStageFundingRecord, 'chainId' | 'generationId' | 'entryPoint' | 'token' | 'fundingAccount' | 'quotedTotal' | 'termsHash' | 'stage1UserOpHash' | 'stage2UserOpHash' | 'recoveryUserOpHash' | 'recoveryAccount' | 'recoveryAmount'>;
/**
 * Deterministic keccak-256 fingerprint binding a `TwoStageRecoveryView` to the exact
 * persisted `TwoStageFundingRecord` attempt state it was derived from.
 */
export declare function twoStageAttemptFingerprint(record: TwoStageAttemptIdentity): string;
/** Serialize a `TwoStageFundingRecord` to JSON (converting `bigint` fields to decimal strings). */
export declare function serializeTwoStageFundingRecord(record: TwoStageFundingRecord): string;
/** Deserialize a JSON string back into a validated `TwoStageFundingRecord`. */
export declare function deserializeTwoStageFundingRecord(raw: string): TwoStageFundingRecord;
/** Deterministic recovery view bound to the exact persisted funding attempt snapshot. */
export interface TwoStageRecoveryView {
    readonly status: TwoStageFundingStatus;
    /** Financial fact only: true iff Stage 2 creation + exact transfer were verified on chain and no unresolved owner recovery exists. */
    readonly fundingVerified: boolean;
    /** True in every state other than `'job_funded'`; prevents premature offer waves before Stage 2 settles cleanly. */
    readonly blocksOfferWaves: boolean;
    readonly escrow: string | null;
    readonly fundingAccountBalance: bigint;
    readonly allowedActions: readonly TwoStageRecoveryAction[];
    /** Deterministic fingerprint binding this view to the exact persisted `TwoStageFundingRecord` attempt. */
    readonly attemptFingerprint: string;
    readonly stage1UserOpHash: string;
    readonly reconciledStage2UserOpHash: string | null;
    readonly reconciledRecoveryUserOpHash: string | null;
    /** Safe to pass to bots / LLM tool responses (contains zero addresses, hashes, amounts, or schedules). */
    readonly modelSafe: TwoStageModelSafeSummary;
}
/**
 * Derive the authoritative recovery state after restart, timeout, or revert.
 *
 * Fail-closed invariants:
 * - Binds the returned view via `attemptFingerprint` to the exact persisted attempt state.
 * - Never reports `'job_funded'` or `fundingVerified: true` while a persisted owner recovery
 *   operation is unresolved or settled (reconcile inconsistency first -> `'uncertain_outcome'`).
 * - Never implies funds are currently available from an old settled Stage-1 receipt alone:
 *   `'funds_ready_job_not_funded'` requires live `fundingAccountBalance >= record.quotedTotal`.
 * - Never permits creation retries while a persisted `stage2UserOpHash` is unresolved (`'stage2_pending'`),
 *   while any stage reports a mismatch or uncertain outcome (`'uncertain_outcome'`),
 *   while an owner recovery is pending or settled (`'uncertain_outcome'` / `'funds_recovered'`),
 *   or when current balance is below `quotedTotal` (`'insufficient_funding_balance'`).
 */
export declare function deriveTwoStageRecoveryView(input: {
    readonly record: TwoStageAttemptIdentity;
    readonly fundingAccountBalance: bigint;
    readonly stage1?: OT2PaymentReconciliation | 'pending' | 'uncertain' | null | undefined;
    readonly stage2?: Stage2CreationReconciliation | 'pending' | 'uncertain' | null | undefined;
    readonly recovery?: OwnerRecoveryReconciliation | 'pending' | 'uncertain' | null | undefined;
}): TwoStageRecoveryView;
export type TwoStageRetryRefusalReason = 'attempt_state_stale' | 'reconcile_stage1_first' | 'reconcile_stage2_first' | 'uncertain_outcome' | 'already_funded' | 'funds_recovered' | 'insufficient_funding_balance' | 'stage1_not_settled' | 'renewal_review_required';
export type TwoStageRetryDecision = {
    readonly allowed: true;
    readonly stage: 'stage2_only';
} | {
    readonly allowed: false;
    readonly reason: TwoStageRetryRefusalReason;
};
/**
 * Guard against stale recovery views, duplicate debits, duplicate escrows, stale-balance retries,
 * unresolved Stage-2 or recovery retries, and silent term/amount drift when retrying Stage 2.
 */
export declare function evaluateTwoStageRetryGuard(view: Pick<TwoStageRecoveryView, 'status' | 'fundingAccountBalance' | 'attemptFingerprint' | 'reconciledStage2UserOpHash' | 'reconciledRecoveryUserOpHash'>, currentRecord: TwoStageAttemptIdentity, candidate: Pick<TwoStageFundingRecord, 'chainId' | 'token' | 'fundingAccount' | 'quotedTotal' | 'termsHash'>): TwoStageRetryDecision;
export interface ReconcileTwoStageFundingFromChainOptions {
    readonly provider: Pick<Provider, 'getNetwork' | 'getBlockNumber' | 'getTransactionReceipt' | 'getLogs' | 'call'>;
    readonly record: TwoStageFundingRecord;
    readonly extractCreatedEscrow: Stage2CreationExpectation['extractCreatedEscrow'];
    readonly announcer?: string | undefined;
    /** Maximum blocks per `eth_getLogs` page (defaults to `200`, matching Base's safe page size). */
    readonly pageSizeBlocks?: number | undefined;
    /** Retries per failed/rate-limited RPC page or receipt read before failing closed to `'uncertain'` (default `3`). */
    readonly maxPageRetries?: number | undefined;
    /** Base backoff delay in ms between retries on rate-limited pages (default `100`). */
    readonly retryDelayMs?: number | undefined;
}
export interface ReconcileTwoStageFundingFromChainResult {
    readonly stage1: OT2PaymentReconciliation | 'pending' | 'uncertain';
    readonly stage2: Stage2CreationReconciliation | 'pending' | 'uncertain' | null;
    readonly recovery: OwnerRecoveryReconciliation | 'pending' | 'uncertain' | null;
    readonly fundingAccountBalance: bigint;
    readonly view: TwoStageRecoveryView;
}
/**
 * Reconcile a persisted `TwoStageFundingRecord` directly against on-chain EntryPoint
 * logs (starting from the record's durable `stage1SubmittedBlock` / `stage2SubmittedBlock` /
 * `recoverySubmittedBlock` anchors, even hours or thousands of blocks later) and live
 * ERC-20 `balanceOf(fundingAccount)`.
 *
 * Requires zero original `txHash` or HTTP responses, retries transient provider rate
 * limits without skipping blocks, and fails closed to `'uncertain_outcome'` if any
 * log page or receipt remains unreadable.
 */
export declare function reconcileTwoStageFundingFromChain(opts: ReconcileTwoStageFundingFromChainOptions): Promise<ReconcileTwoStageFundingFromChainResult>;
//# sourceMappingURL=twoStageFunding.d.ts.map