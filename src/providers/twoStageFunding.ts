// Copyright (c) 2026 Cofferdam Inc.
// SPDX-License-Identifier: Apache-2.0

/**
 * Pure two-stage private Work escrow funding & recovery state machine
 * (workspace decisions 0059, 0083, 0110, 0141; `one-time-account-protocol.md` §4).
 *
 * Stage 1 (`0x02` multi-source OT2 payment) moves the quoted total from eligible
 * one-time receipts into a fresh index-derived hirer funding account (`deriveSelfAddress`).
 * Stage 2 (`0x00` ordinary `executeBatch` from that funding account) approves the
 * exact total and calls the escrow factory's `createAndFund`.
 *
 * Each stage is atomic on its own, not together. This module is intentionally
 * ABI-agnostic with respect to the unbuilt `CofferdamWorkEscrow` factory: callers
 * supply a log extractor (`extractCreatedEscrow`) for Stage 2 receipt reconciliation
 * so no legacy Spot selectors are pinned here.
 */
import { keccak_256 } from '@noble/hashes/sha3'
import { utf8ToBytes } from '@noble/hashes/utils'
import { Contract, Interface, ZeroAddress, getAddress, hexlify, type Log, type Provider } from 'ethers'

import { deriveSelfAddress, type HandleEpochKeys } from '../identity/handleRoot.js'
import { computeStealthPrivateKey, oneTimeAccountAddress } from '../identity/stealth.js'
import {
  oneTimeFactoryFromGeneration,
  reconcileOT2PaymentReceipt,
  validateOneTimeGenerationDescriptor,
  type OT2PaymentReconciliation,
  type OT2ReceiptLike,
  type OneTimeGenerationDescriptor,
} from './oneTimeAccount.js'
import { ENTRY_POINT_EVENTS_ABI, sliceUserOperationLogs } from './userOpOutcome.js'

const ERC20_READ_IFACE = new Interface([
  'function balanceOf(address owner) view returns (uint256)',
  'event Transfer(address indexed from, address indexed to, uint256 value)',
])
const ERC20_TRANSFER_TOPIC = ERC20_READ_IFACE.getEvent('Transfer')!.topicHash
const EP_EVENTS_IFACE = new Interface(ENTRY_POINT_EVENTS_ABI as unknown as string[])
const USER_OPERATION_EVENT_TOPIC = EP_EVENTS_IFACE.getEvent('UserOperationEvent')!.topicHash

/** Self-derived scoped one-time account for an escrow funder or worker receive address. */
export interface ScopedOneTimeAccount {
  readonly slot: number
  readonly index: number
  readonly generationId: string
  readonly account: string
  readonly signer: string
  readonly ephemeralPublicKey: Uint8Array
  readonly sharedSecretHash: Uint8Array
  readonly viewTag: number
}

/**
 * Derive a fresh index-derived one-time account `(slot, index)` under a validated
 * `OneTimeGenerationDescriptor` (`0083`, `0086` rule 1). Never requires an ERC-5564
 * announcement for phrase recovery (`walkSelfDerivedAddresses`).
 */
export function deriveScopedOneTimeAccount(input: {
  readonly epoch: Pick<HandleEpochKeys, 'selfDerivationSeed' | 'metaAddress'>
  readonly generation: OneTimeGenerationDescriptor
  readonly slot: number
  readonly index: number
  readonly allowCustomAnnouncer?: boolean | undefined
}): ScopedOneTimeAccount {
  const valid = validateOneTimeGenerationDescriptor(input.generation, {
    allowCustomAnnouncer: input.allowCustomAnnouncer,
  })
  const factory = oneTimeFactoryFromGeneration(valid, {
    allowCustomAnnouncer: input.allowCustomAnnouncer,
  })
  const derived = deriveSelfAddress({
    selfDerivationSeed: input.epoch.selfDerivationSeed,
    metaAddress: input.epoch.metaAddress,
    factory,
    slot: input.slot,
    index: input.index,
  })
  return {
    slot: derived.slot,
    index: derived.index,
    generationId: valid.id,
    account: getAddress(derived.account),
    signer: getAddress(derived.signer),
    ephemeralPublicKey: derived.ephemeralPublicKey,
    sharedSecretHash: derived.sharedSecretHash,
    viewTag: derived.viewTag,
  }
}

/**
 * Derive the stealth private key for a self-derived scoped account `(slot, index)`,
 * verify it maps to the expected account address, run `work`, and wipe the private
 * key buffer in `finally`.
 */
export async function withScopedOneTimePrivateKey<T>(
  input: {
    readonly epoch: Pick<HandleEpochKeys, 'selfDerivationSeed' | 'metaAddress' | 'spendingKey' | 'viewingKey'>
    readonly generation: OneTimeGenerationDescriptor
    readonly slot: number
    readonly index: number
    readonly allowCustomAnnouncer?: boolean | undefined
  },
  work: (derived: { readonly privateKey: Uint8Array; readonly signer: string; readonly account: string }) => Promise<T>,
): Promise<T> {
  const scoped = deriveScopedOneTimeAccount(input)
  const factory = oneTimeFactoryFromGeneration(input.generation, {
    allowCustomAnnouncer: input.allowCustomAnnouncer,
  })
  const { privateKey, signer } = computeStealthPrivateKey(
    input.epoch.spendingKey.privateKey,
    input.epoch.viewingKey.privateKey,
    scoped.ephemeralPublicKey,
  )
  try {
    const check = oneTimeAccountAddress(signer, factory)
    if (check.toLowerCase() !== scoped.account.toLowerCase()) {
      throw new Error('[cofferdam-sdk] derived scoped stealth key does not match account')
    }
    return await work({ privateKey, signer: getAddress(signer), account: scoped.account })
  } finally {
    privateKey.fill(0)
  }
}

/**
 * Whether a self-derived scoped account `(slot, index)` has ever been used on chain,
 * for `walkSelfDerivedAddresses` gap recovery (`one-time-account-protocol.md` §3).
 *
 * An empty current token balance is NOT proof of no prior use: after Stage 2 moves
 * `150 USDC` into an active escrow, `balanceOf(fundingAccount) == 0` while its clone
 * bytecode is already deployed (`code !== '0x'`) and a later refund may still land.
 */
export async function isScopedAccountUsedOnChain(input: {
  readonly provider: Pick<Provider, 'getCode' | 'call'>
  readonly token: string
  readonly account: string
  /** Optional historical transfer check for undeployed accounts that received and never deployed. */
  readonly hasTransferHistory?: ((account: string) => boolean | Promise<boolean>) | undefined
}): Promise<boolean> {
  const account = getAddress(input.account)
  const code = await input.provider.getCode(account)
  if (code !== '0x') return true
  const erc20 = new Contract(getAddress(input.token), ['function balanceOf(address) view returns (uint256)'], input.provider as Provider)
  const bal = BigInt(await (erc20.getFunction('balanceOf').staticCall(account) as Promise<bigint>))
  if (bal > 0n) return true
  if (input.hasTransferHistory) {
    return Boolean(await input.hasTransferHistory(account))
  }
  return false
}

// ── Two-Stage Recovery State Machine ─────────────────────────────────────────

/** Canonical recovery states shared across SDK, plane, app, and bot lanes (`0141`). */
export type TwoStageFundingStatus =
  | 'stage1_pending'
  | 'stage1_failed'
  | 'funds_ready_job_not_funded'
  | 'insufficient_funding_balance'
  | 'stage2_pending'
  | 'uncertain_outcome'
  | 'funds_recovered'
  | 'job_funded'

/** Owner-authorized recovery actions available for the current state. */
export type TwoStageRecoveryAction =
  | 'reconcile_stage1'
  | 'reconcile_stage2'
  | 'reconcile_recovery'
  | 'inspect_outcome'
  | 'retry_stage2'
  | 'recover_funds'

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
  readonly status: TwoStageFundingStatus
  /** Financial fact only: true iff Stage 2 creation + exact token transfer were verified on chain. */
  readonly fundingVerified: boolean
  /** True in every state other than `'job_funded'`; prevents premature offer waves before Stage 2 settles. */
  readonly blocksOfferWaves: boolean
}

/** Extracted Stage-2 factory creation event (supplied by the caller's Work factory codec). */
export interface CreatedEscrowEvent {
  readonly escrow: string
  readonly funder: string
  readonly termsHash: string
  readonly total: bigint
}

/** Expected Stage-2 `approve + createAndFund` outcome for one UserOperation. */
export interface Stage2CreationExpectation {
  readonly chainId: number
  readonly entryPoint: string
  readonly userOpHash: string
  readonly fundingAccount: string
  readonly token: string
  readonly quotedTotal: bigint
  readonly termsHash: string
  /** Extracts the Work escrow creation event strictly from this UserOp's isolated log slice. */
  readonly extractCreatedEscrow: (
    opLogs: readonly Pick<Log, 'address' | 'topics' | 'data'>[],
  ) => CreatedEscrowEvent | null
}

export type Stage2CreationMismatchReason =
  | 'receipt_reverted'
  | 'missing_creation_event'
  | 'terms_mismatch'
  | 'transfer_mismatch'

export type Stage2CreationReconciliation =
  | {
      readonly status: 'funded'
      readonly txHash: string
      readonly blockNumber: number
      readonly userOpHash: string
      readonly escrow: string
      readonly total: bigint
    }
  | {
      readonly status: 'reverted'
      readonly txHash: string
      readonly userOpHash: string
      readonly stage: 'execution' | 'postOp' | 'prefund'
      readonly revertData: string
    }
  | { readonly status: 'missing'; readonly txHash: string; readonly userOpHash: string }
  | {
      readonly status: 'creation_mismatch'
      readonly txHash: string
      readonly userOpHash: string
      readonly reason: Stage2CreationMismatchReason
    }

/**
 * Reconcile Stage 2 (`0x00` `executeBatch([approve, createAndFund])`) strictly
 * inside `expected.userOpHash`'s EntryPoint log slice (`0141` rule 3):
 * - Verifies outer receipt status and `UserOperationEvent.success == true`.
 * - Verifies the factory emitted a matching escrow-created event (`funder`, `termsHash`, `total`).
 * - Verifies exact ERC-20 `Transfer(fundingAccount -> escrow, quotedTotal)` inside the same op slice.
 */
export function reconcileStage2CreationReceipt(
  receipt: OT2ReceiptLike,
  expected: Stage2CreationExpectation,
): Stage2CreationReconciliation {
  if (receipt.status !== 1) {
    return { status: 'creation_mismatch', txHash: receipt.hash, userOpHash: expected.userOpHash, reason: 'receipt_reverted' }
  }
  const entryPoint = getAddress(expected.entryPoint)
  const fundingAccount = getAddress(expected.fundingAccount)
  const token = getAddress(expected.token)
  if (fundingAccount === ZeroAddress || token === ZeroAddress || expected.quotedTotal <= 0n) {
    return { status: 'creation_mismatch', txHash: receipt.hash, userOpHash: expected.userOpHash, reason: 'terms_mismatch' }
  }

  const slice = sliceUserOperationLogs(receipt.logs, entryPoint, expected.userOpHash)
  if (!slice) return { status: 'missing', txHash: receipt.hash, userOpHash: expected.userOpHash }
  if (slice.outcome.status === 'reverted') {
    return {
      status: 'reverted',
      txHash: receipt.hash,
      userOpHash: expected.userOpHash,
      stage: slice.outcome.stage,
      revertData: slice.outcome.revertData,
    }
  }

  const created = expected.extractCreatedEscrow(slice.logs)
  if (!created) {
    return {
      status: 'creation_mismatch',
      txHash: receipt.hash,
      userOpHash: expected.userOpHash,
      reason: 'missing_creation_event',
    }
  }
  const escrow = getAddress(created.escrow)
  if (
    escrow === ZeroAddress ||
    getAddress(created.funder) !== fundingAccount ||
    created.termsHash.toLowerCase() !== expected.termsHash.toLowerCase() ||
    created.total !== expected.quotedTotal
  ) {
    return { status: 'creation_mismatch', txHash: receipt.hash, userOpHash: expected.userOpHash, reason: 'terms_mismatch' }
  }

  let transferred = 0n
  for (const log of slice.logs) {
    if (log.address.toLowerCase() !== token.toLowerCase()) continue
    if (log.topics.length !== 3 || log.topics[0]?.toLowerCase() !== ERC20_TRANSFER_TOPIC) continue
    try {
      const parsed = ERC20_READ_IFACE.parseLog({ topics: [...log.topics], data: log.data })
      if (!parsed) continue
      const from = getAddress(parsed.args.getValue('from') as string)
      const to = getAddress(parsed.args.getValue('to') as string)
      if (from === fundingAccount && to === escrow) {
        transferred += BigInt(parsed.args.getValue('value') as bigint)
      }
    } catch {
      continue
    }
  }

  if (transferred !== expected.quotedTotal) {
    return { status: 'creation_mismatch', txHash: receipt.hash, userOpHash: expected.userOpHash, reason: 'transfer_mismatch' }
  }

  return {
    status: 'funded',
    txHash: receipt.hash,
    blockNumber: receipt.blockNumber,
    userOpHash: expected.userOpHash,
    escrow,
    total: expected.quotedTotal,
  }
}

// ── Operation-Scoped Owner Recovery Reconciliation ───────────────────────────

/** Expected outcome for an owner's private fund recovery (`fundingAccount -> recoveryAccount`). */
export interface OwnerRecoveryExpectation {
  readonly chainId: number
  readonly entryPoint: string
  readonly userOpHash: string
  readonly fundingAccount: string
  readonly recoveryAccount: string
  readonly token: string
  readonly amount: bigint
}

export type OwnerRecoveryMismatchReason = 'receipt_reverted' | 'invalid_expectation' | 'transfer_mismatch'

export type OwnerRecoveryReconciliation =
  | {
      readonly status: 'settled'
      readonly txHash: string
      readonly blockNumber: number
      readonly userOpHash: string
      readonly recoveryAccount: string
      readonly amount: bigint
    }
  | {
      readonly status: 'reverted'
      readonly txHash: string
      readonly userOpHash: string
      readonly stage: 'execution' | 'postOp' | 'prefund'
      readonly revertData: string
    }
  | { readonly status: 'missing'; readonly txHash: string; readonly userOpHash: string }
  | {
      readonly status: 'recovery_mismatch'
      readonly txHash: string
      readonly userOpHash: string
      readonly reason: OwnerRecoveryMismatchReason
    }

/**
 * Reconcile an owner's private fund recovery `UserOperation` strictly inside
 * `expected.userOpHash`'s EntryPoint log slice:
 * - Verifies outer receipt status and `UserOperationEvent.success == true`.
 * - Verifies exact ERC-20 `Transfer(fundingAccount -> recoveryAccount, amount)`.
 * - Rejects any unexpected outgoing token transfer from `fundingAccount` to another recipient.
 */
export function reconcileOwnerRecoveryReceipt(
  receipt: OT2ReceiptLike,
  expected: OwnerRecoveryExpectation,
): OwnerRecoveryReconciliation {
  if (receipt.status !== 1) {
    return { status: 'recovery_mismatch', txHash: receipt.hash, userOpHash: expected.userOpHash, reason: 'receipt_reverted' }
  }
  const entryPoint = getAddress(expected.entryPoint)
  const fundingAccount = getAddress(expected.fundingAccount)
  const recoveryAccount = getAddress(expected.recoveryAccount)
  const token = getAddress(expected.token)
  if (
    fundingAccount === ZeroAddress ||
    recoveryAccount === ZeroAddress ||
    fundingAccount === recoveryAccount ||
    token === ZeroAddress ||
    expected.amount <= 0n
  ) {
    return { status: 'recovery_mismatch', txHash: receipt.hash, userOpHash: expected.userOpHash, reason: 'invalid_expectation' }
  }

  const slice = sliceUserOperationLogs(receipt.logs, entryPoint, expected.userOpHash)
  if (!slice) return { status: 'missing', txHash: receipt.hash, userOpHash: expected.userOpHash }
  if (slice.outcome.status === 'reverted') {
    return {
      status: 'reverted',
      txHash: receipt.hash,
      userOpHash: expected.userOpHash,
      stage: slice.outcome.stage,
      revertData: slice.outcome.revertData,
    }
  }

  let recovered = 0n
  let unexpectedOutgoing = false
  for (const log of slice.logs) {
    if (log.address.toLowerCase() !== token.toLowerCase()) continue
    if (log.topics.length !== 3 || log.topics[0]?.toLowerCase() !== ERC20_TRANSFER_TOPIC) continue
    try {
      const parsed = ERC20_READ_IFACE.parseLog({ topics: [...log.topics], data: log.data })
      if (!parsed) continue
      const from = getAddress(parsed.args.getValue('from') as string)
      const to = getAddress(parsed.args.getValue('to') as string)
      if (from === fundingAccount) {
        if (to === recoveryAccount) {
          recovered += BigInt(parsed.args.getValue('value') as bigint)
        } else {
          unexpectedOutgoing = true
        }
      }
    } catch {
      continue
    }
  }

  if (unexpectedOutgoing || recovered !== expected.amount) {
    return { status: 'recovery_mismatch', txHash: receipt.hash, userOpHash: expected.userOpHash, reason: 'transfer_mismatch' }
  }

  return {
    status: 'settled',
    txHash: receipt.hash,
    blockNumber: receipt.blockNumber,
    userOpHash: expected.userOpHash,
    recoveryAccount,
    amount: expected.amount,
  }
}

// ── Persisted Two-Stage Funding Record, Attempt Fingerprint & JSON Codec ─────

/** Persisted minimal record of a two-stage private job funding attempt with durable block anchors. */
export interface TwoStageFundingRecord {
  readonly chainId: number
  readonly generationId: string
  readonly entryPoint: string
  readonly token: string
  readonly fundingAccount: string
  readonly fundingSlot?: number | undefined
  readonly fundingIndex?: number | undefined
  readonly quotedTotal: bigint
  readonly termsHash: string
  readonly stage1Lead: string
  readonly stage1Contributions: readonly { readonly account: string; readonly amount: bigint }[]
  readonly stage1PlanFingerprint?: string | undefined
  readonly stage1UserOpHash: string
  /** Durable block height recorded when Stage 1 was signed/persisted (enables recovery past 120s). */
  readonly stage1SubmittedBlock: number
  readonly stage2UserOpHash?: string | null | undefined
  /** Durable block height recorded when Stage 2 was signed/persisted. */
  readonly stage2SubmittedBlock?: number | null | undefined
  readonly recoveryUserOpHash?: string | null | undefined
  /** Durable block height recorded when owner recovery was signed/persisted. */
  readonly recoverySubmittedBlock?: number | null | undefined
  readonly recoveryAccount?: string | null | undefined
  readonly recoveryAmount?: bigint | null | undefined
}

/**
 * Fields that uniquely identify the current persisted funding attempt snapshot.
 * Any newly persisted `stage2UserOpHash` or `recoveryUserOpHash` (or term/account change)
 * changes `twoStageAttemptFingerprint`, invalidating any previously computed recovery view.
 */
export type TwoStageAttemptIdentity = Pick<
  TwoStageFundingRecord,
  | 'chainId'
  | 'generationId'
  | 'entryPoint'
  | 'token'
  | 'fundingAccount'
  | 'quotedTotal'
  | 'termsHash'
  | 'stage1UserOpHash'
  | 'stage2UserOpHash'
  | 'recoveryUserOpHash'
  | 'recoveryAccount'
  | 'recoveryAmount'
>

/**
 * Deterministic keccak-256 fingerprint binding a `TwoStageRecoveryView` to the exact
 * persisted `TwoStageFundingRecord` attempt state it was derived from.
 */
export function twoStageAttemptFingerprint(record: TwoStageAttemptIdentity): string {
  const canonical = [
    'ot2-two-stage-attempt-v1',
    String(record.chainId),
    record.generationId.trim(),
    getAddress(record.entryPoint),
    getAddress(record.token),
    getAddress(record.fundingAccount),
    record.quotedTotal.toString(),
    record.termsHash.trim().toLowerCase(),
    record.stage1UserOpHash.trim().toLowerCase(),
    (record.stage2UserOpHash ?? '').trim().toLowerCase(),
    (record.recoveryUserOpHash ?? '').trim().toLowerCase(),
    record.recoveryAccount ? getAddress(record.recoveryAccount) : '',
    record.recoveryAmount !== null && record.recoveryAmount !== undefined ? record.recoveryAmount.toString() : '',
  ].join('|')
  return hexlify(keccak_256(utf8ToBytes(canonical)))
}

interface SerializedTwoStageFundingRecord {
  chainId: number
  generationId: string
  entryPoint: string
  token: string
  fundingAccount: string
  fundingSlot?: number
  fundingIndex?: number
  quotedTotal: string
  termsHash: string
  stage1Lead: string
  stage1Contributions: { account: string; amount: string }[]
  stage1PlanFingerprint?: string
  stage1UserOpHash: string
  stage1SubmittedBlock: number
  stage2UserOpHash: string | null
  stage2SubmittedBlock: number | null
  recoveryUserOpHash: string | null
  recoverySubmittedBlock: number | null
  recoveryAccount: string | null
  recoveryAmount: string | null
}

function assertBlockAnchor(label: string, value: number): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`[cofferdam-sdk] ${label} must be a non-negative integer block number`)
  }
  return value
}

/** Serialize a `TwoStageFundingRecord` to JSON (converting `bigint` fields to decimal strings). */
export function serializeTwoStageFundingRecord(record: TwoStageFundingRecord): string {
  const stage1SubmittedBlock = assertBlockAnchor('stage1SubmittedBlock', record.stage1SubmittedBlock)
  const stage2SubmittedBlock =
    record.stage2SubmittedBlock !== undefined && record.stage2SubmittedBlock !== null
      ? assertBlockAnchor('stage2SubmittedBlock', record.stage2SubmittedBlock)
      : null
  const recoverySubmittedBlock =
    record.recoverySubmittedBlock !== undefined && record.recoverySubmittedBlock !== null
      ? assertBlockAnchor('recoverySubmittedBlock', record.recoverySubmittedBlock)
      : null

  const payload: SerializedTwoStageFundingRecord = {
    chainId: record.chainId,
    generationId: record.generationId,
    entryPoint: getAddress(record.entryPoint),
    token: getAddress(record.token),
    fundingAccount: getAddress(record.fundingAccount),
    ...(record.fundingSlot !== undefined ? { fundingSlot: record.fundingSlot } : {}),
    ...(record.fundingIndex !== undefined ? { fundingIndex: record.fundingIndex } : {}),
    quotedTotal: record.quotedTotal.toString(),
    termsHash: record.termsHash,
    stage1Lead: getAddress(record.stage1Lead),
    stage1Contributions: record.stage1Contributions.map((c) => ({
      account: getAddress(c.account),
      amount: c.amount.toString(),
    })),
    ...(record.stage1PlanFingerprint !== undefined ? { stage1PlanFingerprint: record.stage1PlanFingerprint } : {}),
    stage1UserOpHash: record.stage1UserOpHash,
    stage1SubmittedBlock,
    stage2UserOpHash: record.stage2UserOpHash ?? null,
    stage2SubmittedBlock,
    recoveryUserOpHash: record.recoveryUserOpHash ?? null,
    recoverySubmittedBlock,
    recoveryAccount: record.recoveryAccount ? getAddress(record.recoveryAccount) : null,
    recoveryAmount: record.recoveryAmount !== undefined && record.recoveryAmount !== null ? record.recoveryAmount.toString() : null,
  }
  return JSON.stringify(payload)
}

/** Deserialize a JSON string back into a validated `TwoStageFundingRecord`. */
export function deserializeTwoStageFundingRecord(raw: string): TwoStageFundingRecord {
  const parsed = JSON.parse(raw) as Partial<SerializedTwoStageFundingRecord>
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    typeof parsed.chainId !== 'number' ||
    !Number.isInteger(parsed.chainId) ||
    parsed.chainId <= 0 ||
    typeof parsed.generationId !== 'string' ||
    parsed.generationId.trim().length === 0 ||
    typeof parsed.entryPoint !== 'string' ||
    typeof parsed.token !== 'string' ||
    typeof parsed.fundingAccount !== 'string' ||
    typeof parsed.quotedTotal !== 'string' ||
    typeof parsed.termsHash !== 'string' ||
    typeof parsed.stage1Lead !== 'string' ||
    !Array.isArray(parsed.stage1Contributions) ||
    typeof parsed.stage1UserOpHash !== 'string' ||
    typeof parsed.stage1SubmittedBlock !== 'number'
  ) {
    throw new RangeError('[cofferdam-sdk] invalid serialized TwoStageFundingRecord')
  }
  const stage1SubmittedBlock = assertBlockAnchor('stage1SubmittedBlock', parsed.stage1SubmittedBlock)
  const stage2SubmittedBlock =
    parsed.stage2SubmittedBlock !== undefined && parsed.stage2SubmittedBlock !== null
      ? assertBlockAnchor('stage2SubmittedBlock', parsed.stage2SubmittedBlock)
      : null
  const recoverySubmittedBlock =
    parsed.recoverySubmittedBlock !== undefined && parsed.recoverySubmittedBlock !== null
      ? assertBlockAnchor('recoverySubmittedBlock', parsed.recoverySubmittedBlock)
      : null

  return {
    chainId: parsed.chainId,
    generationId: parsed.generationId,
    entryPoint: getAddress(parsed.entryPoint),
    token: getAddress(parsed.token),
    fundingAccount: getAddress(parsed.fundingAccount),
    fundingSlot: parsed.fundingSlot,
    fundingIndex: parsed.fundingIndex,
    quotedTotal: BigInt(parsed.quotedTotal),
    termsHash: parsed.termsHash,
    stage1Lead: getAddress(parsed.stage1Lead),
    stage1Contributions: parsed.stage1Contributions.map((c) => ({
      account: getAddress(c.account),
      amount: BigInt(c.amount),
    })),
    stage1PlanFingerprint: parsed.stage1PlanFingerprint,
    stage1UserOpHash: parsed.stage1UserOpHash,
    stage1SubmittedBlock,
    stage2UserOpHash: parsed.stage2UserOpHash ?? null,
    stage2SubmittedBlock,
    recoveryUserOpHash: parsed.recoveryUserOpHash ?? null,
    recoverySubmittedBlock,
    recoveryAccount: parsed.recoveryAccount ? getAddress(parsed.recoveryAccount) : null,
    recoveryAmount: parsed.recoveryAmount !== null && parsed.recoveryAmount !== undefined ? BigInt(parsed.recoveryAmount) : null,
  }
}

// ── Authoritative Recovery View & Retry Guard ────────────────────────────────

/** Deterministic recovery view bound to the exact persisted funding attempt snapshot. */
export interface TwoStageRecoveryView {
  readonly status: TwoStageFundingStatus
  /** Financial fact only: true iff Stage 2 creation + exact transfer were verified on chain and no unresolved owner recovery exists. */
  readonly fundingVerified: boolean
  /** True in every state other than `'job_funded'`; prevents premature offer waves before Stage 2 settles cleanly. */
  readonly blocksOfferWaves: boolean
  readonly escrow: string | null
  readonly fundingAccountBalance: bigint
  readonly allowedActions: readonly TwoStageRecoveryAction[]
  /** Deterministic fingerprint binding this view to the exact persisted `TwoStageFundingRecord` attempt. */
  readonly attemptFingerprint: string
  readonly stage1UserOpHash: string
  readonly reconciledStage2UserOpHash: string | null
  readonly reconciledRecoveryUserOpHash: string | null
  /** Safe to pass to bots / LLM tool responses (contains zero addresses, hashes, amounts, or schedules). */
  readonly modelSafe: TwoStageModelSafeSummary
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
export function deriveTwoStageRecoveryView(input: {
  readonly record: TwoStageAttemptIdentity
  readonly fundingAccountBalance: bigint
  readonly stage1?: OT2PaymentReconciliation | 'pending' | 'uncertain' | null | undefined
  readonly stage2?: Stage2CreationReconciliation | 'pending' | 'uncertain' | null | undefined
  readonly recovery?: OwnerRecoveryReconciliation | 'pending' | 'uncertain' | null | undefined
}): TwoStageRecoveryView {
  const { record, fundingAccountBalance, stage1, stage2, recovery } = input
  if (fundingAccountBalance < 0n) {
    throw new RangeError('[cofferdam-sdk] fundingAccountBalance cannot be negative')
  }
  if (record.quotedTotal <= 0n) {
    throw new RangeError('[cofferdam-sdk] record.quotedTotal must be positive')
  }

  const persistedStage2 = record.stage2UserOpHash?.trim() || null
  const persistedRecovery = record.recoveryUserOpHash?.trim() || null
  const attemptFingerprint = twoStageAttemptFingerprint(record)

  const reconciledStage2UserOpHash =
    stage2 && stage2 !== 'pending' && stage2 !== 'uncertain' && stage2.status !== 'missing' ? stage2.userOpHash : null
  const reconciledRecoveryUserOpHash =
    recovery && recovery !== 'pending' && recovery !== 'uncertain' && recovery.status !== 'missing'
      ? recovery.userOpHash
      : null

  const make = (
    status: TwoStageFundingStatus,
    allowedActions: readonly TwoStageRecoveryAction[],
    escrow: string | null = null,
  ): TwoStageRecoveryView => {
    const fundingVerified = status === 'job_funded'
    const blocksOfferWaves = !fundingVerified
    return {
      status,
      fundingVerified,
      blocksOfferWaves,
      escrow,
      fundingAccountBalance,
      allowedActions,
      attemptFingerprint,
      stage1UserOpHash: record.stage1UserOpHash,
      reconciledStage2UserOpHash,
      reconciledRecoveryUserOpHash,
      modelSafe: { status, fundingVerified, blocksOfferWaves },
    }
  }

  // 1. Fail-closed on any explicit mismatch, uncertain lookup, or record-vs-reconciliation hash mismatch.
  if (
    stage1 === 'uncertain' ||
    (stage1 && stage1 !== 'pending' && stage1.status === 'settlement_mismatch') ||
    stage2 === 'uncertain' ||
    (stage2 && stage2 !== 'pending' && stage2.status === 'creation_mismatch') ||
    recovery === 'uncertain' ||
    (recovery && recovery !== 'pending' && recovery.status === 'recovery_mismatch')
  ) {
    return make('uncertain_outcome', ['inspect_outcome'])
  }

  if (stage2 !== undefined && stage2 !== null) {
    if (!persistedStage2) {
      return make('uncertain_outcome', ['inspect_outcome'])
    }
    if (stage2 !== 'pending' && stage2.userOpHash.toLowerCase() !== persistedStage2.toLowerCase()) {
      return make('uncertain_outcome', ['inspect_outcome'])
    }
  }

  if (recovery !== undefined && recovery !== null) {
    if (!persistedRecovery) {
      return make('uncertain_outcome', ['inspect_outcome'])
    }
    if (recovery !== 'pending' && recovery.userOpHash.toLowerCase() !== persistedRecovery.toLowerCase()) {
      return make('uncertain_outcome', ['inspect_outcome'])
    }
  }

  const stage2Funded = Boolean(stage2 && stage2 !== 'pending' && stage2.status === 'funded')
  const recoverySettled = Boolean(recovery && recovery !== 'pending' && recovery.status === 'settled')
  if ((stage2Funded && recoverySettled) || (stage1 && stage1 !== 'pending' && stage1.status === 'reverted' && stage2Funded)) {
    return make('uncertain_outcome', ['inspect_outcome'])
  }

  const stage2Unresolved = Boolean(persistedStage2 && (!stage2 || stage2 === 'pending' || stage2.status === 'missing'))
  const recoveryUnresolved = Boolean(
    persistedRecovery && (!recovery || recovery === 'pending' || recovery.status === 'missing'),
  )

  // 2. Unresolved persisted owner recovery MUST take precedence over `job_funded` and `stage2_pending`.
  if (recoveryUnresolved) {
    if (stage2Unresolved) {
      return make('uncertain_outcome', ['reconcile_stage2', 'reconcile_recovery'])
    }
    if (stage2Funded) {
      return make('uncertain_outcome', ['reconcile_recovery', 'inspect_outcome'])
    }
    return make('uncertain_outcome', ['reconcile_recovery'])
  }

  // 3. Persisted but unresolved Stage 2 MUST block creation retries and `funds_recovered`.
  if (stage2Unresolved) {
    if (recoverySettled) {
      return make('uncertain_outcome', ['reconcile_stage2', 'inspect_outcome'])
    }
    return make('stage2_pending', ['reconcile_stage2'])
  }

  // 4. Verified Stage 2 funded (with no unresolved or settled owner recovery) -> job_funded.
  if (stage2 && stage2 !== 'pending' && stage2.status === 'funded') {
    return make('job_funded', [], stage2.escrow)
  }

  // 5. Verified owner recovery settled (with no unresolved or funded Stage 2) -> funds_recovered.
  if (recovery && recovery !== 'pending' && recovery.status === 'settled') {
    return make('funds_recovered', fundingAccountBalance > 0n ? ['recover_funds'] : [])
  }

  // 6. Unresolved Stage 1 -> reconcile Stage 1 before any retry or assumption.
  if (!stage1 || stage1 === 'pending' || stage1.status === 'missing') {
    return make('stage1_pending', ['reconcile_stage1'])
  }

  // 7. Reverted Stage 1.
  if (stage1.status === 'reverted') {
    if (fundingAccountBalance === 0n) {
      return make('stage1_failed', [])
    }
    if (fundingAccountBalance < record.quotedTotal) {
      return make('insufficient_funding_balance', ['recover_funds'])
    }
    return make('uncertain_outcome', ['inspect_outcome', 'recover_funds'])
  }

  // 8. Settled Stage 1 (with no unresolved/funded Stage 2 and no unresolved/settled recovery):
  //    An old settled Stage 1 receipt NEVER implies funds are still present; check live balance.
  if (fundingAccountBalance >= record.quotedTotal) {
    return make('funds_ready_job_not_funded', ['retry_stage2', 'recover_funds'])
  }
  return make('insufficient_funding_balance', fundingAccountBalance > 0n ? ['recover_funds'] : [])
}

export type TwoStageRetryRefusalReason =
  | 'attempt_state_stale'
  | 'reconcile_stage1_first'
  | 'reconcile_stage2_first'
  | 'uncertain_outcome'
  | 'already_funded'
  | 'funds_recovered'
  | 'insufficient_funding_balance'
  | 'stage1_not_settled'
  | 'renewal_review_required'

export type TwoStageRetryDecision =
  | { readonly allowed: true; readonly stage: 'stage2_only' }
  | { readonly allowed: false; readonly reason: TwoStageRetryRefusalReason }

/**
 * Guard against stale recovery views, duplicate debits, duplicate escrows, stale-balance retries,
 * unresolved Stage-2 or recovery retries, and silent term/amount drift when retrying Stage 2.
 */
export function evaluateTwoStageRetryGuard(
  view: Pick<
    TwoStageRecoveryView,
    'status' | 'fundingAccountBalance' | 'attemptFingerprint' | 'reconciledStage2UserOpHash' | 'reconciledRecoveryUserOpHash'
  >,
  currentRecord: TwoStageAttemptIdentity,
  candidate: Pick<TwoStageFundingRecord, 'chainId' | 'token' | 'fundingAccount' | 'quotedTotal' | 'termsHash'>,
): TwoStageRetryDecision {
  // Bind retry authorization strictly to the current persisted attempt snapshot.
  if (view.attemptFingerprint !== twoStageAttemptFingerprint(currentRecord)) {
    return { allowed: false, reason: 'attempt_state_stale' }
  }

  const persistedRecovery = currentRecord.recoveryUserOpHash?.trim() || null
  if (persistedRecovery && view.reconciledRecoveryUserOpHash?.toLowerCase() !== persistedRecovery.toLowerCase()) {
    return { allowed: false, reason: 'uncertain_outcome' }
  }
  const persistedStage2 = currentRecord.stage2UserOpHash?.trim() || null
  if (persistedStage2 && view.reconciledStage2UserOpHash?.toLowerCase() !== persistedStage2.toLowerCase()) {
    return { allowed: false, reason: 'reconcile_stage2_first' }
  }

  switch (view.status) {
    case 'stage1_pending':
      return { allowed: false, reason: 'reconcile_stage1_first' }
    case 'stage2_pending':
      return { allowed: false, reason: 'reconcile_stage2_first' }
    case 'uncertain_outcome':
      return { allowed: false, reason: 'uncertain_outcome' }
    case 'job_funded':
      return { allowed: false, reason: 'already_funded' }
    case 'funds_recovered':
      return { allowed: false, reason: 'funds_recovered' }
    case 'insufficient_funding_balance':
      return { allowed: false, reason: 'insufficient_funding_balance' }
    case 'stage1_failed':
      return { allowed: false, reason: 'stage1_not_settled' }
    case 'funds_ready_job_not_funded':
      break
  }

  if (view.fundingAccountBalance < currentRecord.quotedTotal) {
    return { allowed: false, reason: 'insufficient_funding_balance' }
  }

  if (
    candidate.chainId !== currentRecord.chainId ||
    getAddress(candidate.token) !== getAddress(currentRecord.token) ||
    getAddress(candidate.fundingAccount) !== getAddress(currentRecord.fundingAccount) ||
    candidate.quotedTotal !== currentRecord.quotedTotal ||
    candidate.termsHash.toLowerCase() !== currentRecord.termsHash.toLowerCase()
  ) {
    return { allowed: false, reason: 'renewal_review_required' }
  }
  return { allowed: true, stage: 'stage2_only' }
}

// ── Durable Historical Anchor Scanner & Restart Reconciliation ───────────────

export interface ReconcileTwoStageFundingFromChainOptions {
  readonly provider: Pick<Provider, 'getNetwork' | 'getBlockNumber' | 'getTransactionReceipt' | 'getLogs' | 'call'>
  readonly record: TwoStageFundingRecord
  readonly extractCreatedEscrow: Stage2CreationExpectation['extractCreatedEscrow']
  readonly announcer?: string | undefined
  /** Maximum blocks per `eth_getLogs` page (defaults to `200`, matching Base's safe page size). */
  readonly pageSizeBlocks?: number | undefined
  /** Retries per failed/rate-limited RPC page or receipt read before failing closed to `'uncertain'` (default `3`). */
  readonly maxPageRetries?: number | undefined
  /** Base backoff delay in ms between retries on rate-limited pages (default `100`). */
  readonly retryDelayMs?: number | undefined
}

export interface ReconcileTwoStageFundingFromChainResult {
  readonly stage1: OT2PaymentReconciliation | 'pending' | 'uncertain'
  readonly stage2: Stage2CreationReconciliation | 'pending' | 'uncertain' | null
  readonly recovery: OwnerRecoveryReconciliation | 'pending' | 'uncertain' | null
  readonly fundingAccountBalance: bigint
  readonly view: TwoStageRecoveryView
}

class AnchorScanUnavailableError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'AnchorScanUnavailableError'
  }
}

async function sleepMs(ms: number): Promise<void> {
  if (ms <= 0) return
  await new Promise((r) => setTimeout(r, ms))
}

async function getLogsWithRetry(
  provider: Pick<Provider, 'getLogs'>,
  filter: { address: string; topics: string[]; fromBlock: number; toBlock: number },
  maxPageRetries: number,
  retryDelayMs: number,
): Promise<readonly Log[]> {
  let lastErr: unknown
  for (let attempt = 0; attempt <= maxPageRetries; attempt++) {
    try {
      return await provider.getLogs(filter)
    } catch (err) {
      lastErr = err
      if (attempt < maxPageRetries) {
        await sleepMs(retryDelayMs * (attempt + 1))
      }
    }
  }
  throw new AnchorScanUnavailableError(
    `[cofferdam-sdk] eth_getLogs failed for [${filter.fromBlock}..${filter.toBlock}]: ${
      lastErr instanceof Error ? lastErr.message : String(lastErr)
    }`,
  )
}

async function getReceiptWithRetry(
  provider: Pick<Provider, 'getTransactionReceipt'>,
  txHash: string,
  maxPageRetries: number,
  retryDelayMs: number,
): Promise<OT2ReceiptLike> {
  let lastErr: unknown
  for (let attempt = 0; attempt <= maxPageRetries; attempt++) {
    try {
      const receipt = await provider.getTransactionReceipt(txHash)
      if (receipt) return receipt
    } catch (err) {
      lastErr = err
    }
    if (attempt < maxPageRetries) {
      await sleepMs(retryDelayMs * (attempt + 1))
    }
  }
  throw new AnchorScanUnavailableError(
    `[cofferdam-sdk] getTransactionReceipt failed for ${txHash}: ${
      lastErr instanceof Error ? lastErr.message : String(lastErr)
    }`,
  )
}

/**
 * Scan `[max(0, anchorBlock - 2) .. head]` in bounded pages with rate-limit retry,
 * never skipping a failed page and failing closed (`AnchorScanUnavailableError`) if
 * any page remains unreadable.
 */
async function scanUserOperationFromAnchor(opts: {
  provider: Pick<Provider, 'getTransactionReceipt' | 'getLogs'>
  entryPoint: string
  userOpHash: string
  anchorBlock: number
  headBlock: number
  pageSizeBlocks: number
  maxPageRetries: number
  retryDelayMs: number
}): Promise<{ kind: 'receipt'; receipt: OT2ReceiptLike } | { kind: 'pending' }> {
  const floor = Math.max(0, assertBlockAnchor('anchorBlock', opts.anchorBlock) - 2)
  if (floor > opts.headBlock) return { kind: 'pending' }

  const pageSize = Math.max(10, opts.pageSizeBlocks)
  let cursor = floor
  while (cursor <= opts.headBlock) {
    const end = Math.min(opts.headBlock, cursor + pageSize - 1)
    const logs = await getLogsWithRetry(
      opts.provider,
      {
        address: opts.entryPoint,
        topics: [USER_OPERATION_EVENT_TOPIC, opts.userOpHash],
        fromBlock: cursor,
        toBlock: end,
      },
      opts.maxPageRetries,
      opts.retryDelayMs,
    )
    const event = logs.find((l) => !l.removed)
    if (event) {
      const receipt = await getReceiptWithRetry(
        opts.provider,
        event.transactionHash,
        opts.maxPageRetries,
        opts.retryDelayMs,
      )
      return { kind: 'receipt', receipt }
    }
    cursor = end + 1
  }
  return { kind: 'pending' }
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
export async function reconcileTwoStageFundingFromChain(
  opts: ReconcileTwoStageFundingFromChainOptions,
): Promise<ReconcileTwoStageFundingFromChainResult> {
  const { provider, record } = opts
  const pageSizeBlocks = opts.pageSizeBlocks ?? 200
  const maxPageRetries = opts.maxPageRetries ?? 3
  const retryDelayMs = opts.retryDelayMs ?? 100

  const [network, headBlock] = await Promise.all([provider.getNetwork(), provider.getBlockNumber()])
  const erc20 = new Contract(getAddress(record.token), ['function balanceOf(address) view returns (uint256)'], provider as Provider)
  const fundingAccountBalance = BigInt(
    await (erc20.getFunction('balanceOf').staticCall(getAddress(record.fundingAccount)) as Promise<bigint>),
  )

  if (network.chainId !== BigInt(record.chainId)) {
    const view = deriveTwoStageRecoveryView({
      record,
      fundingAccountBalance,
      stage1: 'uncertain',
    })
    return { stage1: 'uncertain', stage2: null, recovery: null, fundingAccountBalance, view }
  }

  const entryPoint = getAddress(record.entryPoint)

  // Stage 1 lookup from durable stage1SubmittedBlock anchor
  let stage1: OT2PaymentReconciliation | 'pending' | 'uncertain'
  try {
    const found1 = await scanUserOperationFromAnchor({
      provider,
      entryPoint,
      userOpHash: record.stage1UserOpHash,
      anchorBlock: record.stage1SubmittedBlock,
      headBlock,
      pageSizeBlocks,
      maxPageRetries,
      retryDelayMs,
    })
    if (found1.kind === 'pending') {
      stage1 = 'pending'
    } else {
      stage1 = reconcileOT2PaymentReceipt(found1.receipt, {
        chainId: record.chainId,
        entryPoint,
        userOpHash: record.stage1UserOpHash,
        lead: record.stage1Lead,
        contributions: record.stage1Contributions,
        token: record.token,
        recipient: record.fundingAccount,
        total: record.quotedTotal,
        announcer: opts.announcer,
        announcement: null,
      })
    }
  } catch {
    stage1 = 'uncertain'
  }

  // Stage 2 lookup from durable stage2SubmittedBlock (falling back to stage1SubmittedBlock)
  let stage2: Stage2CreationReconciliation | 'pending' | 'uncertain' | null = null
  const stage2Hash = record.stage2UserOpHash?.trim() || null
  if (stage2Hash) {
    try {
      const found2 = await scanUserOperationFromAnchor({
        provider,
        entryPoint,
        userOpHash: stage2Hash,
        anchorBlock: record.stage2SubmittedBlock ?? record.stage1SubmittedBlock,
        headBlock,
        pageSizeBlocks,
        maxPageRetries,
        retryDelayMs,
      })
      if (found2.kind === 'pending') {
        stage2 = 'pending'
      } else {
        stage2 = reconcileStage2CreationReceipt(found2.receipt, {
          chainId: record.chainId,
          entryPoint,
          userOpHash: stage2Hash,
          fundingAccount: record.fundingAccount,
          token: record.token,
          quotedTotal: record.quotedTotal,
          termsHash: record.termsHash,
          extractCreatedEscrow: opts.extractCreatedEscrow,
        })
      }
    } catch {
      stage2 = 'uncertain'
    }
  }

  // Owner recovery lookup from durable recoverySubmittedBlock (falling back to stage1SubmittedBlock)
  let recovery: OwnerRecoveryReconciliation | 'pending' | 'uncertain' | null = null
  const recoveryHash = record.recoveryUserOpHash?.trim() || null
  if (recoveryHash) {
    if (!record.recoveryAccount || !record.recoveryAmount || record.recoveryAmount <= 0n) {
      recovery = 'uncertain'
    } else {
      try {
        const foundRec = await scanUserOperationFromAnchor({
          provider,
          entryPoint,
          userOpHash: recoveryHash,
          anchorBlock: record.recoverySubmittedBlock ?? record.stage1SubmittedBlock,
          headBlock,
          pageSizeBlocks,
          maxPageRetries,
          retryDelayMs,
        })
        if (foundRec.kind === 'pending') {
          recovery = 'pending'
        } else {
          recovery = reconcileOwnerRecoveryReceipt(foundRec.receipt, {
            chainId: record.chainId,
            entryPoint,
            userOpHash: recoveryHash,
            fundingAccount: record.fundingAccount,
            recoveryAccount: record.recoveryAccount,
            token: record.token,
            amount: record.recoveryAmount,
          })
        }
      } catch {
        recovery = 'uncertain'
      }
    }
  }

  const view = deriveTwoStageRecoveryView({
    record,
    fundingAccountBalance,
    stage1,
    stage2,
    recovery,
  })
  return { stage1, stage2, recovery, fundingAccountBalance, view }
}
