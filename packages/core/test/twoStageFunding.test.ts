// Copyright (c) 2026 Cofferdam Inc.
// SPDX-License-Identifier: Apache-2.0

import { Interface, getAddress, zeroPadValue, toBeHex, type Log } from 'ethers'
import { describe, expect, it } from 'vitest'

import {
  ENTRY_POINT_EVENTS_ABI,
  ENTRY_POINT_V09,
  ERC5564_ANNOUNCER_SINGLETON,
  deriveHandleEpochKeys,
  deriveScopedOneTimeAccount,
  deriveTwoStageRecoveryView,
  deserializeTwoStageFundingRecord,
  erc1167InitCodeHash,
  erc1167RuntimeCodeHash,
  evaluateTwoStageRetryGuard,
  isScopedAccountUsedOnChain,
  phraseSeed,
  reconcileOwnerRecoveryReceipt,
  reconcileStage2CreationReceipt,
  reconcileTwoStageFundingFromChain,
  serializeTwoStageFundingRecord,
  twoStageAttemptFingerprint,
  withScopedOneTimePrivateKey,
  type OneTimeGenerationDescriptor,
  type OT2ReceiptLike,
  type TwoStageFundingRecord,
} from '../src/index.js'

const PHRASE =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art'
const EP_IFACE = new Interface(ENTRY_POINT_EVENTS_ABI as unknown as string[])
const ERC20_IFACE = new Interface(['event Transfer(address indexed from, address indexed to, uint256 value)'])
const FACTORY_IFACE = new Interface([
  'event WorkEscrowCreated(address indexed escrow, address indexed funder, bytes32 indexed termsHash, address token, uint256 total, uint48 offerDeadline)',
])

const TOKEN = getAddress('0x036CbD53842c5426634e7929541eC2318f3dCF7e')
const IMPL = getAddress('0x0000000000000000000000000000000000000902')
const FACTORY_ADDR = getAddress('0x00000000000000000000000000000000000009f2')
const PAYMASTER = getAddress('0x00000000000000000000000000000000000009b2')
const ESCROW_FACTORY = getAddress('0x0000000000000000000000000000000000000e01')
const ESCROW = getAddress('0x0000000000000000000000000000000000000e02')
const LEAD_SOURCE = getAddress('0x0000000000000000000000000000000000000a01')
const TERMS_HASH = '0x' + '11'.repeat(32)
const OTHER_TERMS_HASH = '0x' + '22'.repeat(32)
const STAGE1_OP = '0x' + 'a1'.repeat(32)
const STAGE2_OP = '0x' + 'a2'.repeat(32)
const STAGE2_OP_NEW = '0x' + 'a4'.repeat(32)
const RECOVERY_OP = '0x' + 'a3'.repeat(32)
const OTHER_OP = '0x' + 'b0'.repeat(32)
const TX_HASH = '0x' + '99'.repeat(32)

const OT2_GEN: OneTimeGenerationDescriptor = {
  id: 'ot2-sepolia-test',
  chainId: 84532,
  protocol: 'ot2',
  derivationVersion: 'signer-salt-erc1167-v1',
  encodingVersion: 'ot2-payment-v1',
  factory: FACTORY_ADDR,
  implementation: IMPL,
  initCodeHash: erc1167InitCodeHash(IMPL),
  cloneRuntimeCodeHash: erc1167RuntimeCodeHash(IMPL),
  deploymentBlock: 73067200,
  entryPoint: ENTRY_POINT_V09,
  token: TOKEN,
  announcer: ERC5564_ANNOUNCER_SINGLETON,
  paymaster: PAYMASTER,
  capabilities: { issueReceipts: true, multiSourceSettlement: true, escrowDelegate: true },
}

function encodeLog(address: string, iface: Interface, eventName: string, values: unknown[]) {
  const encoded = iface.encodeEventLog(iface.getEvent(eventName)!, values)
  return { address, topics: encoded.topics, data: encoded.data }
}

describe('twoStageFunding', () => {
  const epoch = deriveHandleEpochKeys(phraseSeed(PHRASE), 0)
  const funding = deriveScopedOneTimeAccount({ epoch, generation: OT2_GEN, slot: 0, index: 0 }).account
  const recoveryDest = deriveScopedOneTimeAccount({ epoch, generation: OT2_GEN, slot: 0, index: 1 }).account

  const baseRecord: TwoStageFundingRecord = {
    chainId: 84532,
    generationId: OT2_GEN.id,
    entryPoint: ENTRY_POINT_V09,
    token: TOKEN,
    fundingAccount: funding,
    fundingSlot: 0,
    fundingIndex: 0,
    quotedTotal: 150_000_000n,
    termsHash: TERMS_HASH,
    stage1Lead: LEAD_SOURCE,
    stage1Contributions: [{ account: LEAD_SOURCE, amount: 150_000_000n }],
    stage1UserOpHash: STAGE1_OP,
    stage1SubmittedBlock: 100,
    stage2UserOpHash: null,
    stage2SubmittedBlock: null,
    recoveryUserOpHash: null,
    recoverySubmittedBlock: null,
    recoveryAccount: null,
    recoveryAmount: null,
  }

  it('derives scoped (slot, index) account deterministically and wipes private key after use', async () => {
    const scoped = deriveScopedOneTimeAccount({ epoch, generation: OT2_GEN, slot: 0, index: 0 })
    let captured: Uint8Array | null = null
    const seenAccount = await withScopedOneTimePrivateKey(
      { epoch, generation: OT2_GEN, slot: 0, index: 0 },
      async ({ privateKey, account }) => {
        captured = privateKey
        expect(privateKey.some((b) => b !== 0)).toBe(true)
        return account
      },
    )
    expect(seenAccount).toBe(scoped.account)
    expect(captured!.every((b) => b === 0)).toBe(true)
  })

  it('round-trips TwoStageFundingRecord with durable block anchors through JSON serialization', () => {
    const withRecovery: TwoStageFundingRecord = {
      ...baseRecord,
      stage2UserOpHash: STAGE2_OP,
      stage2SubmittedBlock: 120,
      recoveryUserOpHash: RECOVERY_OP,
      recoverySubmittedBlock: 140,
      recoveryAccount: recoveryDest,
      recoveryAmount: 150_000_000n,
    }
    const raw = serializeTwoStageFundingRecord(withRecovery)
    expect(deserializeTwoStageFundingRecord(raw)).toEqual(withRecovery)
  })

  it('treats a deployed clone with 0 current balance as used for phrase-restore gap scanning', async () => {
    const deployedEmptyProvider = {
      getCode: async () => '0x363d3d373d3d3d363d73',
      call: async () => '0x' + '00'.repeat(32),
    }
    expect(
      await isScopedAccountUsedOnChain({
        provider: deployedEmptyProvider,
        token: TOKEN,
        account: ESCROW,
      }),
    ).toBe(true)

    const unusedProvider = {
      getCode: async () => '0x',
      call: async () => '0x' + '00'.repeat(32),
    }
    expect(
      await isScopedAccountUsedOnChain({
        provider: unusedProvider,
        token: TOKEN,
        account: ESCROW,
      }),
    ).toBe(false)
  })

  it('reconciles Stage 2 creation and Owner recovery strictly inside their UserOp log slices', () => {
    const extractCreatedEscrow = (logs: readonly { address: string; topics: readonly string[]; data: string }[]) => {
      for (const l of logs) {
        if (l.address.toLowerCase() !== ESCROW_FACTORY.toLowerCase()) continue
        try {
          const p = FACTORY_IFACE.parseLog({ topics: [...l.topics], data: l.data })
          if (p?.name === 'WorkEscrowCreated') {
            return {
              escrow: p.args.getValue('escrow') as string,
              funder: p.args.getValue('funder') as string,
              termsHash: p.args.getValue('termsHash') as string,
              total: BigInt(p.args.getValue('total') as bigint),
            }
          }
        } catch {
          continue
        }
      }
      return null
    }

    const receipt: OT2ReceiptLike = {
      hash: TX_HASH,
      blockNumber: 555,
      status: 1,
      logs: [
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'BeforeExecution', []),
        encodeLog(TOKEN, ERC20_IFACE, 'Transfer', [funding, ESCROW, 150_000_000n]),
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'UserOperationEvent', [OTHER_OP, ESCROW, PAYMASTER, 0n, true, 1n, 1n]),
        encodeLog(TOKEN, ERC20_IFACE, 'Transfer', [funding, ESCROW, 150_000_000n]),
        encodeLog(ESCROW_FACTORY, FACTORY_IFACE, 'WorkEscrowCreated', [ESCROW, funding, TERMS_HASH, TOKEN, 150_000_000n, 2_000_000_000n]),
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'UserOperationEvent', [STAGE2_OP, funding, PAYMASTER, 0n, true, 1n, 1n]),
      ],
    }

    expect(
      reconcileStage2CreationReceipt(receipt, {
        chainId: 84532,
        entryPoint: ENTRY_POINT_V09,
        userOpHash: STAGE2_OP,
        fundingAccount: funding,
        token: TOKEN,
        quotedTotal: 150_000_000n,
        termsHash: TERMS_HASH,
        extractCreatedEscrow,
      }),
    ).toEqual({
      status: 'funded',
      txHash: TX_HASH,
      blockNumber: 555,
      userOpHash: STAGE2_OP,
      escrow: ESCROW,
      total: 150_000_000n,
    })

    expect(
      reconcileStage2CreationReceipt(receipt, {
        chainId: 84532,
        entryPoint: ENTRY_POINT_V09,
        userOpHash: STAGE2_OP,
        fundingAccount: funding,
        token: TOKEN,
        quotedTotal: 150_000_000n,
        termsHash: OTHER_TERMS_HASH,
        extractCreatedEscrow,
      }),
    ).toEqual({ status: 'creation_mismatch', txHash: TX_HASH, userOpHash: STAGE2_OP, reason: 'terms_mismatch' })

    const recReceipt: OT2ReceiptLike = {
      hash: TX_HASH,
      blockNumber: 556,
      status: 1,
      logs: [
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'BeforeExecution', []),
        encodeLog(TOKEN, ERC20_IFACE, 'Transfer', [funding, recoveryDest, 20_000_000n]),
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'UserOperationEvent', [RECOVERY_OP, funding, PAYMASTER, 0n, true, 1n, 1n]),
      ],
    }
    expect(
      reconcileOwnerRecoveryReceipt(recReceipt, {
        chainId: 84532,
        entryPoint: ENTRY_POINT_V09,
        userOpHash: RECOVERY_OP,
        fundingAccount: funding,
        recoveryAccount: recoveryDest,
        token: TOKEN,
        amount: 20_000_000n,
      }),
    ).toEqual({
      status: 'settled',
      txHash: TX_HASH,
      blockNumber: 556,
      userOpHash: RECOVERY_OP,
      recoveryAccount: recoveryDest,
      amount: 20_000_000n,
    })
  })

  it('binds recovery views to the current persisted attempt and fixes unresolved owner-recovery precedence', () => {
    const settled1 = { status: 'settled' as const, txHash: TX_HASH, blockNumber: 10, total: 150_000_000n, announced: false }
    const recordWithStage2: TwoStageFundingRecord = { ...baseRecord, stage2UserOpHash: STAGE2_OP, stage2SubmittedBlock: 110 }

    // 1. Old settled Stage 1 receipt with insufficient current balance MUST NOT imply funds_ready_job_not_funded
    const drained = deriveTwoStageRecoveryView({
      record: baseRecord,
      fundingAccountBalance: 0n,
      stage1: settled1,
    })
    expect(drained.status).toBe('insufficient_funding_balance')
    expect(drained.fundingVerified).toBe(false)
    expect(drained.blocksOfferWaves).toBe(true)
    expect(evaluateTwoStageRetryGuard(drained, baseRecord, baseRecord)).toEqual({
      allowed: false,
      reason: 'insufficient_funding_balance',
    })

    // 2. Stage 1 settled + Stage 2 reverted + live balance >= quotedTotal -> funds_ready_job_not_funded
    const readyView = deriveTwoStageRecoveryView({
      record: recordWithStage2,
      fundingAccountBalance: 150_000_000n,
      stage1: settled1,
      stage2: { status: 'reverted', txHash: TX_HASH, userOpHash: STAGE2_OP, stage: 'execution', revertData: '0x12345678' },
    })
    expect(readyView.status).toBe('funds_ready_job_not_funded')
    expect(readyView.attemptFingerprint).toBe(twoStageAttemptFingerprint(recordWithStage2))
    expect(Object.keys(readyView.modelSafe).sort()).toEqual(['blocksOfferWaves', 'fundingVerified', 'status'])
    expect(JSON.stringify(readyView.modelSafe)).not.toContain('0x')
    expect(evaluateTwoStageRetryGuard(readyView, recordWithStage2, recordWithStage2)).toEqual({
      allowed: true,
      stage: 'stage2_only',
    })

    // 3. Stale funds_ready view MUST NOT authorize retry after a new Stage 2 op is persisted
    const recordWithNewStage2: TwoStageFundingRecord = {
      ...recordWithStage2,
      stage2UserOpHash: STAGE2_OP_NEW,
      stage2SubmittedBlock: 120,
    }
    expect(evaluateTwoStageRetryGuard(readyView, recordWithNewStage2, recordWithNewStage2)).toEqual({
      allowed: false,
      reason: 'attempt_state_stale',
    })

    // 4. Stale funds_ready view MUST NOT authorize retry after an owner recovery op is persisted
    const recordWithPersistedRecovery: TwoStageFundingRecord = {
      ...recordWithStage2,
      recoveryUserOpHash: RECOVERY_OP,
      recoverySubmittedBlock: 125,
      recoveryAccount: recoveryDest,
      recoveryAmount: 150_000_000n,
    }
    expect(evaluateTwoStageRetryGuard(readyView, recordWithPersistedRecovery, recordWithPersistedRecovery)).toEqual({
      allowed: false,
      reason: 'attempt_state_stale',
    })

    // 5. Unresolved owner recovery precedence: funded Stage 2 + unresolved recovery MUST NOT return job_funded
    const fundedWithUnresolvedRecovery = deriveTwoStageRecoveryView({
      record: recordWithPersistedRecovery,
      fundingAccountBalance: 0n,
      stage1: settled1,
      stage2: { status: 'funded', txHash: TX_HASH, blockNumber: 112, userOpHash: STAGE2_OP, escrow: ESCROW, total: 150_000_000n },
      recovery: 'pending',
    })
    expect(fundedWithUnresolvedRecovery.status).toBe('uncertain_outcome')
    expect(fundedWithUnresolvedRecovery.fundingVerified).toBe(false)
    expect(fundedWithUnresolvedRecovery.blocksOfferWaves).toBe(true)
    expect(fundedWithUnresolvedRecovery.escrow).toBeNull()
    expect(fundedWithUnresolvedRecovery.allowedActions).toEqual(['reconcile_recovery', 'inspect_outcome'])

    // Once recovery is confirmed reverted, funded Stage 2 advances cleanly to job_funded
    const fundedAfterRevertedRecovery = deriveTwoStageRecoveryView({
      record: recordWithPersistedRecovery,
      fundingAccountBalance: 0n,
      stage1: settled1,
      stage2: { status: 'funded', txHash: TX_HASH, blockNumber: 112, userOpHash: STAGE2_OP, escrow: ESCROW, total: 150_000_000n },
      recovery: { status: 'reverted', txHash: TX_HASH, userOpHash: RECOVERY_OP, stage: 'execution', revertData: '0x' },
    })
    expect(fundedAfterRevertedRecovery.status).toBe('job_funded')
    expect(fundedAfterRevertedRecovery.fundingVerified).toBe(true)
    expect(fundedAfterRevertedRecovery.blocksOfferWaves).toBe(false)
    expect(fundedAfterRevertedRecovery.escrow).toBe(ESCROW)

    // Symmetric check: settled recovery + unresolved Stage 2 -> uncertain_outcome
    const recoveredWithUnresolvedStage2 = deriveTwoStageRecoveryView({
      record: recordWithPersistedRecovery,
      fundingAccountBalance: 0n,
      stage1: settled1,
      stage2: 'pending',
      recovery: {
        status: 'settled',
        txHash: TX_HASH,
        blockNumber: 126,
        userOpHash: RECOVERY_OP,
        recoveryAccount: recoveryDest,
        amount: 150_000_000n,
      },
    })
    expect(recoveredWithUnresolvedStage2.status).toBe('uncertain_outcome')
    expect(recoveredWithUnresolvedStage2.allowedActions).toEqual(['reconcile_stage2', 'inspect_outcome'])

    // Changed terms force renewed review
    expect(evaluateTwoStageRetryGuard(readyView, recordWithStage2, { ...recordWithStage2, termsHash: OTHER_TERMS_HASH })).toEqual({
      allowed: false,
      reason: 'renewal_review_required',
    })
  })

  it('recovers from durable historical anchors across thousands of blocks under transient 429 rate limits and fails closed on exhaustion', async () => {
    const stage1Receipt: OT2ReceiptLike = {
      hash: TX_HASH,
      blockNumber: 105,
      status: 1,
      logs: [
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'BeforeExecution', []),
        encodeLog(TOKEN, ERC20_IFACE, 'Transfer', [LEAD_SOURCE, funding, 150_000_000n]),
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'UserOperationEvent', [STAGE1_OP, LEAD_SOURCE, PAYMASTER, 0n, true, 1n, 1n]),
      ],
    }

    let transientFailures = 2
    let getLogsCalls = 0
    const rateLimitedProvider = {
      getNetwork: async () => ({ chainId: 84532n }),
      getBlockNumber: async () => 5_000, // 4,900 blocks past stage1SubmittedBlock=100 (> 8x 120s window)
      call: async () => zeroPadValue(toBeHex(150_000_000n), 32),
      getLogs: async (filter: { fromBlock?: number; toBlock?: number }) => {
        getLogsCalls++
        if (transientFailures > 0) {
          transientFailures--
          throw new Error('429 Too Many Requests: eth_getLogs rate limited')
        }
        const from = Number(filter.fromBlock ?? 0)
        const to = Number(filter.toBlock ?? 0)
        if (from <= 105 && 105 <= to) {
          return [{ transactionHash: TX_HASH, removed: false } as unknown as Log]
        }
        return []
      },
      getTransactionReceipt: async () => stage1Receipt as never,
    }

    const recovered = await reconcileTwoStageFundingFromChain({
      provider: rateLimitedProvider as never,
      record: baseRecord,
      extractCreatedEscrow: () => null,
      pageSizeBlocks: 200,
      maxPageRetries: 3,
      retryDelayMs: 1,
    })
    expect(getLogsCalls).toBe(3) // 2 failed 429 attempts + 1 retried page that succeeded without skipping
    expect(recovered.stage1).toEqual({
      status: 'settled',
      txHash: TX_HASH,
      blockNumber: 105,
      total: 150_000_000n,
      announced: false,
    })
    expect(recovered.view.status).toBe('funds_ready_job_not_funded')

    // Exhausted 429 rate limits MUST fail closed to uncertain_outcome (never pending)
    const alwaysRateLimitedProvider = {
      ...rateLimitedProvider,
      getLogs: async () => {
        throw new Error('429 Too Many Requests: persistent')
      },
    }
    const exhausted = await reconcileTwoStageFundingFromChain({
      provider: alwaysRateLimitedProvider as never,
      record: baseRecord,
      extractCreatedEscrow: () => null,
      maxPageRetries: 1,
      retryDelayMs: 1,
    })
    expect(exhausted.stage1).toBe('uncertain')
    expect(exhausted.view.status).toBe('uncertain_outcome')
    expect(exhausted.view.blocksOfferWaves).toBe(true)
  })
})
