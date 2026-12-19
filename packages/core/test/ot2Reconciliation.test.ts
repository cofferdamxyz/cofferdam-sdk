// Copyright (c) 2026 Cofferdam Inc.
// SPDX-License-Identifier: Apache-2.0

import { Interface, getAddress } from 'ethers'
import { describe, expect, it } from 'vitest'

import {
  ENTRY_POINT_EVENTS_ABI,
  ENTRY_POINT_V09,
  ERC5564_ANNOUNCER_SINGLETON,
  OT2SettlementError,
  confirmOT2PaymentUserOp,
  encodeStealthErc20Metadata,
  encodeStealthViewTagMetadata,
  findOT2PaymentUserOp,
  ot2PlanFingerprint,
  reconcileOT2PaymentReceipt,
  sliceUserOperationLogs,
  type OT2PaymentExpectation,
  type OT2ReceiptLike,
} from '../src/index.js'

const EP_IFACE = new Interface(ENTRY_POINT_EVENTS_ABI as unknown as string[])
const ERC20_IFACE = new Interface(['event Transfer(address indexed from, address indexed to, uint256 value)'])
const ANNOUNCER_IFACE = new Interface([
  'event Announcement(uint256 indexed schemeId, address indexed stealthAddress, address indexed caller, bytes ephemeralPubKey, bytes metadata)',
])

const TOKEN = getAddress('0x036CbD53842c5426634e7929541eC2318f3dCF7e')
const LEAD = getAddress('0x1111111111111111111111111111111111111111')
const PEER = getAddress('0x2222222222222222222222222222222222222222')
const OTHER = getAddress('0x3333333333333333333333333333333333333333')
const RECIPIENT = getAddress('0x4444444444444444444444444444444444444444')
const PAYMASTER = getAddress('0x5555555555555555555555555555555555555555')
const OP_HASH_A = '0x' + 'aa'.repeat(32)
const OP_HASH_B = '0x' + 'bb'.repeat(32)
const EPHEMERAL = '0x02' + '11'.repeat(32)
const TX_HASH = '0x' + '99'.repeat(32)

function encodeLog(address: string, iface: Interface, eventName: string, values: unknown[]) {
  const encoded = iface.encodeEventLog(iface.getEvent(eventName)!, values)
  return { address, topics: encoded.topics, data: encoded.data }
}

describe('sliceUserOperationLogs & reconcileOT2PaymentReceipt', () => {
  it('reconciles a 50 + 25 = 75 USDC multi-source handle payment with Option A 57-byte metadata', () => {
    const metadata = encodeStealthErc20Metadata(0x42, TOKEN, 75_000_000n)
    const receipt: OT2ReceiptLike = {
      hash: TX_HASH,
      blockNumber: 12345,
      status: 1,
      logs: [
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'BeforeExecution', []),
        encodeLog(TOKEN, ERC20_IFACE, 'Transfer', [PEER, RECIPIENT, 25_000_000n]),
        encodeLog(TOKEN, ERC20_IFACE, 'Transfer', [LEAD, RECIPIENT, 50_000_000n]),
        encodeLog(ERC5564_ANNOUNCER_SINGLETON, ANNOUNCER_IFACE, 'Announcement', [1n, RECIPIENT, LEAD, EPHEMERAL, metadata]),
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'UserOperationEvent', [OP_HASH_A, LEAD, PAYMASTER, 0n, true, 1000n, 100_000n]),
      ],
    }
    const expected: OT2PaymentExpectation = {
      chainId: 84532,
      entryPoint: ENTRY_POINT_V09,
      userOpHash: OP_HASH_A,
      lead: LEAD,
      contributions: [
        { account: LEAD, amount: 50_000_000n },
        { account: PEER, amount: 25_000_000n },
      ],
      token: TOKEN,
      recipient: RECIPIENT,
      total: 75_000_000n,
      announcement: { stealthAddress: RECIPIENT, ephemeralPublicKey: EPHEMERAL, metadata },
    }
    expect(reconcileOT2PaymentReceipt(receipt, expected)).toEqual({
      status: 'settled',
      txHash: TX_HASH,
      blockNumber: 12345,
      total: 75_000_000n,
      announced: true,
    })
  })

  it('reconciles a direct transfer with 1-source and no announcement, and accepts 1-byte Option A metadata when announced', () => {
    const directReceipt: OT2ReceiptLike = {
      hash: TX_HASH,
      blockNumber: 100,
      status: 1,
      logs: [
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'BeforeExecution', []),
        encodeLog(TOKEN, ERC20_IFACE, 'Transfer', [LEAD, RECIPIENT, 10_000_000n]),
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'UserOperationEvent', [OP_HASH_A, LEAD, PAYMASTER, 0n, true, 500n, 50_000n]),
      ],
    }
    expect(
      reconcileOT2PaymentReceipt(directReceipt, {
        chainId: 84532,
        entryPoint: ENTRY_POINT_V09,
        userOpHash: OP_HASH_A,
        lead: LEAD,
        contributions: [{ account: LEAD, amount: 10_000_000n }],
        token: TOKEN,
        recipient: RECIPIENT,
        total: 10_000_000n,
      }),
    ).toEqual({ status: 'settled', txHash: TX_HASH, blockNumber: 100, total: 10_000_000n, announced: false })

    const viewTagOnly = encodeStealthViewTagMetadata(0x7f)
    const announcedReceipt: OT2ReceiptLike = {
      hash: TX_HASH,
      blockNumber: 101,
      status: 1,
      logs: [
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'BeforeExecution', []),
        encodeLog(TOKEN, ERC20_IFACE, 'Transfer', [LEAD, RECIPIENT, 10_000_000n]),
        encodeLog(ERC5564_ANNOUNCER_SINGLETON, ANNOUNCER_IFACE, 'Announcement', [1n, RECIPIENT, LEAD, EPHEMERAL, viewTagOnly]),
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'UserOperationEvent', [OP_HASH_A, LEAD, PAYMASTER, 0n, true, 500n, 50_000n]),
      ],
    }
    expect(
      reconcileOT2PaymentReceipt(announcedReceipt, {
        chainId: 84532,
        entryPoint: ENTRY_POINT_V09,
        userOpHash: OP_HASH_A,
        lead: LEAD,
        contributions: [{ account: LEAD, amount: 10_000_000n }],
        token: TOKEN,
        recipient: RECIPIENT,
        total: 10_000_000n,
        announcement: { stealthAddress: RECIPIENT, ephemeralPublicKey: EPHEMERAL, metadata: viewTagOnly },
      }),
    ).toEqual({ status: 'settled', txHash: TX_HASH, blockNumber: 101, total: 10_000_000n, announced: true })
  })

  it('isolates logs per UserOperation and never sums transfers from an unrelated UserOp sharing a handleOps tx', () => {
    // Op B pays 25 USDC from PEER -> RECIPIENT; Op A only pays 50 USDC from LEAD -> RECIPIENT.
    // Reconciling Op A for 75 USDC must FAIL (transfer_mismatch) instead of summing Op B's transfer!
    const sharedReceipt: OT2ReceiptLike = {
      hash: TX_HASH,
      blockNumber: 200,
      status: 1,
      logs: [
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'BeforeExecution', []),
        // Op B's window
        encodeLog(TOKEN, ERC20_IFACE, 'Transfer', [PEER, RECIPIENT, 25_000_000n]),
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'UserOperationEvent', [OP_HASH_B, OTHER, PAYMASTER, 0n, true, 500n, 50_000n]),
        // Op A's window
        encodeLog(TOKEN, ERC20_IFACE, 'Transfer', [LEAD, RECIPIENT, 50_000_000n]),
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'UserOperationEvent', [OP_HASH_A, LEAD, PAYMASTER, 0n, true, 500n, 50_000n]),
      ],
    }
    const sliceA = sliceUserOperationLogs(sharedReceipt.logs, ENTRY_POINT_V09, OP_HASH_A)
    expect(sliceA?.logs).toHaveLength(2)

    expect(
      reconcileOT2PaymentReceipt(sharedReceipt, {
        chainId: 84532,
        entryPoint: ENTRY_POINT_V09,
        userOpHash: OP_HASH_A,
        lead: LEAD,
        contributions: [
          { account: LEAD, amount: 50_000_000n },
          { account: PEER, amount: 25_000_000n },
        ],
        token: TOKEN,
        recipient: RECIPIENT,
        total: 75_000_000n,
      }),
    ).toEqual({ status: 'settlement_mismatch', txHash: TX_HASH, reason: 'transfer_mismatch' })

    // Reconciling Op A for its actual 50 USDC succeeds even though Op B also transferred to RECIPIENT in the same tx.
    expect(
      reconcileOT2PaymentReceipt(sharedReceipt, {
        chainId: 84532,
        entryPoint: ENTRY_POINT_V09,
        userOpHash: OP_HASH_A,
        lead: LEAD,
        contributions: [{ account: LEAD, amount: 50_000_000n }],
        token: TOKEN,
        recipient: RECIPIENT,
        total: 50_000_000n,
      }),
    ).toEqual({ status: 'settled', txHash: TX_HASH, blockNumber: 200, total: 50_000_000n, announced: false })
  })

  it('reports reverted inner ops, missing ops, receipt reverts, and announcement mismatches', () => {
    const revertedOp: OT2ReceiptLike = {
      hash: TX_HASH,
      blockNumber: 300,
      status: 1,
      logs: [
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'BeforeExecution', []),
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'UserOperationRevertReason', [OP_HASH_A, LEAD, 0n, '0xdeadbeef']),
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'UserOperationEvent', [OP_HASH_A, LEAD, PAYMASTER, 0n, false, 500n, 50_000n]),
      ],
    }
    const baseExpected: OT2PaymentExpectation = {
      chainId: 84532,
      entryPoint: ENTRY_POINT_V09,
      userOpHash: OP_HASH_A,
      lead: LEAD,
      contributions: [{ account: LEAD, amount: 10_000_000n }],
      token: TOKEN,
      recipient: RECIPIENT,
      total: 10_000_000n,
    }
    expect(reconcileOT2PaymentReceipt(revertedOp, baseExpected)).toEqual({
      status: 'reverted',
      txHash: TX_HASH,
      stage: 'execution',
      revertData: '0xdeadbeef',
    })
    expect(reconcileOT2PaymentReceipt({ ...revertedOp, status: 0 }, baseExpected)).toEqual({
      status: 'settlement_mismatch',
      txHash: TX_HASH,
      reason: 'receipt_reverted',
    })
    expect(reconcileOT2PaymentReceipt({ ...revertedOp, logs: [] }, baseExpected)).toEqual({
      status: 'missing',
      txHash: TX_HASH,
    })

    // Expected announcement missing in receipt
    const noAnnReceipt: OT2ReceiptLike = {
      hash: TX_HASH,
      blockNumber: 301,
      status: 1,
      logs: [
        encodeLog(TOKEN, ERC20_IFACE, 'Transfer', [LEAD, RECIPIENT, 10_000_000n]),
        encodeLog(ENTRY_POINT_V09, EP_IFACE, 'UserOperationEvent', [OP_HASH_A, LEAD, PAYMASTER, 0n, true, 500n, 50_000n]),
      ],
    }
    expect(
      reconcileOT2PaymentReceipt(noAnnReceipt, {
        ...baseExpected,
        announcement: {
          stealthAddress: RECIPIENT,
          ephemeralPublicKey: EPHEMERAL,
          metadata: encodeStealthErc20Metadata(0x01, TOKEN, 10_000_000n),
        },
      }),
    ).toEqual({ status: 'settlement_mismatch', txHash: TX_HASH, reason: 'announcement_mismatch' })
  })

  it('rejects chain_mismatch in confirmOT2PaymentUserOp and findOT2PaymentUserOp', async () => {
    const expected: OT2PaymentExpectation = {
      chainId: 8453,
      entryPoint: ENTRY_POINT_V09,
      userOpHash: OP_HASH_A,
      lead: LEAD,
      contributions: [{ account: LEAD, amount: 10_000_000n }],
      token: TOKEN,
      recipient: RECIPIENT,
      total: 10_000_000n,
    }
    const wrongChainProvider = {
      getNetwork: async () => ({ chainId: 84532n }),
      waitForTransaction: async () => null,
      getTransactionReceipt: async () => null,
      getBlockNumber: async () => 1,
      getLogs: async () => [],
    }
    await expect(
      confirmOT2PaymentUserOp({
        provider: wrongChainProvider as never,
        entryPoint: ENTRY_POINT_V09,
        userOpHash: OP_HASH_A,
        txHash: TX_HASH,
        expected,
      }),
    ).rejects.toThrow(OT2SettlementError)

    await expect(
      findOT2PaymentUserOp({
        provider: wrongChainProvider as never,
        entryPoint: ENTRY_POINT_V09,
        userOpHash: OP_HASH_A,
        expected,
      }),
    ).rejects.toThrow(OT2SettlementError)
  })

  it('computes deterministic plan fingerprints sensitive to sources, amounts, recipient, token, and chain', () => {
    const a = ot2PlanFingerprint({
      chainId: 84532,
      token: TOKEN,
      recipient: RECIPIENT,
      splits: [
        { account: LEAD.toLowerCase(), amount: 50_000_000n },
        { account: PEER, amount: 25_000_000n },
      ],
    })
    const b = ot2PlanFingerprint({
      chainId: 84532,
      token: TOKEN.toLowerCase(),
      recipient: RECIPIENT.toLowerCase(),
      splits: [
        { account: LEAD, amount: 50_000_000n },
        { account: PEER.toLowerCase(), amount: 25_000_000n },
      ],
    })
    const changedAmount = ot2PlanFingerprint({
      chainId: 84532,
      token: TOKEN,
      recipient: RECIPIENT,
      splits: [
        { account: LEAD, amount: 49_000_000n },
        { account: PEER, amount: 26_000_000n },
      ],
    })
    expect(a).toBe(b)
    expect(a).not.toBe(changedAmount)
  })
})
