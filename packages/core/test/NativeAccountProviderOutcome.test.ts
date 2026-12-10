// Copyright (c) 2026 Cofferdam Inc.
// SPDX-License-Identifier: Apache-2.0

// `sendTransaction` over the relay with the chain stubbed at the ethers
// provider: the op's own success decides (decision 0080 (3)), and
// `preVerificationGas: 'l1-fee'` is estimated before the hash is signed.

import { afterEach, describe, expect, it, vi } from 'vitest'
import { AbiCoder, FeeData, Interface, JsonRpcProvider, type TransactionReceipt } from 'ethers'
import {
  COFFERDAM_IDENTITY_REGISTRY_ABI,
  ENTRY_POINT_EVENTS_ABI,
  GAS_PRICE_ORACLE,
  NativeAccountProvider,
  PERMISSION_TUPLE,
  L1_LANE_FALLBACK_TIP,
  L1_PVG_ALLOWANCE,
  UserOpRelayError,
  COFFERDAM_BUILDER_CODE,
  builderCodeSuffix,
  readBuilderCodes,
  UserOperationFailedError,
  encodeBindCall,
  identityRevertName,
  l1LaneGasPrice,
  type PackedUserOperationJson,
} from '../src/index.js'

const EP = '0x0000000071727De22E5E9d8BAf0edAc6f37da032'
const ACCOUNT = '0x80967a159A00dcabe2DeAF86b68249acfc45C265'
const REGISTRY = '0x00000000000000000000000000000000000c0ffe'
const TX = '0x' + '01'.repeat(32)
const coder = AbiCoder.defaultAbiCoder()
const EP_IFACE = new Interface([
  'function getNonce(address sender, uint192 key) view returns (uint256 nonce)',
  'function getUserOpHash((address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature) userOp) view returns (bytes32)',
])
const ORACLE = new Interface(['function getL1Fee(bytes data) view returns (uint256)'])
const EVENTS = new Interface(ENTRY_POINT_EVENTS_ABI as unknown as string[])
const REGISTRY_IFACE = new Interface(COFFERDAM_IDENTITY_REGISTRY_ABI as unknown as string[])

/** The op hash the stub returns: a function of the op's preVerificationGas, so a test sees which op was hashed. */
function hashFor(pvg: bigint): string {
  return '0x' + pvg.toString(16).padStart(64, '0')
}

function stubChain(opts: {
  success: boolean
  revert?: string
  l1Fee?: bigint
  maxFeePerGas?: bigint
  priorityFee?: bigint
  gasPrice?: bigint
  /** What `eth_getLogs` finds of the op after a `relay_failed`: its event, or nothing. */
  landed?: boolean
}) {
  const hashed: bigint[] = []
  vi.spyOn(JsonRpcProvider.prototype, 'getCode').mockResolvedValue('0x01')
  vi.spyOn(JsonRpcProvider.prototype, 'getFeeData').mockResolvedValue(
    new FeeData(
      opts.gasPrice ?? 10_000_000n,
      opts.maxFeePerGas ?? null,
      opts.maxFeePerGas !== undefined ? (opts.priorityFee ?? 1_000_000n) : null,
    ),
  )
  vi.spyOn(JsonRpcProvider.prototype, 'getBlockNumber').mockResolvedValue(500)
  vi.spyOn(JsonRpcProvider.prototype, 'getLogs').mockImplementation(async (filter) => {
    if (!opts.landed) return []
    const hash = hashFor(hashed[hashed.length - 1] ?? 0n)
    expect((filter as { topics: string[] }).topics[1]).toBe(hash)
    return [{ transactionHash: TX, removed: false }] as never
  })
  vi.spyOn(JsonRpcProvider.prototype, 'getTransactionReceipt').mockImplementation(async () => {
    const hash = hashFor(hashed[hashed.length - 1] ?? 0n)
    const ev = EVENTS.encodeEventLog('UserOperationEvent', [hash, ACCOUNT, '0x' + '00'.repeat(20), 5n, opts.success, 1n, 1n])
    return { hash: TX, status: 1, blockNumber: 499, logs: [{ address: EP, ...ev }] } as unknown as TransactionReceipt
  })
  vi.spyOn(JsonRpcProvider.prototype, 'call').mockImplementation(async (tx) => {
    const to = String(tx.to).toLowerCase()
    const data = String(tx.data)
    if (to === GAS_PRICE_ORACLE.toLowerCase()) {
      ORACLE.decodeFunctionData('getL1Fee', data)
      return coder.encode(['uint256'], [opts.l1Fee ?? 0n])
    }
    // The provider reads the EntryPoint from the factory (workspace decision 0114).
    if (to === ('0x' + '0f'.repeat(20)) && data === '0x94430fa5') return coder.encode(['address'], [EP])
    const fn = EP_IFACE.parseTransaction({ data })!
    if (fn.name === 'getNonce') return coder.encode(['uint256'], [5n])
    const pvg = fn.args[0][5] as bigint
    hashed.push(pvg)
    return coder.encode(['bytes32'], [hashFor(pvg)])
  })
  vi.spyOn(JsonRpcProvider.prototype, 'waitForTransaction').mockImplementation(async () => {
    const hash = hashFor(hashed[hashed.length - 1] ?? 0n)
    const logs = []
    if (opts.revert) {
      const ev = EVENTS.encodeEventLog('UserOperationRevertReason', [hash, ACCOUNT, 5n, opts.revert])
      logs.push({ address: EP, ...ev })
    }
    const ev = EVENTS.encodeEventLog('UserOperationEvent', [hash, ACCOUNT, '0x' + '00'.repeat(20), 5n, opts.success, 1n, 1n])
    logs.push({ address: EP, ...ev })
    return { hash: TX, status: 1, blockNumber: 10, logs } as unknown as TransactionReceipt
  })
  return { hashed }
}

function provider(
  fetchImpl: typeof fetch,
  extra: { preVerificationGas?: bigint | 'l1-fee'; receiptTimeoutMs?: number; builderCodes?: readonly string[] } = {},
) {
  return new NativeAccountProvider({
    scope: 'test',
    rpcUrl: 'http://127.0.0.1:1',
    chainId: 8453,
    contracts: { factory: '0x' + '0f'.repeat(20), passkeyModule: '0x' + '0e'.repeat(20) },
    accountAddress: ACCOUNT,
    relayerUrl: 'https://plane.test',
    fetch: fetchImpl,
    usePaymaster: false,
    ...extra,
  })
}

function relay(sent: PackedUserOperationJson[], receipt = 'success', bodies: Record<string, unknown>[] = []): typeof fetch {
  return async (_url, init) => {
    const body = JSON.parse(String(init?.body)) as { userOp: PackedUserOperationJson }
    bodies.push(body)
    sent.push(body.userOp)
    return new Response(JSON.stringify({ ok: true, txHash: TX, entryPoint: EP, receipt }), { status: 202 })
  }
}

afterEach(() => {
  vi.restoreAllMocks()
})

describe('NativeAccountProvider.sendTransaction checks the op itself', () => {
  it('resolves when the op succeeded', async () => {
    stubChain({ success: true })
    const sent: PackedUserOperationJson[] = []
    const bodies: Record<string, unknown>[] = []
    const receipt = await provider(relay(sent, 'success', bodies)).sendTransaction({ to: REGISTRY, data: encodeBindCall(ACCOUNT, '0x') })
    expect(receipt.hash).toBe(TX)
    expect(sent[0].preVerificationGas).toBe('0')
    expect(bodies[0].chainId).toBe(8453)
  })

  it('throws when the mined op reverted, even if the plane answered success', async () => {
    const revert = REGISTRY_IFACE.encodeErrorResult('WrongBoundDigest', [])
    stubChain({ success: false, revert })
    const err = await provider(relay([], 'success'))
      .sendTransaction({ to: REGISTRY, data: encodeBindCall(ACCOUNT, '0x') })
      .catch((e: unknown) => e)
    expect(err).toBeInstanceOf(UserOperationFailedError)
    expect((err as UserOperationFailedError).reason).toBe('reverted')
    expect(identityRevertName((err as UserOperationFailedError).revertData)).toBe('WrongBoundDigest')
  })

  it('checks a pending answer the same way', async () => {
    stubChain({ success: false })
    await expect(provider(relay([], 'pending')).sendTransaction({ to: REGISTRY })).rejects.toBeInstanceOf(UserOperationFailedError)
  })

  it("estimates preVerificationGas from the L1 fee before hashing, and signs the op it sends", async () => {
    const { hashed } = stubChain({ success: true, l1Fee: 10n ** 12n })
    const sent: PackedUserOperationJson[] = []
    await provider(relay(sent), { preVerificationGas: 'l1-fee' }).sendTransaction({ to: REGISTRY, data: encodeBindCall(ACCOUNT, '0x') })
    const pvg = BigInt(sent[0].preVerificationGas)
    // 1e12 wei × 137.5% at 1e7 wei per gas = 137,500 gas, plus the bundle's calldata gas.
    expect(pvg).toBeGreaterThan(137_500n + 21_000n)
    expect(pvg).toBeLessThan(137_500n + 200_000n)
    expect(hashed).toEqual([pvg])
  })

  it("prices an 'l1-fee' op at ethers' maxFeePerGas when eth_gasPrice is under it (the plane's fee floor)", async () => {
    stubChain({ success: true, l1Fee: 10n ** 12n, maxFeePerGas: 25_000_000n })
    const sent: PackedUserOperationJson[] = []
    await provider(relay(sent), { preVerificationGas: 'l1-fee' }).sendTransaction({ to: REGISTRY })
    const fees = BigInt(sent[0].gasFees)
    expect(fees & ((1n << 128n) - 1n)).toBe(25_000_000n) // maxFeePerGas
    expect(fees >> 128n).toBe(25_000_000n) // maxPriorityFeePerGas: the effective price is maxFeePerGas
    // The default lane keeps eth_gasPrice.
    vi.restoreAllMocks()
    stubChain({ success: true, maxFeePerGas: 25_000_000n })
    const sepolia: PackedUserOperationJson[] = []
    await provider(relay(sepolia)).sendTransaction({ to: REGISTRY })
    expect(BigInt(sepolia[0].gasFees) & ((1n << 128n) - 1n)).toBe(10_000_000n)
  })

  it('sends a fixed preVerificationGas as configured', async () => {
    stubChain({ success: true })
    const sent: PackedUserOperationJson[] = []
    await provider(relay(sent), { preVerificationGas: 50_000n }).sendTransaction({ to: REGISTRY })
    expect(sent[0].preVerificationGas).toBe('50000')
  })
})

describe("'l1-fee' price (the mainnet test lane caps maxFeePerGas at 1 gwei)", () => {
  it("never uses ethers' 1 gwei stand-in tip: 2 × base fee + eth_gasPrice's tip", async () => {
    // eth_maxPriorityFeePerGas failed: ethers reports 2 × 10M + 1 gwei.
    stubChain({ success: true, gasPrice: 10_000_100n, maxFeePerGas: 20_000_000n + 10n ** 9n, priorityFee: 10n ** 9n })
    const sent: PackedUserOperationJson[] = []
    await provider(relay(sent), { preVerificationGas: 'l1-fee' }).sendTransaction({ to: REGISTRY })
    expect(BigInt(sent[0].gasFees) & ((1n << 128n) - 1n)).toBe(20_000_100n)
  })

  it('takes the fallback tip when eth_gasPrice is at or under the base fee, and eth_gasPrice without fee data', () => {
    expect(l1LaneGasPrice({ gasPrice: 9n, maxFeePerGas: 21n, maxPriorityFeePerGas: 1n })).toBe(20n + L1_LANE_FALLBACK_TIP)
    expect(l1LaneGasPrice({ gasPrice: 12n, maxFeePerGas: 21n, maxPriorityFeePerGas: 1n })).toBe(22n)
    expect(l1LaneGasPrice({ gasPrice: 7n, maxFeePerGas: null, maxPriorityFeePerGas: null })).toBe(7n)
  })
})

describe('relay_failed: the op is looked up before a failure is reported', () => {
  function failing(code: string, status: number): typeof fetch {
    return async () => new Response(JSON.stringify({ ok: false, error: code, message: 'x' }), { status })
  }

  it('resolves with the receipt when the op landed despite the 502', async () => {
    stubChain({ success: true, landed: true })
    const receipt = await provider(failing('relay_failed', 502)).sendTransaction({ to: REGISTRY })
    expect(receipt.hash).toBe(TX)
  })

  it('throws reverted when the landed op reverted', async () => {
    stubChain({ success: false, landed: true })
    const err = await provider(failing('relay_failed', 502)).sendTransaction({ to: REGISTRY }).catch((e: unknown) => e)
    expect((err as UserOperationFailedError).reason).toBe('reverted')
  })

  it('throws unknown when the op is not found within the wait (it may still land)', async () => {
    stubChain({ success: true, landed: false })
    const err = await provider(failing('relay_failed', 502), { receiptTimeoutMs: 30 })
      .sendTransaction({ to: REGISTRY })
      .catch((e: unknown) => e)
    expect(err).toBeInstanceOf(UserOperationFailedError)
    expect((err as UserOperationFailedError).reason).toBe('unknown')
  })

  it('looks the op up after a dropped connection too', async () => {
    stubChain({ success: true, landed: true })
    const dropped: typeof fetch = async () => {
      throw new TypeError('Network request failed')
    }
    const receipt = await provider(dropped).sendTransaction({ to: REGISTRY })
    expect(receipt.hash).toBe(TX)
  })

  it('passes refusals that sent nothing through unchanged', async () => {
    for (const [code, status] of [['preflight_unavailable', 503], ['fee_too_high', 400], ['rate_limited', 429]] as const) {
      stubChain({ success: true, landed: true })
      const err = await provider(failing(code, status)).sendTransaction({ to: REGISTRY }).catch((e: unknown) => e)
      expect(err).toBeInstanceOf(UserOpRelayError)
      expect((err as UserOpRelayError).code).toBe(code)
      vi.restoreAllMocks()
    }
  })
})

describe('prefundCheck (the unsponsored lane: the account pays)', () => {
  it("prices the deploy's verification gas while counterfactual, and counts the EntryPoint deposit", async () => {
    stubChain({ success: true, gasPrice: 10_000_100n, maxFeePerGas: 20_000_000n + 10n ** 9n, priorityFee: 10n ** 9n })
    vi.spyOn(JsonRpcProvider.prototype, 'getCode').mockResolvedValue('0x')
    vi.spyOn(JsonRpcProvider.prototype, 'getBalance').mockResolvedValue(7n)
    vi.spyOn(JsonRpcProvider.prototype, 'call').mockResolvedValue(coder.encode(['uint256'], [5n]))
    const check = await provider(relay([]), { preVerificationGas: 'l1-fee' }).prefundCheck({ gasLimit: 1_500_000n })
    expect(check.deployed).toBe(false)
    expect(check.available).toBe(12n)
    // (1.5M + 3.5M deploy) + 1.5M + 500k allowance, at 2 x 10M + 100.
    expect(check.required).toBe((5_000_000n + 1_500_000n + L1_PVG_ALLOWANCE) * 20_000_100n)
  })

  it('takes a fixed preVerificationGas as it is, and no deploy gas once deployed', async () => {
    stubChain({ success: true })
    vi.spyOn(JsonRpcProvider.prototype, 'getBalance').mockResolvedValue(0n)
    vi.spyOn(JsonRpcProvider.prototype, 'call').mockResolvedValue(coder.encode(['uint256'], [0n]))
    const check = await provider(relay([]), { preVerificationGas: 50_000n }).prefundCheck({ gasLimit: 1_000_000n })
    expect(check.deployed).toBe(true)
    expect(check.required).toBe((1_000_000n + 1_000_000n + 50_000n) * 10_000_000n)
  })
})

describe('deploymentCall (the generation move deploys the new account from the old one)', () => {
  it("calls the factory's open deployAccount with the account's own genesis, without a value", async () => {
    const call = await provider(relay([])).deploymentCall()
    expect(call.to).toBe('0x' + '0f'.repeat(20))
    expect(call.value).toBe(0n)
    const factory = new Interface([
      `function deployAccount(address initialModule, bytes initialConfig, ${PERMISSION_TUPLE} initialPermission, bytes32 salt) returns (address)`,
    ])
    const [module, config, , salt] = factory.decodeFunctionData('deployAccount', call.data!)
    expect(String(module).toLowerCase()).toBe('0x' + '0e'.repeat(20))
    expect(coder.decode(['uint256', 'uint256'], config as string)).toHaveLength(2)
    expect(salt).toMatch(/^0x[0-9a-f]{64}$/)
  })
})

describe('NativeAccountProvider builderCodes (decision 0122)', () => {
  const APP = 'bc_b7k3p9da'
  const stripSuffix = (callData: string, codes: readonly string[]) => {
    const suffix = builderCodeSuffix(codes).slice(2)
    expect(callData.endsWith(suffix)).toBe(true)
    return callData.slice(0, callData.length - suffix.length)
  }

  it("appends the app's code, then Cofferdam's, to the callData it signs and sends, after the execute call", async () => {
    stubChain({ success: true })
    const sent: PackedUserOperationJson[] = []
    const data = encodeBindCall(ACCOUNT, '0x')
    await provider(relay(sent), { builderCodes: [APP] }).sendTransaction({ to: REGISTRY, data })
    const callData = sent[0].callData
    expect(readBuilderCodes(callData)).toEqual([APP, COFFERDAM_BUILDER_CODE])
    const exec = new Interface(['function execute(address target, uint256 value, bytes data)'])
      .decodeFunctionData('execute', stripSuffix(callData, [APP, COFFERDAM_BUILDER_CODE]))
    expect(exec[0]).toBe(REGISTRY)
    expect(exec[2]).toBe(data)
  })

  it("carries Cofferdam's code alone without app codes, and never twice", async () => {
    stubChain({ success: true })
    const none: PackedUserOperationJson[] = []
    const empty: PackedUserOperationJson[] = []
    const own: PackedUserOperationJson[] = []
    await provider(relay(none)).sendTransaction({ to: REGISTRY })
    await provider(relay(empty), { builderCodes: [] }).sendTransaction({ to: REGISTRY })
    await provider(relay(own), { builderCodes: [COFFERDAM_BUILDER_CODE, COFFERDAM_BUILDER_CODE] }).sendTransaction({ to: REGISTRY })
    for (const sent of [none, empty, own]) expect(readBuilderCodes(sent[0].callData)).toEqual([COFFERDAM_BUILDER_CODE])
  })

  it('suffixes a batch the same way, and counts the suffix in the l1-fee preVerificationGas', async () => {
    stubChain({ success: true, l1Fee: 10n ** 12n })
    const plain: PackedUserOperationJson[] = []
    const tagged: PackedUserOperationJson[] = []
    const calls = [{ to: REGISTRY, data: '0x01' }, { to: REGISTRY, data: '0x02' }]
    await provider(relay(plain), { preVerificationGas: 'l1-fee' }).sendBatch(calls)
    await provider(relay(tagged), { preVerificationGas: 'l1-fee', builderCodes: [APP] }).sendBatch(calls)
    expect(stripSuffix(tagged[0].callData, [APP, COFFERDAM_BUILDER_CODE])).toBe(stripSuffix(plain[0].callData, [COFFERDAM_BUILDER_CODE]))
    // The app's code adds 12 bytes, which the bundle's ABI padding may round up to 32 or a little more.
    const extra = BigInt(tagged[0].preVerificationGas) - BigInt(plain[0].preVerificationGas)
    expect(extra).toBeGreaterThan(0n)
    expect(extra).toBeLessThanOrEqual(64n * 16n)
  })

  it('refuses an app code schema 0 cannot carry, at construction', () => {
    expect(() => provider(relay([]), { builderCodes: ['bc,x'] })).toThrow(/without commas/)
  })
})
