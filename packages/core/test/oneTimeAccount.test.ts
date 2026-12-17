import { describe, expect, it, vi } from 'vitest'
import { Interface, SigningKey, getAddress, hexlify, keccak256, recoverAddress, toUtf8Bytes, type Provider } from 'ethers'
import {
  ONE_TIME_ACCOUNT_ABI,
  ONE_TIME_FACTORY_ABI,
  ONE_TIME_SIG_KIND_SIGNER,
  buildOneTimeAccountInitCode,
  buildOneTimeAccountUserOp,
  encodeOneTimeAccountExecute,
  encodeOneTimeAccountExecuteBatch,
  oneTimeAccountAddress,
  relayUserOperations,
  secp256k1Address,
  selectOneTimeSources,
  signOneTimeERC1271,
  signOneTimeUserOp,
  spendFromOneTimeAccount,
} from '../src/index.js'

const FACTORY = {
  address: '0x19d57AF6Dc6CBc833EBBc58a06Cc4DCBBF84F945',
  initCodeHash: '0x6c5c14033878ecc4196fb66503183ed598c4ee201a4f608be9a2460fe7a42c82',
}
const ENTRY_POINT = '0x433709009B8330FDa32311DF1C2AFA402eD8D009'
const PAYMASTER = '0x2Bb8278ff796969c790ec72ABBA19019b0f528D7'
const STEALTH_KEY = new Uint8Array(32).fill(7)
const TARGET = '0x8c05Df95F91De2D70e0436B774fc9D1f86FF1f51'

describe('CofferdamOneTimeAccount helpers', () => {
  it('encodes factory initCode as factory || createAccount(signer)', () => {
    const signer = secp256k1Address(STEALTH_KEY)
    const initCode = buildOneTimeAccountInitCode(FACTORY.address, signer)
    expect(initCode.slice(0, 42).toLowerCase()).toBe(FACTORY.address.toLowerCase())
    const iface = new Interface(ONE_TIME_FACTORY_ABI as unknown as string[])
    const decoded = iface.decodeFunctionData('createAccount', '0x' + initCode.slice(42))
    expect(getAddress(decoded[0] as string)).toBe(signer)
  })

  it('signs validateUserOp with 0x00 || 65-byte raw ECDSA over userOpHash and ERC-1271 without prefix', () => {
    const signer = secp256k1Address(STEALTH_KEY)
    const hash = keccak256(toUtf8Bytes('test-user-op-hash'))

    const opSig = signOneTimeUserOp(hash, STEALTH_KEY)
    expect(opSig.startsWith(ONE_TIME_SIG_KIND_SIGNER)).toBe(true)
    expect((opSig.length - 2) / 2).toBe(66)
    expect(recoverAddress(hash, '0x' + opSig.slice(4))).toBe(signer)

    const erc1271Sig = signOneTimeERC1271(hash, STEALTH_KEY)
    expect((erc1271Sig.length - 2) / 2).toBe(65)
    expect(recoverAddress(hash, erc1271Sig)).toBe(signer)
    expect(erc1271Sig).toBe(new SigningKey(hexlify(STEALTH_KEY)).sign(hash).serialized)
  })

  it('encodes execute and executeBatch calldata', () => {
    const iface = new Interface(ONE_TIME_ACCOUNT_ABI as unknown as string[])
    const single = encodeOneTimeAccountExecute(TARGET, 0n, '0xa9059cbb')
    expect(iface.parseTransaction({ data: single })?.name).toBe('execute')

    const batch = encodeOneTimeAccountExecuteBatch([
      { target: TARGET, value: 0n, data: '0xa9059cbb' },
      { target: TARGET, value: 1n, data: '0x12345678' },
    ])
    const parsed = iface.parseTransaction({ data: batch })
    expect(parsed?.name).toBe('executeBatch')
    expect(parsed?.args[0]).toEqual([TARGET, TARGET])
    expect(parsed?.args[1]).toEqual([0n, 1n])
  })

  it('builds a lazy-deploy UserOp when account has no code, and omits initCode once deployed', async () => {
    const signer = secp256k1Address(STEALTH_KEY)
    const expectedAccount = oneTimeAccountAddress(signer, FACTORY)
    const fakeHash = keccak256(toUtf8Bytes('op-hash-1'))
    const epIface = new Interface([
      'function getNonce(address,uint192) view returns (uint256)',
      'function getUserOpHash((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)) view returns (bytes32)',
    ])

    const makeProvider = (code: string) =>
      ({
        getCode: vi.fn(async () => code),
        getFeeData: vi.fn(async () => ({ maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 100_000_000n })),
        call: vi.fn(async (tx: { data?: string }) => {
          if (tx.data?.startsWith(epIface.getFunction('getNonce')!.selector)) {
            return epIface.encodeFunctionResult('getNonce', [0n])
          }
          return epIface.encodeFunctionResult('getUserOpHash', [fakeHash])
        }),
      }) as unknown as Provider

    const first = await buildOneTimeAccountUserOp({
      stealthPrivateKey: STEALTH_KEY,
      factory: FACTORY,
      entryPoint: ENTRY_POINT,
      paymaster: PAYMASTER,
      calls: [{ target: TARGET, data: '0xa9059cbb' }],
      provider: makeProvider('0x'),
    })
    expect(first.account).toBe(expectedAccount)
    expect(first.needsDeploy).toBe(true)
    expect(first.userOp.initCode).toBe(buildOneTimeAccountInitCode(FACTORY.address, signer))
    expect(first.userOp.paymasterAndData.slice(0, 42).toLowerCase()).toBe(PAYMASTER.toLowerCase())
    expect(recoverAddress(fakeHash, '0x' + first.userOp.signature.slice(4))).toBe(signer)

    const second = await buildOneTimeAccountUserOp({
      stealthPrivateKey: STEALTH_KEY,
      factory: FACTORY,
      entryPoint: ENTRY_POINT,
      calls: [{ target: TARGET, data: '0xa9059cbb' }],
      provider: makeProvider('0x363d3d37'),
    })
    expect(second.needsDeploy).toBe(false)
    expect(second.userOp.initCode).toBe('0x')
    expect(second.userOp.paymasterAndData).toBe('0x')
  })

  it('relays and confirms a spend UserOp', async () => {
    const signer = secp256k1Address(STEALTH_KEY)
    const expectedAccount = oneTimeAccountAddress(signer, FACTORY)
    const fakeHash = keccak256(toUtf8Bytes('op-hash-2'))
    const txHash = '0x' + 'ab'.repeat(32)
    const epIface = new Interface([
      'function getNonce(address,uint192) view returns (uint256)',
      'function getUserOpHash((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)) view returns (bytes32)',
      'event UserOperationEvent(bytes32 indexed userOpHash, address indexed sender, address indexed paymaster, uint256 nonce, bool success, uint256 actualGasCost, uint256 actualGasUsed)',
    ])
    const eventLog = epIface.encodeEventLog('UserOperationEvent', [fakeHash, expectedAccount, PAYMASTER, 0n, true, 1n, 1n])

    const provider = {
      getCode: vi.fn(async () => '0x'),
      getFeeData: vi.fn(async () => ({ maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 100_000_000n })),
      call: vi.fn(async (tx: { data?: string }) => {
        if (tx.data?.startsWith(epIface.getFunction('getNonce')!.selector)) {
          return epIface.encodeFunctionResult('getNonce', [0n])
        }
        return epIface.encodeFunctionResult('getUserOpHash', [fakeHash])
      }),
      waitForTransaction: vi.fn(async () => ({
        hash: txHash,
        blockNumber: 123,
        status: 1,
        logs: [{ address: ENTRY_POINT, topics: eventLog.topics, data: eventLog.data }],
      })),
    } as unknown as Provider

    const fetchImpl = vi.fn(async () =>
      new Response(JSON.stringify({ ok: true, txHash, receipt: 'success' }), {
        status: 202,
        headers: { 'content-type': 'application/json' },
      }),
    ) as unknown as typeof fetch

    const res = await spendFromOneTimeAccount({
      stealthPrivateKey: STEALTH_KEY,
      factory: FACTORY,
      entryPoint: ENTRY_POINT,
      paymaster: PAYMASTER,
      calls: [{ target: TARGET, data: '0xa9059cbb' }],
      provider,
      relayerUrl: 'https://api.example.test',
      fetchImpl,
    })
    expect(res).toEqual({
      account: expectedAccount,
      signer,
      txHash,
      userOpHash: fakeHash,
      needsDeploy: true,
    })
    expect(fetchImpl).toHaveBeenCalledTimes(1)
  })
})

describe('selectOneTimeSources', () => {
  const A = '0x00000000000000000000000000000000000000A1'
  const B = '0x00000000000000000000000000000000000000B2'
  const C = '0x00000000000000000000000000000000000000C3'

  it('prefers a single address (smallest sufficient balance, exact match wins) with linksAddresses: false', () => {
    const sources = [
      { account: A, balance: 100_000_000n },
      { account: B, balance: 50_000_000n },
      { account: C, balance: 0n },
    ]
    expect(selectOneTimeSources(sources, 50_000_000n)).toEqual({
      splits: [{ account: getAddress(B), amount: 50_000_000n }],
      total: 50_000_000n,
      linksAddresses: false,
    })
    expect(selectOneTimeSources(sources, 40_000_000n)).toEqual({
      splits: [{ account: getAddress(B), amount: 40_000_000n }],
      total: 40_000_000n,
      linksAddresses: false,
    })
  })

  it('splits 75 USDC across two 50 USDC accounts as 50 + 25 with linksAddresses: true', () => {
    const plan = selectOneTimeSources(
      [
        { account: A, balance: 50_000_000n },
        { account: B, balance: 50_000_000n },
      ],
      75_000_000n,
    )
    expect(plan).toEqual({
      splits: [
        { account: getAddress(A), amount: 50_000_000n },
        { account: getAddress(B), amount: 25_000_000n },
      ],
      total: 75_000_000n,
      linksAddresses: true,
    })
  })

  it('prefers an exact two-address sum when no single address suffices', () => {
    const plan = selectOneTimeSources(
      [
        { account: A, balance: 40_000_000n },
        { account: B, balance: 35_000_000n },
        { account: C, balance: 60_000_000n },
      ],
      75_000_000n,
    )
    expect(plan).toEqual({
      splits: [
        { account: getAddress(A), amount: 40_000_000n },
        { account: getAddress(B), amount: 35_000_000n },
      ],
      total: 75_000_000n,
      linksAddresses: true,
    })
  })

  it('minimizes input count (largest-first) when 3+ addresses are needed and returns null when short', () => {
    const plan = selectOneTimeSources(
      [
        { account: A, balance: 10_000_000n },
        { account: B, balance: 40_000_000n },
        { account: C, balance: 35_000_000n },
      ],
      80_000_000n,
    )
    expect(plan).toEqual({
      splits: [
        { account: getAddress(B), amount: 40_000_000n },
        { account: getAddress(C), amount: 35_000_000n },
        { account: getAddress(A), amount: 5_000_000n },
      ],
      total: 80_000_000n,
      linksAddresses: true,
    })
    expect(selectOneTimeSources([{ account: A, balance: 50_000_000n }], 75_000_000n)).toBeNull()
    expect(() => selectOneTimeSources([{ account: A, balance: 50n }], 0n)).toThrow(/positive/)
  })
})

describe('relayUserOperations', () => {
  it('posts userOps[] to /v1/aa/user-operation for multi-op atomic bundles', async () => {
    const txHash = '0x' + 'ef'.repeat(32)
    let postedBody: Record<string, unknown> | null = null
    const fetchImpl = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
      postedBody = JSON.parse(String(init?.body)) as Record<string, unknown>
      return new Response(JSON.stringify({ ok: true, txHash, receipt: 'success' }), {
        status: 202,
        headers: { 'content-type': 'application/json' },
      })
    }) as unknown as typeof fetch

    const op = {
      sender: TARGET,
      nonce: 0n,
      initCode: '0x',
      callData: '0x1234',
      accountGasLimits: '0x' + '00'.repeat(32),
      preVerificationGas: 100_000n,
      gasFees: '0x' + '00'.repeat(32),
      paymasterAndData: '0x',
      signature: '0x00',
    }
    const res = await relayUserOperations({
      relayerUrl: 'https://api.example.test',
      entryPoint: ENTRY_POINT,
      userOps: [op, { ...op, nonce: 1n }],
      fetchImpl,
    })
    expect(res).toEqual({ txHash, receipt: 'success' })
    const body = postedBody as { userOps?: unknown[] } | null
    expect(Array.isArray(body?.userOps)).toBe(true)
    expect(body?.userOps?.length).toBe(2)
  })
})
