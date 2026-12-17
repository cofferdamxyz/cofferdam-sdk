// Copyright (c) 2026 Cofferdam Inc.
// SPDX-License-Identifier: Apache-2.0

/**
 * ERC-4337 (EntryPoint v0.9) + ERC-1271 helpers for `CofferdamOneTimeAccount`
 * and `CofferdamOneTimeAccountFactory` (workspace decisions 0059, 0063, 0083
 * rule 4, 0086 rule 5, 0139).
 *
 * The SDK holds no address table (`rules/cofferdam-sdk.md`): callers pass the
 * factory (`OneTimeAccountFactory`), EntryPoint, and optional paymaster from
 * their own configuration.
 */
import {
  Contract,
  Interface,
  SigningKey,
  concat,
  getAddress,
  hexlify,
  solidityPacked,
  type Provider,
} from 'ethers'

import { oneTimeAccountAddress, secp256k1Address, type OneTimeAccountFactory } from '../identity/stealth.js'
import { confirmUserOperation, findUserOperation } from './userOpOutcome.js'
import { mayHaveBeenSent, relayUserOperation, UserOpRelayError, type PackedUserOperation } from './userOpRelay.js'

/** Signature kind prefix for `validateUserOp`: primary secp256k1 stealth signer. */
export const ONE_TIME_SIG_KIND_SIGNER = '0x00' as const
/** Signature kind prefix for `validateUserOp`: single-target P-256 escrow delegate (decision 0063). */
export const ONE_TIME_SIG_KIND_DELEGATE = '0x01' as const

export const ONE_TIME_FACTORY_ABI = [
  'function createAccount(address signer) external returns (address account)',
  'function getAddress(address signer) external view returns (address)',
] as const

export const ONE_TIME_ACCOUNT_ABI = [
  'function execute(address target, uint256 value, bytes calldata data) external',
  'function executeBatch(address[] calldata targets, uint256[] calldata values, bytes[] calldata data) external',
  'function setDelegate(bytes32 qx, bytes32 qy, address target, uint48 expiry, bytes4[] calldata selectors) external',
  'function revokeDelegate() external',
] as const

const ENTRY_POINT_ABI = [
  'function getNonce(address sender, uint192 key) view returns (uint256)',
  'function getUserOpHash((address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature) userOp) view returns (bytes32)',
] as const

const FACTORY_IFACE = new Interface(ONE_TIME_FACTORY_ABI as unknown as string[])
const ACCOUNT_IFACE = new Interface(ONE_TIME_ACCOUNT_ABI as unknown as string[])

/** One call executed by a `CofferdamOneTimeAccount`. */
export interface OneTimeAccountCall {
  target: string
  value?: bigint | undefined
  data: string
}

/** One one-time address and its available token balance, as input to `selectOneTimeSources`. */
export interface OneTimeBalanceSource {
  account: string
  balance: bigint
}

/** One selected source and the exact amount to spend from it. */
export interface OneTimeSourceSplit {
  account: string
  amount: bigint
}

/** A pure coin-selection plan across one-time addresses (workspace decision 0059 rule 4). */
export interface OneTimeSourcePlan {
  splits: OneTimeSourceSplit[]
  total: bigint
  /** True when more than one one-time address is combined (warn the user before confirming). */
  linksAddresses: boolean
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
export function selectOneTimeSources(
  sources: readonly OneTimeBalanceSource[],
  targetAmount: bigint,
): OneTimeSourcePlan | null {
  if (targetAmount <= 0n) {
    throw new Error('[cofferdam-sdk] targetAmount must be positive')
  }
  const positive: OneTimeBalanceSource[] = []
  for (const s of sources) {
    if (s.balance < 0n) throw new Error('[cofferdam-sdk] source balance cannot be negative')
    if (s.balance > 0n) positive.push({ account: getAddress(s.account), balance: s.balance })
  }
  if (positive.length === 0) return null

  // 1. Single-address preference: smallest balance >= targetAmount (exact match wins first).
  let bestSingle: OneTimeBalanceSource | null = null
  for (const s of positive) {
    if (s.balance >= targetAmount && (bestSingle === null || s.balance < bestSingle.balance)) {
      bestSingle = s
    }
  }
  if (bestSingle) {
    return {
      splits: [{ account: bestSingle.account, amount: targetAmount }],
      total: targetAmount,
      linksAddresses: false,
    }
  }

  // 2. Exact two-address sum (fewest possible inputs since no single address covers targetAmount).
  for (let i = 0; i < positive.length; i++) {
    for (let j = i + 1; j < positive.length; j++) {
      if (positive[i]!.balance + positive[j]!.balance === targetAmount) {
        return {
          splits: [
            { account: positive[i]!.account, amount: positive[i]!.balance },
            { account: positive[j]!.account, amount: positive[j]!.balance },
          ],
          total: targetAmount,
          linksAddresses: true,
        }
      }
    }
  }

  // 3. Minimal-input fallback: largest-first with a partial spend on the final address.
  const desc = [...positive].sort((a, b) => (b.balance > a.balance ? 1 : b.balance < a.balance ? -1 : 0))
  const splits: OneTimeSourceSplit[] = []
  let remaining = targetAmount
  for (const s of desc) {
    const take = s.balance >= remaining ? remaining : s.balance
    splits.push({ account: s.account, amount: take })
    remaining -= take
    if (remaining === 0n) break
  }
  if (remaining > 0n) return null
  return {
    splits,
    total: targetAmount,
    linksAddresses: splits.length > 1,
  }
}

/** Gas and fee overrides for a one-time account UserOperation. */
export interface OneTimeAccountGasConfig {
  verificationGasLimit?: bigint | undefined
  callGasLimit?: bigint | undefined
  preVerificationGas?: bigint | undefined
  maxFeePerGas?: bigint | undefined
  maxPriorityFeePerGas?: bigint | undefined
  paymasterVerificationGasLimit?: bigint | undefined
  paymasterPostOpGasLimit?: bigint | undefined
}

/**
 * `initCode` for `CofferdamOneTimeAccountFactory`: factory address (20 bytes)
 * followed by `createAccount(signer)` calldata.
 */
export function buildOneTimeAccountInitCode(factoryAddress: string, signer: string): string {
  return concat([getAddress(factoryAddress), FACTORY_IFACE.encodeFunctionData('createAccount', [getAddress(signer)])])
}

/** Encode a single `execute(target, value, data)` call on `CofferdamOneTimeAccount`. */
export function encodeOneTimeAccountExecute(target: string, value: bigint, data: string): string {
  return ACCOUNT_IFACE.encodeFunctionData('execute', [getAddress(target), value, data])
}

/** Encode a batch `executeBatch(targets, values, data)` call on `CofferdamOneTimeAccount`. */
export function encodeOneTimeAccountExecuteBatch(calls: readonly OneTimeAccountCall[]): string {
  if (calls.length === 0) throw new Error('[cofferdam-sdk] one-time account batch must contain at least one call')
  return ACCOUNT_IFACE.encodeFunctionData('executeBatch', [
    calls.map((c) => getAddress(c.target)),
    calls.map((c) => c.value ?? 0n),
    calls.map((c) => c.data),
  ])
}

/** Encode `setDelegate(qx, qy, target, expiry, selectors)` for decision 0063. */
export function encodeOneTimeAccountSetDelegate(input: {
  qx: string
  qy: string
  target: string
  expiry: number | bigint
  selectors: readonly string[]
}): string {
  return ACCOUNT_IFACE.encodeFunctionData('setDelegate', [
    input.qx,
    input.qy,
    getAddress(input.target),
    input.expiry,
    input.selectors,
  ])
}

/** Encode `revokeDelegate()` for decision 0063. */
export function encodeOneTimeAccountRevokeDelegate(): string {
  return ACCOUNT_IFACE.encodeFunctionData('revokeDelegate', [])
}

/**
 * Sign a 32-byte `userOpHash` with the stealth signer's private key in
 * `CofferdamOneTimeAccount`'s format: `0x00 || 65-byte ECDSA (r || s || v)`.
 */
export function signOneTimeUserOp(userOpHash: string, stealthPrivateKey: Uint8Array): string {
  const sig = new SigningKey(hexlify(stealthPrivateKey)).sign(userOpHash).serialized
  return concat([ONE_TIME_SIG_KIND_SIGNER, sig])
}

/**
 * Sign a 32-byte digest for `CofferdamOneTimeAccount.isValidSignature`
 * (ERC-1271): raw 65-byte ECDSA `r || s || v`, no kind prefix.
 */
export function signOneTimeERC1271(digest: string, stealthPrivateKey: Uint8Array): string {
  return new SigningKey(hexlify(stealthPrivateKey)).sign(digest).serialized
}

function packUint128Pair(high: bigint, low: bigint): string {
  return solidityPacked(['uint128', 'uint128'], [high, low])
}

export interface BuildOneTimeUserOpOptions {
  /** The stealth signer's 32-byte private key `p = s_spend + h mod n`. Caller wipes it in `finally`. */
  stealthPrivateKey: Uint8Array
  /** The `CofferdamOneTimeAccountFactory` configuration. */
  factory: OneTimeAccountFactory
  /** EntryPoint v0.9 address pinned by the factory. */
  entryPoint: string
  /** One or more calls to execute from the one-time account. */
  calls: readonly OneTimeAccountCall[]
  /** Provider used to read code, nonce, fee data, and `getUserOpHash`. */
  provider: Provider
  /** Optional paymaster sponsoring the op (e.g. `CofferdamRelayPaymaster` for `CLONE_RUNTIME_CODE_HASH`). */
  paymaster?: string | undefined
  /** Optional gas and fee overrides. */
  gas?: OneTimeAccountGasConfig | undefined
}

export interface BuiltOneTimeUserOp {
  account: string
  signer: string
  userOp: PackedUserOperation
  userOpHash: string
  needsDeploy: boolean
}

/**
 * Build and sign a `PackedUserOperation` for a `CofferdamOneTimeAccount`.
 * Automatically attaches `initCode` when the counterfactual clone has no code
 * on chain yet, so the first spend deploys the clone atomically.
 */
export async function buildOneTimeAccountUserOp(opts: BuildOneTimeUserOpOptions): Promise<BuiltOneTimeUserOp> {
  if (opts.calls.length === 0) {
    throw new Error('[cofferdam-sdk] spendFromOneTimeAccount requires at least one call')
  }
  const signer = secp256k1Address(opts.stealthPrivateKey)
  const account = oneTimeAccountAddress(signer, opts.factory)
  const entryPointAddress = getAddress(opts.entryPoint)
  const ep = new Contract(entryPointAddress, ENTRY_POINT_ABI as unknown as string[], opts.provider)

  const [code, nonce, feeData] = await Promise.all([
    opts.provider.getCode(account),
    ep.getFunction('getNonce').staticCall(account, 0n) as Promise<bigint>,
    opts.gas?.maxFeePerGas !== undefined && opts.gas?.maxPriorityFeePerGas !== undefined
      ? Promise.resolve(null)
      : opts.provider.getFeeData(),
  ])

  const needsDeploy = code === '0x'
  const initCode = needsDeploy ? buildOneTimeAccountInitCode(opts.factory.address, signer) : '0x'
  const callData =
    opts.calls.length === 1
      ? encodeOneTimeAccountExecute(opts.calls[0]!.target, opts.calls[0]!.value ?? 0n, opts.calls[0]!.data)
      : encodeOneTimeAccountExecuteBatch(opts.calls)

  const verificationGasLimit = opts.gas?.verificationGasLimit ?? (needsDeploy ? 300_000n : 120_000n)
  const callGasLimit = opts.gas?.callGasLimit ?? 250_000n
  const preVerificationGas = opts.gas?.preVerificationGas ?? 100_000n
  const maxPriorityFeePerGas = opts.gas?.maxPriorityFeePerGas ?? feeData?.maxPriorityFeePerGas ?? 10_000_000n
  const maxFeePerGas =
    opts.gas?.maxFeePerGas ??
    (feeData?.maxFeePerGas !== null && feeData?.maxFeePerGas !== undefined
      ? feeData.maxFeePerGas
      : maxPriorityFeePerGas * 2n)

  const paymasterAndData = opts.paymaster
    ? solidityPacked(
        ['address', 'uint128', 'uint128'],
        [
          getAddress(opts.paymaster),
          opts.gas?.paymasterVerificationGasLimit ?? 80_000n,
          opts.gas?.paymasterPostOpGasLimit ?? 0n,
        ],
      )
    : '0x'

  const unsigned: PackedUserOperation = {
    sender: account,
    nonce,
    initCode,
    callData,
    accountGasLimits: packUint128Pair(verificationGasLimit, callGasLimit),
    preVerificationGas,
    gasFees: packUint128Pair(maxPriorityFeePerGas, maxFeePerGas),
    paymasterAndData,
    signature: '0x',
  }

  const userOpHash = await (ep.getFunction('getUserOpHash').staticCall(unsigned) as Promise<string>)
  const userOp: PackedUserOperation = {
    ...unsigned,
    signature: signOneTimeUserOp(userOpHash, opts.stealthPrivateKey),
  }

  return { account, signer, userOp, userOpHash, needsDeploy }
}

export interface SpendFromOneTimeAccountOptions extends BuildOneTimeUserOpOptions {
  /** Plane base URL (`POST /v1/aa/user-operation`). */
  relayerUrl: string
  /** Optional chainId sent to the plane (Base Sepolia when omitted). */
  chainId?: number | undefined
  fetchImpl?: typeof fetch | undefined
}

export interface SpendFromOneTimeAccountResult {
  account: string
  signer: string
  txHash: string
  userOpHash: string
  needsDeploy: boolean
}

/**
 * Build, sign, relay, and confirm a spend from a `CofferdamOneTimeAccount`.
 * Resolves only after `UserOperationEvent.success == true` is confirmed on chain.
 */
export async function spendFromOneTimeAccount(
  opts: SpendFromOneTimeAccountOptions,
): Promise<SpendFromOneTimeAccountResult> {
  const built = await buildOneTimeAccountUserOp(opts)
  let txHash: string | null = null
  try {
    const relayed = await relayUserOperation({
      relayerUrl: opts.relayerUrl,
      userOp: built.userOp,
      entryPoint: getAddress(opts.entryPoint),
      chainId: opts.chainId,
      fetchImpl: opts.fetchImpl,
    })
    txHash = relayed.txHash
  } catch (err) {
    if (err instanceof UserOpRelayError && !mayHaveBeenSent(err)) throw err
    // Ambiguous 5xx / transport drop: fall through to findUserOperation recovery.
  }

  const entryPointAddress = getAddress(opts.entryPoint)
  const confirmed = txHash
    ? await confirmUserOperation({
        provider: opts.provider,
        entryPoint: entryPointAddress,
        userOpHash: built.userOpHash,
        txHash,
      })
    : await findUserOperation({
        provider: opts.provider,
        entryPoint: entryPointAddress,
        userOpHash: built.userOpHash,
      })
  return {
    account: built.account,
    signer: built.signer,
    txHash: confirmed.hash,
    userOpHash: built.userOpHash,
    needsDeploy: built.needsDeploy,
  }
}
