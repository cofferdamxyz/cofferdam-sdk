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
import { keccak_256 } from '@noble/hashes/sha3'
import { utf8ToBytes } from '@noble/hashes/utils'
import {
  AbiCoder,
  Contract,
  Interface,
  SigningKey,
  TypedDataEncoder,
  ZeroAddress,
  concat,
  getAddress,
  getBytes,
  hexlify,
  solidityPacked,
  type Provider,
} from 'ethers'

import { ENTRY_POINT_V09 } from '../generations/index.js'
import {
  erc1167InitCodeHash,
  erc1167RuntimeCodeHash,
  oneTimeAccountAddress,
  secp256k1Address,
  type OneTimeAccountFactory,
  type StealthAddressKind,
  type StealthGenerationFactory,
} from '../identity/stealth.js'
import {
  confirmUserOperation,
  findUserOperation,
  sliceUserOperationLogs,
  type ConfirmUserOperationOptions,
  type FindUserOperationOptions,
} from './userOpOutcome.js'
import { mayHaveBeenSent, relayUserOperation, UserOpRelayError, type PackedUserOperation } from './userOpRelay.js'

/** Signature kind prefix for `validateUserOp`: primary secp256k1 stealth signer. */
export const ONE_TIME_SIG_KIND_SIGNER = '0x00' as const
/** Signature kind prefix for `validateUserOp`: single-target P-256 escrow delegate (decision 0063). */
export const ONE_TIME_SIG_KIND_DELEGATE = '0x01' as const
/** Signature kind prefix for `validateUserOp`: OT2 multi-source native payment mode (decision 0141). */
export const ONE_TIME_SIG_KIND_PAYMENT = '0x02' as const

/** EntryPoint v0.9 47-bit timestamp ceiling (bit 47 is `BLOCK_RANGE_FLAG`). */
export const ONE_TIME_MAX_VALID_TIMESTAMP = 0x7fffffffffffn
/** Canonical ERC-5564 announcer singleton address. */
export const ERC5564_ANNOUNCER_SINGLETON = '0x55649E01B5Df198D18D95b5cc5051630cfD45564' as const
/** Canonical ERC-5564 ERC-20 metadata length: `viewTag (1) || 0xa9059cbb (4) || token (20) || amount (32)`. */
export const ERC5564_ERC20_METADATA_BYTES = 57
/** ERC-20 `transfer(address,uint256)` 4-byte function selector used in canonical ERC-5564 ERC-20 metadata. */
export const ERC20_TRANSFER_SELECTOR = '0xa9059cbb' as const

/** `IAccountExecute.executeUserOp` 4-byte selector pinned by OT2 payment mode. */
export const OT2_EXECUTE_USER_OP_SELECTOR = '0x8dd7712f' as const
/** Candidate on-chain peer ceiling per OT2 payment operation (`CofferdamOT2Account.MAX_PEERS`). */
export const OT2_MAX_PEERS = 32
/** EIP-712 domain name for OT2 peer contribution signatures. */
export const OT2_CONTRIBUTION_DOMAIN_NAME = 'Cofferdam Contribution' as const
/** EIP-712 domain version for OT2 peer contribution signatures. */
export const OT2_CONTRIBUTION_DOMAIN_VERSION = '1' as const
/** EIP-712 typed-data schema for OT2 peer contribution signatures (`CofferdamOT2Account.CONTRIBUTION_TYPEHASH`). */
export const OT2_CONTRIBUTION_TYPES = {
  Contribution: [
    { name: 'userOpHash', type: 'bytes32' },
    { name: 'lead', type: 'address' },
    { name: 'token', type: 'address' },
    { name: 'recipient', type: 'address' },
    { name: 'amount', type: 'uint256' },
  ],
} as const

const FORBIDDEN_FIXTURE_FACTORY_ADDRESS = getAddress(
  hexlify(keccak_256(utf8ToBytes('cofferdam-fixture-one-time-factory-v0')).slice(12)),
)
const FORBIDDEN_FIXTURE_INIT_CODE_HASH = hexlify(
  keccak_256(utf8ToBytes('cofferdam-fixture-one-time-account-v0')),
)

export const ONE_TIME_FACTORY_ABI = [
  'function createAccount(address signer) external returns (address account)',
  'function getAddress(address signer) external view returns (address)',
] as const

export const OT2_FACTORY_ABI = [
  ...ONE_TIME_FACTORY_ABI,
  'function ENTRY_POINT() external view returns (address)',
  'function IMPLEMENTATION() external view returns (address)',
  'function TOKEN() external view returns (address)',
  'function ANNOUNCER() external view returns (address)',
  'function INIT_CODE_HASH() external view returns (bytes32)',
  'function CLONE_RUNTIME_CODE_HASH() external view returns (bytes32)',
] as const

export const ONE_TIME_ACCOUNT_ABI = [
  'function execute(address target, uint256 value, bytes calldata data) external',
  'function executeBatch(address[] calldata targets, uint256[] calldata values, bytes[] calldata data) external',
  'function setDelegate(bytes32 qx, bytes32 qy, address target, uint48 expiry, bytes4[] calldata selectors) external',
  'function revokeDelegate() external',
] as const

export const OT2_ACCOUNT_ABI = [
  ...ONE_TIME_ACCOUNT_ABI,
  'function executeUserOp((address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature) userOp, bytes32 userOpHash) external',
  'function contribute(address recipient, uint256 amount, bytes calldata signature) external',
  'function activePaymentHash() external view returns (bytes32)',
  'function signer() external view returns (address)',
  'function delegate() external view returns (bytes32 qx, bytes32 qy, bytes32 selectors, address target, uint48 expiry, uint8 selectorCount)',
  'function delegateSelectors() external view returns (bytes4[])',
  'function eip712Domain() external view returns (bytes1 fields, string name, string version, uint256 chainId, address verifyingContract, bytes32 salt, uint256[] extensions)',
] as const

const OT1_FACTORY_READ_ABI = [
  'function ENTRY_POINT() external view returns (address)',
  'function IMPLEMENTATION() external view returns (address)',
  'function INIT_CODE_HASH() external view returns (bytes32)',
  'function CLONE_RUNTIME_CODE_HASH() external view returns (bytes32)',
] as const

const OT1_PAYMASTER_READ_ABI = [
  'function ENTRY_POINT() external view returns (address)',
  'function ACCOUNT_CODE_HASH() external view returns (bytes32)',
] as const

const OT2_PAYMASTER_READ_ABI = [
  'function entryPoint() external view returns (address)',
  'function FACTORY() external view returns (address)',
  'function CLONE_RUNTIME_CODE_HASH() external view returns (bytes32)',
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
  const exp = BigInt(input.expiry)
  if (exp <= 0n || exp > ONE_TIME_MAX_VALID_TIMESTAMP) {
    throw new RangeError('[cofferdam-sdk] delegate expiry must be in [1 .. 0x7fffffffffff]')
  }
  return ACCOUNT_IFACE.encodeFunctionData('setDelegate', [
    input.qx,
    input.qy,
    getAddress(input.target),
    exp,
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

// ── Option A ERC-5564 metadata & OT1/OT2 generation descriptors (0141) ───────

function assertNonZeroAddress(label: string, value: string): string {
  const checksummed = getAddress(value)
  if (checksummed === ZeroAddress) {
    throw new RangeError(`[cofferdam-sdk] ${label} cannot be the zero address`)
  }
  return checksummed
}

function assertByte(label: string, value: number): void {
  if (!Number.isInteger(value) || value < 0 || value > 0xff) {
    throw new RangeError(`[cofferdam-sdk] ${label} must be an integer in [0 .. 255]`)
  }
}

function assertHexBytes(label: string, value: string): Uint8Array {
  if (!/^0x([0-9a-fA-F]{2})*$/.test(value)) {
    throw new RangeError(`[cofferdam-sdk] ${label} must be 0x-prefixed even-length hex`)
  }
  return getBytes(value)
}

/**
 * Encode 1-byte view-tag-only ERC-5564 scheme-1 announcement metadata (`[viewTag]`),
 * accepted by `CofferdamOT2Account._settle` under Option A.
 */
export function encodeStealthViewTagMetadata(viewTag: number): string {
  assertByte('viewTag', viewTag)
  return `0x${viewTag.toString(16).padStart(2, '0')}`
}

/**
 * Encode canonical 57-byte ERC-5564 ERC-20 announcement metadata:
 * `viewTag (1B) || 0xa9059cbb (4B) || token (20B) || total (32B)`.
 */
export function encodeStealthErc20Metadata(viewTag: number, token: string, total: bigint): string {
  assertByte('viewTag', viewTag)
  const tokenAddress = assertNonZeroAddress('token', token)
  if (total <= 0n) {
    throw new RangeError('[cofferdam-sdk] announcement metadata total must be positive')
  }
  return solidityPacked(
    ['uint8', 'bytes4', 'address', 'uint256'],
    [viewTag, ERC20_TRANSFER_SELECTOR, tokenAddress, total],
  )
}

/**
 * Check whether `metadata` satisfies `CofferdamOT2Account._settle`'s Option A
 * ERC-5564 metadata rule: either 1 byte (`[viewTag]`) or canonical 57 bytes
 * (`viewTag || 0xa9059cbb || token || total`).
 */
export function isValidOT2AnnouncementMetadata(
  metadata: string,
  expected: { viewTag?: number | undefined; token: string; total: bigint },
): boolean {
  if (!/^0x([0-9a-fA-F]{2})+$/.test(metadata)) return false
  let tokenAddress: string
  try {
    tokenAddress = assertNonZeroAddress('token', expected.token)
  } catch {
    return false
  }
  if (expected.total <= 0n) return false
  const bytes = getBytes(metadata)
  const firstByte = bytes[0]!
  if (expected.viewTag !== undefined && firstByte !== expected.viewTag) return false
  if (bytes.length === 1) return true
  if (bytes.length !== ERC5564_ERC20_METADATA_BYTES) return false
  return metadata.toLowerCase() === encodeStealthErc20Metadata(firstByte, tokenAddress, expected.total).toLowerCase()
}

/** One-time account protocol family. */
export type OneTimeProtocolVersion = 'ot1' | 'ot2'
/** Counterfactual clone address derivation scheme. */
export type OneTimeDerivationVersion = 'signer-salt-erc1167-v1'
/** Payment execution wire encoding version. */
export type OneTimeEncodingVersion = 'ot1-execute-v1' | 'ot2-payment-v1'

/** Capabilities of one immutable one-time account generation. */
export interface OneTimeGenerationCapabilities {
  /** Whether new handle or escrow receipts may be issued under this generation. */
  readonly issueReceipts: boolean
  /** Whether `0x02` multi-source native settlement (`executeUserOp` + `contribute`) is supported. */
  readonly multiSourceSettlement: boolean
  /** Whether single-target expiring P-256 escrow delegates (`0x01`) are supported. */
  readonly escrowDelegate: boolean
}

/**
 * Append-only per-chain descriptor for one immutable one-time account generation
 * (`one-time-account-protocol.md` §3). Supplied by caller configuration; the SDK
 * embeds no address table.
 */
export interface OneTimeGenerationDescriptor {
  readonly id: string
  readonly chainId: number
  readonly protocol: OneTimeProtocolVersion
  readonly derivationVersion: OneTimeDerivationVersion
  readonly encodingVersion: OneTimeEncodingVersion
  readonly factory: string
  readonly implementation: string
  readonly initCodeHash: string
  readonly cloneRuntimeCodeHash: string
  readonly deploymentBlock: number
  readonly entryPoint: string
  readonly token: string
  readonly announcer: string
  readonly paymaster: string
  readonly capabilities: OneTimeGenerationCapabilities
}

/** Options for validating a `OneTimeGenerationDescriptor`. */
export interface ValidateOneTimeGenerationOptions {
  /** Reject descriptors targeting any chain other than `expectedChainId`. */
  expectedChainId?: number | undefined
  /** Reject descriptors whose `capabilities.issueReceipts` is `false`. */
  requireIssuanceEnabled?: boolean | undefined
  /** Allow a non-canonical ERC-5564 announcer address (tests and local forks only). */
  allowCustomAnnouncer?: boolean | undefined
}

/**
 * Validate a `OneTimeGenerationDescriptor` offline: rejects missing/partial
 * fields, zero addresses, test fixture placeholders, wrong chains, non-v0.9
 * EntryPoints, mismatched ERC-1167 init/runtime hashes, and inconsistent
 * protocol/capability flags.
 */
export function validateOneTimeGenerationDescriptor(
  descriptor: OneTimeGenerationDescriptor,
  opts?: ValidateOneTimeGenerationOptions,
): OneTimeGenerationDescriptor {
  const id = descriptor.id.trim()
  if (id.length === 0) {
    throw new RangeError('[cofferdam-sdk] generation descriptor id is required')
  }
  if (!Number.isInteger(descriptor.chainId) || descriptor.chainId <= 0) {
    throw new RangeError('[cofferdam-sdk] generation descriptor chainId must be a positive integer')
  }
  if (opts?.expectedChainId !== undefined && descriptor.chainId !== opts.expectedChainId) {
    throw new RangeError(
      `[cofferdam-sdk] generation descriptor ${id} targets chain ${descriptor.chainId}, expected ${opts.expectedChainId}`,
    )
  }
  if (!Number.isInteger(descriptor.deploymentBlock) || descriptor.deploymentBlock < 0) {
    throw new RangeError('[cofferdam-sdk] generation descriptor deploymentBlock must be a non-negative integer')
  }
  if (descriptor.derivationVersion !== 'signer-salt-erc1167-v1') {
    throw new RangeError('[cofferdam-sdk] unsupported one-time derivationVersion')
  }
  if (descriptor.protocol === 'ot1') {
    if (descriptor.encodingVersion !== 'ot1-execute-v1' || descriptor.capabilities.multiSourceSettlement) {
      throw new RangeError('[cofferdam-sdk] ot1 descriptor must use ot1-execute-v1 with multiSourceSettlement=false')
    }
  } else if (descriptor.protocol === 'ot2') {
    if (descriptor.encodingVersion !== 'ot2-payment-v1' || !descriptor.capabilities.multiSourceSettlement) {
      throw new RangeError('[cofferdam-sdk] ot2 descriptor must use ot2-payment-v1 with multiSourceSettlement=true')
    }
  } else {
    throw new RangeError('[cofferdam-sdk] unsupported one-time protocol version')
  }
  if (opts?.requireIssuanceEnabled && !descriptor.capabilities.issueReceipts) {
    throw new RangeError(`[cofferdam-sdk] generation ${id} has new receipt issuance disabled`)
  }

  const factory = assertNonZeroAddress('factory', descriptor.factory)
  const implementation = assertNonZeroAddress('implementation', descriptor.implementation)
  const entryPoint = assertNonZeroAddress('entryPoint', descriptor.entryPoint)
  const token = assertNonZeroAddress('token', descriptor.token)
  const announcer = assertNonZeroAddress('announcer', descriptor.announcer)
  const paymaster = assertNonZeroAddress('paymaster', descriptor.paymaster)

  if (
    factory.toLowerCase() === FORBIDDEN_FIXTURE_FACTORY_ADDRESS.toLowerCase() ||
    descriptor.initCodeHash.toLowerCase() === FORBIDDEN_FIXTURE_INIT_CODE_HASH.toLowerCase()
  ) {
    throw new RangeError('[cofferdam-sdk] fixture placeholder one-time factory is rejected')
  }
  if (entryPoint !== ENTRY_POINT_V09) {
    throw new RangeError(`[cofferdam-sdk] one-time generation ${id} must pin EntryPoint v0.9 (${ENTRY_POINT_V09})`)
  }
  if (!opts?.allowCustomAnnouncer && announcer !== ERC5564_ANNOUNCER_SINGLETON) {
    throw new RangeError(
      `[cofferdam-sdk] one-time generation ${id} must pin canonical ERC-5564 announcer ${ERC5564_ANNOUNCER_SINGLETON}`,
    )
  }

  const expectedInitCodeHash = erc1167InitCodeHash(implementation)
  const expectedRuntimeHash = erc1167RuntimeCodeHash(implementation)
  if (descriptor.initCodeHash.toLowerCase() !== expectedInitCodeHash) {
    throw new RangeError(`[cofferdam-sdk] generation ${id} initCodeHash does not match ERC-1167 implementation`)
  }
  if (descriptor.cloneRuntimeCodeHash.toLowerCase() !== expectedRuntimeHash) {
    throw new RangeError(`[cofferdam-sdk] generation ${id} cloneRuntimeCodeHash does not match ERC-1167 implementation`)
  }

  return Object.freeze({
    id,
    chainId: descriptor.chainId,
    protocol: descriptor.protocol,
    derivationVersion: descriptor.derivationVersion,
    encodingVersion: descriptor.encodingVersion,
    factory,
    implementation,
    initCodeHash: expectedInitCodeHash,
    cloneRuntimeCodeHash: expectedRuntimeHash,
    deploymentBlock: descriptor.deploymentBlock,
    entryPoint,
    token,
    announcer,
    paymaster,
    capabilities: Object.freeze({
      issueReceipts: descriptor.capabilities.issueReceipts,
      multiSourceSettlement: descriptor.capabilities.multiSourceSettlement,
      escrowDelegate: descriptor.capabilities.escrowDelegate,
    }),
  })
}

/**
 * Verify a `OneTimeGenerationDescriptor` against live chain state before
 * enabling new receipts: checks chain ID, deployed bytecode on all pinned
 * addresses, factory immutables, and paymaster runtime-hash pins.
 */
export async function verifyOneTimeGenerationOnChain(
  descriptor: OneTimeGenerationDescriptor,
  provider: Provider,
  opts?: ValidateOneTimeGenerationOptions,
): Promise<OneTimeGenerationDescriptor> {
  const valid = validateOneTimeGenerationDescriptor(descriptor, opts)
  const network = await provider.getNetwork()
  if (Number(network.chainId) !== valid.chainId) {
    throw new Error(
      `[cofferdam-sdk] provider serves chain ${network.chainId.toString()}, expected ${valid.chainId} for ${valid.id}`,
    )
  }

  const targets: readonly [string, string][] = [
    ['factory', valid.factory],
    ['implementation', valid.implementation],
    ['entryPoint', valid.entryPoint],
    ['token', valid.token],
    ['announcer', valid.announcer],
    ['paymaster', valid.paymaster],
  ]
  const codes = await Promise.all(targets.map(([, addr]) => provider.getCode(addr)))
  for (let i = 0; i < targets.length; i++) {
    if (codes[i] === '0x') {
      throw new Error(`[cofferdam-sdk] generation ${valid.id} ${targets[i]![0]} has no code at ${targets[i]![1]}`)
    }
  }

  if (valid.protocol === 'ot2') {
    const factory = new Contract(valid.factory, OT2_FACTORY_ABI as unknown as string[], provider)
    const paymaster = new Contract(valid.paymaster, OT2_PAYMASTER_READ_ABI, provider)
    const [ep, impl, token, announcer, initHash, runtimeHash, pmEp, pmFactory, pmRuntimeHash] = await Promise.all([
      factory.getFunction('ENTRY_POINT').staticCall() as Promise<string>,
      factory.getFunction('IMPLEMENTATION').staticCall() as Promise<string>,
      factory.getFunction('TOKEN').staticCall() as Promise<string>,
      factory.getFunction('ANNOUNCER').staticCall() as Promise<string>,
      factory.getFunction('INIT_CODE_HASH').staticCall() as Promise<string>,
      factory.getFunction('CLONE_RUNTIME_CODE_HASH').staticCall() as Promise<string>,
      paymaster.getFunction('entryPoint').staticCall() as Promise<string>,
      paymaster.getFunction('FACTORY').staticCall() as Promise<string>,
      paymaster.getFunction('CLONE_RUNTIME_CODE_HASH').staticCall() as Promise<string>,
    ])
    if (
      getAddress(ep) !== valid.entryPoint ||
      getAddress(impl) !== valid.implementation ||
      getAddress(token) !== valid.token ||
      getAddress(announcer) !== valid.announcer ||
      initHash.toLowerCase() !== valid.initCodeHash ||
      runtimeHash.toLowerCase() !== valid.cloneRuntimeCodeHash ||
      getAddress(pmEp) !== valid.entryPoint ||
      getAddress(pmFactory) !== valid.factory ||
      pmRuntimeHash.toLowerCase() !== valid.cloneRuntimeCodeHash
    ) {
      throw new Error(`[cofferdam-sdk] on-chain OT2 factory/paymaster pins disagree with descriptor ${valid.id}`)
    }
  } else {
    const factory = new Contract(valid.factory, OT1_FACTORY_READ_ABI, provider)
    const paymaster = new Contract(valid.paymaster, OT1_PAYMASTER_READ_ABI, provider)
    const [ep, impl, initHash, runtimeHash, pmEp, pmCodeHash] = await Promise.all([
      factory.getFunction('ENTRY_POINT').staticCall() as Promise<string>,
      factory.getFunction('IMPLEMENTATION').staticCall() as Promise<string>,
      factory.getFunction('INIT_CODE_HASH').staticCall() as Promise<string>,
      factory.getFunction('CLONE_RUNTIME_CODE_HASH').staticCall() as Promise<string>,
      paymaster.getFunction('ENTRY_POINT').staticCall() as Promise<string>,
      paymaster.getFunction('ACCOUNT_CODE_HASH').staticCall() as Promise<string>,
    ])
    if (
      getAddress(ep) !== valid.entryPoint ||
      getAddress(impl) !== valid.implementation ||
      initHash.toLowerCase() !== valid.initCodeHash ||
      runtimeHash.toLowerCase() !== valid.cloneRuntimeCodeHash ||
      getAddress(pmEp) !== valid.entryPoint ||
      pmCodeHash.toLowerCase() !== valid.cloneRuntimeCodeHash
    ) {
      throw new Error(`[cofferdam-sdk] on-chain OT1 factory/paymaster pins disagree with descriptor ${valid.id}`)
    }
  }

  return valid
}

/** Convert a validated `OneTimeGenerationDescriptor` into a `StealthGenerationFactory`. */
export function oneTimeFactoryFromGeneration(
  descriptor: OneTimeGenerationDescriptor,
  opts?: { allowCustomAnnouncer?: boolean | undefined },
): StealthGenerationFactory {
  const valid = validateOneTimeGenerationDescriptor(descriptor, opts)
  return {
    generationId: valid.id,
    address: valid.factory,
    initCodeHash: valid.initCodeHash,
  }
}

// ── Generation-scoped spend planner (0141 §3) ────────────────────────────────

/** One classified stealth receipt and its current token balance. */
export interface OneTimeReceiptBalance {
  readonly account: string
  readonly signer: string
  readonly balance: bigint
  readonly kind: StealthAddressKind
  /** Matching generation id when `kind === 'account'`, or `null` for raw EOA / unresolved rows. */
  readonly generationId: string | null
}

/** One source selected for a generation-scoped payment, carrying both clone address and signer. */
export interface OneTimeGenerationSourceSplit {
  readonly account: string
  readonly signer: string
  readonly amount: bigint
}

/** Outcome of planning a spend within one one-time account generation. */
export interface OneTimeGenerationSpendPlan {
  readonly generationId: string
  readonly protocol: OneTimeProtocolVersion
  /** Sum of positive balances eligible to spend in `generation`. */
  readonly eligibleBalance: bigint
  /** Sum of positive clone balances belonging to other generations (for example OT1). */
  readonly legacyAccountBalance: bigint
  /** Sum of positive raw scheme-1 EOA balances (`kind: 'eoa'`, never mixed into clone payments). */
  readonly eoaBalance: bigint
  /** Sum of positive unresolved account balances (`generationId: null`). */
  readonly unresolvedBalance: bigint
  /** Maximum amount payable in a single operation under `generation` and `maxPeers`. */
  readonly maxPayableInOneOp: bigint
  readonly status: 'ok' | 'insufficient_eligible_funds' | 'exceeds_max_sources'
  readonly lead: OneTimeGenerationSourceSplit | null
  /** Peers sorted strictly ascending by numeric `uint160(signer)` for OT2. */
  readonly peers: readonly OneTimeGenerationSourceSplit[]
  readonly total: bigint
  readonly linksAddresses: boolean
}

/**
 * Plan a spend strictly within one `OneTimeGenerationDescriptor`, separating
 * legacy-generation clones, raw scheme-1 EOAs (`kind: 'eoa'`), and unresolved
 * rows so they are never mixed into an OT2 peer array or hidden from balance
 * reporting (`decision 0141`).
 */
export function planOneTimeGenerationSpend(
  receipts: readonly OneTimeReceiptBalance[],
  targetAmount: bigint,
  generation: OneTimeGenerationDescriptor,
  opts?: { maxPeers?: number | undefined; allowCustomAnnouncer?: boolean | undefined },
): OneTimeGenerationSpendPlan {
  if (targetAmount <= 0n) {
    throw new RangeError('[cofferdam-sdk] targetAmount must be positive')
  }
  const valid = validateOneTimeGenerationDescriptor(generation, {
    allowCustomAnnouncer: opts?.allowCustomAnnouncer,
  })
  const factory = oneTimeFactoryFromGeneration(valid, {
    allowCustomAnnouncer: opts?.allowCustomAnnouncer,
  })
  const maxPeers = valid.protocol === 'ot1' ? 0 : (opts?.maxPeers ?? OT2_MAX_PEERS)
  if (!Number.isInteger(maxPeers) || maxPeers < 0 || maxPeers > OT2_MAX_PEERS) {
    throw new RangeError(`[cofferdam-sdk] maxPeers must be an integer in [0 .. ${OT2_MAX_PEERS}]`)
  }

  const seenAccounts = new Set<string>()
  const eligible: { account: string; signer: string; balance: bigint }[] = []
  let eligibleBalance = 0n
  let legacyAccountBalance = 0n
  let eoaBalance = 0n
  let unresolvedBalance = 0n

  for (const r of receipts) {
    if (r.balance < 0n) throw new RangeError('[cofferdam-sdk] receipt balance cannot be negative')
    const account = getAddress(r.account)
    if (seenAccounts.has(account)) {
      throw new RangeError(`[cofferdam-sdk] duplicate receipt account ${account}`)
    }
    seenAccounts.add(account)
    if (r.balance === 0n) continue

    if (r.kind === 'eoa') {
      eoaBalance += r.balance
      continue
    }
    if (r.generationId === null) {
      unresolvedBalance += r.balance
      continue
    }
    if (r.generationId !== valid.id) {
      legacyAccountBalance += r.balance
      continue
    }
    const signer = assertNonZeroAddress('signer', r.signer)
    if (oneTimeAccountAddress(signer, factory) !== account) {
      throw new RangeError(`[cofferdam-sdk] receipt ${account} does not match ${valid.id} derivation for ${signer}`)
    }
    eligible.push({ account, signer, balance: r.balance })
    eligibleBalance += r.balance
  }

  const sortedDesc = [...eligible].sort((a, b) => (b.balance > a.balance ? 1 : b.balance < a.balance ? -1 : 0))
  const maxSources = 1 + maxPeers
  const maxPayableInOneOp = sortedDesc.slice(0, maxSources).reduce((acc, s) => acc + s.balance, 0n)

  if (eligibleBalance < targetAmount) {
    return {
      generationId: valid.id,
      protocol: valid.protocol,
      eligibleBalance,
      legacyAccountBalance,
      eoaBalance,
      unresolvedBalance,
      maxPayableInOneOp,
      status: 'insufficient_eligible_funds',
      lead: null,
      peers: [],
      total: 0n,
      linksAddresses: false,
    }
  }
  if (maxPayableInOneOp < targetAmount) {
    return {
      generationId: valid.id,
      protocol: valid.protocol,
      eligibleBalance,
      legacyAccountBalance,
      eoaBalance,
      unresolvedBalance,
      maxPayableInOneOp,
      status: 'exceeds_max_sources',
      lead: null,
      peers: [],
      total: 0n,
      linksAddresses: false,
    }
  }

  const selected = selectOneTimeSources(eligible, targetAmount)
  if (!selected || selected.splits.length > maxSources) {
    return {
      generationId: valid.id,
      protocol: valid.protocol,
      eligibleBalance,
      legacyAccountBalance,
      eoaBalance,
      unresolvedBalance,
      maxPayableInOneOp,
      status: 'exceeds_max_sources',
      lead: null,
      peers: [],
      total: 0n,
      linksAddresses: false,
    }
  }

  const signerByAccount = new Map(eligible.map((e) => [e.account, e.signer]))
  const splits: OneTimeGenerationSourceSplit[] = selected.splits.map((s) => ({
    account: s.account,
    signer: signerByAccount.get(s.account)!,
    amount: s.amount,
  }))
  const lead = splits[0]!
  const peers = splits
    .slice(1)
    .sort((a, b) => (BigInt(a.signer) < BigInt(b.signer) ? -1 : BigInt(a.signer) > BigInt(b.signer) ? 1 : 0))

  return {
    generationId: valid.id,
    protocol: valid.protocol,
    eligibleBalance,
    legacyAccountBalance,
    eoaBalance,
    unresolvedBalance,
    maxPayableInOneOp,
    status: 'ok',
    lead,
    peers,
    total: selected.total,
    linksAddresses: selected.linksAddresses,
  }
}

// ── OT2 wire encoding, EIP-712 contributions & UserOp builder (0141 §2) ──────

/** One peer source in an OT2 payment plan (`(address signer, uint256 amount)`). */
export interface OT2PaymentPeer {
  readonly signer: string
  readonly amount: bigint
}

/** Input fields for `encodeOT2PaymentCallData` (`one-time-account-protocol.md` §2). */
export interface OT2PaymentPlanInput {
  readonly token: string
  readonly recipient: string
  readonly total: bigint
  readonly leadAmount: bigint
  readonly validUntil: number | bigint
  readonly peers: readonly OT2PaymentPeer[]
  readonly ephemeralKey?: string | undefined
  readonly metadata?: string | undefined
}

/** EIP-712 domain for one OT2 peer clone's `Contribution` signature. */
export interface OT2ContributionDomain {
  readonly name: typeof OT2_CONTRIBUTION_DOMAIN_NAME
  readonly version: typeof OT2_CONTRIBUTION_DOMAIN_VERSION
  readonly chainId: bigint
  readonly verifyingContract: string
}

/** EIP-712 `Contribution` struct signed by each OT2 peer clone's stealth signer. */
export interface OT2ContributionMessage {
  readonly userOpHash: string
  readonly lead: string
  readonly token: string
  readonly recipient: string
  readonly amount: bigint
}

/**
 * Encode `CofferdamOT2Account.executeUserOp` payment `callData`:
 * `0x8dd7712f || abi.encode(token, recipient, total, leadAmount, validUntil, peers, ephemeralKey, metadata)`.
 * Enforces strictly increasing `uint160(peer.signer)`, exact sum, bit-47
 * `validUntil` ceiling, and Option A ERC-5564 metadata rules before returning bytes.
 */
export function encodeOT2PaymentCallData(input: OT2PaymentPlanInput): string {
  const token = assertNonZeroAddress('token', input.token)
  const recipient = assertNonZeroAddress('recipient', input.recipient)
  if (input.leadAmount <= 0n || input.total <= 0n) {
    throw new RangeError('[cofferdam-sdk] OT2 leadAmount and total must be positive')
  }
  const validUntil = BigInt(input.validUntil)
  if (validUntil <= 1n || validUntil > ONE_TIME_MAX_VALID_TIMESTAMP) {
    throw new RangeError('[cofferdam-sdk] OT2 validUntil must be in [2 .. 0x7fffffffffff]')
  }
  if (input.peers.length > OT2_MAX_PEERS) {
    throw new RangeError(`[cofferdam-sdk] OT2 payment supports at most ${OT2_MAX_PEERS} peers`)
  }

  let sum = input.leadAmount
  let previousSigner = 0n
  const encodedPeers: [string, bigint][] = []
  for (const p of input.peers) {
    const signer = assertNonZeroAddress('peer.signer', p.signer)
    const numeric = BigInt(signer)
    if (numeric <= previousSigner) {
      throw new RangeError('[cofferdam-sdk] OT2 peers must be strictly increasing by numeric signer address')
    }
    if (p.amount <= 0n) {
      throw new RangeError('[cofferdam-sdk] OT2 peer amount must be positive')
    }
    previousSigner = numeric
    sum += p.amount
    encodedPeers.push([signer, p.amount])
  }
  if (sum !== input.total) {
    throw new RangeError('[cofferdam-sdk] OT2 leadAmount + peers must equal total')
  }

  const ephemeralKey = input.ephemeralKey ?? '0x'
  const metadata = input.metadata ?? '0x'
  const ephemBytes = assertHexBytes('ephemeralKey', ephemeralKey)
  const metaBytes = assertHexBytes('metadata', metadata)
  const announcePayment = ephemBytes.length !== 0 || metaBytes.length !== 0
  if (announcePayment) {
    if (ephemBytes.length !== 33 || (ephemBytes[0] !== 0x02 && ephemBytes[0] !== 0x03)) {
      throw new RangeError('[cofferdam-sdk] OT2 ephemeralKey must be a 33-byte compressed secp256k1 public key')
    }
    if (!isValidOT2AnnouncementMetadata(metadata, { token, total: input.total })) {
      throw new RangeError(
        '[cofferdam-sdk] OT2 metadata must be 1-byte viewTag or canonical 57-byte ERC-5564 ERC-20 metadata',
      )
    }
  }

  const fields = AbiCoder.defaultAbiCoder().encode(
    ['address', 'address', 'uint256', 'uint256', 'uint48', 'tuple(address signer,uint256 amount)[]', 'bytes', 'bytes'],
    [token, recipient, input.total, input.leadAmount, validUntil, encodedPeers, ephemeralKey, metadata],
  )
  return concat([OT2_EXECUTE_USER_OP_SELECTOR, fields])
}

/** Build the EIP-712 domain for one OT2 peer clone (`verifyingContract = peerAccount`). */
export function ot2ContributionDomain(chainId: number | bigint, peerAccount: string): OT2ContributionDomain {
  const cid = BigInt(chainId)
  if (cid <= 0n) throw new RangeError('[cofferdam-sdk] chainId must be positive')
  return {
    name: OT2_CONTRIBUTION_DOMAIN_NAME,
    version: OT2_CONTRIBUTION_DOMAIN_VERSION,
    chainId: cid,
    verifyingContract: assertNonZeroAddress('peerAccount', peerAccount),
  }
}

/** Compute the EIP-712 digest that an OT2 peer clone verifies in `contribute(...)`. */
export function ot2ContributionDigest(
  domain: { chainId: number | bigint; verifyingContract: string },
  message: OT2ContributionMessage,
): string {
  const fullDomain = ot2ContributionDomain(domain.chainId, domain.verifyingContract)
  if (!/^0x[0-9a-fA-F]{64}$/.test(message.userOpHash)) {
    throw new RangeError('[cofferdam-sdk] userOpHash must be 32 bytes')
  }
  if (message.amount <= 0n) {
    throw new RangeError('[cofferdam-sdk] contribution amount must be positive')
  }
  return TypedDataEncoder.hash(fullDomain, OT2_CONTRIBUTION_TYPES as unknown as Record<string, { name: string; type: string }[]>, {
    userOpHash: message.userOpHash,
    lead: assertNonZeroAddress('lead', message.lead),
    token: assertNonZeroAddress('token', message.token),
    recipient: assertNonZeroAddress('recipient', message.recipient),
    amount: message.amount,
  })
}

/** Sign one OT2 peer `Contribution` digest with the peer's 32-byte stealth private key (65-byte ECDSA). */
export function signOT2Contribution(
  domain: { chainId: number | bigint; verifyingContract: string },
  message: OT2ContributionMessage,
  peerPrivateKey: Uint8Array,
): string {
  const digest = ot2ContributionDigest(domain, message)
  return new SigningKey(hexlify(peerPrivateKey)).sign(digest).serialized
}

/**
 * Pack the OT2 mode `0x02` `UserOperation.signature` envelope:
 * `0x02 || leadSig65 || peerSig65...` in strictly ascending peer signer order.
 */
export function packOT2PaymentSignature(
  userOpHash: string,
  leadPrivateKey: Uint8Array,
  peerSignatures: readonly string[],
): string {
  if (!/^0x[0-9a-fA-F]{64}$/.test(userOpHash)) {
    throw new RangeError('[cofferdam-sdk] userOpHash must be 32 bytes')
  }
  for (const sig of peerSignatures) {
    const raw = assertHexBytes('peerSignature', sig)
    if (raw.length !== 65) {
      throw new RangeError('[cofferdam-sdk] each OT2 peer signature must be 65 bytes')
    }
  }
  const leadSig = new SigningKey(hexlify(leadPrivateKey)).sign(userOpHash).serialized
  return concat([ONE_TIME_SIG_KIND_PAYMENT, leadSig, ...peerSignatures])
}

/** One peer private key and contribution amount for `buildOT2PaymentUserOp`. */
export interface OT2PeerSigningInput {
  /** Peer stealth private key `p = s_spend + h mod n`. Caller wipes it in `finally`. */
  readonly privateKey: Uint8Array
  readonly amount: bigint
}

/** Options for building and signing one atomic OT2 `PackedUserOperation`. */
export interface BuildOT2PaymentUserOpOptions {
  readonly generation: OneTimeGenerationDescriptor
  /** Lead stealth private key `p = s_spend + h mod n`. Caller wipes it in `finally`. */
  readonly leadPrivateKey: Uint8Array
  readonly leadAmount: bigint
  readonly peers?: readonly OT2PeerSigningInput[] | undefined
  readonly recipient: string
  readonly validUntil: number | bigint
  /** Optional handle-payment ERC-5564 announcement (Option A metadata enforced). */
  readonly announcement?: {
    readonly ephemeralPublicKey: Uint8Array | string
    readonly metadata: string
  } | undefined
  readonly provider: Provider
  /** Set `false` to build an unsponsored self-funded op instead of using `generation.paymaster`. */
  readonly usePaymaster?: boolean | undefined
  readonly gas?: OneTimeAccountGasConfig | undefined
  /** Allow a non-canonical ERC-5564 announcer in `generation` (tests and local forks only). */
  readonly allowCustomAnnouncer?: boolean | undefined
}

/** Signed OT2 multi-source `PackedUserOperation` and derived metadata. */
export interface BuiltOT2PaymentUserOp {
  readonly leadAccount: string
  readonly leadSigner: string
  readonly peers: readonly OneTimeGenerationSourceSplit[]
  readonly total: bigint
  readonly userOp: PackedUserOperation
  readonly userOpHash: string
  readonly needsDeploy: boolean
}

/**
 * Build and sign one atomic EntryPoint v0.9 `PackedUserOperation` in OT2
 * payment mode (`0x02`), sorting peers strictly ascending by `uint160(signer)`,
 * enforcing Option A announcement metadata and 52-byte zero-`postOp` paymaster
 * data, and signing both the lead and every peer's EIP-712 `Contribution`.
 */
export async function buildOT2PaymentUserOp(opts: BuildOT2PaymentUserOpOptions): Promise<BuiltOT2PaymentUserOp> {
  const valid = validateOneTimeGenerationDescriptor(opts.generation, {
    allowCustomAnnouncer: opts.allowCustomAnnouncer,
  })
  if (valid.protocol !== 'ot2') {
    throw new RangeError(`[cofferdam-sdk] buildOT2PaymentUserOp requires an ot2 generation, got ${valid.protocol}`)
  }
  if (opts.gas?.paymasterPostOpGasLimit !== undefined && opts.gas.paymasterPostOpGasLimit !== 0n) {
    throw new RangeError('[cofferdam-sdk] CofferdamOT2Paymaster requires paymasterPostOpGasLimit == 0')
  }

  const factory = oneTimeFactoryFromGeneration(valid, {
    allowCustomAnnouncer: opts.allowCustomAnnouncer,
  })
  const recipient = assertNonZeroAddress('recipient', opts.recipient)
  const leadSigner = secp256k1Address(opts.leadPrivateKey)
  const leadAccount = oneTimeAccountAddress(leadSigner, factory)
  if (recipient === leadAccount) {
    throw new RangeError('[cofferdam-sdk] OT2 recipient cannot be the lead account')
  }

  const derivedPeers = (opts.peers ?? []).map((p) => {
    const signer = secp256k1Address(p.privateKey)
    const account = oneTimeAccountAddress(signer, factory)
    if (signer === leadSigner) {
      throw new RangeError('[cofferdam-sdk] OT2 peer signer cannot equal the lead signer')
    }
    if (recipient === account) {
      throw new RangeError('[cofferdam-sdk] OT2 recipient cannot be a peer account')
    }
    return { privateKey: p.privateKey, signer, account, amount: p.amount }
  })
  derivedPeers.sort((a, b) => (BigInt(a.signer) < BigInt(b.signer) ? -1 : BigInt(a.signer) > BigInt(b.signer) ? 1 : 0))

  const total = opts.leadAmount + derivedPeers.reduce((acc, p) => acc + p.amount, 0n)
  const ephemeralKey = opts.announcement
    ? typeof opts.announcement.ephemeralPublicKey === 'string'
      ? opts.announcement.ephemeralPublicKey
      : hexlify(opts.announcement.ephemeralPublicKey)
    : '0x'
  const metadata = opts.announcement ? opts.announcement.metadata : '0x'

  const callData = encodeOT2PaymentCallData({
    token: valid.token,
    recipient,
    total,
    leadAmount: opts.leadAmount,
    validUntil: opts.validUntil,
    peers: derivedPeers.map((p) => ({ signer: p.signer, amount: p.amount })),
    ephemeralKey,
    metadata,
  })

  const ep = new Contract(valid.entryPoint, ENTRY_POINT_ABI as unknown as string[], opts.provider)
  const [code, nonce, feeData] = await Promise.all([
    opts.provider.getCode(leadAccount),
    ep.getFunction('getNonce').staticCall(leadAccount, 0n) as Promise<bigint>,
    opts.gas?.maxFeePerGas !== undefined && opts.gas?.maxPriorityFeePerGas !== undefined
      ? Promise.resolve(null)
      : opts.provider.getFeeData(),
  ])

  const needsDeploy = code === '0x'
  const initCode = needsDeploy ? buildOneTimeAccountInitCode(valid.factory, leadSigner) : '0x'
  const verificationGasLimit = opts.gas?.verificationGasLimit ?? (needsDeploy ? 350_000n : 150_000n)
  const callGasLimit = opts.gas?.callGasLimit ?? 250_000n + BigInt(derivedPeers.length) * 140_000n
  const preVerificationGas = opts.gas?.preVerificationGas ?? 100_000n
  const maxPriorityFeePerGas = opts.gas?.maxPriorityFeePerGas ?? feeData?.maxPriorityFeePerGas ?? 10_000_000n
  const maxFeePerGas =
    opts.gas?.maxFeePerGas ??
    (feeData?.maxFeePerGas !== null && feeData?.maxFeePerGas !== undefined
      ? feeData.maxFeePerGas
      : maxPriorityFeePerGas * 2n)

  const usePaymaster = opts.usePaymaster ?? true
  const paymasterAndData = usePaymaster
    ? solidityPacked(
        ['address', 'uint128', 'uint128'],
        [valid.paymaster, opts.gas?.paymasterVerificationGasLimit ?? 150_000n, 0n],
      )
    : '0x'

  const unsigned: PackedUserOperation = {
    sender: leadAccount,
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
  const peerSignatures = derivedPeers.map((p) =>
    signOT2Contribution(
      { chainId: valid.chainId, verifyingContract: p.account },
      { userOpHash, lead: leadAccount, token: valid.token, recipient, amount: p.amount },
      p.privateKey,
    ),
  )

  const userOp: PackedUserOperation = {
    ...unsigned,
    signature: packOT2PaymentSignature(userOpHash, opts.leadPrivateKey, peerSignatures),
  }

  return {
    leadAccount,
    leadSigner,
    peers: derivedPeers.map((p) => ({ account: p.account, signer: p.signer, amount: p.amount })),
    total,
    userOp,
    userOpHash,
    needsDeploy,
  }
}

// ── OT2 Plan Fingerprint & Operation-Scoped Receipt Reconciliation ──────────

const ERC20_TRANSFER_LOG_IFACE = new Interface(['event Transfer(address indexed from, address indexed to, uint256 value)'])
const ERC20_TRANSFER_TOPIC = ERC20_TRANSFER_LOG_IFACE.getEvent('Transfer')!.topicHash
const ERC5564_ANNOUNCEMENT_IFACE = new Interface([
  'event Announcement(uint256 indexed schemeId, address indexed stealthAddress, address indexed caller, bytes ephemeralPubKey, bytes metadata)',
])
const ERC5564_ANNOUNCEMENT_TOPIC = ERC5564_ANNOUNCEMENT_IFACE.getEvent('Announcement')!.topicHash

/**
 * Deterministic fingerprint for a previewed one-time spend plan (`0141` rule 1):
 * locks the exact `(chainId, token, recipient, splits)` so a balance refresh that
 * changes the selected sources forces fresh user confirmation before signing.
 */
export function ot2PlanFingerprint(input: {
  readonly chainId: number
  readonly token: string
  readonly recipient: string
  readonly splits: readonly { readonly account: string; readonly amount: bigint }[]
}): string {
  if (!Number.isInteger(input.chainId) || input.chainId <= 0) {
    throw new RangeError('[cofferdam-sdk] ot2PlanFingerprint requires a positive integer chainId')
  }
  const token = assertNonZeroAddress('token', input.token)
  const recipient = assertNonZeroAddress('recipient', input.recipient)
  if (input.splits.length === 0) {
    throw new RangeError('[cofferdam-sdk] ot2PlanFingerprint requires at least one split')
  }
  const normalized = input.splits.map((s) => {
    const account = assertNonZeroAddress('split.account', s.account)
    if (s.amount <= 0n) throw new RangeError('[cofferdam-sdk] split amount must be positive')
    return `${account}:${s.amount.toString()}`
  })
  const canonical = `ot2-plan-v1|${input.chainId}|${token}|${recipient}|${normalized.join(',')}`
  return hexlify(keccak_256(utf8ToBytes(canonical)))
}

/** Minimal receipt shape accepted by `reconcileOT2PaymentReceipt`. */
export interface OT2ReceiptLike {
  readonly hash: string
  readonly blockNumber: number
  readonly status: number | null
  readonly logs: readonly { readonly address: string; readonly topics: readonly string[]; readonly data: string }[]
}

/** Expected settlement outcome for one OT2 `UserOperation`. */
export interface OT2PaymentExpectation {
  readonly chainId: number
  readonly entryPoint: string
  readonly userOpHash: string
  readonly lead: string
  /** Ordered `[lead, ...peers]` or all source contributions summing to `total`. */
  readonly contributions: readonly { readonly account: string; readonly amount: bigint }[]
  readonly token: string
  readonly recipient: string
  readonly total: bigint
  /** Expected ERC-5564 announcer (defaults to canonical `ERC5564_ANNOUNCER_SINGLETON`). */
  readonly announcer?: string | undefined
  /** Non-null when this payment must emit one scheme-1 handle announcement. */
  readonly announcement?: {
    readonly stealthAddress: string
    readonly ephemeralPublicKey: Uint8Array | string
    readonly metadata: Uint8Array | string
  } | null | undefined
}

export type OT2SettlementMismatchReason =
  | 'receipt_reverted'
  | 'transfer_mismatch'
  | 'announcement_mismatch'
  | 'chain_mismatch'

/** Result of reconciling one OT2 payment against a mined transaction receipt. */
export type OT2PaymentReconciliation =
  | { readonly status: 'settled'; readonly txHash: string; readonly blockNumber: number; readonly total: bigint; readonly announced: boolean }
  | { readonly status: 'reverted'; readonly txHash: string; readonly stage: 'execution' | 'postOp' | 'prefund'; readonly revertData: string }
  | { readonly status: 'missing'; readonly txHash: string }
  | { readonly status: 'settlement_mismatch'; readonly txHash: string; readonly reason: OT2SettlementMismatchReason }

/** Thrown when a UserOperation succeeded on the EntryPoint but its token transfers or announcement did not match. */
export class OT2SettlementError extends Error {
  constructor(
    readonly reason: OT2SettlementMismatchReason,
    readonly userOpHash: string,
    readonly txHash: string,
  ) {
    super(`[cofferdam-sdk] OT2 settlement mismatch (${reason}): op ${userOpHash}, tx ${txHash}`)
    this.name = 'OT2SettlementError'
  }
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
export function reconcileOT2PaymentReceipt(
  receipt: OT2ReceiptLike,
  expected: OT2PaymentExpectation,
): OT2PaymentReconciliation {
  if (receipt.status !== 1) {
    return { status: 'settlement_mismatch', txHash: receipt.hash, reason: 'receipt_reverted' }
  }
  const entryPoint = assertNonZeroAddress('entryPoint', expected.entryPoint)
  const lead = assertNonZeroAddress('lead', expected.lead)
  const token = assertNonZeroAddress('token', expected.token)
  const recipient = assertNonZeroAddress('recipient', expected.recipient)
  const announcer = expected.announcer ? assertNonZeroAddress('announcer', expected.announcer) : ERC5564_ANNOUNCER_SINGLETON

  const slice = sliceUserOperationLogs(receipt.logs, entryPoint, expected.userOpHash)
  if (!slice) return { status: 'missing', txHash: receipt.hash }
  if (slice.outcome.status === 'reverted') {
    return {
      status: 'reverted',
      txHash: receipt.hash,
      stage: slice.outcome.stage,
      revertData: slice.outcome.revertData,
    }
  }

  // Validate expected contribution sum
  if (expected.contributions.length === 0 || expected.total <= 0n) {
    return { status: 'settlement_mismatch', txHash: receipt.hash, reason: 'transfer_mismatch' }
  }
  const expectedBySource = new Map<string, bigint>()
  let expectedSum = 0n
  for (const c of expected.contributions) {
    if (c.amount <= 0n) {
      return { status: 'settlement_mismatch', txHash: receipt.hash, reason: 'transfer_mismatch' }
    }
    const source = assertNonZeroAddress('contribution.account', c.account).toLowerCase()
    if (expectedBySource.has(source)) {
      return { status: 'settlement_mismatch', txHash: receipt.hash, reason: 'transfer_mismatch' }
    }
    expectedBySource.set(source, c.amount)
    expectedSum += c.amount
  }
  if (expectedSum !== expected.total) {
    return { status: 'settlement_mismatch', txHash: receipt.hash, reason: 'transfer_mismatch' }
  }

  // Inspect only logs inside this UserOperation's execution slice.
  const actualBySource = new Map<string, bigint>()
  let actualSum = 0n
  const announcements: { stealthAddress: string; caller: string; ephemeralPubKey: string; metadata: string }[] = []

  for (const log of slice.logs) {
    const addr = log.address.toLowerCase()
    const topic0 = log.topics[0]?.toLowerCase()
    if (addr === token.toLowerCase() && topic0 === ERC20_TRANSFER_TOPIC && log.topics.length === 3) {
      try {
        const parsed = ERC20_TRANSFER_LOG_IFACE.parseLog({ topics: [...log.topics], data: log.data })
        if (!parsed) continue
        const from = getAddress(parsed.args.getValue('from') as string).toLowerCase()
        const to = getAddress(parsed.args.getValue('to') as string).toLowerCase()
        const value = BigInt(parsed.args.getValue('value') as bigint)
        if (to === recipient.toLowerCase()) {
          actualBySource.set(from, (actualBySource.get(from) ?? 0n) + value)
          actualSum += value
        }
      } catch {
        continue
      }
    } else if (addr === announcer.toLowerCase() && topic0 === ERC5564_ANNOUNCEMENT_TOPIC && log.topics.length === 4) {
      try {
        const parsed = ERC5564_ANNOUNCEMENT_IFACE.parseLog({ topics: [...log.topics], data: log.data })
        if (!parsed) continue
        const schemeId = BigInt(parsed.args.getValue('schemeId') as bigint)
        if (schemeId !== 1n) continue
        announcements.push({
          stealthAddress: getAddress(parsed.args.getValue('stealthAddress') as string),
          caller: getAddress(parsed.args.getValue('caller') as string),
          ephemeralPubKey: (parsed.args.getValue('ephemeralPubKey') as string).toLowerCase(),
          metadata: (parsed.args.getValue('metadata') as string).toLowerCase(),
        })
      } catch {
        continue
      }
    }
  }

  if (actualSum !== expected.total || actualBySource.size !== expectedBySource.size) {
    return { status: 'settlement_mismatch', txHash: receipt.hash, reason: 'transfer_mismatch' }
  }
  for (const [source, amt] of expectedBySource) {
    if (actualBySource.get(source) !== amt) {
      return { status: 'settlement_mismatch', txHash: receipt.hash, reason: 'transfer_mismatch' }
    }
  }

  if (expected.announcement) {
    const expStealth = assertNonZeroAddress('announcement.stealthAddress', expected.announcement.stealthAddress)
    const expEphemeral = (
      typeof expected.announcement.ephemeralPublicKey === 'string'
        ? expected.announcement.ephemeralPublicKey
        : hexlify(expected.announcement.ephemeralPublicKey)
    ).toLowerCase()
    const expMetadata = (
      typeof expected.announcement.metadata === 'string'
        ? expected.announcement.metadata
        : hexlify(expected.announcement.metadata)
    ).toLowerCase()
    if (
      expStealth !== recipient ||
      announcements.length !== 1 ||
      announcements[0]!.stealthAddress !== expStealth ||
      announcements[0]!.caller !== lead ||
      announcements[0]!.ephemeralPubKey !== expEphemeral ||
      announcements[0]!.metadata !== expMetadata ||
      !isValidOT2AnnouncementMetadata(announcements[0]!.metadata, { token, total: expected.total })
    ) {
      return { status: 'settlement_mismatch', txHash: receipt.hash, reason: 'announcement_mismatch' }
    }
    return { status: 'settled', txHash: receipt.hash, blockNumber: receipt.blockNumber, total: expected.total, announced: true }
  }

  if (announcements.some((a) => a.caller === lead)) {
    return { status: 'settlement_mismatch', txHash: receipt.hash, reason: 'announcement_mismatch' }
  }
  return { status: 'settled', txHash: receipt.hash, blockNumber: receipt.blockNumber, total: expected.total, announced: false }
}

/**
 * Wait for `txHash`, verify provider chain ID matches `expected.chainId`, confirm
 * `expected.userOpHash` on `expected.entryPoint`, and verify exact OT2 token
 * transfers and announcement inside that operation's log slice.
 */
export async function confirmOT2PaymentUserOp(
  opts: ConfirmUserOperationOptions & {
    readonly provider: ConfirmUserOperationOptions['provider'] & Pick<Provider, 'getNetwork'>
    readonly expected: OT2PaymentExpectation
  },
): Promise<Extract<OT2PaymentReconciliation, { status: 'settled' }>> {
  const network = await opts.provider.getNetwork()
  if (network.chainId !== BigInt(opts.expected.chainId)) {
    throw new OT2SettlementError('chain_mismatch', opts.expected.userOpHash, opts.txHash)
  }
  const receipt = await confirmUserOperation(opts)
  const reconciled = reconcileOT2PaymentReceipt(receipt, opts.expected)
  if (reconciled.status === 'settled') return reconciled
  if (reconciled.status === 'settlement_mismatch') {
    throw new OT2SettlementError(reconciled.reason, opts.expected.userOpHash, reconciled.txHash)
  }
  throw new OT2SettlementError('transfer_mismatch', opts.expected.userOpHash, receipt.hash)
}

/**
 * Look up a pending OT2 `UserOperation` by hash across recent blocks, verify
 * chain ID, and reconcile its exact token transfers and announcement before any
 * retry or re-sign (`0141` rule 3).
 */
export async function findOT2PaymentUserOp(
  opts: FindUserOperationOptions & {
    readonly provider: FindUserOperationOptions['provider'] & Pick<Provider, 'getNetwork'>
    readonly expected: OT2PaymentExpectation
  },
): Promise<Extract<OT2PaymentReconciliation, { status: 'settled' }>> {
  const network = await opts.provider.getNetwork()
  if (network.chainId !== BigInt(opts.expected.chainId)) {
    throw new OT2SettlementError('chain_mismatch', opts.expected.userOpHash, opts.txHash ?? '')
  }
  const receipt = await findUserOperation(opts)
  const reconciled = reconcileOT2PaymentReceipt(receipt, opts.expected)
  if (reconciled.status === 'settled') return reconciled
  if (reconciled.status === 'settlement_mismatch') {
    throw new OT2SettlementError(reconciled.reason, opts.expected.userOpHash, reconciled.txHash)
  }
  throw new OT2SettlementError('transfer_mismatch', opts.expected.userOpHash, receipt.hash)
}
