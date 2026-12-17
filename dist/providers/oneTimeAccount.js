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
import { Contract, Interface, SigningKey, concat, getAddress, hexlify, solidityPacked, } from 'ethers';
import { oneTimeAccountAddress, secp256k1Address } from '../identity/stealth.js';
import { confirmUserOperation, findUserOperation } from './userOpOutcome.js';
import { mayHaveBeenSent, relayUserOperation, UserOpRelayError } from './userOpRelay.js';
/** Signature kind prefix for `validateUserOp`: primary secp256k1 stealth signer. */
export const ONE_TIME_SIG_KIND_SIGNER = '0x00';
/** Signature kind prefix for `validateUserOp`: single-target P-256 escrow delegate (decision 0063). */
export const ONE_TIME_SIG_KIND_DELEGATE = '0x01';
export const ONE_TIME_FACTORY_ABI = [
    'function createAccount(address signer) external returns (address account)',
    'function getAddress(address signer) external view returns (address)',
];
export const ONE_TIME_ACCOUNT_ABI = [
    'function execute(address target, uint256 value, bytes calldata data) external',
    'function executeBatch(address[] calldata targets, uint256[] calldata values, bytes[] calldata data) external',
    'function setDelegate(bytes32 qx, bytes32 qy, address target, uint48 expiry, bytes4[] calldata selectors) external',
    'function revokeDelegate() external',
];
const ENTRY_POINT_ABI = [
    'function getNonce(address sender, uint192 key) view returns (uint256)',
    'function getUserOpHash((address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature) userOp) view returns (bytes32)',
];
const FACTORY_IFACE = new Interface(ONE_TIME_FACTORY_ABI);
const ACCOUNT_IFACE = new Interface(ONE_TIME_ACCOUNT_ABI);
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
export function selectOneTimeSources(sources, targetAmount) {
    if (targetAmount <= 0n) {
        throw new Error('[cofferdam-sdk] targetAmount must be positive');
    }
    const positive = [];
    for (const s of sources) {
        if (s.balance < 0n)
            throw new Error('[cofferdam-sdk] source balance cannot be negative');
        if (s.balance > 0n)
            positive.push({ account: getAddress(s.account), balance: s.balance });
    }
    if (positive.length === 0)
        return null;
    // 1. Single-address preference: smallest balance >= targetAmount (exact match wins first).
    let bestSingle = null;
    for (const s of positive) {
        if (s.balance >= targetAmount && (bestSingle === null || s.balance < bestSingle.balance)) {
            bestSingle = s;
        }
    }
    if (bestSingle) {
        return {
            splits: [{ account: bestSingle.account, amount: targetAmount }],
            total: targetAmount,
            linksAddresses: false,
        };
    }
    // 2. Exact two-address sum (fewest possible inputs since no single address covers targetAmount).
    for (let i = 0; i < positive.length; i++) {
        for (let j = i + 1; j < positive.length; j++) {
            if (positive[i].balance + positive[j].balance === targetAmount) {
                return {
                    splits: [
                        { account: positive[i].account, amount: positive[i].balance },
                        { account: positive[j].account, amount: positive[j].balance },
                    ],
                    total: targetAmount,
                    linksAddresses: true,
                };
            }
        }
    }
    // 3. Minimal-input fallback: largest-first with a partial spend on the final address.
    const desc = [...positive].sort((a, b) => (b.balance > a.balance ? 1 : b.balance < a.balance ? -1 : 0));
    const splits = [];
    let remaining = targetAmount;
    for (const s of desc) {
        const take = s.balance >= remaining ? remaining : s.balance;
        splits.push({ account: s.account, amount: take });
        remaining -= take;
        if (remaining === 0n)
            break;
    }
    if (remaining > 0n)
        return null;
    return {
        splits,
        total: targetAmount,
        linksAddresses: splits.length > 1,
    };
}
/**
 * `initCode` for `CofferdamOneTimeAccountFactory`: factory address (20 bytes)
 * followed by `createAccount(signer)` calldata.
 */
export function buildOneTimeAccountInitCode(factoryAddress, signer) {
    return concat([getAddress(factoryAddress), FACTORY_IFACE.encodeFunctionData('createAccount', [getAddress(signer)])]);
}
/** Encode a single `execute(target, value, data)` call on `CofferdamOneTimeAccount`. */
export function encodeOneTimeAccountExecute(target, value, data) {
    return ACCOUNT_IFACE.encodeFunctionData('execute', [getAddress(target), value, data]);
}
/** Encode a batch `executeBatch(targets, values, data)` call on `CofferdamOneTimeAccount`. */
export function encodeOneTimeAccountExecuteBatch(calls) {
    if (calls.length === 0)
        throw new Error('[cofferdam-sdk] one-time account batch must contain at least one call');
    return ACCOUNT_IFACE.encodeFunctionData('executeBatch', [
        calls.map((c) => getAddress(c.target)),
        calls.map((c) => c.value ?? 0n),
        calls.map((c) => c.data),
    ]);
}
/** Encode `setDelegate(qx, qy, target, expiry, selectors)` for decision 0063. */
export function encodeOneTimeAccountSetDelegate(input) {
    return ACCOUNT_IFACE.encodeFunctionData('setDelegate', [
        input.qx,
        input.qy,
        getAddress(input.target),
        input.expiry,
        input.selectors,
    ]);
}
/** Encode `revokeDelegate()` for decision 0063. */
export function encodeOneTimeAccountRevokeDelegate() {
    return ACCOUNT_IFACE.encodeFunctionData('revokeDelegate', []);
}
/**
 * Sign a 32-byte `userOpHash` with the stealth signer's private key in
 * `CofferdamOneTimeAccount`'s format: `0x00 || 65-byte ECDSA (r || s || v)`.
 */
export function signOneTimeUserOp(userOpHash, stealthPrivateKey) {
    const sig = new SigningKey(hexlify(stealthPrivateKey)).sign(userOpHash).serialized;
    return concat([ONE_TIME_SIG_KIND_SIGNER, sig]);
}
/**
 * Sign a 32-byte digest for `CofferdamOneTimeAccount.isValidSignature`
 * (ERC-1271): raw 65-byte ECDSA `r || s || v`, no kind prefix.
 */
export function signOneTimeERC1271(digest, stealthPrivateKey) {
    return new SigningKey(hexlify(stealthPrivateKey)).sign(digest).serialized;
}
function packUint128Pair(high, low) {
    return solidityPacked(['uint128', 'uint128'], [high, low]);
}
/**
 * Build and sign a `PackedUserOperation` for a `CofferdamOneTimeAccount`.
 * Automatically attaches `initCode` when the counterfactual clone has no code
 * on chain yet, so the first spend deploys the clone atomically.
 */
export async function buildOneTimeAccountUserOp(opts) {
    if (opts.calls.length === 0) {
        throw new Error('[cofferdam-sdk] spendFromOneTimeAccount requires at least one call');
    }
    const signer = secp256k1Address(opts.stealthPrivateKey);
    const account = oneTimeAccountAddress(signer, opts.factory);
    const entryPointAddress = getAddress(opts.entryPoint);
    const ep = new Contract(entryPointAddress, ENTRY_POINT_ABI, opts.provider);
    const [code, nonce, feeData] = await Promise.all([
        opts.provider.getCode(account),
        ep.getFunction('getNonce').staticCall(account, 0n),
        opts.gas?.maxFeePerGas !== undefined && opts.gas?.maxPriorityFeePerGas !== undefined
            ? Promise.resolve(null)
            : opts.provider.getFeeData(),
    ]);
    const needsDeploy = code === '0x';
    const initCode = needsDeploy ? buildOneTimeAccountInitCode(opts.factory.address, signer) : '0x';
    const callData = opts.calls.length === 1
        ? encodeOneTimeAccountExecute(opts.calls[0].target, opts.calls[0].value ?? 0n, opts.calls[0].data)
        : encodeOneTimeAccountExecuteBatch(opts.calls);
    const verificationGasLimit = opts.gas?.verificationGasLimit ?? (needsDeploy ? 300000n : 120000n);
    const callGasLimit = opts.gas?.callGasLimit ?? 250000n;
    const preVerificationGas = opts.gas?.preVerificationGas ?? 100000n;
    const maxPriorityFeePerGas = opts.gas?.maxPriorityFeePerGas ?? feeData?.maxPriorityFeePerGas ?? 10000000n;
    const maxFeePerGas = opts.gas?.maxFeePerGas ??
        (feeData?.maxFeePerGas !== null && feeData?.maxFeePerGas !== undefined
            ? feeData.maxFeePerGas
            : maxPriorityFeePerGas * 2n);
    const paymasterAndData = opts.paymaster
        ? solidityPacked(['address', 'uint128', 'uint128'], [
            getAddress(opts.paymaster),
            opts.gas?.paymasterVerificationGasLimit ?? 80000n,
            opts.gas?.paymasterPostOpGasLimit ?? 0n,
        ])
        : '0x';
    const unsigned = {
        sender: account,
        nonce,
        initCode,
        callData,
        accountGasLimits: packUint128Pair(verificationGasLimit, callGasLimit),
        preVerificationGas,
        gasFees: packUint128Pair(maxPriorityFeePerGas, maxFeePerGas),
        paymasterAndData,
        signature: '0x',
    };
    const userOpHash = await ep.getFunction('getUserOpHash').staticCall(unsigned);
    const userOp = {
        ...unsigned,
        signature: signOneTimeUserOp(userOpHash, opts.stealthPrivateKey),
    };
    return { account, signer, userOp, userOpHash, needsDeploy };
}
/**
 * Build, sign, relay, and confirm a spend from a `CofferdamOneTimeAccount`.
 * Resolves only after `UserOperationEvent.success == true` is confirmed on chain.
 */
export async function spendFromOneTimeAccount(opts) {
    const built = await buildOneTimeAccountUserOp(opts);
    let txHash = null;
    try {
        const relayed = await relayUserOperation({
            relayerUrl: opts.relayerUrl,
            userOp: built.userOp,
            entryPoint: getAddress(opts.entryPoint),
            chainId: opts.chainId,
            fetchImpl: opts.fetchImpl,
        });
        txHash = relayed.txHash;
    }
    catch (err) {
        if (err instanceof UserOpRelayError && !mayHaveBeenSent(err))
            throw err;
        // Ambiguous 5xx / transport drop: fall through to findUserOperation recovery.
    }
    const entryPointAddress = getAddress(opts.entryPoint);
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
        });
    return {
        account: built.account,
        signer: built.signer,
        txHash: confirmed.hash,
        userOpHash: built.userOpHash,
        needsDeploy: built.needsDeploy,
    };
}
//# sourceMappingURL=oneTimeAccount.js.map