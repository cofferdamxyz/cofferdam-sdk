// Copyright (c) 2026 Cofferdam Inc.
// SPDX-License-Identifier: Apache-2.0
/**
 * Whether a user operation itself succeeded (workspace decision 0080 (3)).
 *
 * EntryPoint v0.7 reverts `handleOps` only when validation fails. A revert
 * inside the account's `execute` (a bind the registry refuses, a transfer
 * that fails) is caught: the transaction succeeds and the op's failure shows
 * only as `UserOperationEvent.success == false`, beside
 * `UserOperationRevertReason`. So a mined receipt is not a done op.
 *
 * The plane's relay (`POST /v1/aa/user-operation`) answers `202` with
 * `receipt: 'success' | 'pending' | 'unknown'`; for every one of them the
 * client reads the op's own event here. `unknown` means `handleOps` itself
 * reverted in the hash the plane returned, after a resend that may have
 * carried the op in an earlier transaction, so the event is looked up by the
 * op's hash in the blocks before the receipt.
 */
import { Interface } from 'ethers';
/** EntryPoint v0.7/v0.9 per-op outcome and execution-boundary events. */
export const ENTRY_POINT_EVENTS_ABI = [
    'event BeforeExecution()',
    'event UserOperationEvent(bytes32 indexed userOpHash, address indexed sender, address indexed paymaster, uint256 nonce, bool success, uint256 actualGasCost, uint256 actualGasUsed)',
    'event UserOperationRevertReason(bytes32 indexed userOpHash, address indexed sender, uint256 nonce, bytes revertReason)',
    'event PostOpRevertReason(bytes32 indexed userOpHash, address indexed sender, uint256 nonce, bytes revertReason)',
    'event UserOperationPrefundTooLow(bytes32 indexed userOpHash, address indexed sender, uint256 nonce)',
];
const EVENTS_IFACE = new Interface(ENTRY_POINT_EVENTS_ABI);
const BEFORE_EXECUTION_TOPIC = EVENTS_IFACE.getEvent('BeforeExecution').topicHash;
const USER_OPERATION_EVENT_TOPIC = EVENTS_IFACE.getEvent('UserOperationEvent').topicHash;
/** The outcome of the op `userOpHash` among an EntryPoint's logs (other ops and other contracts are skipped). */
export function userOperationOutcome(logs, entryPoint, userOpHash) {
    const ep = entryPoint.toLowerCase();
    const hash = userOpHash.toLowerCase();
    let success = null;
    let failure = null;
    for (const log of logs) {
        if (log.address.toLowerCase() !== ep || log.topics[1]?.toLowerCase() !== hash)
            continue;
        let parsed;
        try {
            parsed = EVENTS_IFACE.parseLog({ topics: [...log.topics], data: log.data });
        }
        catch {
            continue;
        }
        if (!parsed)
            continue;
        if (parsed.name === 'UserOperationEvent')
            success = Boolean(parsed.args.getValue('success'));
        else if (parsed.name === 'UserOperationRevertReason')
            failure ??= { stage: 'execution', revertData: parsed.args.getValue('revertReason') };
        else if (parsed.name === 'PostOpRevertReason')
            failure ??= { stage: 'postOp', revertData: parsed.args.getValue('revertReason') };
        else if (parsed.name === 'UserOperationPrefundTooLow')
            failure ??= { stage: 'prefund', revertData: '0x' };
    }
    if (success === null)
        return { status: 'missing' };
    if (success)
        return { status: 'success' };
    return { status: 'reverted', ...(failure ?? { stage: 'execution', revertData: '0x' }) };
}
/**
 * Isolate the log window belonging strictly to `userOpHash` inside an EntryPoint
 * `handleOps` transaction receipt (`one-time-account-protocol.md` §2.5).
 *
 * EntryPoint emits `BeforeExecution()` after validating all ops, then runs each
 * op in order and closes it with `UserOperationEvent(userOpHash, ...)`. Slicing
 * from immediately after the previous `UserOperationEvent` (or `BeforeExecution`)
 * through `userOpHash`'s own `UserOperationEvent` guarantees unrelated ops
 * sharing the same transaction are never summed or confused.
 *
 * Returns `null` when `userOpHash` has no `UserOperationEvent` (or appears more
 * than once on `entryPoint`).
 */
export function sliceUserOperationLogs(logs, entryPoint, userOpHash) {
    const ep = entryPoint.toLowerCase();
    const hash = userOpHash.toLowerCase();
    let endIdx = -1;
    for (let i = 0; i < logs.length; i++) {
        const log = logs[i];
        if (log.address.toLowerCase() === ep &&
            log.topics[0]?.toLowerCase() === USER_OPERATION_EVENT_TOPIC &&
            log.topics[1]?.toLowerCase() === hash) {
            if (endIdx !== -1)
                return null;
            endIdx = i;
        }
    }
    if (endIdx === -1)
        return null;
    let startIdx = 0;
    for (let i = endIdx - 1; i >= 0; i--) {
        const log = logs[i];
        if (log.address.toLowerCase() !== ep)
            continue;
        const topic0 = log.topics[0]?.toLowerCase();
        if (topic0 === USER_OPERATION_EVENT_TOPIC || topic0 === BEFORE_EXECUTION_TOPIC) {
            startIdx = i + 1;
            break;
        }
    }
    const sliced = logs.slice(startIdx, endIdx + 1);
    const outcome = userOperationOutcome(sliced, entryPoint, userOpHash);
    if (outcome.status === 'missing')
        return null;
    return { outcome, logs: sliced };
}
/**
 * The op did not succeed, or its fate cannot be read.
 *   - `reverted`: mined, and its call reverted. `revertData` is the raw revert:
 *     decode it with the target's ABI (`identityRevertName` for the identity
 *     registry), and never log its arguments.
 *   - `not_executed`: the transaction is mined but carries no event for the op,
 *     and none is found in the blocks before it.
 *   - `unknown`: no receipt in time, or the chain could not be read; the op may
 *     still land. Re-read before retrying: a resend of the same op is refused
 *     by its nonce once the first lands.
 */
export class UserOperationFailedError extends Error {
    reason;
    userOpHash;
    txHash;
    revertData;
    stage;
    constructor(reason, userOpHash, txHash, revertData = '0x', stage = null) {
        super(`[cofferdam-sdk] user operation ${reason}${stage ? ` (${stage})` : ''}: op ${userOpHash}, tx ${txHash}`);
        this.reason = reason;
        this.userOpHash = userOpHash;
        this.txHash = txHash;
        this.revertData = revertData;
        this.stage = stage;
        this.name = 'UserOperationFailedError';
    }
}
/** How long to wait for the receipt of a relayed op before answering `unknown`. */
export const USER_OPERATION_RECEIPT_TIMEOUT_MS = 120_000;
// Denim on both Base networks (decision 0139). A page limit is not a duration.
const BASE_BLOCK_MS = 200;
const LOG_PAGE_BLOCKS = 200;
/** Preceding blocks in the default recovery window, excluding the anchor block. */
export const USER_OPERATION_LOOKBACK_BLOCKS = Math.ceil(USER_OPERATION_RECEIPT_TIMEOUT_MS / BASE_BLOCK_MS);
async function findEvent({ provider, entryPoint, userOpHash }, floor, head) {
    if (!Number.isSafeInteger(floor) || floor < 0 || floor > head)
        throw new RangeError('invalid recovery range');
    for (let toBlock = head; toBlock >= floor; toBlock -= LOG_PAGE_BLOCKS) {
        const fromBlock = Math.max(floor, toBlock - LOG_PAGE_BLOCKS + 1);
        const logs = await provider.getLogs({ address: entryPoint, topics: [USER_OPERATION_EVENT_TOPIC, userOpHash], fromBlock, toBlock });
        const event = logs.find((log) => !log.removed);
        if (event)
            return event;
    }
    return undefined;
}
/**
 * Wait for `txHash` and return the receipt of the transaction that ran the op
 * successfully, or throw `UserOperationFailedError`. Never resolves on a
 * mined transaction alone.
 */
export async function confirmUserOperation(opts) {
    const { provider, entryPoint, userOpHash, txHash } = opts;
    let receipt;
    try {
        receipt = await provider.waitForTransaction(txHash, 1, opts.timeoutMs ?? USER_OPERATION_RECEIPT_TIMEOUT_MS);
    }
    catch {
        throw new UserOperationFailedError('unknown', userOpHash, txHash);
    }
    if (!receipt)
        throw new UserOperationFailedError('unknown', userOpHash, txHash);
    if (receipt.status === 1) {
        const outcome = userOperationOutcome(receipt.logs, entryPoint, userOpHash);
        if (outcome.status === 'success')
            return receipt;
        if (outcome.status === 'reverted') {
            throw new UserOperationFailedError('reverted', userOpHash, txHash, outcome.revertData, outcome.stage);
        }
    }
    // `handleOps` reverted, or ran without this op: look for the op in the
    // blocks before, where an earlier send of the same op may have landed.
    const toBlock = receipt.blockNumber;
    const fromBlock = Math.max(0, toBlock - (opts.lookbackBlocks ?? USER_OPERATION_LOOKBACK_BLOCKS));
    let event;
    try {
        event = await findEvent(opts, fromBlock, toBlock);
    }
    catch {
        throw new UserOperationFailedError('unknown', userOpHash, txHash);
    }
    if (!event)
        throw new UserOperationFailedError('not_executed', userOpHash, txHash);
    let earlier;
    try {
        earlier = await provider.getTransactionReceipt(event.transactionHash);
    }
    catch {
        earlier = null;
    }
    if (!earlier)
        throw new UserOperationFailedError('unknown', userOpHash, event.transactionHash);
    const outcome = userOperationOutcome(earlier.logs, entryPoint, userOpHash);
    if (outcome.status === 'success')
        return earlier;
    if (outcome.status === 'reverted') {
        throw new UserOperationFailedError('reverted', userOpHash, earlier.hash, outcome.revertData, outcome.stage);
    }
    throw new UserOperationFailedError('unknown', userOpHash, earlier.hash);
}
/**
 * Look an op up by its hash in the latest blocks, after a relay answer that
 * does not say whether it was sent (`relay_failed`, answered as soon as the
 * node's send fails, before anything could be mined): it looks again every
 * `pollIntervalMs` until `timeoutMs`. Returns the receipt of the transaction
 * that ran it successfully; throws `UserOperationFailedError` `reverted` when
 * it ran and reverted, and `unknown` when it is not found in time (it may
 * still land) or the chain could not be read.
 */
export async function findUserOperation(opts) {
    const { provider, entryPoint, userOpHash } = opts;
    const txHash = opts.txHash ?? '';
    const deadline = Date.now() + (opts.timeoutMs ?? USER_OPERATION_RECEIPT_TIMEOUT_MS);
    const interval = opts.pollIntervalMs ?? 2_000;
    let event;
    let retryFloor;
    let scannedThrough;
    for (;;) {
        try {
            const toBlock = await provider.getBlockNumber();
            const floor = Math.max(0, toBlock - (opts.lookbackBlocks ?? USER_OPERATION_LOOKBACK_BLOCKS));
            // Recheck the newest page for delayed logs. Never advance past a failed page.
            const overlap = scannedThrough === undefined || scannedThrough > toBlock ? floor : Math.max(floor, Math.min(scannedThrough + 1, toBlock - LOG_PAGE_BLOCKS + 1));
            retryFloor = Math.min(retryFloor ?? overlap, overlap);
            event = await findEvent(opts, retryFloor, toBlock);
            scannedThrough = toBlock;
            retryFloor = undefined;
        }
        catch {
            // A failed read is looked at again until the deadline.
        }
        const left = deadline - Date.now();
        if (event || left <= 0)
            break;
        await new Promise((r) => setTimeout(r, Math.min(interval, left)));
    }
    if (!event)
        throw new UserOperationFailedError('unknown', userOpHash, txHash);
    let receipt;
    try {
        receipt = await provider.getTransactionReceipt(event.transactionHash);
    }
    catch {
        receipt = null;
    }
    if (!receipt)
        throw new UserOperationFailedError('unknown', userOpHash, event.transactionHash);
    const outcome = userOperationOutcome(receipt.logs, entryPoint, userOpHash);
    if (outcome.status === 'success')
        return receipt;
    if (outcome.status === 'reverted') {
        throw new UserOperationFailedError('reverted', userOpHash, receipt.hash, outcome.revertData, outcome.stage);
    }
    throw new UserOperationFailedError('unknown', userOpHash, receipt.hash);
}
//# sourceMappingURL=userOpOutcome.js.map