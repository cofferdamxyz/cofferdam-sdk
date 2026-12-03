// Copyright (c) 2026 Cofferdam Inc.
// SPDX-License-Identifier: Apache-2.0

/**
 * Account generations and the move between them (workspace decisions 0025
 * Layer A and 0114).
 *
 * Accounts are immutable, so a patch to the account, the factory or the
 * EntryPoint is a new generation: the same passkey derives a new, empty
 * address, and the funds stay in the previous generation's account, which the
 * same passkey still controls. The table below lists every generation a
 * client may find balances in. It is the SDK's one address table (decision
 * 0025 (1)): every derivation in it is reproducible without the plane.
 *
 * The current generation is the one the client is configured with (the app's
 * `EXPO_PUBLIC_NATIVE_*` env); `previousGenerations` lists the others on the
 * same chain, newest first.
 */
import { Contract, Interface, getAddress, type ContractRunner } from 'ethers'
import { MAX_PASSKEYS, type AuthorityRecord, type NativeBatchCall } from '../providers/NativeAccountProvider.js'
import { NO_PERMISSION, PERMISSION_TUPLE } from '../providers/permission.js'

/** ERC-4337 EntryPoint v0.7, preinstalled on Base and Base Sepolia. */
export const ENTRY_POINT_V07 = '0x0000000071727De22E5E9d8BAf0edAc6f37da032'
/** ERC-4337 EntryPoint v0.9 (release v0.9.0), preinstalled on Base and Base Sepolia. */
export const ENTRY_POINT_V09 = '0x433709009B8330FDa32311DF1C2AFA402eD8D009'

/**
 * How a generation's factory derives an address: `getAddress(initialModule,
 * initialConfig, initialPermission, salt)` with the decision 0016 `Permission`
 * tuple, salt `keccak256("cofferdam-native-account|" + userId)`.
 */
export type GenerationDerivation = 'factory-permission-v1'

export interface AccountGeneration {
  /** Stable id, never reused. */
  readonly id: string
  readonly chainId: number
  readonly entryPoint: string
  readonly factory: string
  /** The High (WebAuthn) genesis module the factory's accounts install. */
  readonly passkeyModule: string
  /** The paymaster that sponsors this generation's accounts (moves out of it included). */
  readonly paymaster: string
  readonly moduleRegistry: string
  readonly ceremonyAttesters: string
  readonly nullifierRegistry: string
  readonly derivation: GenerationDerivation
  /** The day the factory was deployed (UTC). */
  readonly since: string
}

/**
 * Every generation a client may hold balances in, oldest first. Base Sepolia's
 * first decision 0016 generation (2026-10-14, EntryPoint v0.7) and its v0.9
 * successor (decision 0114, deployed 2026-12-02). Earlier factories
 * (`0x35CeBf87…1F3D`, `0xC0F4EEd3…bF3E`) used another derivation and are not
 * listed.
 */
export const ACCOUNT_GENERATIONS: readonly AccountGeneration[] = [
  {
    id: 'base-sepolia-1',
    chainId: 84532,
    entryPoint: ENTRY_POINT_V07,
    factory: '0xbfe7c71A3D423316bc8B7C40858eC6B9736847E2',
    passkeyModule: '0xd62c4deDeD3E2fEF52c8733aa1c899C7714a87C5',
    paymaster: '0x706eD953bd3172D8B1B2875ccba1F3eAa1eDB548',
    moduleRegistry: '0x5b437804978116fECe00DC1c983C9aDa24d4A8Ad',
    ceremonyAttesters: '0x44A2B59d5D39f773C2e65469e0Dd3217E53823Af',
    nullifierRegistry: '0xF025204964A355D3125CF15Bd606B8CFc92FbDB6',
    derivation: 'factory-permission-v1',
    since: '2026-10-14',
  },
  {
    id: 'base-sepolia-2',
    chainId: 84532,
    entryPoint: ENTRY_POINT_V09,
    factory: '0x925E02964EE5F18A05B6Ee720bD8029919A1343E',
    passkeyModule: '0xd62c4deDeD3E2fEF52c8733aa1c899C7714a87C5',
    paymaster: '0x2Bb8278ff796969c790ec72ABBA19019b0f528D7',
    moduleRegistry: '0x5b437804978116fECe00DC1c983C9aDa24d4A8Ad',
    ceremonyAttesters: '0x44A2B59d5D39f773C2e65469e0Dd3217E53823Af',
    nullifierRegistry: '0xF025204964A355D3125CF15Bd606B8CFc92FbDB6',
    derivation: 'factory-permission-v1',
    since: '2026-12-02',
  },
]

/**
 * The generations on `chainId` other than the current one (named by its
 * factory), newest first: where a launch looks for balances to move.
 */
export function previousGenerations(
  chainId: number,
  currentFactory: string,
  table: readonly AccountGeneration[] = ACCOUNT_GENERATIONS,
): AccountGeneration[] {
  const current = getAddress(currentFactory)
  return table
    .filter((g) => g.chainId === chainId && getAddress(g.factory) !== current)
    // Newest first; the table's order breaks a tie (a later row is newer).
    .map((g, i) => ({ g, i }))
    .sort((a, b) => (a.g.since < b.g.since ? 1 : a.g.since > b.g.since ? -1 : b.i - a.i))
    .map(({ g }) => g)
}

/** The listed generation whose factory is `factory` on `chainId`, or null. */
export function generationByFactory(
  chainId: number,
  factory: string,
  table: readonly AccountGeneration[] = ACCOUNT_GENERATIONS,
): AccountGeneration | null {
  const f = getAddress(factory)
  return table.find((g) => g.chainId === chainId && getAddress(g.factory) === f) ?? null
}

/**
 * The `contracts` a `NativeAccountProvider` takes for `generation`: build one
 * with the user's genesis record (never a pinned `accountAddress`, which names
 * the current generation's account) to reach that generation's account.
 */
export function generationContracts(generation: AccountGeneration): {
  factory: string
  passkeyModule: string
  paymaster: string
  entryPoint: string
  nullifierRegistry: string
} {
  return {
    factory: generation.factory,
    passkeyModule: generation.passkeyModule,
    paymaster: generation.paymaster,
    entryPoint: generation.entryPoint,
    nullifierRegistry: generation.nullifierRegistry,
  }
}

// ── The move (decision 0025 Layer A) ─────────────────────────────────────────

/** What a previous generation's account holds, as read at launch. */
export interface GenerationBalances {
  /** ERC-20 balances; zero entries are skipped. */
  readonly tokens: readonly { readonly token: string; readonly amount: bigint }[]
  /** Native ETH on the account. */
  readonly eth: bigint
  /** The account's deposit at its EntryPoint (`balanceOf`), withdrawn by the account itself. */
  readonly deposit: bigint
}

const ERC20_IFACE = new Interface(['function transfer(address to, uint256 amount) returns (bool)'])
const ENTRY_POINT_IFACE = new Interface(['function withdrawTo(address withdrawAddress, uint256 withdrawAmount)'])

/** Whether there is anything to move. */
export function hasBalances(b: GenerationBalances): boolean {
  return b.eth > 0n || b.deposit > 0n || b.tokens.some((t) => t.amount > 0n)
}

/**
 * Call gas for a move whose batch also deploys the new account (`deploy` in
 * `buildGenerationMove`): the v0.9 factory's `deployAccount` estimated
 * 4,465,906 gas on Base Sepolia on 2026-12-03 (about 4.44M of it execution,
 * nearly all the 20,687-byte code's deposit), and the batch reaches it two calls
 * deep, each passing on 63/64 of what is left, before the transfers. At the
 * plane's 5M call cap, which the SDK's verification limit (equal to the call
 * limit for a deployed sender) also meets.
 */
export const MOVE_WITH_DEPLOY_GAS = 4_900_000n

/**
 * The calls of the one sponsored `executeBatch` that moves every balance of a
 * previous generation's account to `to`, the current generation's address for
 * the same passkey: with `deploy` (the new account's
 * `NativeAccountProvider.deploymentCall()`) first the factory's `deployAccount`,
 * so the account is on chain when the move lands and the plane accepts its
 * sessions; then each token's `transfer`, then the EntryPoint deposit's
 * `withdrawTo`, then the ETH. A batch that deploys needs `MOVE_WITH_DEPLOY_GAS`.
 * With `deploy` and no balance the batch only deploys (a move whose funds went
 * before and whose new account was never deployed). Sent with the previous generation's
 * `NativeAccountProvider.sendBatch`, its own EntryPoint and paymaster. The
 * op must be sponsored: the whole ETH balance moves, so an account paying its
 * own gas would revert the batch. The batch is all or nothing, so a token that
 * refuses the transfer (paused, a blocklist) stops the whole move. Throws when
 * there is nothing to move, a token is listed twice or `to` is not an address.
 */
export function buildGenerationMove(
  to: string,
  balances: GenerationBalances,
  entryPoint: string,
  deploy?: NativeBatchCall,
): NativeBatchCall[] {
  const recipient = getAddress(to)
  const calls: NativeBatchCall[] = []
  if (deploy) {
    if (deploy.value !== undefined && deploy.value !== 0n) throw new RangeError('[cofferdam-sdk] buildGenerationMove: a deploy call with value')
    calls.push({ to: getAddress(deploy.to), data: deploy.data ?? '0x' })
  }
  const seen = new Set<string>()
  for (const t of balances.tokens) {
    const token = getAddress(t.token)
    if (seen.has(token)) throw new RangeError('[cofferdam-sdk] buildGenerationMove: a token listed twice')
    seen.add(token)
    if (t.amount < 0n) throw new RangeError('[cofferdam-sdk] buildGenerationMove: a negative balance')
    if (t.amount === 0n) continue
    calls.push({ to: token, data: ERC20_IFACE.encodeFunctionData('transfer', [recipient, t.amount]) })
  }
  if (balances.deposit > 0n) {
    calls.push({ to: getAddress(entryPoint), data: ENTRY_POINT_IFACE.encodeFunctionData('withdrawTo', [recipient, balances.deposit]) })
  }
  if (balances.eth > 0n) calls.push({ to: recipient, value: balances.eth, data: '0x' })
  if (calls.length === 0) throw new RangeError('[cofferdam-sdk] buildGenerationMove: nothing to move')
  return calls
}

const BALANCE_ABI = ['function balanceOf(address account) view returns (uint256)']

/**
 * Read what `account` holds in `tokens`, in ETH and at `entryPoint`, in
 * parallel. `runner` is any ethers provider for the chain.
 */
export async function readGenerationBalances(
  runner: ContractRunner & { getBalance(address: string): Promise<bigint> },
  account: string,
  tokens: readonly string[],
  entryPoint: string,
): Promise<GenerationBalances> {
  const [eth, deposit, ...amounts] = await Promise.all([
    runner.getBalance(account),
    new Contract(entryPoint, BALANCE_ABI, runner).getFunction('balanceOf')(account) as Promise<bigint>,
    ...tokens.map((t) => new Contract(t, BALANCE_ABI, runner).getFunction('balanceOf')(account) as Promise<bigint>),
  ])
  return { eth, deposit, tokens: tokens.map((token, i) => ({ token: getAddress(token), amount: amounts[i]! })) }
}

// ── The linked phones (decision 0025 Layer A: "re-adds the authorities it held") ─

const ACCOUNT_IFACE = new Interface([
  `function addAuthority(address newModule, bytes newConfig, ${PERMISSION_TUPLE} permission) returns (uint256 authorityId)`,
])

/**
 * The self-calls that give the current generation's account (`account`) the
 * other High passkeys the previous generation's account held: every active
 * High of `authorities` (the previous account's `listAuthorities`) except the
 * genesis one (id 0, which the new account starts with), each as
 * `addAuthority(module, config, no permission)` on the new account, in the
 * order they were added there. A High on the previous generation's WebAuthn
 * module moves to the current generation's (`modules`). Sent as the new
 * account's own `executeBatch`, signed by the genesis passkey: the added Highs
 * are probationary there (decision 0023), so a linked phone transacts at once
 * and manages authorities after its probation. Partner and Managed grants are
 * not carried: their permissions name the previous generation's world, and a
 * partner re-grants through its own flow.
 *
 * Idempotent against `existing`, the new account's own `listAuthorities`
 * (its genesis alone while it is counterfactual): a passkey whose config is
 * already an active authority there is not added again, so a retry after an
 * op whose outcome was unknown adds nothing twice, and the cap counts the new
 * account's live passkeys, at most `MAX_PASSKEYS` in all. Empty when there is
 * nothing to add.
 */
export function buildAuthorityCarryOver(
  account: string,
  authorities: readonly AuthorityRecord[],
  modules: { previous: string; current: string },
  existing: readonly AuthorityRecord[] = [],
): NativeBatchCall[] {
  const self = getAddress(account)
  const previous = getAddress(modules.previous)
  const current = getAddress(modules.current)
  const held = new Set(existing.filter((a) => a.active).map((a) => a.config.toLowerCase()))
  const highs = authorities
    .filter((a) => a.active && a.tier === 'high' && a.id !== 0 && !held.has(a.config.toLowerCase()))
    .sort((a, b) => a.id - b.id)
  const live = Math.max(1, existing.filter((a) => a.active && a.tier === 'high').length)
  if (highs.length > 0 && live + highs.length > MAX_PASSKEYS) {
    throw new RangeError(`[cofferdam-sdk] buildAuthorityCarryOver: ${live + highs.length} passkeys, the account holds ${MAX_PASSKEYS}`)
  }
  return highs.map((a) => {
    const module = getAddress(a.module) === previous ? current : getAddress(a.module)
    return { to: self, data: ACCOUNT_IFACE.encodeFunctionData('addAuthority', [module, a.config, NO_PERMISSION]) }
  })
}
