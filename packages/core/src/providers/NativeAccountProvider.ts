// NativeAccountProvider — ERC-4337 Account Abstraction provider for Base.
//
// The production-shaped sibling of `LocalChainProvider`. Where LocalChainProvider
// returns a plain EOA, this provider bridges the SDK to the ERC-4337 contract
// stack (base-contracts/contracts/account):
//
//   - CofferdamAccountFactory4337 — CREATE2 factory for CofferdamAccount4337.
//   - CofferdamAccount4337        — the ERC-4337 `IAccount` wallet, governed by a
//                                   High-tier P-256 passkey authority.
//   - CofferdamPaymaster          — testnet and local gas sponsor for the plane's
//                                   relayer only (workspace decision 0071).
//   - PasskeyAuthority            — stateless High-tier P-256 module that verifies
//                                   raw 64-byte `r || s` signatures. Used with
//                                   `DeterministicPasskeySigner` (not WebAuthn).
//   - The generation's EntryPoint — v0.7 (0x0000000071727De22E5E9d8BAf0edAc6f37da032)
//     or v0.9 (0x433709009B8330FDa32311DF1C2AFA402eD8D009), both preinstalled on
//     Base; read from the factory unless configured (workspace decision 0114).
//
// What `signIn()` does:
//   1. Get the user's P-256 passkey public key (via a pluggable `PasskeySigner`;
//      default is a deterministic software key for PoC).
//   2. Build the account's bootstrap `config = abi.encode(qx, qy)` and a stable
//      CREATE2 `salt` from the user id.
//   3. Derive the COUNTERFACTUAL account address by calling the factory's
//      `getAddress` view, so the wallet has an address before it is deployed.
//   4. Deploy the account with its first sponsored UserOp: the op carries
//      `initCode` and the plane's relayer submits it (`relayerUrl`). The PoC
//      `deployerPrivateKey` path (direct factory call + self-bundling) stays for
//      local chains and tests.
//   5. Read `NullifierRegistry.isAccountBound(account)` for the `verified`
//      flag when `contracts.nullifierRegistry` is configured. The client never
//      asserts a Self claim it did not read: `verifiedClaims` is always null
//      here (nationality, age and OFAC are not on-chain; the plane does not
//      issue them yet).
//
// `sendTransaction()` builds an ERC-4337 PackedUserOperation, signs the
// userOpHash with the passkey, and submits via `EntryPoint.handleOps()`. It
// resolves only when the op's own `UserOperationEvent.success` is true
// (decision 0080 (3)): a mined `handleOps` whose op reverted throws
// `UserOperationFailedError`, and so does a receipt that cannot be read.
//
// Signature format: `solidityPacked(uint256 authorityId, bytes innerSignature)`
// where `innerSignature` is the raw 64-byte P-256 `r || s` from the passkey
// signer. The account's `_authenticate` dispatches to `PasskeyAuthority`
// which verifies the raw P-256 signature against the stored public key.
//
// Gas sponsorship:
//   - Mainnet (workspace decision 0101): the plane relays every op, sponsored by
//     the Safe-owned `CofferdamRelayPaymaster`, which pays only for the plane
//     relayer's `handleOps`. CDP's Paymaster is an optional lane behind the plane.
//   - Testnet and local dev (simple calls): `CofferdamPaymaster` —
//     `paymasterAndData` is
//     `solidityPacked(address, uint128 verificationGasLimit, uint128 postOpGasLimit)`.
//     It sponsors only `handleOps` sent by its relayer (`tx.origin`), for accounts
//     running the factory's code (workspace decision 0071): on Sepolia that is the
//     plane's relayer behind `relayerUrl`; locally, deploy it with RELAYER_ADDRESS
//     set to the key that self-bundles (`deployerPrivateKey`).
//   - Local dev (authority management): pre-fund the account with ETH and set
//     `usePaymaster: false`. The account pays gas via its own EntryPoint deposit.
//
// Authority management (addBackupPasskey / revokeAuthority):
//   These are self-calls: the UserOp's `callData` encodes
//   `account.execute(accountAddress, 0, addAuthorityCalldata)`.
//   The contract's `addAuthority`/`revokeAuthority` accept `msg.sender` being
//   either the EntryPoint or the account itself (self-call via `execute`).
//
// Nonce handling:
//   `ensureDeployed()` and `sendTransaction()` each create a fresh
//   `JsonRpcProvider` + `EthWallet` for the deployer/bundler. This avoids
//   ethers v6's per-provider nonce cache returning stale values when the
//   same private key is reused across multiple wallet instances.

import {
  getAddress,
  getBytes,
  keccak256,
  toUtf8Bytes,
  solidityPacked,
  Contract as EthContract,
  JsonRpcProvider,
  Wallet as EthWallet,
  Interface,
  type ContractTransactionResponse,
  type TransactionReceipt,
} from 'ethers'

import { derivePseudonym, deriveScopeKey } from '../identity/pseudonym.js'
import { accountReplaySafeHash, successionDigest, type AccountSuccession } from '../identity/succession.js'
import {
  DeterministicPasskeySigner,
  encodePasskeyConfig,
  type PasskeyPrfRequest,
  type PasskeySigner,
  isPrfOutput,
  wipeBytes,
  type P256PublicKey,
} from '../identity/passkey.js'
import {
  encodeSessionConfig,
  signSessionInner,
  type SessionSigner,
} from '../identity/sessionKey.js'
import { bytesToBase64url } from '../identity/webauthn.js'
import {
  CSA_AUDIENCE_PLANE,
  SESSION_TIER_MAX_LIFETIME_MS,
  signSessionAttestation,
  signSessionAttestationV2,
} from '../identity/sessionAttestation.js'
import { jwkThumbprint } from '../identity/deviceKey.js'
import { SignInRejected } from './MockProvider.js'
import { NO_PERMISSION, PERMISSION_TUPLE, type Permission } from './permission.js'
import { buildInitCode, mayHaveBeenSent, relayUserOperation, UserOpRelayError, type PackedUserOperation } from './userOpRelay.js'
import { confirmUserOperation, findUserOperation } from './userOpOutcome.js'
import { estimateL1PreVerificationGas, standInSignature } from './preVerificationGas.js'
import { builderCodeSuffix, builderCodesWithCofferdam, withBuilderCodeSuffix } from '../attribution/builderCode.js'
import type {
  AuthorityDescriptor,
  AuthorityKind,
  AuthorityState,
  AuthorityTier,
  CofferdamProvider,
  DeviceCapability,
  EnrollFirstPasskeyOptions,
  MigrationStatus,
  NetworkMode,
  PasskeyEnrollmentResult,
  SignInErrorCode,
  SignInPolicy,
  SignInResponse,
  SignInSessionRequest,
} from '../types.js'

export { SignInRejected } from './MockProvider.js'

/** The one `NullifierRegistry` read `signIn()` makes. */
const NULLIFIER_REGISTRY_ABI = ['function isAccountBound(address account) view returns (bool)'] as const


/**
 * Minimal factory ABI — only the surface this provider calls. Since decision
 * 0016 the genesis authority carries a `Permission` (empty for a passkey).
 */
const FACTORY_ABI = [
  `function getAddress(address initialModule, bytes initialConfig, ${PERMISSION_TUPLE} initialPermission, bytes32 salt) view returns (address)`,
  `function deployAccount(address initialModule, bytes initialConfig, ${PERMISSION_TUPLE} initialPermission, bytes32 salt) returns (address)`,
  'function ENTRY_POINT() view returns (address)',
]

/** Encoder for the factory's `deployAccount` (the `initCode` of a first op). */
const FACTORY_IFACE = new Interface(FACTORY_ABI as unknown as string[])

/**
 * Extra verification gas for an op that deploys its sender: the EntryPoint
 * (v0.7 and v0.9) runs the factory inside `verificationGasLimit`. `deployAccount` measured
 * 3.60M on Base Sepolia for the decision 0016 account (2026-10-14; 1.36M
 * before the registries and the genesis permission). With the 1.5M call
 * limit the app uses this reaches the plane's 5M verification cap exactly.
 * The account's code has grown since: a fresh v0.9 account's first op needed
 * 4.52M of verification in all (its deploy, about 4.47M, and the passkey's
 * check) on Base Sepolia on 2026-12-03, found by `eth_call` of `handleOps`,
 * so the 5M the app sends leaves about 0.48M. Measure again before the
 * account's code grows further.
 */
const DEPLOY_VERIFICATION_GAS = 3_500_000n

/** Minimal account ABI for on-chain authority reads + management self-calls. */
const ACCOUNT_ABI = [
  'function passkeyCount() view returns (uint256)',
  'function upgradeLocked() view returns (bool)',
  'function authorityCount() view returns (uint256)',
  'function getAuthority(uint256 authorityId) view returns (address module, uint8 tier, bool active, bytes config)',
  'function probationEndsAt(uint256 authorityId) view returns (uint48)',
  `function addAuthority(address newModule, bytes newConfig, ${PERMISSION_TUPLE} permission) returns (uint256 authorityId)`,
  'function revokeAuthority(uint256 targetId)',
  'function execute(address target, uint256 value, bytes data) external',
  'function executeBatch(address[] targets, uint256[] values, bytes[] data) external',
] as const

/** Encoder for the account execute calldata (addAuthority / revokeAuthority / execute / executeBatch). */
const ACCOUNT_IFACE = new Interface(ACCOUNT_ABI as unknown as string[])

/** Minimal EntryPoint ABI — only the surface this provider calls. */
const ENTRY_POINT_ABI = [
  'function handleOps((address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature)[] ops, address payable beneficiary)',
  'function getUserOpHash((address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature) userOp) view returns (bytes32)',
  'function getNonce(address sender, uint192 key) view returns (uint256 nonce)',
  'function balanceOf(address account) view returns (uint256)',
  'function depositTo(address account) payable',
] as const

/**
 * Client-side mirror of the on-chain `MAX_PASSKEYS` cap (AuthorityManagerBase).
 * The contract is the real enforcer; this lets the UI fail fast without gas.
 */
export const MAX_PASSKEYS = 3

/** Map the on-chain `Tier` enum (None/LowUntrusted/LowManaged/High/Partner) to the SDK tier. */
const TIER_BY_ENUM: Record<number, AuthorityTier | null> = {
  0: null, // Tier.None — a never-populated slot.
  1: 'low_untrusted',
  2: 'low_managed',
  3: 'high',
  4: 'partner',
}

function kindForRecord(tier: AuthorityTier, isPasskey: boolean): AuthorityKind {
  if (tier === 'partner') return 'partner_passkey'
  if (isPasskey || tier === 'high') return 'passkey'
  if (tier === 'low_managed') return 'polis_sso'
  return 'password' // best-effort label for an untrusted low-tier authority
}

/** A single entry in the account's on-chain authority registry. */
export interface AuthorityRecord {
  /** Index in the registry — the `authorityId` used to sign / revoke. */
  id: number
  /** Authority module contract address. */
  module: string
  /** Trust tier of this authority. */
  tier: AuthorityTier
  /** Best-effort authority kind for UI labelling. */
  kind: AuthorityKind
  /** False once revoked. */
  active: boolean
  /** True when the module is the configured passkey module (a device passkey). */
  isPasskey: boolean
  /** True when this record's config matches THIS provider's signer public key. */
  isSelf: boolean
  /** Opaque per-account authority config blob (abi.encode(qx,qy) for passkeys). */
  config: string
  /**
   * Unix seconds when this High leaves probation (decision 0023), read from the
   * account's `probationEndsAt`; `null` when the authority is not probationary
   * (genesis, first or recovered High, every other tier) or the account is not
   * deployed. A probationary High may transact at once but cannot add or revoke
   * authorities until this time; compare it to the clock, never to a local
   * "added" date.
   */
  probationEndsAt: number | null
}

/**
 * Thrown client-side before submitting a 4th passkey, mirroring the contract's
 * `PasskeyCapReached` revert so the UI can fail fast without spending gas.
 */
export class PasskeyCapReachedError extends Error {
  constructor(
    message = `[cofferdam-sdk] cannot add another passkey: the account is at the ${MAX_PASSKEYS}-passkey cap (revoke one first).`,
  ) {
    super(message)
    this.name = 'PasskeyCapReachedError'
  }
}

export type { SessionSigner } from '../identity/sessionKey.js'

/**
 * Genesis (authority 0) lane for the account. Defaults to the High-tier passkey
 * (sovereign-first onboarding). Set `{ kind: 'session', ... }` to bootstrap the
 * account from a web2 login via a server-held session signer — the legacy-auth
 * bridge (`SessionKeyAuthority`). This is what maps "any login credential" to an
 * on-chain account.
 */
export type GenesisAuthorityConfig =
  | { kind: 'passkey' }
  | {
      /** Bootstrap from a web2 login via a server session signer. */
      kind: 'session'
      /** `SessionKeyAuthority` module address (deployed at `tier`). */
      module: string
      /**
       * Tier the module was deployed at. `low_untrusted` (password / OAuth) is
       * confined to first-passkey enrolment and locked out by the ratchet;
       * `low_managed` (Polis SSO) coexists with a later passkey.
       */
      tier: 'low_untrusted' | 'low_managed'
      /** Server-held session signer (an ethers `Wallet` works). */
      sessionSigner: SessionSigner
      /** Optional UI label; defaults from `tier` (password / polis_sso). */
      authorityKind?: AuthorityKind
    }

export interface NativeAccountProviderConfig {
  /** Consumer-app identifier (e.g. 'offshoresync'). */
  scope: string
  /** Per-scope salt for pseudonym derivation. Defaults to a value from `scope`. */
  scopeSalt?: string

  /** RPC URL of the Base node. Local default: 'http://127.0.0.1:8545' (base-anvil). */
  rpcUrl: string
  /** Chain id. base-anvil = 31337; Base Sepolia = 84532; Base mainnet = 8453. */
  chainId: number

  contracts: {
    /** `CofferdamAccountFactory4337` address. */
    factory: string
    /** `WebAuthnPasskeyAuthority` (High-tier) module address. */
    passkeyModule: string
    /** The generation's paymaster address. Required for sponsored (gasless) txs.
     *  It sponsors only ops its relayer submits (`relayerUrl`, or the local
     *  self-bundling key); on mainnet, the Safe-owned `CofferdamRelayPaymaster`
     *  (workspace decision 0101). */
    paymaster?: string
    /**
     * The ERC-4337 EntryPoint of the factory's generation (workspace decision
     * 0114: v0.7 for Base Sepolia's first generation, v0.9 from then on).
     * Omitted, it is read once from the factory's `ENTRY_POINT()`, which every
     * account of that factory pins; given, it must be the same (checked on the
     * first op).
     */
    entryPoint?: string
    /**
     * `NullifierRegistry` address. When set, `signIn()` reads
     * `isAccountBound(account)` and signs that answer into the `csa1:` token as
     * `verified`. Without it `verified` is always false.
     */
    nullifierRegistry?: string
  }

  /** Stable per-user id → deterministic CREATE2 salt (and PoC passkey). */
  userId?: string

  /**
   * Pluggable passkey signer. Defaults to a deterministic software signer keyed
   * on `userId` (PoC). Swap for a hardware/WebAuthn signer in production. In the
   * session-genesis lane this is the FUTURE upgrade passkey (used by
   * `enrollFirstPasskey`).
   */
  signer?: PasskeySigner

  /**
   * Genesis authority lane. Omit (or `{ kind: 'passkey' }`) for the High-tier
   * passkey default; set `{ kind: 'session', ... }` to map a web2 login onto the
   * account via the `SessionKeyAuthority` legacy-auth bridge.
   */
  genesisAuthority?: GenesisAuthorityConfig

  /**
   * The genesis authority's permission (decision 0016). A High (passkey)
   * genesis carries none; a Partner or Managed genesis needs the grant the
   * account will enforce. It is part of the CREATE2 address.
   */
  genesisPermission?: Permission

  /**
   * The plane's UserOperation relay (cofferdam-api base URL). Signed ops are
   * POSTed to `/v1/aa/user-operation`; the relayer submits `handleOps` with
   * its own funded key and the paymaster refunds it. A not-yet-deployed
   * account is created by its first op (`initCode`), so no client ever needs
   * a funded key. This is the production path.
   */
  relayerUrl?: string

  /** `fetch` used for the relay (tests inject one). Defaults to global fetch. */
  fetch?: typeof fetch

  /**
   * PoC deployer key for local chains and tests: deploys through the factory
   * directly and self-bundles ops into `handleOps`. NEVER ship this in a
   * client — production uses `relayerUrl`.
   */
  deployerPrivateKey?: string

  /**
   * Authority id this provider's signer occupies on the account. The bootstrap
   * passkey is id 0 (the default). A backup device should set this, pass
   * `authorityId` per tx, or call `resolveOwnAuthorityId()` to discover it.
   */
  authorityId?: number | undefined

  /**
   * Override the counterfactual account address. A backup device does NOT derive
   * the account (its key differs from the bootstrap key); it is told the
   * canonical address out-of-band (the QR handoff / reconciliation flow) and
   * passes it here so all reads/txs target the shared account.
   */
  accountAddress?: string

  /** Sponsor user txs via the paymaster. Default: true when `paymaster` is set. */
  usePaymaster?: boolean

  /** Deploy the account during `signIn()` if not yet on-chain (needs deployer key). */
  autoDeploy?: boolean

  /** Gas limit for AA txs when estimation is skipped/fails. Default 20_000_000. */
  defaultGasLimit?: bigint

  /**
   * The op's `preVerificationGas`. Default `0n`, which the sponsored Base
   * Sepolia relay accepts. `'l1-fee'` estimates it from Base's GasPriceOracle so
   * the op repays the bundle's L1 data fee, as the plane's unsponsored mainnet
   * test relay requires (`preVerificationGas.ts`); it needs an OP Stack chain
   * (Base, Base Sepolia or a fork). A bigint is sent as is.
   */
  preVerificationGas?: bigint | 'l1-fee' | undefined

  /** How long to wait for a relayed op's receipt before `UserOperationFailedError('unknown')`. Default 120 s. */
  receiptTimeoutMs?: number | undefined

  /**
   * The app's Base Builder Codes (ERC-8021, workspace decision 0122), from Base
   * Dashboard. Every UserOperation's `callData` ends with a schema 0 suffix of
   * these codes followed by `COFFERDAM_BUILDER_CODE`, the account's wallet
   * code, which is always there (question 4): omitted or empty, the suffix
   * carries Cofferdam's code alone. Repeats are dropped. The suffix is signed
   * with the op, costs about 16 gas a byte, and the account and every call it
   * makes ignore it. Throws `InvalidBuilderCodeError` at construction for a
   * code schema 0 cannot carry.
   */
  builderCodes?: readonly string[] | undefined

  latencyMs?: number
}

interface ResolvedConfig {
  scope: string
  scopeSalt: string
  rpcUrl: string
  chainId: number
  contracts: {
    factory: string
    passkeyModule: string
    paymaster?: string | undefined
    /** Null: read from the factory (`entryPointAddress()`). */
    entryPoint: string | null
    nullifierRegistry: string | null
  }
  userId: string
  deployerPrivateKey: string | null
  relayerUrl: string | null
  fetchImpl: typeof fetch | undefined
  usePaymaster: boolean
  authorityId: number
  autoDeploy: boolean
  defaultGasLimit: bigint
  preVerificationGas: bigint | 'l1-fee'
  receiptTimeoutMs: number | undefined
  /** The ERC-8021 suffix of `builderCodes` and `COFFERDAM_BUILDER_CODE`. */
  builderCodeSuffix: string
  latencyMs: number
  genesis: GenesisAuthorityConfig
  genesisPermission: Permission
}

/** Parameters for an account-routed transaction. */
/** One call of a batch (`NativeAccountProvider.sendBatch`). */
export interface NativeBatchCall {
  to: string
  data?: string | undefined
  value?: bigint | undefined
}

/** What a batch takes besides its calls: the same overrides as `NativeTxRequest`. */
export type NativeBatchOptions = Omit<NativeTxRequest, 'to' | 'data' | 'value'>

/**
 * The account's `executeBatch(targets, values, data)` calldata for `calls`, in order. The account runs them in one
 * transaction and reverts all of them when any reverts (`CofferdamAccount4337.executeBatch`).
 */
export function encodeExecuteBatch(calls: readonly NativeBatchCall[]): string {
  if (calls.length === 0) throw new RangeError('[cofferdam-sdk] executeBatch: a batch holds at least one call')
  return ACCOUNT_IFACE.encodeFunctionData('executeBatch', [
    calls.map((c) => c.to),
    calls.map((c) => c.value ?? 0n),
    calls.map((c) => c.data ?? '0x'),
  ])
}

export interface NativeTxRequest {
  to: string
  data?: string
  value?: bigint
  /** Override gas limit; otherwise the provider's `defaultGasLimit`. */
  gasLimit?: bigint
  /** Override paymaster sponsorship for this tx. Defaults to provider setting. */
  usePaymaster?: boolean
  /**
   * Authority id whose passkey signs this tx. Defaults to the provider's
   * configured `authorityId` (0 for the bootstrap device).
   */
  authorityId?: number | undefined
}

export class NativeAccountProvider implements CofferdamProvider {
  readonly mode: NetworkMode

  private readonly config: ResolvedConfig
  private readonly chainProvider: JsonRpcProvider
  private readonly signer: PasskeySigner

  private cachedPublicKey: P256PublicKey | null = null
  private cachedAddress: string | null = null
  private cachedSessionSignerAddress: string | null = null
  private cachedEntryPoint: Promise<string> | null = null
  private readonly pinnedAddress: boolean

  constructor(config: NativeAccountProviderConfig) {
    const genesis: GenesisAuthorityConfig = config.genesisAuthority ?? { kind: 'passkey' }
    if (genesis.kind === 'session' && !genesis.module) {
      throw new Error(
        '[cofferdam-sdk] NativeAccountProvider: genesisAuthority.kind="session" requires a SessionKeyAuthority `module` address.',
      )
    }
    this.config = {
      scope: config.scope,
      scopeSalt: config.scopeSalt ?? `native-salt:${config.scope}`,
      rpcUrl: config.rpcUrl,
      chainId: config.chainId,
      contracts: {
        factory: config.contracts.factory,
        passkeyModule: config.contracts.passkeyModule,
        paymaster: config.contracts.paymaster,
        entryPoint: config.contracts.entryPoint ?? null,
        nullifierRegistry: config.contracts.nullifierRegistry ?? null,
      },
      userId: config.userId ?? 'native-user-default',
      deployerPrivateKey: config.deployerPrivateKey ?? null,
      relayerUrl: config.relayerUrl ? config.relayerUrl.replace(/\/+$/, '') : null,
      fetchImpl: config.fetch,
      usePaymaster: config.usePaymaster ?? Boolean(config.contracts.paymaster),
      authorityId: config.authorityId ?? 0,
      autoDeploy: config.autoDeploy ?? false,
      defaultGasLimit: config.defaultGasLimit ?? 20_000_000n,
      preVerificationGas: config.preVerificationGas ?? 0n,
      receiptTimeoutMs: config.receiptTimeoutMs,
      builderCodeSuffix: builderCodeSuffix(builderCodesWithCofferdam(config.builderCodes)),
      latencyMs: config.latencyMs ?? 0,
      genesis,
      genesisPermission: config.genesisPermission ?? NO_PERMISSION,
    }
    // chainId 31337 = local base-anvil; 84532 = Base Sepolia; 8453 = Base mainnet.
    this.mode = this.config.chainId === 84532 || this.config.chainId === 8453 ? 'testnet' : 'local'
    this.chainProvider = new JsonRpcProvider(this.config.rpcUrl)
    this.signer = config.signer ?? new DeterministicPasskeySigner(this.config.userId)
    // A backup device is handed the canonical address; it cannot derive it (its
    // key differs from the bootstrap key). Pin it so all reads/txs target it.
    if (config.accountAddress) this.cachedAddress = config.accountAddress
    this.pinnedAddress = Boolean(config.accountAddress)
  }

  // ── CofferdamProvider ───────────────────────────────────────────────────────

  async signIn(policy: SignInPolicy): Promise<SignInResponse> {
    // Read once, before the first await: the token's tier and the decision to
    // ask for the PRF output come from the same copy, whichever fields the
    // caller replaces meanwhile. `deviceKey` itself is shared, not copied.
    const requested = policy.session
    const session = requested ? readSessionRequest(requested) : undefined
    // Secret: this method puts it only into the returned `prf` field.
    let prfFirst: Uint8Array | undefined
    try {
      const response = await this.signInWith(policy, session, (first) => {
        prfFirst = first
      })
      return prfFirst ? { ...response, prf: { first: prfFirst } } : response
    } catch (error) {
      wipeBytes(prfFirst)
      throw error
    }
  }

  /** The sign-in itself. `session` replaces `policy.session`, which is not read again. */
  private async signInWith(
    policy: SignInPolicy,
    session: SignInSessionRequest | undefined,
    onPrf: (first: Uint8Array) => void,
  ): Promise<SignInResponse> {
    await sleep(this.config.latencyMs)

    const accountAddress = await this.getAccountAddress()
    // A registry fact, never a configuration default: false without a registry
    // address or when the read fails, so the client never over-claims.
    const verified = await this.isAccountBound(accountAddress)
    this.enforcePolicy(policy, verified)

    let deployed = await this.isDeployed()
    if (!deployed && this.config.autoDeploy) {
      await this.ensureDeployed()
      deployed = true
    }

    const appPseudonym = await derivePseudonym(this.config.scopeSalt, accountAddress)
    const scopeKey = await deriveScopeKey(`native-user:${this.config.userId}`, this.config.scope)
    const issuedAt = Date.now()

    // Passkey-signed envelope binding the security-relevant response fields, so
    // a consumer can cryptographically verify the session origin (the holder of
    // the account's passkey authorised it). Prompts the authenticator (biometric
    // in production). Verify with `decodeAndVerifySessionAttestation`.
    const fields = {
      scope: this.config.scope,
      appPseudonym,
      accountAddress,
      chainId: this.config.chainId,
      verified,
      issuedAt,
    }
    // The attestation binds the security-relevant response fields to the genesis
    // authority: a P-256 passkey envelope (verify with
    // `decodeAndVerifySessionAttestation`) for the passkey lane, or a
    // session-signer ECDSA envelope for the web2-credential lane.
    // With `policy.session` the passkey lane mints a device-bound v2 token
    // (workspace decision 0055): the envelope names the caller's fresh device
    // key, expires with its tier, and is useless without that key's proofs.
    let attestation: string
    if (this.config.genesis.kind === 'session') {
      if (session) {
        throw new Error('[cofferdam-sdk] device-bound sessions need a passkey genesis; the session-signer lane signs csa-sess1.')
      }
      attestation = await this.signSessionModeAttestation(fields)
    } else if (session) {
      const cap = SESSION_TIER_MAX_LIFETIME_MS[session.tier]
      const ttlMs = Math.min(session.ttlMs ?? cap, cap)
      attestation = await signSessionAttestationV2({
        signer: this.sessionSigner(session.prf, onPrf),
        publicKey: await this.publicKey(),
        fields: {
          ...fields,
          expiresAt: issuedAt + ttlMs,
          aud: session.audience ?? CSA_AUDIENCE_PLANE,
          tier: session.tier,
          jkt: jwkThumbprint(await session.deviceKey.publicKey()),
        },
      })
    } else {
      attestation = await signSessionAttestation({
        signer: this.signer,
        publicKey: await this.publicKey(),
        fields,
      })
    }

    const migrationStatus: MigrationStatus =
      this.config.genesis.kind === 'session' ? 'pending' : 'enrolled'

    return {
      appPseudonym,
      accountAddress,
      verified,
      // Nationality, age and OFAC claims are not on-chain and the plane does not
      // issue them yet; the native provider never asserts what it did not read.
      verifiedClaims: null,
      scopeKey,
      sessionToken: encodeSessionToken({
        scope: this.config.scope,
        appPseudonym,
        accountAddress,
        chainId: this.config.chainId,
        issuedAt,
      }),
      attestation,
      authority: this.genesisDescriptor(),
      migrationStatus,
      accountDeployed: deployed,
    }
  }

  /**
   * The signer for one device-bound session. With a PRF request the signer can
   * evaluate, this is a signer made for that one call: it signs and evaluates
   * in one prompt, hands the output to `onPrf` and gives back only the
   * signature. The public key is passed on as the signer returned it, so the
   * signer must not put an output there (`PasskeySigner.publicKey`).
   */
  private sessionSigner(
    request: PasskeyPrfRequest | undefined,
    onPrf: (first: Uint8Array) => void,
  ): PasskeySigner {
    const signer = this.signer
    if (!request) return signer
    const signWithPrf = signer.signWithPrf?.bind(signer)
    if (!signWithPrf) return signer
    return {
      publicKey: () => signer.publicKey(),
      // Read when the token code reads it, after signing, as on the signer itself.
      get scheme() {
        return signer.scheme ?? 'p256'
      },
      sign: async (digest) => {
        const answer = await signWithPrf(digest, request)
        const output = answer.prf
        const first: unknown = output?.first
        // Anything else is not a PRF output: treated as no answer.
        if (isPrfOutput(first)) onPrf(first)
        else wipeBytes(first)
        return answer.signature
      },
    }
  }

  signOut(): void {
    // No persistent state beyond the cached derivations; chain state is on-chain.
  }

  async getAuthorityState(): Promise<AuthorityState> {
    const accountAddress = await this.getAccountAddress()
    const deployed = await this.isDeployed()
    const isSession = this.config.genesis.kind === 'session'

    if (deployed) {
      const account = new EthContract(accountAddress, ACCOUNT_ABI as unknown as string[], this.chainProvider)
      const [passkeyCount, upgradeLocked] = await Promise.all([
        account.passkeyCount() as Promise<bigint>,
        account.upgradeLocked() as Promise<boolean>,
      ])
      return {
        active: this.genesisDescriptor(),
        passkeyCount: Number(passkeyCount),
        upgradeLocked,
        accountDeployed: true,
        migrationStatus: isSession ? (Number(passkeyCount) > 0 ? 'enrolled' : 'pending') : 'enrolled',
      }
    }

    // Counterfactual. Passkey genesis: the bootstrap config holds exactly one
    // passkey and the ratchet is conceptually locked. Session genesis: a web2
    // credential governs the account, no passkey yet, ratchet open (upgradable).
    if (isSession) {
      return {
        active: this.genesisDescriptor(),
        passkeyCount: 0,
        upgradeLocked: false,
        accountDeployed: false,
        migrationStatus: 'pending',
      }
    }
    return {
      active: this.genesisDescriptor(),
      passkeyCount: 1,
      upgradeLocked: true,
      accountDeployed: false,
      migrationStatus: 'enrolled',
    }
  }

  deviceCapability(): DeviceCapability {
    // A passkey signer is present; surface depends on the host app.
    return {
      hasPlatformAuthenticator: true,
      inBrowserPasskeyReliable: false,
      nativeAppReachable: false,
    }
  }

  // ── Account lifecycle ─────────────────────────────────────────────────────

  /** The counterfactual smart-account address for the configured user. */
  async getAccountAddress(): Promise<string> {
    if (this.cachedAddress) return this.cachedAddress
    const factory = new EthContract(this.config.contracts.factory, FACTORY_ABI as unknown as string[], this.chainProvider)
    const config = await this.bootstrapConfig()
    this.cachedAddress = (await factory.getFunction('getAddress')(
      this.genesisModule(),
      config,
      this.config.genesisPermission,
      this.salt(),
    )) as string
    return this.cachedAddress
  }

  /** Whether the smart account has been deployed on-chain. */
  async isDeployed(): Promise<boolean> {
    const addr = await this.getAccountAddress()
    const code = await this.chainProvider.getCode(addr)
    return code !== undefined && code !== null && code !== '0x'
  }

  /**
   * Deploy the counterfactual account (idempotent) and return its address.
   * With `relayerUrl` the deployment IS the first sponsored UserOp: a no-op
   * self-call whose `initCode` makes the EntryPoint create the account, paid by
   * the paymaster. With `deployerPrivateKey` (PoC) the factory is called
   * directly from that funded key.
   */
  async ensureDeployed(): Promise<string> {
    const addr = await this.getAccountAddress()
    if (await this.isDeployed()) return addr
    if (this.config.relayerUrl) {
      await this.sendTransaction({ to: addr, data: '0x' })
      return addr
    }
    if (!this.config.deployerPrivateKey) {
      throw new Error(
        '[cofferdam-sdk] ensureDeployed: configure relayerUrl (the first sponsored op ' +
          'deploys the account) or deployerPrivateKey (PoC, local chains only).',
      )
    }
    const deployer = new EthWallet(this.config.deployerPrivateKey, new JsonRpcProvider(this.config.rpcUrl))
    const factory = new EthContract(this.config.contracts.factory, FACTORY_ABI as unknown as string[], deployer)
    const config = await this.bootstrapConfig()
    const tx = (await factory.getFunction('deployAccount')(
      this.genesisModule(),
      config,
      this.config.genesisPermission,
      this.salt(),
    )) as ContractTransactionResponse
    await tx.wait()
    return addr
  }

  /**
   * The factory call that deploys this account, for a batch another account
   * sends: the generation move deploys the new account from the old one in
   * its one op (workspace decision 0114, `buildGenerationMove`'s `deploy`).
   * `deployAccount` is open and idempotent, so whoever calls it deploys the
   * same account, and a second call is a no-op. Reads the passkey's public key
   * only: no prompt.
   */
  async deploymentCall(): Promise<NativeBatchCall> {
    return {
      to: this.config.contracts.factory,
      value: 0n,
      data: FACTORY_IFACE.encodeFunctionData('deployAccount', [
        this.genesisModule(),
        await this.bootstrapConfig(),
        this.config.genesisPermission,
        this.salt(),
      ]),
    }
  }

  // ── Transactions ───────────────────────────────────────────────────────────

  /**
   * Whether the account can pay for an unsponsored op (decision 0080's mainnet
   * test lane, where `paymasterAndData` is empty and the account prefunds the
   * EntryPoint itself): `required` is the most the EntryPoint takes before
   * running it, (verification + call + preVerificationGas) × the price
   * `sendTransaction` would sign now, with the deploy's verification gas while
   * the account is counterfactual; `available` is the account's balance plus
   * its EntryPoint deposit. With `'l1-fee'` the op's preVerificationGas is
   * known only once the op is built, so `preVerificationGasAllowance` stands in
   * for it. A read, never a send: the price moves before the op is signed.
   */
  async prefundCheck(
    opts: { gasLimit?: bigint; preVerificationGasAllowance?: bigint } = {},
  ): Promise<PrefundCheck> {
    const account = await this.getAccountAddress()
    const entryPointAddress = await this.entryPointAddress()
    const entryPoint = new EthContract(entryPointAddress, ENTRY_POINT_ABI as unknown as string[], this.chainProvider)
    const [code, feeData, balance, deposit] = await Promise.all([
      this.chainProvider.getCode(account),
      this.chainProvider.getFeeData(),
      this.chainProvider.getBalance(account),
      entryPoint.balanceOf(account) as Promise<bigint>,
    ])
    const deployed = code !== undefined && code !== null && code !== '0x'
    const pvgSetting = this.config.preVerificationGas
    const price = pvgSetting === 'l1-fee' ? l1LaneGasPrice(feeData) : (feeData.gasPrice ?? 1_000_000_000n)
    const callGasLimit = opts.gasLimit ?? this.config.defaultGasLimit
    const verificationGasLimit = deployed ? callGasLimit : callGasLimit + DEPLOY_VERIFICATION_GAS
    const pvg = pvgSetting === 'l1-fee' ? (opts.preVerificationGasAllowance ?? L1_PVG_ALLOWANCE) : pvgSetting
    const required = (verificationGasLimit + callGasLimit + pvg) * price
    return { account, deployed, required, available: balance + deposit }
  }

  /**
   * Submit an ERC-4337 UserOperation from the smart account, signed by the
   * passkey authority and, by default, sponsored by the paymaster. The UserOp's
   * callData encodes `account.execute(target, value, data)`, which the EntryPoint
   * calls after `validateUserOp` succeeds. A not-yet-deployed account is
   * created by this op: with `relayerUrl` the op carries `initCode`; with the
   * PoC deployer key the factory is called first.
   *
   * Resolves with the receipt of the transaction that ran the op, only once the
   * op's `UserOperationEvent.success` is true. Throws `UserOpRelayError` when
   * the plane refuses (`execution_reverted`: nothing sent; `user_op_reverted`:
   * mined and reverted) and `UserOperationFailedError` when the op reverted,
   * did not run, or its receipt cannot be read in time (`unknown`).
   */
  async sendTransaction(req: NativeTxRequest): Promise<TransactionReceipt> {
    // ── Build the callData: account.execute(target, value, data) ───────────
    const executeData = ACCOUNT_IFACE.encodeFunctionData('execute', [
      req.to,
      req.value ?? 0n,
      req.data ?? '0x',
    ])
    return this.sendCallData(executeData, req)
  }

  /**
   * `sendTransaction` for several calls in one UserOperation: the callData is
   * `account.executeBatch(targets, values, data)` (`encodeExecuteBatch`), so
   * the calls land in one transaction, in order, or none does. Same signing,
   * sponsorship, relay and receipt rules as `sendTransaction`.
   */
  async sendBatch(calls: readonly NativeBatchCall[], opts: NativeBatchOptions = {}): Promise<TransactionReceipt> {
    return this.sendCallData(encodeExecuteBatch(calls), opts)
  }

  /**
   * Signs and submits one UserOperation whose callData is `callData` (an
   * `execute` or `executeBatch`), followed by the builder-code suffix (the
   * app's codes, then Cofferdam's; decision 0122). Every op this provider
   * sends goes through here.
   */
  private async sendCallData(call: string, req: NativeBatchOptions): Promise<TransactionReceipt> {
    const callData = withBuilderCodeSuffix(call, this.config.builderCodeSuffix)
    const accountAddress = await this.getAccountAddress()
    const deployed = await this.isDeployed()
    const viaRelayer = Boolean(this.config.relayerUrl)
    if (!deployed && !viaRelayer) {
      if (!this.config.deployerPrivateKey) {
        throw new Error(
          '[cofferdam-sdk] sendTransaction: account is not deployed; configure relayerUrl ' +
            '(the op carries initCode) or deployerPrivateKey (PoC). Call ensureDeployed() first.',
        )
      }
      await this.ensureDeployed()
    }
    const initCode =
      !deployed && viaRelayer
        ? buildInitCode(
            this.config.contracts.factory,
            FACTORY_IFACE,
            this.genesisModule(),
            await this.bootstrapConfig(),
            this.config.genesisPermission,
            this.salt(),
          )
        : '0x'

    const usePaymaster = req.usePaymaster ?? this.config.usePaymaster
    const paymaster = this.config.contracts.paymaster
    if (usePaymaster && !paymaster) {
      throw new Error('[cofferdam-sdk] sendTransaction: usePaymaster requires contracts.paymaster.')
    }

    const entryPointAddress = await this.entryPointAddress()
    const entryPoint = new EthContract(entryPointAddress, ENTRY_POINT_ABI as unknown as string[], this.chainProvider)

    // ── Get the account nonce from the EntryPoint ─────────────────────────
    const nonce = await (entryPoint.getNonce(accountAddress, 0n) as Promise<bigint>)

    // ── Pack gas fields (the v0.7 layout, which v0.9 keeps) ───────────────
    const feeData = await this.chainProvider.getFeeData()
    const pvgSetting = this.config.preVerificationGas
    const gasPrice = pvgSetting === 'l1-fee' ? l1LaneGasPrice(feeData) : (feeData.gasPrice ?? 1_000_000_000n)
    const callGasLimit = req.gasLimit ?? this.config.defaultGasLimit
    const verificationGasLimit = initCode === '0x' ? callGasLimit : callGasLimit + DEPLOY_VERIFICATION_GAS
    const accountGasLimits = packGasLimits(verificationGasLimit, callGasLimit)
    const gasFees = packGasFees(gasPrice, gasPrice) // priority = base for simplicity

    const authorityId = req.authorityId ?? this.config.authorityId

    // ── Build the PackedUserOperation ─────────────────────────────────────
    const userOp: PackedUserOperation = {
      sender: accountAddress,
      nonce,
      initCode,
      callData,
      accountGasLimits,
      preVerificationGas: pvgSetting === 'l1-fee' ? 0n : pvgSetting,
      gasFees,
      paymasterAndData:
        usePaymaster && paymaster
          ? solidityPacked(
              ['address', 'uint128', 'uint128'],
              [paymaster, verificationGasLimit, 100_000n],
            )
          : '0x',
      signature: '0x', // placeholder — set after hashing
    }

    // ── preVerificationGas for the L1 data fee, before the hash is signed ──
    if (pvgSetting === 'l1-fee') {
      userOp.preVerificationGas = await estimateL1PreVerificationGas({
        runner: this.chainProvider,
        chainId: this.config.chainId,
        entryPoint: entryPointAddress,
        // A large stand-in value, so its word in the calldata is as non-zero as the real one.
        userOp: { ...userOp, preVerificationGas: (1n << 32n) - 1n, signature: standInSignature(authorityId) },
        maxFeePerGas: gasPrice,
      })
    }

    // ── Get the userOpHash from the EntryPoint ────────────────────────────
    const userOpHash = await (entryPoint.getUserOpHash(userOp) as Promise<string>)

    // ── Sign the hash with the genesis authority (prefixed with authorityId) ──
    const innerSignature = await this.signInner(accountAddress, userOpHash)
    const signature = solidityPacked(['uint256', 'bytes'], [authorityId, innerSignature])

    // ── Set the signature and submit ──────────────────────────────────────
    const finalUserOp: PackedUserOperation = { ...userOp, signature }

    // Production: the plane's relayer bundles the op (and is refunded by the
    // paymaster). Its 202 says only that the op was sent: whatever its
    // `receipt` field says, the op's own event decides (decision 0080 (3)).
    if (this.config.relayerUrl) {
      let txHash: string
      try {
        ;({ txHash } = await relayUserOperation({
          relayerUrl: this.config.relayerUrl,
          userOp: finalUserOp,
          entryPoint: entryPointAddress,
          chainId: this.config.chainId,
          fetchImpl: this.config.fetchImpl,
        }))
      } catch (err) {
        // A 5xx after the pre-flights (`relay_failed`), or a connection that
        // dropped before the plane answered (fetch's `TypeError`), can follow a
        // send the node accepted: look the op up before reporting a failure.
        if ((err instanceof UserOpRelayError && mayHaveBeenSent(err)) || err instanceof TypeError) {
          return findUserOperation({
            provider: this.chainProvider,
            entryPoint: entryPointAddress,
            userOpHash,
            txHash: err instanceof UserOpRelayError ? (err.txHash ?? '') : '',
            timeoutMs: this.config.receiptTimeoutMs,
          })
        }
        throw err
      }
      return confirmUserOperation({
        provider: this.chainProvider,
        entryPoint: entryPointAddress,
        userOpHash,
        txHash,
        timeoutMs: this.config.receiptTimeoutMs,
      })
    }

    // PoC: the deployer key doubles as the bundler and submits handleOps itself.
    // Create a fresh provider+wallet for the bundler to avoid stale nonce
    // caching when ensureDeployed used the same key via the shared provider.
    const bundlerProvider = new JsonRpcProvider(this.config.rpcUrl)
    const bundler = this.config.deployerPrivateKey
      ? new EthWallet(this.config.deployerPrivateKey, bundlerProvider)
      : null
    if (!bundler) {
      throw new Error(
        '[cofferdam-sdk] sendTransaction: configure relayerUrl (production) or ' +
          'deployerPrivateKey (PoC) to submit the UserOp bundle.',
      )
    }

    const entryPointWithSigner = new EthContract(
      entryPointAddress,
      ENTRY_POINT_ABI as unknown as string[],
      bundler,
    )
    const tx = (await entryPointWithSigner.handleOps([finalUserOp], bundler.getAddress())) as ContractTransactionResponse
    return confirmUserOperation({
      provider: bundlerProvider,
      entryPoint: entryPointAddress,
      userOpHash,
      txHash: tx.hash,
      timeoutMs: this.config.receiptTimeoutMs,
    })
  }

  // ── Authority management (multi-device) ─────────────────────────────────────

  /**
   * Enumerate the account's on-chain authority registry: every device passkey
   * (High), Partner passkey and managed/Self authority, with each High's
   * `probationEndsAt`. Skips never-populated (`None`) slots. On a counterfactual (not-yet-deployed) account, returns the single
   * bootstrap passkey at id 0.
   */
  async listAuthorities(): Promise<AuthorityRecord[]> {
    const passkeyModule = this.config.contracts.passkeyModule.toLowerCase()
    const ownConfig = (await this.bootstrapConfig()).toLowerCase()

    if (!(await this.isDeployed())) {
      const desc = this.genesisDescriptor()
      const isPasskey = this.config.genesis.kind !== 'session'
      return [
        {
          id: 0,
          module: this.genesisModule(),
          tier: desc.tier,
          kind: desc.kind,
          active: true,
          isPasskey,
          isSelf: true,
          config: ownConfig,
          probationEndsAt: null,
        },
      ]
    }

    const account = new EthContract(await this.getAccountAddress(), ACCOUNT_ABI as unknown as string[], this.chainProvider)
    const count = Number((await account.authorityCount()) as bigint)
    const records: AuthorityRecord[] = []
    for (let id = 0; id < count; id++) {
      const [module, tierNum, active, config] = (await account.getAuthority(id)) as [
        string,
        bigint,
        boolean,
        string,
      ]
      const tier = TIER_BY_ENUM[Number(tierNum)]
      if (!tier) continue // Tier.None — skip.
      const isPasskey = module.toLowerCase() === passkeyModule
      // Only a High can be probationary; the getter is 0 for every other tier.
      const probationEnd = tier === 'high' ? Number((await account.probationEndsAt(id)) as bigint) : 0
      records.push({
        id,
        module,
        tier,
        kind: kindForRecord(tier, isPasskey),
        active,
        isPasskey,
        isSelf: config.toLowerCase() === ownConfig,
        config,
        probationEndsAt: probationEnd > 0 ? probationEnd : null,
      })
    }
    return records
  }

  /**
   * Resolve the authority id whose config matches THIS provider's signer public
   * key. The bootstrap device is id 0; a backup device discovers its own id
   * (1/2) here so it can sign management txs. Throws if the key is not an active
   * authority on the account.
   */
  async resolveOwnAuthorityId(): Promise<number> {
    const mine = (await this.listAuthorities()).find((r) => r.isSelf && r.active)
    if (!mine) {
      throw new Error(
        "[cofferdam-sdk] resolveOwnAuthorityId: this device's passkey is not an " +
          'active authority on the account (was it revoked, or is this the wrong account?).',
      )
    }
    return mine.id
  }

  /**
   * Add a backup device passkey as a new High-tier authority via a self-call to
   * `addAuthority`, authorised by `authorityId` (a High signer; default the
   * provider's). Fails fast with `PasskeyCapReachedError` if already at the cap.
   */
  async addBackupPasskey(
    pub: P256PublicKey,
    opts: { authorityId?: number } = {},
  ): Promise<TransactionReceipt> {
    const state = await this.getAuthorityState()
    if (state.passkeyCount >= MAX_PASSKEYS) throw new PasskeyCapReachedError()

    const data = ACCOUNT_IFACE.encodeFunctionData('addAuthority', [
      this.config.contracts.passkeyModule,
      encodePasskeyConfig(pub),
      NO_PERMISSION,
    ])
    return this.sendTransaction({
      to: await this.getAccountAddress(),
      data,
      authorityId: opts.authorityId,
    })
  }

  /**
   * Revoke (deactivate) an authority by id via a self-call to `revokeAuthority`,
   * authorised by `authorityId` (a High signer; default the provider's). The
   * contract decrements `passkeyCount` if the target was an active passkey.
   */
  async revokeAuthority(
    targetId: number,
    opts: { authorityId?: number } = {},
  ): Promise<TransactionReceipt> {
    const data = ACCOUNT_IFACE.encodeFunctionData('revokeAuthority', [targetId])
    return this.sendTransaction({
      to: await this.getAccountAddress(),
      data,
      authorityId: opts.authorityId,
    })
  }

  /**
   * Enrol the FIRST device passkey from a web2-credential (session) account and
   * FIRE THE ONE-WAY RATCHET: the account gains a High-tier passkey and every
   * LowUntrusted authority (the original web2 login) is permanently deactivated
   * (workspace `docs/architecture/identity.md`). This is the single action a LowUntrusted
   * authority may perform. The new passkey is this provider's `signer` (the PoC
   * deterministic passkey by default; pass a hardware/WebAuthn signer in prod).
   *
   * Only valid in the session lane; the passkey lane is already High-tier.
   */
  async enrollFirstPasskey(
    _opts: EnrollFirstPasskeyOptions = { lane: 'in_browser' },
  ): Promise<PasskeyEnrollmentResult> {
    if (this.config.genesis.kind !== 'session') {
      throw new Error(
        '[cofferdam-sdk] enrollFirstPasskey: account was bootstrapped from a passkey ' +
          '(already High-tier). This upgrade path is for web2-credential (session) accounts.',
      )
    }
    throw new Error(
      '[cofferdam-sdk] enrollFirstPasskey: decision 0016 replaced the ratchet with the co-signed ' +
        'enrollFirstHigh ceremony (the new passkey\'s assertion over firstHighChallenge plus the ' +
        "plane's POST /v1/ceremony/first-high attestation); the SDK client for it is not written yet.",
    )
  }

  // ── Generations (decisions 0025 Layer A and 0114) ─────────────────────────

  /**
   * Sign the succession statement as this (previous-generation) account:
   * `successor`, the same passkey's account under `successorFactory`,
   * succeeds it. The configured authority (a High passkey; the genesis one,
   * for the plane's same-passkey check) signs the statement's digest through
   * the account's ERC-1271 wrapping (`replaySafeHash`). The passkey lane only.
   */
  async signSuccession(o: { successor: string; successorFactory: string; issuedAt?: number }): Promise<{
    statement: AccountSuccession
    signature: string
  }> {
    if (this.config.genesis.kind === 'session') {
      throw new Error('[cofferdam-sdk] signSuccession: only a High passkey signs a succession (decision 0025)')
    }
    // The plane derives both accounts from the signing authority's own config and this salt: only the genesis
    // passkey's provider, deriving its own address, can sign a statement it accepts.
    if (this.pinnedAddress || this.config.authorityId !== 0) {
      throw new Error('[cofferdam-sdk] signSuccession: sign with the genesis passkey on the phone that derives the account')
    }
    const previous = await this.getAccountAddress()
    const statement: AccountSuccession = {
      previous,
      successor: getAddress(o.successor),
      successorFactory: getAddress(o.successorFactory),
      salt: this.salt(),
      authorityId: BigInt(this.config.authorityId),
      issuedAt: o.issuedAt ?? Math.floor(Date.now() / 1000),
    }
    const digest = accountReplaySafeHash(this.config.chainId, previous, successionDigest(this.config.chainId, statement))
    const inner = await this.signer.sign(getBytes(digest))
    return { statement, signature: solidityPacked(['uint256', 'bytes'], [statement.authorityId, inner]) }
  }

  // ── Internals ──────────────────────────────────────────────────────────────

  /**
   * The EntryPoint of the factory's generation: `contracts.entryPoint` when
   * given, which must equal the factory's, else the factory's `ENTRY_POINT()`
   * (decision 0114). Read once; a failed read is retried on the next call.
   */
  async entryPointAddress(): Promise<string> {
    if (!this.cachedEntryPoint) {
      const factory = new EthContract(this.config.contracts.factory, FACTORY_ABI as unknown as string[], this.chainProvider)
      const configured = this.config.contracts.entryPoint
      this.cachedEntryPoint = (factory.getFunction('ENTRY_POINT')() as Promise<string>).then((pinned) => {
        const address = getAddress(pinned)
        if (configured && getAddress(configured) !== address) {
          throw new Error(`[cofferdam-sdk] contracts.entryPoint ${configured} is not the factory's EntryPoint ${address}`)
        }
        return address
      })
      this.cachedEntryPoint.catch(() => {
        this.cachedEntryPoint = null
      })
    }
    return this.cachedEntryPoint
  }

  private salt(): string {
    return keccak256(toUtf8Bytes(`cofferdam-native-account|${this.config.userId}`))
  }

  private async publicKey(): Promise<P256PublicKey> {
    if (!this.cachedPublicKey) {
      this.cachedPublicKey = await this.signer.publicKey()
    }
    return this.cachedPublicKey
  }

  /** Genesis authority module address (passkey module or session module). */
  private genesisModule(): string {
    return this.config.genesis.kind === 'session'
      ? this.config.genesis.module
      : this.config.contracts.passkeyModule
  }

  /** Resolve (and cache) the server session-signer address. */
  private async sessionSignerAddress(): Promise<string> {
    if (this.config.genesis.kind !== 'session') {
      throw new Error('[cofferdam-sdk] sessionSignerAddress called outside the session lane.')
    }
    if (!this.cachedSessionSignerAddress) {
      this.cachedSessionSignerAddress = await this.config.genesis.sessionSigner.getAddress()
    }
    return this.cachedSessionSignerAddress
  }

  /**
   * Genesis authority config blob: `abi.encode(qx, qy)` for the passkey lane, or
   * `abi.encode(sessionSigner)` for the web2-credential (session) lane.
   */
  private async bootstrapConfig(): Promise<string> {
    if (this.config.genesis.kind === 'session') {
      return encodeSessionConfig(await this.sessionSignerAddress())
    }
    return encodePasskeyConfig(await this.publicKey())
  }

  /** The descriptor for the configured genesis authority. */
  private genesisDescriptor(): AuthorityDescriptor {
    if (this.config.genesis.kind === 'session') {
      const tier = this.config.genesis.tier
      const kind = this.config.genesis.authorityKind ?? (tier === 'low_managed' ? 'polis_sso' : 'password')
      return { kind, tier }
    }
    return { kind: 'passkey', tier: 'high' }
  }

  /** Sign an account digest with the genesis authority's inner signature. */
  private async signInner(account: string, digest: string): Promise<string> {
    if (this.config.genesis.kind === 'session') {
      return signSessionInner(this.config.genesis.sessionSigner, account, digest)
    }
    return this.signer.sign(getBytes(digest))
  }

  /**
   * Session-lane attestation: an ECDSA envelope signed by the server session
   * signer over the security-relevant sign-in fields. Honest about its origin
   * (the legacy-auth bridge vouched), distinct from the P-256 `csa1:` passkey
   * attestation. Format: `csa-sess1.<base64url(json)>.<0x sig>`.
   */
  private async signSessionModeAttestation(fields: object): Promise<string> {
    if (this.config.genesis.kind !== 'session') {
      throw new Error('[cofferdam-sdk] signSessionModeAttestation called outside the session lane.')
    }
    const bytes = new TextEncoder().encode(JSON.stringify(fields))
    const digest = keccak256(bytes)
    const sig = await this.config.genesis.sessionSigner.signMessage(getBytes(digest))
    return `csa-sess1.${bytesToBase64url(bytes)}.${sig}`
  }

  /**
   * `NullifierRegistry.isAccountBound(account)`: whether a Self.xyz passport is
   * bound to this account on-chain. False when no registry address is
   * configured or the read fails, so a verifier is never told more than the
   * chain says.
   */
  async isAccountBound(accountAddress?: string): Promise<boolean> {
    const registry = this.config.contracts.nullifierRegistry
    if (!registry) return false
    try {
      const address = accountAddress ?? (await this.getAccountAddress())
      const contract = new EthContract(registry, NULLIFIER_REGISTRY_ABI as unknown as string[], this.chainProvider)
      return Boolean(await contract.isAccountBound(address))
    } catch {
      return false
    }
  }

  private enforcePolicy(policy: SignInPolicy, verified: boolean): void {
    // The native provider holds no nationality, age or OFAC claim (none is
    // on-chain, and the plane does not issue them yet), so a policy that needs
    // one cannot be satisfied honestly: fail closed rather than pass silently.
    if (policy.allowedCountries || policy.blockedCountries || policy.requireClaims) {
      throw new SignInRejected(
        'self_verification_failed' as SignInErrorCode,
        '[cofferdam-sdk] country and claim policies need Self claims the native provider does not hold; only the on-chain binding (`verified`) is known',
      )
    }
    if (policy.enforceSelfBeforeAccount && !verified) {
      throw new SignInRejected(
        'self_verification_failed' as SignInErrorCode,
        '[cofferdam-sdk] the account is not Self-bound and the policy requires Self before account',
      )
    }
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

/**
 * One reading of a session request. Only a fast session keeps its PRF request.
 * The salt is copied; `deviceKey` stays the caller's object.
 */
function readSessionRequest(request: SignInSessionRequest): SignInSessionRequest {
  const { tier, deviceKey, audience, ttlMs } = request
  const prf = tier === 'fast' ? request.prf : undefined
  const salt: unknown = prf?.first
  // Copying a string or a bare `ArrayBuffer` would give other bytes, and so
  // another key. A salt whose buffer was transferred away throws in the copy.
  if (prf && !(salt instanceof Uint8Array)) {
    throw new Error('[cofferdam-sdk] session.prf.first must be a Uint8Array.')
  }
  // `satisfies`: a field the type gains must be named here too.
  return { tier, deviceKey, audience, ttlMs, prf: salt instanceof Uint8Array ? { first: Uint8Array.from(salt) } : undefined } satisfies Record<
    keyof SignInSessionRequest,
    unknown
  >
}

function encodeSessionToken(payload: object): string {
  // Portable base64url (no `btoa` — unavailable in React Native).
  const bytes = new TextEncoder().encode(JSON.stringify(payload))
  return `native.${bytesToBase64url(bytes)}`
}

/**
 * Pack two uint128 gas values into a single bytes32 for ERC-4337 v0.7.
 * High 128 bits = verificationGasLimit, low 128 bits = callGasLimit.
 */
function packGasLimits(verificationGasLimit: bigint, callGasLimit: bigint): string {
  const mask = (1n << 128n) - 1n
  const packed = (verificationGasLimit & mask) << 128n | (callGasLimit & mask)
  return '0x' + packed.toString(16).padStart(64, '0')
}

/**
 * Pack maxPriorityFeePerGas and maxFeePerGas into a bytes32 for ERC-4337 v0.7.
 * High 128 bits = maxPriorityFeePerGas, low 128 bits = maxFeePerGas.
 */
function packGasFees(maxPriorityFeePerGas: bigint, maxFeePerGas: bigint): string {
  const mask = (1n << 128n) - 1n
  const packed = (maxPriorityFeePerGas & mask) << 128n | (maxFeePerGas & mask)
  return '0x' + packed.toString(16).padStart(64, '0')
}

/** The tip used when the node's own suggestion cannot be read: 0.001 gwei, Base's usual. */
export const L1_LANE_FALLBACK_TIP = 1_000_000n

/**
 * The op's price on the unsponsored mainnet lane (`preVerificationGas:
 * 'l1-fee'`): 2 × the latest base fee + the node's tip. The lane refuses a
 * price under the base fee (`fee_too_low`), and `eth_gasPrice` (base fee + a
 * small tip) falls under it when the base fee rises before the plane checks,
 * hence the doubled base fee. ethers' `getFeeData` substitutes 1 gwei for the
 * tip when `eth_maxPriorityFeePerGas` fails, which the lane's 1 gwei cap
 * refuses (`fee_too_high`), so its tip is never used: the base fee is
 * recovered from its `maxFeePerGas = 2 × base + tip`, and the tip is
 * `eth_gasPrice` minus the base fee (op-geth's suggestion), else
 * `L1_LANE_FALLBACK_TIP`.
 */
export function l1LaneGasPrice(fee: {
  gasPrice: bigint | null
  maxFeePerGas: bigint | null
  maxPriorityFeePerGas: bigint | null
}): bigint {
  if (fee.maxFeePerGas === null || fee.maxPriorityFeePerGas === null) return fee.gasPrice ?? 1_000_000_000n
  const base = (fee.maxFeePerGas - fee.maxPriorityFeePerGas) / 2n
  const tip = fee.gasPrice !== null && fee.gasPrice > base ? fee.gasPrice - base : L1_LANE_FALLBACK_TIP
  return 2n * base + tip
}

/**
 * `prefundCheck`'s stand-in for an `'l1-fee'` op's preVerificationGas: the L1
 * data fee of a bind (a few kilobytes of proof) at Base's prices is far under
 * it, so the figure errs high.
 */
export const L1_PVG_ALLOWANCE = 500_000n

/** `NativeAccountProvider.prefundCheck`: what an unsponsored op may take from the account, and what it holds. */
export interface PrefundCheck {
  account: string
  deployed: boolean
  /** Wei: the EntryPoint's prefund for the op at today's price. */
  required: bigint
  /** Wei: the account's balance plus its EntryPoint deposit. */
  available: bigint
}
