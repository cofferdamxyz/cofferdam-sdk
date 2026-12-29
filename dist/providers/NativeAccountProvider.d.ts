import { type TransactionReceipt } from 'ethers';
import { type AccountSuccession } from '../identity/succession.js';
import { type PasskeySigner, type P256PublicKey } from '../identity/passkey.js';
import { type SessionSigner } from '../identity/sessionKey.js';
import { type Permission } from './permission.js';
import type { AuthorityKind, AuthorityState, AuthorityTier, CofferdamProvider, DeviceCapability, EnrollFirstPasskeyOptions, NetworkMode, PasskeyEnrollmentResult, SignInPolicy, SignInResponse } from '../types.js';
export { SignInRejected } from './MockProvider.js';
/**
 * Client-side mirror of the on-chain `MAX_PASSKEYS` cap (AuthorityManagerBase).
 * The contract is the real enforcer; this lets the UI fail fast without gas.
 */
export declare const MAX_PASSKEYS = 3;
/** A single entry in the account's on-chain authority registry. */
export interface AuthorityRecord {
    /** Index in the registry — the `authorityId` used to sign / revoke. */
    id: number;
    /** Authority module contract address. */
    module: string;
    /** Trust tier of this authority. */
    tier: AuthorityTier;
    /** Best-effort authority kind for UI labelling. */
    kind: AuthorityKind;
    /** False once revoked. */
    active: boolean;
    /** True when the module is the configured passkey module (a device passkey). */
    isPasskey: boolean;
    /** True when this record's config matches THIS provider's signer public key. */
    isSelf: boolean;
    /** Opaque per-account authority config blob (abi.encode(qx,qy) for passkeys). */
    config: string;
    /**
     * Unix seconds when this High leaves probation (decision 0023), read from the
     * account's `probationEndsAt`; `null` when the authority is not probationary
     * (genesis, first or recovered High, every other tier) or the account is not
     * deployed. A probationary High may transact at once but cannot add or revoke
     * authorities until this time; compare it to the clock, never to a local
     * "added" date.
     */
    probationEndsAt: number | null;
}
/**
 * Thrown client-side before submitting a 4th passkey, mirroring the contract's
 * `PasskeyCapReached` revert so the UI can fail fast without spending gas.
 */
export declare class PasskeyCapReachedError extends Error {
    constructor(message?: string);
}
export type { SessionSigner } from '../identity/sessionKey.js';
/**
 * Genesis (authority 0) lane for the account. Defaults to the High-tier passkey
 * (sovereign-first onboarding). Set `{ kind: 'session', ... }` to bootstrap the
 * account from a web2 login via a server-held session signer — the legacy-auth
 * bridge (`SessionKeyAuthority`). This is what maps "any login credential" to an
 * on-chain account.
 */
export type GenesisAuthorityConfig = {
    kind: 'passkey';
} | {
    /** Bootstrap from a web2 login via a server session signer. */
    kind: 'session';
    /** `SessionKeyAuthority` module address (deployed at `tier`). */
    module: string;
    /**
     * Tier the module was deployed at. `low_untrusted` (password / OAuth) is
     * confined to first-passkey enrolment and locked out by the ratchet;
     * `low_managed` (Polis SSO) coexists with a later passkey.
     */
    tier: 'low_untrusted' | 'low_managed';
    /** Server-held session signer (an ethers `Wallet` works). */
    sessionSigner: SessionSigner;
    /** Optional UI label; defaults from `tier` (password / polis_sso). */
    authorityKind?: AuthorityKind;
};
export interface NativeAccountProviderConfig {
    /** Consumer-app identifier (e.g. 'offshoresync'). */
    scope: string;
    /** Per-scope salt for pseudonym derivation. Defaults to a value from `scope`. */
    scopeSalt?: string;
    /** RPC URL of the Base node. Local default: 'http://127.0.0.1:8545' (base-anvil). */
    rpcUrl: string;
    /** Chain id. base-anvil = 31337; Base Sepolia = 84532; Base mainnet = 8453. */
    chainId: number;
    contracts: {
        /** `CofferdamAccountFactory4337` address. */
        factory: string;
        /** `WebAuthnPasskeyAuthority` (High-tier) module address. */
        passkeyModule: string;
        /** The generation's paymaster address. Required for sponsored (gasless) txs.
         *  It sponsors only ops its relayer submits (`relayerUrl`, or the local
         *  self-bundling key); on mainnet, the Safe-owned `CofferdamRelayPaymaster`
         *  (workspace decision 0101). */
        paymaster?: string;
        /**
         * The ERC-4337 EntryPoint of the factory's generation (workspace decision
         * 0114: v0.7 for Base Sepolia's first generation, v0.9 from then on).
         * Omitted, it is read once from the factory's `ENTRY_POINT()`, which every
         * account of that factory pins; given, it must be the same (checked on the
         * first op).
         */
        entryPoint?: string;
        /**
         * `NullifierRegistry` address. When set, `signIn()` reads
         * `isAccountBound(account)` and signs that answer into the `csa1:` token as
         * `verified`. Without it `verified` is always false.
         */
        nullifierRegistry?: string;
    };
    /** Stable per-user id → deterministic CREATE2 salt (and PoC passkey). */
    userId?: string;
    /**
     * Pluggable passkey signer. Defaults to a deterministic software signer keyed
     * on `userId` (PoC). Swap for a hardware/WebAuthn signer in production. In the
     * session-genesis lane this is the FUTURE upgrade passkey (used by
     * `enrollFirstPasskey`).
     */
    signer?: PasskeySigner;
    /**
     * Genesis authority lane. Omit (or `{ kind: 'passkey' }`) for the High-tier
     * passkey default; set `{ kind: 'session', ... }` to map a web2 login onto the
     * account via the `SessionKeyAuthority` legacy-auth bridge.
     */
    genesisAuthority?: GenesisAuthorityConfig;
    /**
     * The genesis authority's permission (decision 0016). A High (passkey)
     * genesis carries none; a Partner or Managed genesis needs the grant the
     * account will enforce. It is part of the CREATE2 address.
     */
    genesisPermission?: Permission;
    /**
     * The plane's UserOperation relay (cofferdam-api base URL). Signed ops are
     * POSTed to `/v1/aa/user-operation`; the relayer submits `handleOps` with
     * its own funded key and the paymaster refunds it. A not-yet-deployed
     * account is created by its first op (`initCode`), so no client ever needs
     * a funded key. This is the production path.
     */
    relayerUrl?: string;
    /** `fetch` used for the relay (tests inject one). Defaults to global fetch. */
    fetch?: typeof fetch;
    /**
     * PoC deployer key for local chains and tests: deploys through the factory
     * directly and self-bundles ops into `handleOps`. NEVER ship this in a
     * client — production uses `relayerUrl`.
     */
    deployerPrivateKey?: string;
    /**
     * Authority id this provider's signer occupies on the account. The bootstrap
     * passkey is id 0 (the default). A backup device should set this, pass
     * `authorityId` per tx, or call `resolveOwnAuthorityId()` to discover it.
     */
    authorityId?: number | undefined;
    /**
     * Override the counterfactual account address. A backup device does NOT derive
     * the account (its key differs from the bootstrap key); it is told the
     * canonical address out-of-band (the QR handoff / reconciliation flow) and
     * passes it here so all reads/txs target the shared account.
     */
    accountAddress?: string;
    /** Sponsor user txs via the paymaster. Default: true when `paymaster` is set. */
    usePaymaster?: boolean;
    /** Deploy the account during `signIn()` if not yet on-chain (needs deployer key). */
    autoDeploy?: boolean;
    /** Gas limit for AA txs when estimation is skipped/fails. Default 20_000_000. */
    defaultGasLimit?: bigint;
    /**
     * The op's `preVerificationGas`. Default `0n`, which the sponsored Base
     * Sepolia relay accepts. `'l1-fee'` estimates it from Base's GasPriceOracle so
     * the op repays the bundle's L1 data fee, as the plane's unsponsored mainnet
     * test relay requires (`preVerificationGas.ts`); it needs an OP Stack chain
     * (Base, Base Sepolia or a fork). A bigint is sent as is.
     */
    preVerificationGas?: bigint | 'l1-fee' | undefined;
    /** How long to wait for a relayed op's receipt before `UserOperationFailedError('unknown')`. Default 120 s. */
    receiptTimeoutMs?: number | undefined;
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
    builderCodes?: readonly string[] | undefined;
    latencyMs?: number;
}
/** Parameters for an account-routed transaction. */
/** One call of a batch (`NativeAccountProvider.sendBatch`). */
export interface NativeBatchCall {
    to: string;
    data?: string | undefined;
    value?: bigint | undefined;
}
/** What a batch takes besides its calls: the same overrides as `NativeTxRequest`. */
export type NativeBatchOptions = Omit<NativeTxRequest, 'to' | 'data' | 'value'>;
/**
 * The account's `executeBatch(targets, values, data)` calldata for `calls`, in order. The account runs them in one
 * transaction and reverts all of them when any reverts (`CofferdamAccount4337.executeBatch`).
 */
export declare function encodeExecuteBatch(calls: readonly NativeBatchCall[]): string;
export interface NativeTxRequest {
    to: string;
    data?: string;
    value?: bigint;
    /** Override gas limit; otherwise the provider's `defaultGasLimit`. */
    gasLimit?: bigint;
    /** Override paymaster sponsorship for this tx. Defaults to provider setting. */
    usePaymaster?: boolean;
    /**
     * Authority id whose passkey signs this tx. Defaults to the provider's
     * configured `authorityId` (0 for the bootstrap device).
     */
    authorityId?: number | undefined;
}
export declare class NativeAccountProvider implements CofferdamProvider {
    readonly mode: NetworkMode;
    private readonly config;
    private readonly chainProvider;
    private readonly signer;
    private cachedPublicKey;
    private cachedAddress;
    private cachedSessionSignerAddress;
    private cachedEntryPoint;
    private readonly pinnedAddress;
    constructor(config: NativeAccountProviderConfig);
    signIn(policy: SignInPolicy): Promise<SignInResponse>;
    /** The sign-in itself. `session` replaces `policy.session`, which is not read again. */
    private signInWith;
    /**
     * The signer for one device-bound session. With a PRF request the signer can
     * evaluate, this is a signer made for that one call: it signs and evaluates
     * in one prompt, hands the output to `onPrf` and gives back only the
     * signature. The public key is passed on as the signer returned it, so the
     * signer must not put an output there (`PasskeySigner.publicKey`).
     */
    private sessionSigner;
    signOut(): void;
    getAuthorityState(): Promise<AuthorityState>;
    deviceCapability(): DeviceCapability;
    /** The counterfactual smart-account address for the configured user. */
    getAccountAddress(): Promise<string>;
    /** Whether the smart account has been deployed on-chain. */
    isDeployed(): Promise<boolean>;
    /**
     * Deploy the counterfactual account (idempotent) and return its address.
     * With `relayerUrl` the deployment IS the first sponsored UserOp: a no-op
     * self-call whose `initCode` makes the EntryPoint create the account, paid by
     * the paymaster. With `deployerPrivateKey` (PoC) the factory is called
     * directly from that funded key.
     */
    ensureDeployed(): Promise<string>;
    /**
     * The factory call that deploys this account, for a batch another account
     * sends: the generation move deploys the new account from the old one in
     * its one op (workspace decision 0114, `buildGenerationMove`'s `deploy`).
     * `deployAccount` is open and idempotent, so whoever calls it deploys the
     * same account, and a second call is a no-op. Reads the passkey's public key
     * only: no prompt.
     */
    deploymentCall(): Promise<NativeBatchCall>;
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
    prefundCheck(opts?: {
        gasLimit?: bigint;
        preVerificationGasAllowance?: bigint;
    }): Promise<PrefundCheck>;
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
    sendTransaction(req: NativeTxRequest): Promise<TransactionReceipt>;
    /**
     * `sendTransaction` for several calls in one UserOperation: the callData is
     * `account.executeBatch(targets, values, data)` (`encodeExecuteBatch`), so
     * the calls land in one transaction, in order, or none does. Same signing,
     * sponsorship, relay and receipt rules as `sendTransaction`.
     */
    sendBatch(calls: readonly NativeBatchCall[], opts?: NativeBatchOptions): Promise<TransactionReceipt>;
    /**
     * Signs and submits one UserOperation whose callData is `callData` (an
     * `execute` or `executeBatch`), followed by the builder-code suffix (the
     * app's codes, then Cofferdam's; decision 0122). Every op this provider
     * sends goes through here.
     */
    private sendCallData;
    /**
     * Enumerate the account's on-chain authority registry: every device passkey
     * (High), Partner passkey and managed/Self authority, with each High's
     * `probationEndsAt`. Skips never-populated (`None`) slots. On a counterfactual (not-yet-deployed) account, returns the single
     * bootstrap passkey at id 0.
     */
    listAuthorities(): Promise<AuthorityRecord[]>;
    /**
     * Resolve the authority id whose config matches THIS provider's signer public
     * key. The bootstrap device is id 0; a backup device discovers its own id
     * (1/2) here so it can sign management txs. Throws if the key is not an active
     * authority on the account.
     */
    resolveOwnAuthorityId(): Promise<number>;
    /**
     * Add a backup device passkey as a new High-tier authority via a self-call to
     * `addAuthority`, authorised by `authorityId` (a High signer; default the
     * provider's). Fails fast with `PasskeyCapReachedError` if already at the cap.
     */
    addBackupPasskey(pub: P256PublicKey, opts?: {
        authorityId?: number;
    }): Promise<TransactionReceipt>;
    /**
     * Revoke (deactivate) an authority by id via a self-call to `revokeAuthority`,
     * authorised by `authorityId` (a High signer; default the provider's). The
     * contract decrements `passkeyCount` if the target was an active passkey.
     */
    revokeAuthority(targetId: number, opts?: {
        authorityId?: number;
    }): Promise<TransactionReceipt>;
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
    enrollFirstPasskey(_opts?: EnrollFirstPasskeyOptions): Promise<PasskeyEnrollmentResult>;
    /**
     * Sign the succession statement as this (previous-generation) account:
     * `successor`, the same passkey's account under `successorFactory`,
     * succeeds it. The configured authority (a High passkey; the genesis one,
     * for the plane's same-passkey check) signs the statement's digest through
     * the account's ERC-1271 wrapping (`replaySafeHash`). The passkey lane only.
     */
    signSuccession(o: {
        successor: string;
        successorFactory: string;
        issuedAt?: number;
    }): Promise<{
        statement: AccountSuccession;
        signature: string;
    }>;
    /**
     * The EntryPoint of the factory's generation: `contracts.entryPoint` when
     * given, which must equal the factory's, else the factory's `ENTRY_POINT()`
     * (decision 0114). Read once; a failed read is retried on the next call.
     */
    entryPointAddress(): Promise<string>;
    private salt;
    private publicKey;
    /** Genesis authority module address (passkey module or session module). */
    private genesisModule;
    /** Resolve (and cache) the server session-signer address. */
    private sessionSignerAddress;
    /**
     * Genesis authority config blob: `abi.encode(qx, qy)` for the passkey lane, or
     * `abi.encode(sessionSigner)` for the web2-credential (session) lane.
     */
    private bootstrapConfig;
    /** The descriptor for the configured genesis authority. */
    private genesisDescriptor;
    /** Sign an account digest with the genesis authority's inner signature. */
    private signInner;
    /**
     * Session-lane attestation: an ECDSA envelope signed by the server session
     * signer over the security-relevant sign-in fields. Honest about its origin
     * (the legacy-auth bridge vouched), distinct from the P-256 `csa1:` passkey
     * attestation. Format: `csa-sess1.<base64url(json)>.<0x sig>`.
     */
    private signSessionModeAttestation;
    /**
     * `NullifierRegistry.isAccountBound(account)`: whether a Self.xyz passport is
     * bound to this account on-chain. False when no registry address is
     * configured or the read fails, so a verifier is never told more than the
     * chain says.
     */
    isAccountBound(accountAddress?: string): Promise<boolean>;
    private enforcePolicy;
}
/** The tip used when the node's own suggestion cannot be read: 0.001 gwei, Base's usual. */
export declare const L1_LANE_FALLBACK_TIP = 1000000n;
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
export declare function l1LaneGasPrice(fee: {
    gasPrice: bigint | null;
    maxFeePerGas: bigint | null;
    maxPriorityFeePerGas: bigint | null;
}): bigint;
/**
 * `prefundCheck`'s stand-in for an `'l1-fee'` op's preVerificationGas: the L1
 * data fee of a bind (a few kilobytes of proof) at Base's prices is far under
 * it, so the figure errs high.
 */
export declare const L1_PVG_ALLOWANCE = 500000n;
/** `NativeAccountProvider.prefundCheck`: what an unsponsored op may take from the account, and what it holds. */
export interface PrefundCheck {
    account: string;
    deployed: boolean;
    /** Wei: the EntryPoint's prefund for the op at today's price. */
    required: bigint;
    /** Wei: the account's balance plus its EntryPoint deposit. */
    available: bigint;
}
//# sourceMappingURL=NativeAccountProvider.d.ts.map