// Top-level Cofferdam SDK class — the framework-agnostic entry point.
//
// Wraps a CofferdamProvider (MockProvider, LocalChainProvider or
// NativeAccountProvider). Consumer apps construct one instance per scope and
// reuse it across the session.

import {
  authorityStateFromResponse,
  chooseEnrollmentLane,
  DEFAULT_DEVICE_CAPABILITY,
  evaluateUpgrade,
  nextMigrationStatus,
  PasskeyUpgradeUnsupportedError,
} from './identity/authority.js'
import { wipeBytes } from './identity/passkey.js'
import { MockProvider } from './providers/MockProvider.js'
import type {
  CofferdamConfig,
  CofferdamProvider,
  EnrollmentLane,
  NetworkMode,
  PasskeyEnrollmentResult,
  SignInPolicy,
  SignInResponse,
  SignInSessionRequest,
} from './types.js'

/**
 * The policy a provider gets from `Cofferdam.signIn`. A session request that has
 * a `prf` property, whatever it holds, is rebuilt from its named fields without
 * it; `audience` and `ttlMs` are then present, as `undefined` when not given.
 * One without it is passed on as the caller's own object. Never changes the
 * caller's object.
 */
function withoutPrfRequest(policy: SignInPolicy): SignInPolicy {
  const requested = policy.session
  if (!requested || !('prf' in requested)) return policy
  const { tier, deviceKey, audience, ttlMs } = requested
  // `satisfies`: a field the type gains must be named here too.
  const session = { tier, deviceKey, audience, ttlMs } satisfies Record<
    Exclude<keyof SignInSessionRequest, 'prf'>,
    unknown
  >
  return { ...policy, session }
}

/** Every field of a sign-in answer but `prf`. The type check fails when one is missing. */
const ANSWER_FIELDS = Object.keys({
  appPseudonym: true,
  accountAddress: true,
  verified: true,
  verifiedClaims: true,
  scopeKey: true,
  sessionToken: true,
  attestation: true,
  authority: true,
  migrationStatus: true,
  accountDeployed: true,
  upgrade: true,
} satisfies Record<Exclude<keyof SignInResponse, 'prf'>, true>)

/**
 * The provider's own answer when it has no `prf` property. With one, whatever
 * it holds, a plain object without it: every named field, inherited or not, and
 * the extra fields that are own and enumerable, each read once. The prototype,
 * symbol keys and other extra fields are not carried over; nested objects are
 * shared. Only the `prf` property is looked at, and only now: an output in
 * another field, or one added to the answer later, is not removed.
 */
function withoutPrfOutput(response: SignInResponse): SignInResponse {
  if (!('prf' in response)) return response
  const output = response.prf
  wipeBytes(output?.first)
  const answer = response as unknown as Record<string, unknown>
  const rest: Record<string, unknown> = {}
  for (const name of new Set([...ANSWER_FIELDS, ...Object.keys(response)])) {
    if (name !== 'prf' && name in response) rest[name] = answer[name]
  }
  return rest as unknown as SignInResponse
}

export class Cofferdam {
  readonly scope: string
  readonly scopeDisplayName: string
  readonly scopeIcon: string | undefined
  readonly network: NetworkMode
  readonly defaultPolicy: SignInPolicy

  private readonly provider: CofferdamProvider
  private currentSession: SignInResponse | null = null

  constructor(config: CofferdamConfig) {
    this.scope = config.scope
    this.scopeDisplayName = config.scopeDisplayName
    this.scopeIcon = config.scopeIcon
    this.network = config.network ?? 'mock'
    this.defaultPolicy = config.policy ?? {}

    if (config.provider) {
      this.provider = config.provider
    } else if (this.network === 'mock') {
      this.provider = new MockProvider({ scope: this.scope })
    } else {
      throw new Error(
        `[cofferdam-sdk] network='${this.network}' has no built-in provider in this version. ` +
          `Pass a custom provider via config.provider. ` +
          `(LocalChainProvider lands in Phase α-2; TestnetProvider in α-3; ProductionProvider in β.)`,
      )
    }
  }

  /**
   * Begin a sign-in flow. In α-1 this resolves in-process via the MockProvider;
   * in later phases it opens the Cofferdam mobile app via deep-link and waits
   * for the return callback.
   *
   * The answer stays in memory as the current session, so a passkey's PRF
   * output does not belong in it (`SignInResponse.prf`). A `policy.session.prf`
   * that is there when this is called is not passed on: the request works only
   * on `NativeAccountProvider.signIn`, called directly. A `prf` property that an
   * answer arrives with is removed, and its array overwritten. That covers one
   * mistake, not every one: the rules a provider has to keep are at
   * `CofferdamProvider.signIn`, and the SDK does not check them.
   */
  async signIn(opts?: { policy?: SignInPolicy | undefined }): Promise<SignInResponse> {
    const policy: SignInPolicy = {
      ...this.defaultPolicy,
      ...(opts?.policy ?? {}),
    }
    const result = withoutPrfOutput(await this.provider.signIn(withoutPrfRequest(policy)))
    this.currentSession = await this.withUpgradeDirective(result, policy)
    return this.currentSession
  }

  /**
   * Run the retired consumer password→passkey migration (code debt; decision
   * 0016 replaced it with the co-signed `enrollFirstHigh`). Enrols the FIRST device passkey for an untrusted low-tier
   * session, deploying the counterfactual AA and firing the one-way ratchet.
   *
   * Throws (via the provider's `enrollFirstPasskey` → `assertCanEnrollFirstPasskey`)
   * when the ratchet has already fired, the session is already high-tier, or the
   * authority is a managed Polis-SSO authority. Throws
   * `PasskeyUpgradeUnsupportedError` when the provider cannot enrol or no lane is
   * viable on this device.
   */
  async upgradeToPasskey(opts?: { lane?: EnrollmentLane }): Promise<PasskeyEnrollmentResult> {
    const session = this.currentSession
    if (!session) {
      throw new Error('[cofferdam-sdk] upgradeToPasskey: call signIn() first.')
    }
    const provider = this.provider
    if (!provider.enrollFirstPasskey) {
      throw new PasskeyUpgradeUnsupportedError(
        `[cofferdam-sdk] provider (mode='${provider.mode}') does not implement passkey enrolment.`,
      )
    }
    const capability = provider.deviceCapability?.() ?? DEFAULT_DEVICE_CAPABILITY
    const lane =
      opts?.lane ??
      chooseEnrollmentLane(capability, {
        allowInBrowserPasskey: this.defaultPolicy.allowInBrowserPasskey,
      })
    if (!lane) throw new PasskeyUpgradeUnsupportedError()

    // The provider (and ultimately the on-chain validator) enforce the ratchet;
    // enrollFirstPasskey throws if the AA is not in an upgradable state.
    const result = await provider.enrollFirstPasskey({ lane })
    this.currentSession = {
      ...session,
      accountAddress: result.accountAddress,
      authority: result.authority,
      migrationStatus: result.migrationStatus,
      accountDeployed: result.accountDeployed,
      upgrade: null,
    }
    return result
  }

  /**
   * Record that the user declined the passkey upgrade. The AA stays
   * counterfactual and is re-prompted on a later sign-in (retired ratchet model).
   * A no-op once the user is already `enrolled`.
   */
  async declinePasskeyUpgrade(): Promise<void> {
    const session = this.currentSession
    if (!session) return
    await this.provider.declineMigration?.()
    this.currentSession = {
      ...session,
      migrationStatus: nextMigrationStatus(session.migrationStatus ?? 'pending', 'declined'),
      upgrade: null,
    }
  }

  /** Attach the orchestration-derived upgrade directive to a fresh session. */
  private async withUpgradeDirective(
    result: SignInResponse,
    policy: SignInPolicy,
  ): Promise<SignInResponse> {
    // Providers that predate the tiered-authority model omit `authority`.
    if (!result.authority) return result
    const state =
      (await this.provider.getAuthorityState?.()) ?? authorityStateFromResponse(result)
    const capability = this.provider.deviceCapability?.() ?? DEFAULT_DEVICE_CAPABILITY
    const upgrade = evaluateUpgrade(state, capability, {
      allowInBrowserPasskey: policy.allowInBrowserPasskey,
    })
    return { ...result, upgrade }
  }

  /** Return the current in-memory session, or null if not signed in. */
  getSession(): SignInResponse | null {
    return this.currentSession
  }

  /** Clear the in-memory session and let the provider release any state. */
  signOut(): void {
    this.currentSession = null
    this.provider.signOut?.()
  }
}
