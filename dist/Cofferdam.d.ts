import type { CofferdamConfig, EnrollmentLane, NetworkMode, PasskeyEnrollmentResult, SignInPolicy, SignInResponse } from './types.js';
export declare class Cofferdam {
    readonly scope: string;
    readonly scopeDisplayName: string;
    readonly scopeIcon: string | undefined;
    readonly network: NetworkMode;
    readonly defaultPolicy: SignInPolicy;
    private readonly provider;
    private currentSession;
    constructor(config: CofferdamConfig);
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
    signIn(opts?: {
        policy?: SignInPolicy | undefined;
    }): Promise<SignInResponse>;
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
    upgradeToPasskey(opts?: {
        lane?: EnrollmentLane;
    }): Promise<PasskeyEnrollmentResult>;
    /**
     * Record that the user declined the passkey upgrade. The AA stays
     * counterfactual and is re-prompted on a later sign-in (retired ratchet model).
     * A no-op once the user is already `enrolled`.
     */
    declinePasskeyUpgrade(): Promise<void>;
    /** Attach the orchestration-derived upgrade directive to a fresh session. */
    private withUpgradeDirective;
    /** Return the current in-memory session, or null if not signed in. */
    getSession(): SignInResponse | null;
    /** Clear the in-memory session and let the provider release any state. */
    signOut(): void;
}
//# sourceMappingURL=Cofferdam.d.ts.map