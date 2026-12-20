// Auth state machine actor.
//
// Mirrors the RN/Flutter controller step-for-step. Single in-flight refresh
// dedup via stored `Task<Session, Error>?`. JWT signature verification fires
// ONLY on refresh-completion + `hasValidSession()` — NOT on every `getToken()`.

import Foundation

/// What `verifyEmail` reports.
public struct EmailVerificationResult: Sendable, Equatable {
    /// The verified address, when the API names it.
    public let email: String?
    /// The address was verified before this call.
    public let alreadyVerified: Bool
    /// The verification was the first proof of the address and carried no
    /// matching binding (another device): every credential set before it ended,
    /// the registration password included. Tell the user to set a new password.
    public let credentialsReset: Bool
}

public actor RakomiAuthController {
    public nonisolated let configuration: RakomiAuthConfiguration
    public nonisolated let adapter: any RakomiNativeAdapter
    // Internal — not part of the public API surface. `httpClient` and
    // `jwksCache` are used only within this module. The public
    // JWKS-invalidation seam consumers need is the wrapper
    // `invalidateJWKS()` below (and `RakomiAuth.invalidateJWKS()`), which
    // stays public without needing these properties exposed.
    nonisolated let httpClient: HTTPClient
    public nonisolated let oauthStore: OAuthStateStore
    nonisolated let jwksCache: JWKSCache
    /// The key-set session this controller built (`nil` when one was passed in);
    /// ended on deinit, since a URLSession keeps its delegate until invalidated.
    /// Only `jwksCache` uses it, and nothing outside the controller keeps
    /// `jwksCache`; a cache that outlives its controller must take this over.
    private nonisolated let ownedJWKSSession: URLSession?
    nonisolated let metadataCache: AuthorizationServerMetadataCache

    private var current: AuthState = .loading
    /// The sign-up flow's registering-browser bindings; memory only.
    private var signupBindings = SignupBindings()
    private var inFlightRefresh: Task<Session, Error>?
    /// The session epoch `inFlightRefresh` is for: a refresh of an ended session (one a sign-out
    /// stopped waiting for) is never shared with a later session.
    private var inFlightRefreshEpoch: UInt64?
    private var clockSkewMs: Int = 0
    private var hydrated: Bool = false
    private var hydrationTask: Task<Void, Never>?
    /// Set when a hydration pass stopped at a denied biometric prompt, so the
    /// next `hydrate()` (typically from `unlockWithBiometric`) runs again.
    private var hydrationBlockedByBiometric: Bool = false
    /// When the biometric lock last succeeded. Only read while
    /// `configuration.requireBiometricUnlock` is on.
    private var lastBiometricUnlockAt: Date?
    /// Set only for the duration of `hydrateAfterBiometricUnlock()`, so the
    /// unlock prompt carries that hydration through even with a zero
    /// `freshAuthWindow`.
    private var pendingBiometricUnlock: Bool = false

    // ── DPoP-on-refresh ──
    // ONE session-scoped DPoP handle (one keypair) for the life of the
    // authenticated session. Created at issuance so the server binds
    // `dpop_jkt` to the key it sees at sign-in, then re-used on EVERY refresh — a
    // fresh key on refresh would be a `jkt` mismatch → mass-lockout, the exact
    // failure this design prevents. The key and the bound `jkt` are stored while the
    // session is bound, so a restart restores them (`enableDpop`). `nil` ⇒ DPoP not
    // enabled by the app: a session that was never bound refreshes as plain Bearer; a
    // stored session that IS bound is never refreshed without it.
    private var dpopSession: DpopSession?
    /// Set when a session ends: its key must not bind the next one (rotated at the next sign-in).
    private var dpopKeyNeedsRotation = false
    /// Lazily-built production transport over the long-lived `HTTPClient`.
    private lazy var dpopTransport: any DpopRefreshTransport =
        HTTPClientDpopRefreshTransport(httpClient: httpClient)
    /// Delays between Bearer refresh attempts after a transient failure.
    private var refreshBackoff: [TimeInterval] = refreshBackoffSeconds
    /// Delays between attempts at ending the server session at sign-out.
    private var signOutBackoff: [TimeInterval] = signOutBackoffSeconds
    /// While set and in the future, a refresh does not reach the network: the
    /// server asked for a pause with `Retry-After`, and the held transient error
    /// is returned instead.
    private var refreshNotBefore: Date?
    private var refreshHeldError: SdkError?
    /// Set when a hydration pass stopped at a transient refresh failure (the
    /// stored credential is kept), so the next `hydrate()` runs again.
    private var hydrationBlockedByTransientRefresh: Bool = false
    /// Set when a hydration stopped at a refused publishable key (the stored
    /// credential is kept), so the next `hydrate()` runs again.
    private var hydrationBlockedByConfig: Bool = false
    /// Advanced whenever the stored session ends or is replaced (sign-out, a
    /// local clear, a new sign-in). A refresh captures it when it starts; one
    /// that finds it moved on when the server answers does not write its
    /// rotated token, does not emit `authenticated` and revokes what it got.
    private var sessionEpoch: UInt64 = 0
    /// Advanced by an explicit end only (`signOut()`), never by a refresh that
    /// ended the previous session. A sign-in that sees it move while it verifies
    /// is refused; one that sees only the epoch move (the previous session's
    /// refresh failed meanwhile) goes on.
    private var explicitEnds: UInt64 = 0
    /// Local ends of the stored session in progress (a sign-out or a hydration
    /// reading the session it ends, a clear deleting it), and the sign-ins
    /// waiting for them: a sign-in writes its session only once none runs, so
    /// the end of the previous session reads, deletes and revokes nothing of
    /// the new one.
    private var localEndsInProgress = 0
    private var localEndWaiters: [CheckedContinuation<Void, Never>] = []
    /// Sign-outs running: no refresh starts meanwhile (it could still read the
    /// token the sign-out is about to end).
    private var signOutsInProgress = 0
    /// How ending the tokens of a refresh that outlived its session went, by
    /// the epoch the refresh was for: a sign-out that ended that epoch reports
    /// it, since the server may have rotated to those tokens.
    private var lateRefreshEnd: (epoch: UInt64, end: SignOutResult.ServerSession)?
    /// The epoch of the refresh in flight once it has sent its token (reset when a refresh starts).
    /// A sign-out waits only for a refresh that did (one stopped at the biometric prompt or in a
    /// Retry-After pause has sent nothing).
    private var refreshSentForEpoch: UInt64?
    /// How long a sign-out waits for the answer of a refresh that sent its token; past it the
    /// end is `.notConfirmed` (`refresh_outcome_unknown`), so a hung connection never holds it.
    var signOutRefreshWait: TimeInterval = 10

    /// The session epoch, for tests that must wait for a sign-out to start.
    var sessionEpochForTesting: UInt64 { sessionEpoch }

    func setSignOutRefreshWait(_ seconds: TimeInterval) {
        signOutRefreshWait = seconds
    }
    /// Counts refresh answers that carried tokens. Hydration compares it to
    /// tell "the server answered but the tokens are unusable" (the rotated
    /// token is stored and must go) from a refresh that never succeeded.
    private var refreshTokensReceived: UInt64 = 0
    /// The access token of the last refresh answer, kept until it is verified,
    /// so hydration can end the server session of an answer it cannot use.
    private var lastRefreshedAccessToken: String?

    // One fan-out per surface. Reading `stateStream`/`eventStream` returns a
    // FRESH stream each time, so two consumers never split one sequence between
    // them — see Internal/Broadcaster.swift for what that used to cost.
    private nonisolated let stateBroadcaster = Broadcaster<AuthState>(
        replaysLatest: true,
        bufferSize: 8,
        initial: .loading
    )
    private nonisolated let eventBroadcaster = Broadcaster<AuthEvent>(
        replaysLatest: false,
        bufferSize: 64
    )

    /// A new subscription to the auth-state sequence, starting with the state
    /// that is current at the moment of subscription.
    public nonisolated var stateStream: AsyncStream<AuthState> { stateBroadcaster.subscribe() }

    /// A new subscription to the event sequence. Events are not replayed; a
    /// subscriber sees what happens from here on.
    public nonisolated var eventStream: AsyncStream<AuthEvent> { eventBroadcaster.subscribe() }

    public init(
        configuration: RakomiAuthConfiguration,
        adapter: any RakomiNativeAdapter
    ) {
        self.init(configuration: configuration, adapter: adapter, jwksSession: nil)
    }

    /// `jwksSession` replaces the pinned key-set session, `apiSession` the pinned
    /// API session (tests only).
    init(
        configuration: RakomiAuthConfiguration,
        adapter: any RakomiNativeAdapter,
        jwksSession: URLSession?,
        apiSession: URLSession? = nil,
        oauthFlowStorage: (any OAuthFlowStorage)? = nil
    ) {
        self.configuration = configuration
        self.adapter = adapter
        self.httpClient = HTTPClient(
            baseURL: configuration.apiBaseURL,
            publishableKey: configuration.publishableKey,
            certificateFingerprints: configuration.certificateFingerprints,
            session: apiSession
        )

        // KeychainStorage created here for OAuth state + JWKS cache.
        let storage = KeychainStorage(accessGroup: configuration.keychainAccessGroup)
        self.oauthStore = OAuthStateStore(flowStorage: oauthFlowStorage ?? storage)
        self.metadataCache = AuthorizationServerMetadataCache(
            httpClient: self.httpClient,
            issuer: configuration.issuer,
            discoveryOrigin: IssuerDiscovery.discoveryOrigin(
                for: configuration.issuer,
                apiBaseURL: configuration.apiBaseURL
            )
        )
        let keySetSession =
            jwksSession
            ?? makeRakomiURLSession(certificateFingerprints: configuration.certificateFingerprints)
        self.ownedJWKSSession = jwksSession == nil ? keySetSession : nil
        // The JWKS fetch MUST be pinned on the same fingerprints as the API
        // calls, so the session is passed in explicitly and never left to a
        // pinning-free default: a key set fetched over an unpinned connection
        // would make a forged token verify, defeating the point of pinning.
        self.jwksCache = JWKSCache(
            storage: storage,
            tenantId: configuration.tenantId,
            source: configuration.jwksURL.map { JWKSSource.url($0) }
                ?? .issuer(
                    configuration.issuer,
                    discoveryOrigin: IssuerDiscovery.discoveryOrigin(
                        for: configuration.issuer,
                        apiBaseURL: configuration.apiBaseURL
                    )
                ),
            session: keySetSession
        )

    }

    deinit {
        ownedJWKSSession?.finishTasksAndInvalidate()
    }

    // MARK: - Hydration

    /// Single hydration pass on cold start. Performs (1) fresh-install
    /// detection → (2) purge if needed → (3) hydration. Hydration MUST NOT
    /// run before purge.
    /// Restore a session from storage, once.
    ///
    /// A second caller AWAITS the first pass rather than returning early. It
    /// used to return the moment `hydrated` was set — before the first pass had
    /// produced a state — so `getToken()`, whose `loading` branch is
    /// "hydrate, then ask again", hydrated to a no-op, saw `loading` again and
    /// recursed. The call never returned, and an app that asked for a token
    /// while the provider was still mounting simply hung.
    public func hydrate() async {
        if let hydrationTask {
            await hydrationTask.value
            return
        }
        guard !hydrated else { return }
        hydrated = true
        let task = Task { await self.performHydration() }
        hydrationTask = task
        await task.value
        if hydrationBlockedByBiometric || hydrationBlockedByTransientRefresh || hydrationBlockedByConfig {
            // A denied prompt or a transient refresh failure is not a settled
            // answer: let a later call retry.
            hydrationBlockedByBiometric = false
            hydrationBlockedByTransientRefresh = false
            hydrationBlockedByConfig = false
            hydrated = false
            hydrationTask = nil
        }
    }

    // MARK: - Biometric lock

    /// Hydrate after a successful biometric prompt obtained outside the
    /// controller (`RakomiAuth.unlockWithBiometric`). That prompt opens the
    /// fresh-auth window and satisfies the lock for this hydration, so the
    /// user is not prompted twice.
    func hydrateAfterBiometricUnlock() async {
        lastBiometricUnlockAt = adapter.now()
        pendingBiometricUnlock = true
        await hydrate()
        pendingBiometricUnlock = false
    }

    /// When `requireBiometricUnlock` is on, require a biometric success within
    /// `freshAuthWindow` before the stored credential is read or used. Throws a
    /// `biometricError` on any other outcome; the stored credential is kept.
    private func requireBiometricUnlockIfConfigured() async throws {
        guard configuration.requireBiometricUnlock else { return }
        if pendingBiometricUnlock {
            pendingBiometricUnlock = false
            return
        }
        let now = adapter.now()
        if let last = lastBiometricUnlockAt, now.timeIntervalSince(last) < configuration.freshAuthWindow {
            return
        }
        let result = await adapter.requestBiometric(reason: configuration.biometricPromptReason)
        switch result {
        case .success:
            lastBiometricUnlockAt = adapter.now()
        case .cancelled:
            throw SdkError(code: .biometricError, reason: .biometricCancelled, errorMessage: "biometric_cancelled")
        case .lockout:
            throw SdkError(code: .biometricError, reason: .biometricLockout, errorMessage: "biometric_lockout")
        case .notEnrolled:
            throw SdkError(code: .biometricError, reason: .biometricNotEnrolled, errorMessage: "biometric_not_enrolled")
        case .unavailable(let reason):
            throw SdkError(
                code: .biometricError,
                reason: .biometricUnavailable,
                errorMessage: reason ?? "biometric_unavailable"
            )
        }
    }

    private func performHydration() async {

        // (1) Fresh-install detection: a Keychain entry survives uninstall on
        // iOS, UserDefaults does not. The pair is compared by VALUE, using a
        // constant-time comparison, not merely for presence — presence alone
        // would let anything able to write UserDefaults suppress the purge by
        // storing an arbitrary non-null marker, and would make the
        // identifier's own unguessability irrelevant, because nothing would
        // ever read it back. UserDefaults is NOT secure storage, so the
        // marker is the half an attacker can reach; the Keychain half is the
        // one they must match.
        let lifecycleKey = StorageKeys.lifecycleId(tenantId: configuration.tenantId)
        let markerKey = StorageKeys.lifecycleIdMarker(tenantId: configuration.tenantId)
        let keychainId = await adapter.storageRead(key: lifecycleKey)
        let markerId = await adapter.userDefaultsRead(key: markerKey)
        let inKeychain = keychainId != nil
        let inDefaults = markerId != nil
        let reinstalled =
            keychainId != nil
            && !(markerId != nil && constantTimeEquals(keychainId!, markerId!))

        if reinstalled {
            // Post-uninstall reinstall — Keychain residue. Purge with EXACT prefix match.
            await adapter.storageDeleteAll(prefix: "\(storageNamespace).")
        }

        // Mint or refresh lifecycle id.
        if !inKeychain || !inDefaults || reinstalled {
            let bytes = (try? secureRandomBytes(count: 16)) ?? Data()
            let id = base64URLEncode(bytes)
            _ = await adapter.storageWrite(key: lifecycleKey, value: id)
            await adapter.userDefaultsWrite(key: markerKey, value: id)
        }

        // (3) Hydrate refresh token / restore last session.
        let refreshKey = StorageKeys.refreshToken(tenantId: configuration.tenantId)
        if await adapter.storageHas(key: refreshKey) {
            // Biometric lock: prompt before the credential is read. A denied
            // prompt leaves the credential in place and surfaces a typed error.
            do {
                try await requireBiometricUnlockIfConfigured()
            } catch {
                hydrationBlockedByBiometric = true
                emit(.error(error as? SdkError ?? SdkError(code: .biometricError, reason: .unknown)))
                return
            }
            // Try a refresh. A transient failure (the server is unavailable, or
            // asked for a pause) keeps the stored credential and surfaces the
            // typed error; the next `getToken()` hydrates again. Any other
            // failure surfaces signedOut. When the server did answer with
            // tokens the SDK cannot use (the access token fails verification),
            // the rotated refresh token is already stored: the session is
            // ended (cleared locally, then revoked, or logged out with the new
            // access token for a first-party session) so no later launch
            // restores it.
            let tokensReceivedBefore = refreshTokensReceived
            // The stored session this hydration is for; a sign-in or sign-out that replaces it
            // meanwhile is never ended or reported over by this hydration.
            let hydrationEpoch = sessionEpoch
            do {
                let session = try await refresh(force: false, biometricAlreadyChecked: true)
                let user = try await fetchUserFromToken(session.accessToken)
                // A sign-in or sign-out replaced the session while the user was fetched.
                guard sessionEpoch == hydrationEpoch else { return }
                emit(.authenticated(user, session))
                eventBroadcaster.yield(.signedIn(user))
            } catch  where sessionEpoch != hydrationEpoch {
                // The refresh ended the session itself (cleared, signedOut emitted), or a sign-in or
                // sign-out replaced it while the user was fetched: nothing more to end or report.
            } catch let err as SdkError where RefreshFailure.keepsSession(err) {
                hydrationBlockedByTransientRefresh = true
                emit(.error(err))
            } catch let err as SdkError where err.code == .invalidConfig {
                // A configuration the stored session cannot be refreshed under:
                // reported as such, not as an ordinary sign-out. The stored
                // session is kept and the next `getToken()` hydrates again.
                hydrationBlockedByConfig = true
                emit(.error(err))
            } catch {
                let endedMeanwhile = (error as? SdkError)?.errorMessage == "session_ended_during_refresh"
                if refreshTokensReceived != tokensReceivedBefore, !endedMeanwhile {
                    let unusable = lastRefreshedAccessToken
                    lastRefreshedAccessToken = nil
                    await endSession(reason: .sessionExpired, endBrowserSession: false, accessToken: unusable)
                } else if !isSignedOut {
                    // The refresh may have cleared the session already (no stored token): one signedOut.
                    emit(.signedOut)
                }
            }
        } else {
            emit(.signedOut)
        }
    }

    private var isSignedOut: Bool {
        if case .signedOut = current { return true }
        return false
    }

    // MARK: - DPoP enablement

    /// Enable RFC 9449 DPoP for this controller: the first-party sign-in routes, the OAuth code
    /// exchange and every refresh present a proof from ONE session keypair. Call it once, before
    /// sign-in AND before `hydrate()` on every launch.
    ///
    /// Without a `prover` the key stored by the previous launch is restored (see
    /// `PersistableDpopProver`); with none stored, or one that cannot be loaded, a new
    /// `CryptoKitDpopProver` is created (Secure-Enclave-backed where available, in-heap residual
    /// otherwise). A stored bound session whose key is not the key it was bound to is reported as
    /// `dpopKeyLost` at its next refresh and ended: it is never refreshed without a proof.
    /// A `prover` the app passes is used as is; if it is a `PersistableDpopProver` its key is
    /// stored, otherwise the app must hand back the same key on every launch.
    /// The session is NOT bound until the server confirms `token_type == "DPoP"` on a token response.
    @discardableResult
    public func enableDpop(
        prover: (any DpopProver)? = nil,
        onDowngrade: (@Sendable (DpopDowngradeReason) -> Void)? = nil
    ) async throws -> DpopSession {
        let tenantId = configuration.tenantId
        var resolvedProver: (any DpopProver)? = prover
        if resolvedProver == nil,
            let stored = await adapter.storageRead(key: StorageKeys.dpopKey(tenantId: tenantId))
        {
            resolvedProver = try? CryptoKitDpopProver(restoring: stored)
        }
        let session = DpopSession(
            prover: try resolvedProver ?? CryptoKitDpopProver(),
            baseURL: configuration.apiBaseURL.absoluteString,
            onDowngrade: onDowngrade
        )
        if let persistedJkt = await adapter.storageRead(key: StorageKeys.dpopBoundJkt(tenantId: tenantId)) {
            await session.restoreBinding(persistedJkt: persistedJkt)
        }
        self.dpopSession = session
        return session
    }

    /// Test/advanced seam — inject a custom refresh transport. Production uses the
    /// `HTTPClient`-backed default.
    public func setDpopTransport(_ transport: any DpopRefreshTransport) {
        self.dpopTransport = transport
    }

    /// Replace the Bearer refresh backoff (tests only).
    func setRefreshBackoff(_ delays: [TimeInterval]) {
        refreshBackoff = delays
    }

    /// Replace the sign-out retry delays (tests only).
    func setSignOutBackoff(_ delays: [TimeInterval]) {
        signOutBackoff = delays
    }

    /// Read-only access to the current DPoP session (for tests / bound-state probes).
    public func currentDpopSession() -> DpopSession? { dpopSession }

    /// A DPoP proof for a sign-in request to `target` (a path of the API or an absolute URL): the
    /// value of its `DPoP` header (RFC 9449 §4.2, no `ath`: no access token yet). `nil` when DPoP
    /// is not enabled. A proof that cannot be built throws `dpopProverUnavailable`; the request is
    /// never sent without it. The proof is never logged.
    public func issuanceProof(htm: String = "POST", target: String) async throws -> String? {
        guard let dpopSession else { return nil }
        do {
            try await rotateDpopKeyIfNeeded()
            let proof = try await dpopSession.resolveProof(htm: htm, target: target)
            if !proof.isEmpty { return proof }
        } catch {}
        throw SdkError(
            code: .signInFailed,
            reason: .dpopProverUnavailable,
            errorMessage: "sign_in_dpop_proof_unavailable"
        )
    }

    /// A session ended since the key last signed: the next one gets a new key, so no two sessions
    /// share one. Not possible for a prover that is not a `PersistableDpopProver` (the app owns it).
    private func rotateDpopKeyIfNeeded() async throws {
        guard dpopKeyNeedsRotation, let dpopSession else { return }
        try await dpopSession.rotateKey()
        dpopKeyNeedsRotation = false
    }

    /// The `DPoP` header of a sign-in POST to the first-party route `path`, `nil` without DPoP.
    func dpopSignInHeaders(path: String) async throws -> [String: String]? {
        try await issuanceProof(htm: "POST", target: path).map { ["DPoP": $0] }
    }

    /// The OAuth code exchange (RFC 6749 §4.1.3) at the token endpoint. With DPoP enabled it
    /// presents a proof (RFC 9449 §5) and, when the server answers `use_dpop_nonce` with a
    /// `DPoP-Nonce` header, retries ONCE with a new proof that carries the nonce (§8). A proof that
    /// cannot be built fails the exchange; it is never sent without one. `dpopProofSent` tells the
    /// caller to observe the answer's `token_type` as a bound or downgraded session.
    func exchangeAuthorizationCode(
        url: URL,
        pairs: [(String, String)]
    ) async throws -> (response: APITokenResponse, dpopProofSent: Bool) {
        guard let dpopSession else {
            return (try await httpClient.postForm(url: url, pairs: pairs, as: APITokenResponse.self), false)
        }
        func send(nonce: String?) async throws -> (Data, HTTPURLResponse) {
            let proof: String
            do {
                try await rotateDpopKeyIfNeeded()
                proof = try await dpopSession.resolveProof(htm: "POST", target: url.absoluteString, nonce: nonce)
                guard !proof.isEmpty else { throw DpopProverError("empty proof") }
            } catch {
                throw SdkError(
                    code: .codeExchangeFailed,
                    reason: .dpopProverUnavailable,
                    errorMessage: "code_exchange_dpop_proof_unavailable"
                )
            }
            return try await httpClient.sendForm(url: url, pairs: pairs, extraHeaders: ["DPoP": proof])
        }
        var (data, http) = try await send(nonce: nil)
        var answer = DpopRefreshHTTPResult.from(statusCode: http.statusCode, body: data, headers: http)
        if !(200..<300).contains(http.statusCode), answer.useDpopNonceChallenge,
            let nonce = answer.dpopNonce, !nonce.isEmpty
        {
            (data, http) = try await send(nonce: nonce)
            answer = DpopRefreshHTTPResult.from(statusCode: http.statusCode, body: data, headers: http)
        }
        if !(200..<300).contains(http.statusCode), answer.useDpopNonceChallenge || answer.dpopProofRejected {
            throw SdkError(
                code: .codeExchangeFailed,
                reason: .invalidDpopProof,
                errorMessage: answer.useDpopNonceChallenge ? "use_dpop_nonce" : "invalid_dpop_proof"
            )
        }
        let response = try await httpClient.decode(data, status: http.statusCode, as: APITokenResponse.self)
        return (response, true)
    }

    /// Observe a token-response `token_type` to update DPoP bound-truth.
    /// Call after EVERY issuance/refresh that may have presented a proof.
    public func observeDpopTokenType(_ tokenType: String?, attachedProof: Bool) async {
        await dpopSession?.observeTokenType(tokenType, attachedProof: attachedProof)
    }

    // MARK: - State management

    public func currentState() -> AuthState { current }

    /// The authorization server's published endpoints, fetched once per launch.
    public func authorizationServerMetadata() async throws -> AuthorizationServerMetadata {
        return try await metadataCache.metadata()
    }

    public func invalidateJWKS() async {
        await jwksCache.invalidate()
    }

    public func emit(_ state: AuthState) {
        current = state
        stateBroadcaster.yield(state)
    }

    public func emitEvent(_ event: AuthEvent) {
        eventBroadcaster.yield(event)
    }

    /// `true` while a session is signed in (`.authenticated`).
    func hasSignedInState() -> Bool {
        if case .authenticated = current { return true }
        return false
    }

    /// A failed sign-in: a session that is signed in stays as it was and the
    /// failure is reported as `.signInFailed` on `events`; without one the
    /// state is the error.
    func reportSignInFailure(_ error: SdkError) {
        if hasSignedInState() {
            eventBroadcaster.yield(.signInFailed(error))
        } else {
            emit(.error(error))
        }
    }

    // MARK: - Sign-in primitives

    public func signInPassword(email: String, password: String) async {
        emit(.loading)
        do {
            let body: [String: Any] = ["email": email, "password": password]
            let dpopHeaders = try await dpopSignInHeaders(path: "/v1/auth/login")
            let resp = try await httpClient.post(
                path: "/v1/auth/login",
                body: body,
                extraHeaders: dpopHeaders,
                as: APITokenResponse.self
            )
            // The tenant wants a second factor: no tokens in this branch, only
            // the challenge token to hand back to `verifyMfa`.
            if resp.nextStep == APINextStep.mfaVerify {
                if let challengeToken = resp.mfaChallengeToken {
                    eventBroadcaster.yield(.mfaChallengeRequired(challengeId: challengeToken))
                }
                emit(
                    .error(
                        SdkError(
                            code: .mfaStepUpRequired,
                            reason: .mfaStepUpRequired,
                            errorMessage: APINextStep.mfaVerify
                        )
                    )
                )
                return
            }
            // `authenticated` and `mfa_setup_required` both carry a session —
            // the second one additionally asks the app to enrol a factor before
            // a deadline, which is the app's business, not the SDK's.
            try await completeSignIn(
                from: resp,
                fallbackReason: .signInFailed,
                oauthClientId: nil,
                dpopProofSent: dpopHeaders != nil
            )
        } catch let err as SdkError {
            emit(.error(err))
        } catch {
            emit(
                .error(
                    SdkError(
                        code: .signInFailed,
                        reason: .unknown,
                        errorMessage: "sign_in_unknown"
                    )
                )
            )
        }
    }

    /// Register an account.
    ///
    /// Registration does not sign anyone in: the API answers with a message and
    /// the account has to verify its email address first, so the state after a
    /// successful call is `signedOut`, not `authenticated`. Call `signIn` once
    /// the address is verified.
    ///
    /// `consent` is required by the API and has no default here on purpose. It
    /// records that this person agreed to the tenant's terms, which is an act
    /// the application witnesses and the SDK cannot perform on their behalf.
    public func signUp(email: String, password: String, consent: Bool) async {
        emit(.loading)
        do {
            let body: [String: Any] = ["email": email, "password": password, "consent": consent]
            let registered = try await httpClient.post(
                path: "/v1/auth/register",
                body: body,
                as: APIRegisterResponse.self
            )
            // A new registration starts a new flow: the list starts with this
            // answer's binding.
            signupBindings.clear()
            signupBindings.append(registered.signupBinding)
            emit(.signedOut)
        } catch let err as SdkError {
            emit(.error(err))
        } catch {
            emit(
                .error(
                    SdkError(
                        code: .signInFailed,
                        reason: .unknown,
                        errorMessage: "sign_up_unknown"
                    )
                )
            )
        }
    }

    /// Verify the email address with the token from the verification link.
    ///
    /// Sends the sign-up flow's whole binding list as `signup_binding` (omitted
    /// when empty), so the password chosen at registration survives on the device
    /// that registered. After any successful answer the list is forgotten.
    /// Verification does not sign anyone in and does not change the auth state;
    /// a failure throws `SdkError`. When `credentialsReset` is true the address
    /// was first proven without a matching binding (another device): every
    /// credential set before it ended, so tell the user to set a new password.
    public func verifyEmail(token: String) async throws -> EmailVerificationResult {
        var body: [String: Any] = ["token": token]
        if let bindings = signupBindings.requestValue { body["signup_binding"] = bindings }
        let answer = try await httpClient.post(
            path: "/v1/auth/verify-email",
            body: body,
            as: APIVerifyEmailResponse.self
        )
        signupBindings.clear()
        return EmailVerificationResult(
            email: answer.email,
            alreadyVerified: answer.alreadyVerified == true,
            credentialsReset: answer.credentialsReset == true
        )
    }

    /// Ask for a new verification link. Sends the binding list kept since
    /// `signUp` and APPENDS the binding the answer carries (never replaces it:
    /// a decoy cannot be told from a real one, and a resend that mailed no link
    /// must not lose the binding of the earlier, still valid link). The list
    /// keeps the five newest. A failure throws `SdkError`.
    public func resendVerification(email: String) async throws {
        var body: [String: Any] = ["email": email]
        if let bindings = signupBindings.requestValue { body["signup_binding"] = bindings }
        let answer = try await httpClient.post(
            path: "/v1/auth/resend-verification",
            body: body,
            as: APIResendVerificationResponse.self
        )
        signupBindings.append(answer.signupBinding)
    }

    /// Complete sign-in after acquiring tokens from any flow (password, OAuth,
    /// MFA, magic link, OTP, device-code). Verifies the access token, persists
    /// the refresh token, emits `.authenticated`.
    ///
    /// `oauthClientId` names the OAuth client the tokens were issued to: the
    /// `client_id` of an authorization-code (browser) exchange at the token
    /// endpoint. Pass `nil` for tokens from a first-party `/v1/auth/*` endpoint
    /// (password, MFA, magic link, OTP, native Apple, device code). The server
    /// refreshes a client's session only at the token endpoint with that
    /// `client_id`, so a wrong value here ends the session at its first refresh.
    ///
    /// `idToken` is the OpenID Connect ID token of a client session. It is
    /// verified (signature, `iss` = the configured issuer, `aud` containing
    /// `oauthClientId`, `exp` present and in the future, `azp` = `oauthClientId`
    /// when `aud` names more than one party or `azp` is present, `sub` = the
    /// access token's `sub`)
    /// and kept only as the `id_token_hint` of RP-initiated logout; it is
    /// ignored without `oauthClientId`. When either token fails verification
    /// the refresh and access tokens are revoked (RFC 7009, best effort) and
    /// nothing is stored.
    ///
    /// `maxAge` is the `max_age` the authorization request carried (OpenID
    /// Connect Core §3.1.2.1, §3.1.3.7): the ID token is then required and its
    /// `auth_time` must be within `maxAge` (5 minutes for `0`, the window the
    /// server applies to it) plus one minute and not more than one minute in
    /// the future, else `signInFailed` (`id_token_missing`,
    /// `id_token_auth_time_missing`, `id_token_auth_time_too_old`,
    /// `id_token_auth_time_future`) and the issued tokens are revoked.
    ///
    /// `nonce` is the `nonce` the authorization request carried (OpenID Connect
    /// Core §3.1.2.1). The ID token is then required (`id_token_missing`) and
    /// its `nonce` claim must equal it (§3.1.3.7 step 11), compared in constant
    /// time; an absent or different claim is refused with
    /// `id_token_nonce_mismatch` and the issued tokens are revoked.
    ///
    /// `tokenType` is the `token_type` of the token response and `dpopProofSent` whether the
    /// request that got it presented a DPoP proof (see `observeDpopTokenType`). A bound session
    /// stores its key and `jkt` with the refresh token; one that does not, deletes any stored.
    public func completeSignIn(
        accessToken: String,
        refreshToken: String?,
        expiresIn: TimeInterval,
        oauthClientId: String?,
        idToken: String? = nil,
        maxAge: Int? = nil,
        nonce: String? = nil,
        tokenType: String? = nil,
        dpopProofSent: Bool = false
    ) async throws {
        let before = await dpopSession?.boundState()
        // The server's `token_type` is the only truth about whether this session is DPoP-bound; it is
        // observed before anything else, since ending an unusable bound session needs it.
        await observeDpopTokenType(tokenType, attachedProof: dpopProofSent)
        try await completeObservedSignIn(
            accessToken: accessToken,
            refreshToken: refreshToken,
            expiresIn: expiresIn,
            oauthClientId: oauthClientId,
            idToken: idToken,
            maxAge: maxAge,
            nonce: nonce,
            before: before
        )
    }

    /// Completes a sign-in whose `token_type` is observed. `before` is the bound state from before
    /// that: when the sign-in is refused, it is put back (after the refused tokens are ended, which
    /// needs the observed state), so a refused sign-in never changes the binding of the session that
    /// is still live.
    private func completeObservedSignIn(
        accessToken: String,
        refreshToken: String?,
        expiresIn: TimeInterval,
        oauthClientId: String?,
        idToken: String?,
        maxAge: Int?,
        nonce: String?,
        before: DpopSession.BoundState?
    ) async throws {
        do {
            try await acceptSignIn(
                accessToken: accessToken,
                refreshToken: refreshToken,
                expiresIn: expiresIn,
                oauthClientId: oauthClientId,
                idToken: idToken,
                maxAge: maxAge,
                nonce: nonce
            )
        } catch {
            if let before { await dpopSession?.restoreBoundState(before) }
            throw error
        }
    }

    private func acceptSignIn(
        accessToken: String,
        refreshToken: String?,
        expiresIn: TimeInterval,
        oauthClientId: String?,
        idToken: String?,
        maxAge: Int?,
        nonce: String?
    ) async throws {
        // The session this sign-in may replace. It is replaced (the epoch raised) only once the
        // tokens verified: a sign-in that fails leaves the live session, and a refresh of it in
        // flight, alone. A sign-out while this one verifies or writes ends it (checked after the
        // awaits below); the previous session ending on its own refresh meanwhile does not.
        let startExplicitEnds = explicitEnds
        let now = adapter.now()
        let session = Session(
            accessToken: accessToken,
            refreshToken: refreshToken,
            expiresAt: now.addingTimeInterval(expiresIn),
            tenantId: configuration.tenantId
        )

        let user: User
        var keptIdToken: String?
        do {
            let access = try await verify(token: accessToken, audience: configuration.audience)
            user = access.user
            if maxAge != nil, idToken == nil || oauthClientId == nil {
                throw SdkError(code: .signInFailed, reason: .unknown, errorMessage: "id_token_missing")
            }
            if nonce != nil, idToken == nil || oauthClientId == nil {
                throw SdkError(code: .codeExchangeFailed, reason: .oauthStateMismatch, errorMessage: "id_token_missing")
            }
            if let idToken, let oauthClientId {
                try await verifyIdToken(
                    idToken,
                    clientId: oauthClientId,
                    accessTokenSubject: access.payload.sub,
                    maxAge: maxAge,
                    nonce: nonce
                )
                keptIdToken = idToken
            }
        } catch {
            // Signing keys that cannot be fetched refuse nothing: a network
            // failure, so nothing the server issued is ended.
            if let sdk = error as? SdkError, sdk.code == .networkError { throw error }
            // The server has issued a session the SDK will not keep; left
            // alone it would stay valid server-side until it expires. A
            // first-party one is logged out with its access token, without waiting.
            if oauthClientId != nil {
                // Revoked before the refusal is reported: the refresh token and the access token.
                await endUnusedTokens(
                    accessToken: accessToken,
                    refreshToken: refreshToken,
                    oauthClientId: oauthClientId,
                    alsoRevokeAccessToken: true
                )
            } else {
                // Awaited: the binding put back after the refusal must not race this logout's proof.
                _ = await logoutFirstParty(accessToken: accessToken)
            }
            throw error
        }
        // The previous session may be ending locally (its refresh was refused, a hydration ends
        // it): that end finishes before anything of this session is written.
        while localEndsInProgress > 0 {
            await withCheckedContinuation { localEndWaiters.append($0) }
        }
        guard startExplicitEnds == explicitEnds else {
            await endSignInEndedMeanwhile(
                accessToken: accessToken,
                refreshToken: refreshToken,
                oauthClientId: oauthClientId
            )
            throw Self.sessionEndedDuringSignIn()
        }
        // Verified: the new session replaces the stored one before the first write, so a refresh of
        // the old one still in flight stores nothing over it (and ends the tokens it got).
        sessionEpoch &+= 1
        let epoch = sessionEpoch
        // A Retry-After hold of the previous session's refresh does not apply to this session.
        refreshNotBefore = nil
        refreshHeldError = nil
        // The binding is stored BEFORE the refresh token: a stored refresh token of a bound session
        // always has its key and `jkt` beside it. When they cannot be stored the refresh token is not.
        let bindingStored = await persistDpopBinding()
        await persistCredential(
            refreshToken: bindingStored ? refreshToken : nil,
            oauthClientId: oauthClientId,
            idToken: keptIdToken
        )
        guard epoch == sessionEpoch else {
            // A sign-out ran during the writes: it read these tokens or the old ones; these go either way.
            let refreshKey = StorageKeys.refreshToken(tenantId: configuration.tenantId)
            if let refreshToken, let stored = await adapter.storageRead(key: refreshKey),
                constantTimeEquals(stored, refreshToken)
            {
                await adapter.storageDelete(key: refreshKey)
                await adapter.storageDelete(key: StorageKeys.oauthClientId(tenantId: configuration.tenantId))
                await adapter.storageDelete(key: StorageKeys.idToken(tenantId: configuration.tenantId))
                await deleteDpopBinding()
            }
            await endSignInEndedMeanwhile(
                accessToken: accessToken,
                refreshToken: refreshToken,
                oauthClientId: oauthClientId
            )
            throw Self.sessionEndedDuringSignIn()
        }
        emit(.authenticated(user, session))
        eventBroadcaster.yield(.signedIn(user))
        eventBroadcaster.yield(.tokenRefreshed)
    }

    /// Store the bound state of the session being signed in: its key (when the prover can export
    /// one) and `jkt`. A session that is not bound deletes whatever an earlier one stored. `false`
    /// when a bound session's `jkt` could not be stored: the caller then keeps no refresh token,
    /// since a refresh token without its binding would be refreshed without a proof.
    private func persistDpopBinding() async -> Bool {
        let tenantId = configuration.tenantId
        guard let dpopSession, await dpopSession.isBound else {
            await deleteDpopBinding()
            return true
        }
        let keyKey = StorageKeys.dpopKey(tenantId: tenantId)
        if let exported = try? await dpopSession.exportedKey() {
            // A key that cannot be stored is reported at the next launch as a lost key (the stored
            // `jkt` has no key to match): the session ends there, it is never refreshed unbound.
            if case .failed(let err) = await adapter.storageWrite(key: keyKey, value: exported) { emit(.error(err)) }
        } else {
            await adapter.storageDelete(key: keyKey)
        }
        guard let jkt = await dpopSession.boundJkt else {
            emit(.error(SdkError(code: .storageError, reason: .unknown, errorMessage: "dpop_jkt_unavailable")))
            return false
        }
        let jktKey = StorageKeys.dpopBoundJkt(tenantId: tenantId)
        if case .failed(let err) = await adapter.storageWrite(key: jktKey, value: jkt) {
            emit(.error(err))
            return false
        }
        return true
    }

    /// Delete the stored DPoP key and bound `jkt`.
    private func deleteDpopBinding() async {
        let tenantId = configuration.tenantId
        await adapter.storageDelete(key: StorageKeys.dpopKey(tenantId: tenantId))
        await adapter.storageDelete(key: StorageKeys.dpopBoundJkt(tenantId: tenantId))
    }

    /// Store the refresh token, the client marker and the ID token of a new
    /// session. The previous marker and ID token are cleared first. The marker
    /// is written BEFORE the refresh token, so a stored refresh token is never
    /// paired with another session's marker; when the marker cannot be written
    /// the refresh token is not stored either (a client session refreshed at
    /// `/v1/auth/refresh` is refused), and the failure is surfaced. The ID token
    /// is written LAST and only after the others succeeded, so a failed write
    /// never leaves an ID token beside another session's credential.
    private func persistCredential(refreshToken: String?, oauthClientId: String?, idToken: String?) async {
        let refreshKey = StorageKeys.refreshToken(tenantId: configuration.tenantId)
        let clientKey = StorageKeys.oauthClientId(tenantId: configuration.tenantId)
        let idTokenKey = StorageKeys.idToken(tenantId: configuration.tenantId)
        await adapter.storageDelete(key: clientKey)
        await adapter.storageDelete(key: idTokenKey)
        if let refresh = refreshToken {
            if let oauthClientId {
                if case .failed(let err) = await adapter.storageWrite(key: clientKey, value: oauthClientId) {
                    await adapter.storageDelete(key: refreshKey)
                    emit(.error(err))
                    return
                }
            }
            if case .failed(let err) = await adapter.storageWrite(key: refreshKey, value: refresh) {
                // Surface the failure without blocking the sign-in; a storage
                // write failure is never swallowed silently.
                emit(.error(err))
                return
            }
        } else {
            await adapter.storageDelete(key: refreshKey)
        }
        if let idToken {
            // Only a logout hint: a failed write costs the browser logout, not the session.
            _ = await adapter.storageWrite(key: idTokenKey, value: idToken)
        }
    }

    /// End the tokens of a sign-in whose session ended (a sign-out) before it was published.
    private func endSignInEndedMeanwhile(accessToken: String, refreshToken: String?, oauthClientId: String?) async {
        await endUnusedTokens(accessToken: accessToken, refreshToken: refreshToken, oauthClientId: oauthClientId)
    }

    /// End tokens the server issued that this sign-in will not keep: left alone they stay valid
    /// until they expire. An OAuth client session revokes its refresh token, or its access token
    /// when no refresh token was issued (RFC 7009); with `alsoRevokeAccessToken` (a sign-in refused
    /// for its tokens) the access token is revoked after the refresh token too, each with its
    /// `token_type_hint`. A first-party session is logged out with its access token. An empty
    /// token counts as none.
    func endUnusedTokens(
        accessToken: String?,
        refreshToken: String?,
        oauthClientId: String?,
        alsoRevokeAccessToken: Bool = false
    ) async {
        let access = accessToken.flatMap { $0.isEmpty ? nil : $0 }
        let refresh = refreshToken.flatMap { $0.isEmpty ? nil : $0 }
        if let oauthClientId {
            if let refresh {
                _ = await revokeRefreshToken(refresh, clientId: oauthClientId)
                if alsoRevokeAccessToken, let access {
                    _ = await revokeRefreshToken(access, clientId: oauthClientId, tokenTypeHint: "access_token")
                }
            } else if let access {
                _ = await revokeRefreshToken(access, clientId: oauthClientId, tokenTypeHint: "access_token")
            }
        } else if let access {
            _ = await logoutFirstParty(accessToken: access)
        }
    }

    private static func sessionEndedDuringSignIn() -> SdkError {
        SdkError(code: .signInFailed, reason: .sessionRevoked, errorMessage: "session_ended_during_sign_in")
    }

    /// Complete sign-in from a token envelope, requiring the fields the
    /// envelope's own branch promises. A response that reached here without an
    /// access token is a contract violation, not a silent no-op.
    func completeSignIn(
        from response: APITokenResponse,
        fallbackReason: SdkErrorCode,
        oauthClientId: String?,
        maxAge: Int? = nil,
        nonce: String? = nil,
        dpopProofSent: Bool = false
    ) async throws {
        let before = await dpopSession?.boundState()
        // Before an unreadable answer is ended: a bound token logs out with a proof.
        await observeDpopTokenType(response.tokenType, attachedProof: dpopProofSent)
        guard let accessToken = response.accessToken, let expiresIn = response.expiresIn else {
            // Nothing of an unreadable answer is kept: a client session revokes every token it
            // carries (the refresh and the access token); a first-party one is logged out with its
            // access token (it cannot be ended without one).
            let access = response.accessToken.flatMap { $0.isEmpty ? nil : $0 }
            let refresh = response.refreshToken.flatMap { $0.isEmpty ? nil : $0 }
            await endUnusedTokens(
                accessToken: access,
                refreshToken: refresh,
                oauthClientId: oauthClientId,
                alsoRevokeAccessToken: true
            )
            // Ended with the observed binding; the refused answer leaves the live session's as it was.
            if let before { await dpopSession?.restoreBoundState(before) }
            throw SdkError(
                code: fallbackReason,
                reason: .invalidCredentials,
                errorMessage: "token_response_incomplete"
            )
        }
        try await completeObservedSignIn(
            accessToken: accessToken,
            refreshToken: response.refreshToken,
            expiresIn: TimeInterval(expiresIn),
            oauthClientId: oauthClientId,
            idToken: response.idToken,
            maxAge: maxAge,
            nonce: nonce,
            before: before
        )
    }

    // MARK: - Refresh

    @discardableResult
    public func refresh(force: Bool) async throws -> Session {
        return try await refresh(force: force, biometricAlreadyChecked: false)
    }

    /// `biometricAlreadyChecked` is true only when the caller has just passed
    /// the biometric lock itself (hydration), so one cold start prompts once.
    private func refresh(force: Bool, biometricAlreadyChecked: Bool) async throws -> Session {
        if let inflight = inFlightRefresh, inFlightRefreshEpoch == sessionEpoch {
            return try await inflight.value
        }
        if signOutsInProgress > 0 {
            throw Self.sessionEndedDuringRefresh()
        }
        let task = Task { try await self.performRefresh(biometricAlreadyChecked: biometricAlreadyChecked) }
        inFlightRefresh = task
        inFlightRefreshEpoch = sessionEpoch
        defer {
            // A later refresh (of a newer session) keeps its own slot.
            if inFlightRefresh == task {
                inFlightRefresh = nil
                inFlightRefreshEpoch = nil
            }
        }
        return try await task.value
    }

    private func performRefresh(biometricAlreadyChecked: Bool) async throws -> Session {
        // A new refresh has sent nothing yet: a sign-out does not wait for it until it does
        // (refreshes are single-flight, so this is the one a sign-out would wait for).
        refreshSentForEpoch = nil
        // Retry-After: inside the server's requested pause, nothing reaches the
        // network — not even a biometric prompt.
        if let notBefore = refreshNotBefore, let held = refreshHeldError {
            if adapter.now() < notBefore { throw held }
            refreshNotBefore = nil
            refreshHeldError = nil
        }
        // The session this refresh is for; see `sessionEpoch`.
        let epoch = sessionEpoch
        do {
            let session = try await performRefreshAttempt(
                biometricAlreadyChecked: biometricAlreadyChecked,
                epoch: epoch
            )
            refreshNotBefore = nil
            refreshHeldError = nil
            return session
        } catch let err as SdkError {
            // A refresh that sent its token and then failed in a way that does not prove what the
            // server did (transport, 5xx, retries spent) after its session ended: the session the
            // server may have rotated to can be neither ended nor shown ended.
            if epoch != sessionEpoch, refreshSentForEpoch == epoch, lateRefreshEnd?.epoch != epoch,
                !Self.isDefinitiveRefreshRejection(err)
            {
                lateRefreshEnd = (epoch: epoch, end: .notConfirmed(Self.refreshOutcomeUnknown()))
            }
            // A Retry-After holds back the session it was answered for only: an answer about an
            // ended session never holds the refreshes of the next one.
            if epoch == sessionEpoch, RefreshFailure.keepsSession(err), let retryAfter = err.retryAfter, retryAfter > 0
            {
                refreshNotBefore = adapter.now().addingTimeInterval(min(retryAfter, RefreshFailure.maxRetryAfter))
                refreshHeldError = err
            }
            throw err
        }
    }

    private func performRefreshAttempt(biometricAlreadyChecked: Bool, epoch: UInt64) async throws -> Session {
        // Biometric lock: prompt BEFORE the stored credential is read.
        if !biometricAlreadyChecked {
            try await requireBiometricUnlockIfConfigured()
        }
        let refreshKey = StorageKeys.refreshToken(tenantId: configuration.tenantId)
        guard let token = await adapter.storageRead(key: refreshKey) else {
            // Only the session this refresh is for: a sign-in during the read keeps its session.
            await clearSessionIfCurrent(epoch: epoch, reason: .refreshExpired)
            throw SdkError(
                code: .refreshFailed,
                reason: .refreshExpired,
                errorMessage: "no_refresh_token"
            )
        }

        // A stored session bound to a key the SDK no longer has cannot be refreshed: the server
        // wants a proof from that key, and a proof-less refresh would only burn the token. It ends.
        // One bound while the app has not enabled DPoP ends the same way.
        if let dpopSession {
            if await dpopSession.bindingLost {
                await clearSessionIfCurrent(epoch: epoch, reason: .dpopKeyLost)
                throw SdkError(code: .refreshFailed, reason: .dpopKeyLost, errorMessage: "dpop_key_lost")
            }
        } else if await adapter.storageHas(key: StorageKeys.dpopBoundJkt(tenantId: configuration.tenantId)) {
            // Bound, and the app gave the SDK no key: the same end as a lost key, nothing is sent.
            await clearSessionIfCurrent(epoch: epoch, reason: .dpopKeyLost)
            throw SdkError(code: .refreshFailed, reason: .dpopKeyLost, errorMessage: "dpop_not_configured")
        }

        // A session issued to an OAuth client refreshes at the token endpoint with
        // its client_id; every other session at /v1/auth/refresh.
        let endpoint = try await refreshEndpoint()

        // ── DPoP-bound refresh path. A proof is attached IFF the session is
        //    bound (server last said `token_type == "DPoP"`). The single-flight guard
        //    in `refresh(force:)` is already set BEFORE this async signing begins
        //    (TOCTOU pin) so two concurrent refreshes never mint two jti / two
        //    rotations. A capable SDK facing a Bearer session falls through to the
        //    plain Bearer path below (no proof). ──
        if let dpopSession, await dpopSession.isBound {
            try markRefreshSent(epoch: epoch)
            return try await performDpopRefresh(
                token: token,
                refreshKey: refreshKey,
                endpoint: endpoint,
                session: dpopSession,
                epoch: epoch
            )
        }

        // Bearer path. Only a definitive rejection ends the session; a transient
        // failure keeps it (and the stored credential) and is retried with
        // backoff — unless the server sent `Retry-After`, which ends this round
        // at once and holds further attempts back until it elapses.
        //
        // THE ONE RULE for a refresh whose answer may have been lost (see `RefreshFailure`): a request
        // that never left is retried later with the same token; a request sent without a usable
        // answer (transport failure after send, a 5xx other than 503 and 521-523) is retried ONCE,
        // at once, inside the server's lost-response window, and never again.
        let startedAt = adapter.now()
        var lostRetried = false
        // One extra round beyond the backoff schedule, for the immediate retry of a lost answer.
        for attempt in 0...(refreshBackoff.count + 1) {
            // Never a (re)try after the session ended: the token may be the one a sign-out ends.
            try markRefreshSent(epoch: epoch)
            let http: DpopRefreshHTTPResult
            do {
                http = try await dpopTransport.sendRefresh(refreshToken: token, endpoint: endpoint, dpopProof: nil)
            } catch {
                if lostRetried || !RefreshFailure.isRequestNeverSent(error) {
                    // Sent, answer lost.
                    if !lostRetried, retryOnceAllowed(startedAt: startedAt, epoch: epoch) {
                        lostRetried = true
                        continue
                    }
                    throw await endAtAccessExpiry(epoch: epoch)
                }
                // The request never left: the token was not presented, so it is kept and retried later.
                if attempt < refreshBackoff.count {
                    try await Task.sleep(nanoseconds: UInt64(refreshBackoff[attempt] * 1_000_000_000))
                    continue
                }
                throw RefreshFailure.transientError(
                    reason: .refreshNetwork,
                    message: "refresh_network",
                    httpStatus: nil,
                    retryAfter: nil
                )
            }
            if (200..<300).contains(http.statusCode) {
                captureClockSkew(dateHeader: http.serverDate)
                guard let resp = try? JSONDecoder().decode(APITokenResponse.self, from: http.body),
                    let accessToken = resp.accessToken, let expiresIn = resp.expiresIn
                else {
                    // A success the SDK cannot read: the server has consumed the
                    // presented refresh token. Presenting it again would be a
                    // reuse, which revokes every session of the user, so the
                    // session ends locally and the token is never re-sent. The
                    // refresh token it rotated to, when the body still names
                    // one, is ended after the local clear.
                    let endedMeanwhile = epoch != sessionEpoch
                    await clearSessionIfCurrent(epoch: epoch, reason: .refreshRevoked)
                    await endUnusableAnswer(
                        rotatedRefreshToken: Self.refreshTokenIn(http.body),
                        endpoint: endpoint,
                        epoch: epoch,
                        endedMeanwhile: endedMeanwhile
                    )
                    throw SdkError(
                        code: .refreshFailed,
                        reason: .refreshRevoked,
                        errorMessage: "refresh_response_unreadable",
                        httpStatus: http.statusCode
                    )
                }
                let session = Session(
                    accessToken: accessToken,
                    refreshToken: resp.refreshToken ?? token,
                    expiresAt: adapter.now().addingTimeInterval(TimeInterval(expiresIn)),
                    tenantId: configuration.tenantId
                )
                // Not retried on failure: the server has already rotated the
                // token, so re-presenting the old one would be a reuse.
                return try await acceptRefreshedSession(
                    session,
                    rotatedRefreshToken: resp.refreshToken,
                    refreshKey: refreshKey,
                    endpoint: endpoint,
                    epoch: epoch
                )
            }
            let oauthError = RefreshFailure.oauthError(from: http.body)
            if RefreshFailure.isDefinitiveRejection(status: http.statusCode, oauthError: oauthError) {
                await clearSessionIfCurrent(epoch: epoch, reason: .refreshRevoked)
                throw SdkError(
                    code: .refreshFailed,
                    reason: .refreshRevoked,
                    errorMessage: "refresh_rejected",
                    httpStatus: http.statusCode
                )
            }
            // A 5xx after which the server may already have rotated the token: sent, answer lost.
            if RefreshFailure.isRetryOnceStatus(http.statusCode) {
                if !lostRetried, retryOnceAllowed(startedAt: startedAt, epoch: epoch) {
                    lostRetried = true
                    continue
                }
                throw await endAtAccessExpiry(epoch: epoch)
            }
            // The retry of a lost answer got an answer that settles nothing (a 503, a 429, a rejection
            // that does not end the session): the first request's outcome stays unknown.
            if lostRetried { throw await endAtAccessExpiry(epoch: epoch) }
            if RefreshFailure.isTransientStatus(http.statusCode) {
                let retryAfter = RefreshFailure.parseRetryAfter(http.retryAfter, now: adapter.now())
                if retryAfter == nil, attempt < refreshBackoff.count {
                    try await Task.sleep(nanoseconds: UInt64(refreshBackoff[attempt] * 1_000_000_000))
                    continue
                }
                throw RefreshFailure.transientError(
                    reason: .refreshNetwork,
                    message: "refresh_transient_\(http.statusCode)",
                    httpStatus: http.statusCode,
                    retryAfter: retryAfter
                )
            }
            // Any other rejection (for example a 403 with no session-ending code,
            // which a proxy in front of the API can produce) does not prove the
            // session is over: it is kept, and not retried automatically.
            throw RefreshFailure.keptSessionRejection(status: http.statusCode, oauthError: oauthError)
        }
        throw SdkError(code: .refreshFailed, reason: .refreshNetwork, errorMessage: "refresh_exhausted")
    }

    /// DPoP-bound refresh: delegates the attach / nonce-retry / three-class taxonomy
    /// decision to `DpopRefresh`, then persists + verifies on success. Maps the
    /// distinct DPoP failure classes onto the controller's session lifecycle:
    /// `invalid_dpop_proof` and `invalid_refresh_token` both clear the session (the
    /// app must re-login to re-bind a fresh key); `dpop_prover_unavailable` and
    /// `network` are surfaced without clearing (transient — no silent Bearer call was
    /// ever made).
    private func performDpopRefresh(
        token: String,
        refreshKey: String,
        endpoint: RefreshEndpoint,
        session: DpopSession,
        epoch: UInt64
    ) async throws -> Session {
        // The 2xx body is kept: one the SDK cannot use may still name the token it rotated to.
        let transport = SuccessBodyRecorder(base: dpopTransport)
        let startedAt = adapter.now()
        var outcome = await DpopRefresh.refresh(
            transport: transport,
            refreshToken: token,
            endpoint: endpoint,
            session: session,
            now: adapter.now()
        )
        // THE ONE RULE for a refresh whose answer may have been lost (see `RefreshFailure`): sent
        // without a usable answer, the SAME token goes once more, at once, with a fresh proof; the
        // retry must settle it (a success or a rejection that ends the session) or the outcome stays
        // unknown and the token is never presented again.
        if case .failure(let first) = outcome, Self.isLostAnswer(first) {
            guard retryOnceAllowed(startedAt: startedAt, epoch: epoch) else {
                throw await endAtAccessExpiry(epoch: epoch)
            }
            outcome = await DpopRefresh.refresh(
                transport: transport,
                refreshToken: token,
                endpoint: endpoint,
                session: session,
                now: adapter.now()
            )
            if case .failure(let second) = outcome, second.reason != .invalidRefreshToken,
                second.reason != .invalidDpopProof
            {
                throw await endAtAccessExpiry(epoch: epoch)
            }
        }
        switch outcome {
        case .success(let tokens, _):
            let newSession = Session(
                accessToken: tokens.accessToken,
                refreshToken: tokens.refreshToken ?? token,
                expiresAt: adapter.now().addingTimeInterval(TimeInterval(tokens.expiresIn)),
                tenantId: configuration.tenantId
            )
            return try await acceptRefreshedSession(
                newSession,
                rotatedRefreshToken: tokens.refreshToken,
                refreshKey: refreshKey,
                endpoint: endpoint,
                epoch: epoch
            )
        case .failure(let err):
            switch err.reason {
            case .invalidDpopProof, .invalidRefreshToken:
                let endedMeanwhile = epoch != sessionEpoch
                await clearSessionIfCurrent(epoch: epoch, reason: .refreshRevoked)
                if err.errorMessage == "refresh_decode_failed", let body = await transport.successBody {
                    await endUnusableAnswer(
                        rotatedRefreshToken: Self.refreshTokenIn(body),
                        endpoint: endpoint,
                        epoch: epoch,
                        endedMeanwhile: endedMeanwhile
                    )
                }
            default:
                // dpop_prover_unavailable / network / a non-definitive rejection —
                // keep the session, the stored credential and the key binding.
                break
            }
            throw err
        }
    }

    /// Store and publish the tokens a refresh returned, unless the session the
    /// refresh was started for has ended or been replaced meanwhile (see
    /// `sessionEpoch`). Then nothing is stored or emitted, the tokens the
    /// server issued are ended best effort, and the refresh fails.
    private func acceptRefreshedSession(
        _ session: Session,
        rotatedRefreshToken: String?,
        refreshKey: String,
        endpoint: RefreshEndpoint,
        epoch: UInt64
    ) async throws -> Session {
        guard epoch == sessionEpoch else {
            await discardRefreshedTokens(
                session,
                rotatedRefreshToken: rotatedRefreshToken,
                endpoint: endpoint,
                epoch: epoch
            )
            throw Self.sessionEndedDuringRefresh()
        }
        refreshTokensReceived &+= 1
        lastRefreshedAccessToken = session.accessToken
        if let rotatedRefreshToken {
            _ = await adapter.storageWrite(key: refreshKey, value: rotatedRefreshToken)
        }
        // The server answered a refresh as Bearer: the session is no longer bound, nor stored as such.
        if let dpopSession, await !dpopSession.isBound,
            await adapter.storageHas(key: StorageKeys.dpopBoundJkt(tenantId: configuration.tenantId))
        {
            await deleteDpopBinding()
        }
        let user = try await verifyAndDecodeUser(token: session.accessToken)
        // The write and the verification suspend: a sign-out may have run in
        // between. It read either the old token or this one; this one goes
        // either way.
        guard epoch == sessionEpoch else {
            if let rotatedRefreshToken, let stored = await adapter.storageRead(key: refreshKey),
                constantTimeEquals(stored, rotatedRefreshToken)
            {
                await adapter.storageDelete(key: refreshKey)
            }
            await discardRefreshedTokens(
                session,
                rotatedRefreshToken: rotatedRefreshToken,
                endpoint: endpoint,
                epoch: epoch
            )
            throw Self.sessionEndedDuringRefresh()
        }
        lastRefreshedAccessToken = nil
        emit(.authenticated(user, session))
        eventBroadcaster.yield(.tokenRefreshed)
        return session
    }

    /// Whether `task` finishes within `seconds`. Neither waiter holds the other: a task group would
    /// wait for the refresh to finish even after the deadline, since awaiting a task's value is not
    /// cancellable.
    private static func answered(_ task: Task<Session, Error>, within seconds: TimeInterval) async -> Bool {
        let race = FirstOf()
        return await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            Task {
                _ = try? await task.value
                if await race.claim() { continuation.resume(returning: true) }
            }
            Task {
                try? await Task.sleep(nanoseconds: UInt64(max(0, seconds) * 1_000_000_000))
                if await race.claim() { continuation.resume(returning: false) }
            }
        }
    }

    /// A DPoP refresh failure after which the server may already have rotated the token: a transport
    /// failure that may have reached it, or a 5xx other than 503 and 521-523.
    private static func isLostAnswer(_ err: SdkError) -> Bool {
        guard err.reason == .network else { return false }
        if err.errorMessage == RefreshFailure.answerLostMessage { return true }
        if let status = err.httpStatus { return RefreshFailure.isRetryOnceStatus(status) }
        return false
    }

    /// The one immediate retry of a lost answer: only while the session it was sent for is live and
    /// the first failure came back inside the server's lost-response window.
    private func retryOnceAllowed(startedAt: Date, epoch: UInt64) -> Bool {
        epoch == sessionEpoch && adapter.now().timeIntervalSince(startedAt) <= RefreshFailure.retryOnceDeadline
    }

    /// A refresh whose outcome is unknown (sent, answer lost, the one retry did not settle it): the
    /// refresh token is dropped so it is never presented again, the access token serves until it
    /// expires, then the session ends locally. With no live access token it ends now.
    private func endAtAccessExpiry(epoch: UInt64) async -> SdkError {
        let err = SdkError(code: .refreshFailed, reason: .unknown, errorMessage: "refresh_outcome_unknown")
        guard epoch == sessionEpoch else { return err }
        if case .authenticated(_, let session) = current, session.expiresAt > adapter.now() {
            await adapter.storageDelete(key: StorageKeys.refreshToken(tenantId: configuration.tenantId))
            let remaining = session.expiresAt.timeIntervalSince(adapter.now())
            staleEndTask?.cancel()
            staleEndTask = Task { [epoch] in
                try? await Task.sleep(nanoseconds: UInt64(max(0, remaining) * 1_000_000_000))
                guard !Task.isCancelled else { return }
                await self.clearSessionIfCurrent(epoch: epoch, reason: .refreshExpired)
            }
        } else {
            await clearSessionIfCurrent(epoch: epoch, reason: .refreshExpired)
        }
        return err
    }

    /// Ends the session when the access token expires after a refresh whose outcome is unknown.
    private var staleEndTask: Task<Void, Never>?

    /// Called right before the stored token is sent: refuses once the session has ended.
    private func markRefreshSent(epoch: UInt64) throws {
        guard epoch == sessionEpoch else { throw Self.sessionEndedDuringRefresh() }
        refreshSentForEpoch = epoch
    }

    /// The server refused the token: nothing was rotated, so the sign-out's own end stands.
    private static func isDefinitiveRefreshRejection(_ err: SdkError) -> Bool {
        err.errorMessage == "refresh_rejected" || err.reason == .invalidRefreshToken || err.reason == .invalidDpopProof
    }

    private static func refreshOutcomeUnknown() -> SdkError {
        SdkError(code: .refreshFailed, reason: .unknown, errorMessage: "refresh_outcome_unknown")
    }

    private static func sessionEndedDuringRefresh() -> SdkError {
        SdkError(code: .refreshFailed, reason: .sessionRevoked, errorMessage: "session_ended_during_refresh")
    }

    /// End the tokens of a refresh that outlived its session: the server
    /// issued them, so left alone they would stay valid until they expire. A
    /// client session revokes the rotated refresh token, then the new access
    /// token (RFC 7009); a first-party session logs out with the new access
    /// token. The outcome is the refresh token's, or the access token's once
    /// the refresh token ended; it is kept for the sign-out that ended the
    /// session (`lateRefreshEnd`).
    private func discardRefreshedTokens(
        _ session: Session,
        rotatedRefreshToken: String?,
        endpoint: RefreshEndpoint,
        epoch: UInt64
    ) async {
        let end: SignOutResult.ServerSession
        switch endpoint {
        case .tokenEndpoint(_, let clientId):
            // Not rotated: the refresh token the sign-out revokes is still the live one.
            let refreshEnd: SignOutResult.ServerSession =
                if let rotatedRefreshToken {
                    await revokeRefreshToken(rotatedRefreshToken, clientId: clientId)
                } else {
                    .ended
                }
            // An empty access token has nothing to revoke (an empty revoke would turn a confirmed end into not_confirmed).
            let accessEnd: SignOutResult.ServerSession =
                if session.accessToken.isEmpty {
                    .ended
                } else {
                    await revokeRefreshToken(
                        session.accessToken,
                        clientId: clientId,
                        tokenTypeHint: "access_token"
                    )
                }
            end = refreshEnd == .ended ? accessEnd : refreshEnd
        case .firstParty:
            end = await logoutFirstParty(accessToken: session.accessToken)
        }
        lateRefreshEnd = (epoch: epoch, end: end)
    }

    /// Clear the local session after a refresh failure, unless the session the
    /// refresh was for has already ended or been replaced: a new sign-in's
    /// session is not cleared by an answer about the old one.
    private func clearSessionIfCurrent(epoch: UInt64, reason: SdkErrorReason) async {
        guard epoch == sessionEpoch else { return }
        await clearSession(reason: reason)
    }

    /// End the refresh token of a 2xx refresh answer the SDK cannot use, after the local clear: the
    /// server rotated to it, so left alone it would stay valid until it expires. A client session
    /// revokes it (RFC 7009) without waiting; when the session had already ended (a sign-out waits
    /// for this refresh) the outcome is awaited and kept for that sign-out. A first-party session
    /// cannot be ended without the access token the answer lacks, and a body that names no refresh
    /// token sends nothing.
    private func endUnusableAnswer(
        rotatedRefreshToken: String?,
        endpoint: RefreshEndpoint,
        epoch: UInt64,
        endedMeanwhile: Bool
    ) async {
        guard let rotatedRefreshToken, case .tokenEndpoint(_, let clientId) = endpoint else { return }
        if endedMeanwhile {
            lateRefreshEnd = (epoch: epoch, end: await revokeRefreshToken(rotatedRefreshToken, clientId: clientId))
        } else {
            Task { _ = await self.revokeRefreshToken(rotatedRefreshToken, clientId: clientId) }
        }
    }

    /// The non-empty `refresh_token` of a token-endpoint body, if the body is a JSON object naming one.
    private static func refreshTokenIn(_ body: Data) -> String? {
        guard let object = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any],
            let token = object["refresh_token"] as? String, !token.isEmpty
        else { return nil }
        return token
    }

    /// Where the stored session refreshes: the token endpoint the server
    /// publishes, with the stored `client_id`, for a session issued to an OAuth
    /// client; `/v1/auth/refresh` otherwise. A metadata fetch that fails is
    /// transient: the session and the stored credential are kept. A document
    /// that arrived but cannot be trusted (another issuer, an insecure
    /// endpoint) is not: retrying cannot fix it, so its `invalidConfig` error
    /// is thrown as it is. The stored credential is kept, since the session is
    /// not proven over, but nothing is sent to an endpoint of that document.
    private func refreshEndpoint() async throws -> RefreshEndpoint {
        let clientKey = StorageKeys.oauthClientId(tenantId: configuration.tenantId)
        guard let clientId = await adapter.storageRead(key: clientKey), !clientId.isEmpty else {
            return .firstParty
        }
        do {
            let metadata = try await metadataCache.metadata()
            return .tokenEndpoint(metadata.tokenEndpoint, clientId: clientId)
        } catch let err as SdkError where Self.untrustedMetadataErrors.contains(err.errorMessage ?? "") {
            throw err
        } catch {
            throw RefreshFailure.transientError(
                reason: .refreshNetwork,
                message: "authorization_server_metadata_unavailable",
                httpStatus: nil,
                retryAfter: nil
            )
        }
    }

    /// Discovery failures that name a document which arrived and was refused.
    static let untrustedMetadataErrors: Set<String> = [
        "authorization_server_issuer_mismatch", "authorization_server_endpoint_insecure",
    ]

    /// Seed the authorization-server metadata cache (tests only).
    func seedAuthorizationServerMetadata(_ metadata: AuthorizationServerMetadata) async {
        await metadataCache.seed(metadata)
    }

    private func captureClockSkew(dateHeader: String?) {
        guard let dateStr = dateHeader,
            let serverDate = httpDateFormatter.date(from: dateStr)
        else { return }
        let skew = Int(serverDate.timeIntervalSince(adapter.now()) * 1000)
        if abs(skew) <= Int(maxAcceptableClockSkew * 1000) {
            clockSkewMs = skew
        }
    }

    // MARK: - Authenticated API calls

    /// A request to a first-party `/v1` endpoint made as the signed-in user: the session's access token,
    /// refreshed when stale (`getToken()`), as `Authorization: Bearer`; for a DPoP-bound session as
    /// `Authorization: DPoP` with a fresh proof that carries the token's hash (RFC 9449 §4.2).
    /// `path` is already percent-encoded. A non-2xx answer throws the mapped `SdkError` (with
    /// `httpStatus` and `apiCode`); a request is never retried here, since some of them are single-use.
    func authorizedRequest(
        method: String,
        path: String,
        query: [(String, String)] = [],
        body: [String: Any]? = nil
    ) async throws -> Data {
        let token = try await getToken()
        try Self.requireAccessToken(token)
        var bearer: String? = token
        var headers: [String: String]?
        if let dpopSession, await dpopSession.isBound {
            let proof: String
            do {
                proof = try await dpopSession.resolveProof(htm: method, target: path, accessToken: token)
            } catch {
                throw SdkError(
                    code: .invalidConfig,
                    reason: .dpopProverUnavailable,
                    errorMessage: "api_dpop_proof_unavailable"
                )
            }
            bearer = nil
            headers = ["Authorization": "DPoP \(token)", "DPoP": proof]
        }
        let (data, http) = try await httpClient.send(
            method: method,
            path: path,
            body: body,
            bearer: bearer,
            extraHeaders: headers,
            query: query,
            pathIsEncoded: true
        )
        if (200..<300).contains(http.statusCode) { return data }
        // RFC 9449 §7.1: a refused proof is a 401 with a `DPoP` challenge, not a bad credential.
        if http.statusCode == 401, headers != nil,
            (http.value(forHTTPHeaderField: "WWW-Authenticate") ?? "").lowercased().hasPrefix("dpop")
        {
            throw SdkError(
                code: .signInFailed,
                reason: .invalidDpopProof,
                errorMessage: "invalid_dpop_proof",
                httpStatus: 401
            )
        }
        throw HTTPClient.mapErrorStatus(
            status: http.statusCode,
            data: data,
            retryAfter: http.value(forHTTPHeaderField: "Retry-After")
        )
    }

    /// A blank access token never leaves the device: the call fails locally, before any request.
    static func requireAccessToken(_ token: String) throws {
        if token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            throw SdkError(code: .signInFailed, reason: .sessionExpired, errorMessage: "no_session")
        }
    }

    // MARK: - getToken

    public func getToken() async throws -> String {
        switch current {
        case .authenticated(_, let session):
            if session.isStale(now: adapter.now(), leadtime: defaultRefreshLeadtime) {
                let fresh = try await refresh(force: true)
                return fresh.accessToken
            }
            return session.accessToken
        case .loading:
            // Hydration decides whether there is a session to hand back. It is
            // awaited, not re-entered: asking again from here is how this used
            // to loop forever.
            return try await tokenAfterHydration()
        case .error(let err) where Self.hydrationRetries(err):
            // A hydration stopped at the biometric lock, at a transient refresh
            // failure or at a refused publishable key (the stored session is
            // kept): asking for a token runs hydration again (prompting, or
            // retrying the refresh once any Retry-After has elapsed).
            return try await tokenAfterHydration()
        case .signedOut, .error:
            throw SdkError(code: .signInFailed, reason: .sessionExpired, errorMessage: "no_session")
        }
    }

    /// A hydration that stopped here kept the stored session and runs again on the next `getToken()`.
    private static func hydrationRetries(_ err: SdkError) -> Bool {
        err.code == .biometricError || err.code == .invalidConfig || RefreshFailure.keepsSession(err)
    }

    private func tokenAfterHydration() async throws -> String {
        await hydrate()
        switch current {
        case .authenticated(_, let session):
            if session.isStale(now: adapter.now(), leadtime: defaultRefreshLeadtime) {
                return try await refresh(force: true).accessToken
            }
            return session.accessToken
        case .error(let err) where Self.hydrationRetries(err):
            throw err
        default:
            throw SdkError(code: .signInFailed, reason: .sessionExpired, errorMessage: "no_session")
        }
    }

    // MARK: - hasValidSession (offline-tolerant)

    public func hasValidSession() async -> Bool {
        switch current {
        case .authenticated(_, let session):
            if session.isStale(now: adapter.now(), leadtime: 0) { return false }
            // Verify against cached JWKS — offline-tolerant.
            do {
                _ = try await verifyAndDecodeUser(token: session.accessToken)
                return true
            } catch {
                return false
            }
        default:
            return false
        }
    }

    // MARK: - Sign-out

    /// Clear the session locally, then end it on the server, then end the
    /// browser session, and report what ended.
    ///
    /// Works in every state, not only `authenticated`: the refresh token, the
    /// client marker and the ID token are read from storage. The local session
    /// (storage and state) is cleared first, so it is gone whatever the network
    /// does; the server calls use the values read before. A refresh in flight
    /// when the sign-out starts stores and publishes nothing; the tokens the
    /// server rotated to are ended as well, and that end counts in
    /// `SignOutResult.serverSession`. No refresh starts while a sign-out runs.
    ///
    /// A session issued to an OAuth client revokes its stored refresh token at
    /// the RFC 7009 `revocation_endpoint` the issuer's discovery document
    /// publishes, with its `client_id`, which ends the server session even
    /// after the access token has expired. A first-party session calls
    /// `POST /v1/auth/logout` with its access token (`DPoP` with a proof when
    /// the session is bound). A transport failure, a 429 or a 5xx is retried
    /// twice (a `Retry-After` up to five seconds is honoured); when the server
    /// end is still not confirmed, `SignOutResult.serverSession` is
    /// `.notConfirmed` with the error, and the server session lives until it
    /// expires. A first-party session signed out from a state without an access
    /// token is not ended on the server either (`.notConfirmed`).
    ///
    /// A refresh still in flight when this runs does not store its rotated
    /// token or report `authenticated`; the tokens it got are ended best effort.
    ///
    /// With `endBrowserSession` (the default) and
    /// `RakomiAuthConfiguration.prefersEphemeralWebBrowserSession` off, a
    /// client session then opens the issuer's `end_session_endpoint` (OpenID Connect
    /// RP-Initiated Logout 1.0) in the same system browser session the sign-in
    /// used, with `client_id`, `id_token_hint` (when the session holds an ID
    /// token), `post_logout_redirect_uri`
    /// (`RakomiAuthConfiguration.postLogoutRedirectURI`, else `redirectURI`)
    /// and a fresh `state`, so the hosted login no longer remembers the user.
    /// The redirect URI must be registered on the client as a post-logout
    /// redirect URI; otherwise the server does not return to the app, and the
    /// sheet stays open until the user closes it or
    /// `RakomiAuthConfiguration.endSessionTimeout` elapses, when the SDK closes
    /// it and this call returns. With the ephemeral browser session (the
    /// default) no sheet opens: the browser kept no login cookie. When the
    /// browser login could not be ended, `SignOutResult.browserSession` is
    /// `.notEnded` with the reason.
    @discardableResult
    public func signOut(endBrowserSession: Bool = true) async -> SignOutResult {
        explicitEnds &+= 1
        return await endSession(reason: nil, endBrowserSession: endBrowserSession)
    }

    /// Sign-out, also used when hydration ends a session it cannot use.
    /// `accessToken` ends a first-party session on the server when the state
    /// holds none (hydration: the token the refresh returned).
    @discardableResult
    private func endSession(
        reason: SdkErrorReason?,
        endBrowserSession: Bool,
        accessToken fallback: String? = nil
    ) async -> SignOutResult {
        // First, before any suspension: a refresh in flight must not write its
        // rotated token back once the values below are read, and none may
        // start until the session is ended.
        let endedEpoch = sessionEpoch
        sessionEpoch &+= 1
        signOutsInProgress += 1
        defer { signOutsInProgress -= 1 }
        // Until the stored session is read and deleted below, a sign-in waits.
        beginLocalEnd()
        // A refresh whose token the server may already have rotated: its answer
        // is awaited below, so the report covers the session rotated to.
        let lateRefresh = inFlightRefreshEpoch == endedEpoch ? inFlightRefresh : nil
        let tenantId = configuration.tenantId
        let storedRefresh = nonEmpty(await adapter.storageRead(key: StorageKeys.refreshToken(tenantId: tenantId)))
        let clientId = nonEmpty(await adapter.storageRead(key: StorageKeys.oauthClientId(tenantId: tenantId)))
        let idToken = nonEmpty(await adapter.storageRead(key: StorageKeys.idToken(tenantId: tenantId)))
        var accessToken = fallback
        var heldRefresh: String?
        if case .authenticated(_, let session) = current {
            accessToken = session.accessToken
            heldRefresh = session.refreshToken
        }
        await clearSession(reason: reason)
        endLocalEnd()
        // The stored token is the newest of the chain; the one held in memory
        // only when nothing is stored.
        let refresh = storedRefresh ?? heldRefresh
        var server: SignOutResult.ServerSession
        if let clientId, let refresh {
            server = await revokeRefreshToken(refresh, clientId: clientId)
        } else if clientId == nil, let accessToken {
            server = await logoutFirstParty(accessToken: accessToken)
        } else if clientId == nil, refresh != nil {
            server = .notConfirmed(
                SdkError(code: .invalidConfig, reason: .notConfigured, errorMessage: "sign_out_access_token_missing")
            )
        } else {
            server = .none
        }
        if let lateRefresh, refreshSentForEpoch == endedEpoch {
            let answered = await Self.answered(lateRefresh, within: signOutRefreshWait)
            if !answered, lateRefreshEnd?.epoch != endedEpoch {
                lateRefreshEnd = (epoch: endedEpoch, end: .notConfirmed(Self.refreshOutcomeUnknown()))
            }
            if let late = lateRefreshEnd, late.epoch == endedEpoch {
                lateRefreshEnd = nil
                if case .notConfirmed = server {
                    // Already not confirmed: that stays the outcome.
                } else if late.end != .none {
                    server = late.end
                }
            }
        }
        let browser: SignOutResult.BrowserSession
        if !endBrowserSession {
            browser = .notRequested
        } else if configuration.prefersEphemeralWebBrowserSession || clientId == nil {
            browser = .notNeeded
        } else if let clientId {
            // Without an ID token (a refresh that returned none, a session
            // stored before one was kept) `client_id` alone names the client
            // whose registered post-logout URI the server returns to (OpenID
            // Connect RP-Initiated Logout 1.0 §2).
            browser = await endBrowserLogin(clientId: clientId, idToken: idToken)
        } else {
            browser = .notNeeded
        }
        return SignOutResult(serverSession: server, browserSession: browser)
    }

    private func nonEmpty(_ value: String?) -> String? {
        guard let value, !value.isEmpty else { return nil }
        return value
    }

    /// RP-initiated logout in the system browser. Nothing to undo when it does
    /// not happen, since the local session is already gone; the outcome is
    /// reported. `state` is sent as the specification recommends and must come
    /// back on the redirect for the logout to count as ended.
    private func endBrowserLogin(clientId: String, idToken: String?) async -> SignOutResult.BrowserSession {
        guard let metadata = try? await metadataCache.metadata() else {
            return .notEnded(reason: "discovery_unavailable")
        }
        guard let endpoint = metadata.endSessionEndpoint else {
            return .notEnded(reason: "end_session_endpoint_missing")
        }
        guard let stateBytes = try? secureRandomBytes(count: 32) else { return .notEnded(reason: "failed") }
        let returnURI = configuration.postLogoutRedirectURI ?? configuration.redirectURI
        let state = base64URLEncode(stateBytes)
        let pairs: [(String, String)] =
            (idToken.map { [("id_token_hint", $0)] } ?? []) + [
                ("client_id", clientId),
                ("post_logout_redirect_uri", returnURI.absoluteString),
                ("state", state),
            ]
        guard let url = QueryEncoding.appending(pairs, to: endpoint) else { return .notEnded(reason: "failed") }
        // The wait is bounded: a logout page that never returns (an
        // unregistered post-logout URI) is closed after `endSessionTimeout`
        // and sign-out returns.
        let adapter = self.adapter
        let timeout = configuration.endSessionTimeout
        let outcome: BrowserAuthSessionResult? = await withCheckedContinuation { continuation in
            let done = ResumeOnce<BrowserAuthSessionResult?>(continuation)
            let timer = Task {
                try? await Task.sleep(nanoseconds: UInt64(timeout * 1_000_000_000))
                if !Task.isCancelled, done.resume(nil) {
                    await adapter.dismissSystemBrowser()
                }
            }
            Task {
                let result = await adapter.launchSystemBrowser(
                    url: url,
                    callbackURL: returnURI,
                    prefersEphemeral: false
                )
                timer.cancel()
                done.resume(result)
            }
        }
        switch outcome {
        case nil:
            return .notEnded(reason: "timed_out")
        case .cancelled?:
            return .notEnded(reason: "cancelled")
        case .failed?:
            return .notEnded(reason: "failed")
        case .success(let callbackURL)?:
            guard RedirectURIMatch.matches(callbackURL, redirectURI: returnURI),
                let returned = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false)?
                    .queryItems?.first(where: { $0.name == "state" })?.value,
                constantTimeEquals(returned, state)
            else { return .notEnded(reason: "callback_mismatch") }
            return .ended
        }
    }

    @discardableResult
    private func logoutFirstParty(accessToken: String) async -> SignOutResult.ServerSession {
        await endServerSessionWithRetry { [self] in
            var headers: [String: String] = ["Authorization": "Bearer \(accessToken)"]
            if let dpopSession, await dpopSession.isBound {
                // A fresh proof per attempt: a proof's `jti` is single-use.
                let proof: String
                do {
                    proof = try await dpopSession.resolveProof(
                        htm: "POST",
                        target: "/v1/auth/logout",
                        accessToken: accessToken
                    )
                } catch {
                    throw SdkError(
                        code: .invalidConfig,
                        reason: .dpopProverUnavailable,
                        errorMessage: "sign_out_dpop_proof_unavailable"
                    )
                }
                headers = ["Authorization": "DPoP \(accessToken)", "DPoP": proof]
            }
            return try await httpClient.send(method: "POST", path: "/v1/auth/logout", extraHeaders: headers).1
        }
    }

    /// Run `attempt` until the server answers 2xx, retrying a transport
    /// failure, a 429 or a 5xx after `signOutBackoff` (or the server's
    /// `Retry-After`, capped at `signOutMaxRetryAfter`).
    private func endServerSessionWithRetry(
        _ attempt: () async throws -> HTTPURLResponse
    ) async -> SignOutResult.ServerSession {
        var index = 0
        while true {
            let error: SdkError
            var wait: TimeInterval?
            do {
                let http = try await attempt()
                let status = http.statusCode
                if (200..<300).contains(status) { return .ended }
                let transient = RefreshFailure.isTransientStatus(status)
                let retryAfter = RefreshFailure.parseRetryAfter(
                    http.value(forHTTPHeaderField: "Retry-After"),
                    now: adapter.now()
                )
                error = SdkError(
                    code: transient ? .networkError : .unknown,
                    reason: transient ? .network : .unknown,
                    errorMessage: "sign_out_http_\(status)",
                    httpStatus: status,
                    retryAfter: retryAfter
                )
                if transient { wait = retryAfter }
            } catch let err as SdkError {
                error = err
                if !Self.isRetryableSignOutError(err) { return .notConfirmed(err) }
            } catch {
                return .notConfirmed(SdkError(code: .networkError, reason: .network, errorMessage: "sign_out_failed"))
            }
            let retryable = error.code == .networkError
            guard retryable, index < signOutBackoff.count else { return .notConfirmed(error) }
            let delay = min(wait ?? signOutBackoff[index], signOutMaxRetryAfter)
            index += 1
            try? await Task.sleep(nanoseconds: UInt64(max(0, delay) * 1_000_000_000))
        }
    }

    /// A transport failure is worth another attempt; a configuration error (no
    /// endpoint, no proof) is not.
    private static func isRetryableSignOutError(_ error: SdkError) -> Bool {
        error.code == .networkError
    }

    /// A discovery document that names another issuer or an insecure endpoint:
    /// a refusal, not an outage, so it is not retried.
    private static func isUntrustedDiscovery(_ error: SdkError) -> Bool {
        error.errorMessage == "authorization_server_issuer_mismatch"
            || error.errorMessage == "authorization_server_endpoint_insecure"
    }

    /// Clear ONLY this configuration's local state. Sibling configurations
    /// (different tenants) are unaffected.
    private func clearSession(reason: SdkErrorReason?) async {
        sessionEpoch &+= 1
        staleEndTask?.cancel()
        staleEndTask = nil
        beginLocalEnd()
        defer { endLocalEnd() }
        let refreshKey = StorageKeys.refreshToken(tenantId: configuration.tenantId)
        await adapter.storageDelete(key: refreshKey)
        await adapter.storageDelete(key: StorageKeys.oauthClientId(tenantId: configuration.tenantId))
        await adapter.storageDelete(key: StorageKeys.idToken(tenantId: configuration.tenantId))
        // The session's DPoP key and bound state end with it.
        await deleteDpopBinding()
        await dpopSession?.clearLostBinding()
        dpopKeyNeedsRotation = true
        await jwksCache.invalidate()
        emit(.signedOut)
        eventBroadcaster.yield(.signedOut(reason: reason))
    }

    private func beginLocalEnd() {
        localEndsInProgress += 1
    }

    private func endLocalEnd() {
        localEndsInProgress -= 1
        guard localEndsInProgress == 0 else { return }
        let waiters = localEndWaiters
        localEndWaiters = []
        for waiter in waiters { waiter.resume() }
    }

    // MARK: - JWT verify + user decode

    /// OpenID Connect Core §3.1.3.7 checks of the code exchange's ID token,
    /// beyond signature, `iss`, `aud` and `exp`. With `nonce` (the one the
    /// authorization request sent), the `nonce` claim must equal it (step 11),
    /// compared in constant time. With `maxAge`, `auth_time` is required and
    /// must be within it (§3.1.2.1).
    private func verifyIdToken(
        _ idToken: String,
        clientId: String,
        accessTokenSubject: String?,
        maxAge: Int? = nil,
        nonce: String? = nil
    ) async throws {
        let payload = try await verify(token: idToken, audience: clientId, requireAccessTokenTyp: false).payload
        func refuse(_ message: String) -> SdkError {
            SdkError(code: .codeExchangeFailed, reason: .oauthStateMismatch, errorMessage: message)
        }
        if let nonce {
            guard case .string(let claimed) = payload.raw["nonce"], constantTimeEquals(claimed, nonce) else {
                throw refuse("id_token_nonce_mismatch")
            }
        }
        // `azp` names this client when `aud` names more than one party, and
        // whenever it is present.
        if payload.aud.count > 1 || payload.raw["azp"] != nil {
            guard case .string(let azp) = payload.raw["azp"], azp == clientId else {
                throw refuse("id_token_azp_mismatch")
            }
        }
        guard let sub = payload.sub, !sub.isEmpty, sub == accessTokenSubject else {
            throw refuse("id_token_sub_mismatch")
        }
        if let maxAge {
            // Compared as Double against bounds computed from now: no integer
            // conversion or subtraction that an extreme auth_time could trap.
            func refuseAuthTime(_ message: String) -> SdkError {
                SdkError(code: .signInFailed, reason: .unknown, errorMessage: message)
            }
            let authTime: Double
            switch payload.raw["auth_time"] {
            case .int(let value): authTime = Double(value)
            case .double(let value) where value.isFinite: authTime = value
            default: throw refuseAuthTime("id_token_auth_time_missing")
            }
            // In whole seconds, as every Rakomi SDK reads the current time for
            // this check.
            let now = adapter.now().addingTimeInterval(TimeInterval(clockSkewMs) / 1000)
                .timeIntervalSince1970.rounded(.down)
            let bound = maxAge == 0 ? maxAgeZeroWindowSeconds : Double(maxAge)
            if authTime > now + authTimeClockToleranceSeconds {
                throw refuseAuthTime("id_token_auth_time_future")
            }
            if authTime < now - bound - authTimeClockToleranceSeconds {
                throw refuseAuthTime("id_token_auth_time_too_old")
            }
        }
    }

    /// RFC 7009 revocation of a refresh token at the `revocation_endpoint` of
    /// the issuer's discovery document, retried like the rest of sign-out. A
    /// document that publishes no revocation endpoint is reported, never
    /// replaced by a guessed URL.
    @discardableResult
    private func revokeRefreshToken(
        _ token: String,
        clientId: String,
        tokenTypeHint: String = "refresh_token"
    ) async -> SignOutResult.ServerSession {
        await endServerSessionWithRetry { [self] in
            let metadata: AuthorizationServerMetadata
            do {
                metadata = try await metadataCache.metadata()
            } catch let err as SdkError where !Self.isUntrustedDiscovery(err) {
                // Discovery could not be read (offline, an error status, an
                // unreadable document): retried as a transport failure.
                throw SdkError(code: .networkError, reason: .network, errorMessage: "discovery_unavailable")
            }
            guard let revocationEndpoint = metadata.revocationEndpoint else {
                throw SdkError(
                    code: .invalidConfig,
                    reason: .notConfigured,
                    errorMessage: "revocation_endpoint_missing"
                )
            }
            return try await httpClient.sendForm(
                url: revocationEndpoint,
                fields: ["token": token, "token_type_hint": tokenTypeHint, "client_id": clientId]
            ).1
        }
    }

    private func verifyAndDecodeUser(token: String) async throws -> User {
        try await verify(token: token, audience: configuration.audience).user
    }

    /// Verify `token` against the configured issuer's keys, `iss` (exact),
    /// `aud` (required, containing `audience`) and `exp` (required). No
    /// expected audience means nothing verifies. `requireAccessTokenTyp`: the
    /// token must be typed `at+jwt` (RFC 9068 §4); `false` only for the ID token.
    private func verify(
        token: String,
        audience: String?,
        requireAccessTokenTyp: Bool = true
    ) async throws -> VerifiedJWT {
        guard let audience else {
            throw SdkError(
                code: .codeExchangeFailed,
                reason: .oauthStateMismatch,
                errorMessage: "jwt_aud_mismatch"
            )
        }
        let jwks = try await jwksCache.fetch(force: false)
        let now = adapter.now().addingTimeInterval(TimeInterval(clockSkewMs) / 1000)
        let verified: VerifiedJWT
        do {
            verified = try JWTVerifier.verify(
                token: token,
                jwks: jwks,
                expectedIssuer: configuration.issuer,
                expectedAudience: audience,
                requireAccessTokenTyp: requireAccessTokenTyp,
                now: now
            )
        } catch let err as SdkError where err.errorMessage == "jwks_kid_miss" {
            // ONE retry with forced JWKS refetch.
            let fresh = try await jwksCache.fetch(force: true)
            verified = try JWTVerifier.verify(
                token: token,
                jwks: fresh,
                expectedIssuer: configuration.issuer,
                expectedAudience: audience,
                requireAccessTokenTyp: requireAccessTokenTyp,
                now: now
            )
        }
        return verified
    }

    private func fetchUserFromToken(_ token: String) async throws -> User {
        return try await verifyAndDecodeUser(token: token)
    }
}

private let httpDateFormatter: DateFormatter = {
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_US_POSIX")
    f.timeZone = TimeZone(identifier: "GMT")
    f.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
    return f
}()

/// The first caller of `claim()` wins (resumes a continuation exactly once).
private actor FirstOf {
    private var claimed = false

    func claim() -> Bool {
        if claimed { return false }
        claimed = true
        return true
    }
}
