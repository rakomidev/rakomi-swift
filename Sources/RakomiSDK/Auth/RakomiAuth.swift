// Public top-level auth actor.
//
// `RakomiAuth.shared` is per-`RakomiAuthConfiguration`-instance, NOT a
// process-global singleton. Multiple configurations create independent
// `RakomiAuth` instances. Document this prominently in README.

import Foundation

public actor RakomiAuth {
    public nonisolated let configuration: RakomiAuthConfiguration
    public nonisolated let controller: RakomiAuthController
    private nonisolated let socialAuth: SocialAuth
    private nonisolated let mfa: MFA
    private nonisolated let deviceCode: DeviceCode
    private nonisolated let deepLink: DeepLinkHandler
    /// Organizations of the signed-in user: list, create, switch, invitations, members.
    public nonisolated let organizations: RakomiOrganizations

    public init(configuration: RakomiAuthConfiguration, adapter: any RakomiNativeAdapter) {
        let ctrl = RakomiAuthController(configuration: configuration, adapter: adapter)
        self.configuration = configuration
        self.controller = ctrl
        self.socialAuth = SocialAuth(controller: ctrl)
        self.mfa = MFA(controller: ctrl)
        self.deviceCode = DeviceCode(controller: ctrl)
        self.deepLink = DeepLinkHandler(controller: ctrl)
        self.organizations = RakomiOrganizations(controller: ctrl)
    }

    public init(configuration: RakomiAuthConfiguration) {
        let adapter = DefaultRakomiNativeAdapter(accessGroup: configuration.keychainAccessGroup)
        let ctrl = RakomiAuthController(configuration: configuration, adapter: adapter)
        self.configuration = configuration
        self.controller = ctrl
        self.socialAuth = SocialAuth(controller: ctrl)
        self.mfa = MFA(controller: ctrl)
        self.deviceCode = DeviceCode(controller: ctrl)
        self.deepLink = DeepLinkHandler(controller: ctrl)
        self.organizations = RakomiOrganizations(controller: ctrl)
    }

    // MARK: - Default per-configuration registry

    nonisolated(unsafe) private static var registry: [String: RakomiAuth] = [:]
    nonisolated(unsafe) private static var defaultInstance: RakomiAuth?

    /// Convenience accessor used by SwiftUI `@Environment` injection. Set
    /// internally by `RakomiProvider` view modifier.
    public static var shared: RakomiAuth {
        guard let inst = defaultInstance else {
            fatalError("RakomiAuth.shared accessed before RakomiProvider mounted; install via .rakomi(configuration:)")
        }
        return inst
    }

    /// Internal — used by `RakomiProvider` to install the default instance.
    public static func _setDefault(_ instance: RakomiAuth) {
        defaultInstance = instance
        registry[instance.configuration.instanceKey] = instance
    }

    /// The installed instance registered under `instanceKey`
    /// (`RakomiAuthConfiguration.instanceKey`: the publishable key, or
    /// `<issuer>#<clientId>` without one).
    public static func instance(for instanceKey: String) -> RakomiAuth? {
        return registry[instanceKey]
    }

    // MARK: - Public API surface

    public nonisolated func authStateChanges() -> AsyncStream<AuthState> {
        return controller.stateStream
    }

    public nonisolated func events() -> AsyncStream<AuthEvent> {
        return controller.eventStream
    }

    public func signIn(email: String, password: String) async {
        await controller.signInPassword(email: email, password: password)
    }

    /// Register an account. `consent` records the person's agreement to the
    /// tenant's terms; it is required, and deliberately has no default.
    ///
    /// Registration does not authenticate: the address has to be verified
    /// first, so a successful call settles on `signedOut`.
    public func signUp(email: String, password: String, consent: Bool) async {
        await controller.signUp(email: email, password: password, consent: consent)
    }

    /// Verify the email address with the token from the verification link.
    /// Does not sign anyone in. Throws `SdkError` on failure. When the result's
    /// `credentialsReset` is true, tell the user to set a new password.
    public func verifyEmail(token: String) async throws -> EmailVerificationResult {
        try await controller.verifyEmail(token: token)
    }

    /// Ask for a new verification link; throws `SdkError` on failure.
    public func resendVerification(email: String) async throws {
        try await controller.resendVerification(email: email)
    }

    /// Sign out: clear locally, end the session on the server and, for a
    /// browser sign-in session with `endBrowserSession` and a persistent
    /// browser session, end the hosted login session (RP-initiated logout).
    /// The local session always ends; the result says whether the server and
    /// the browser ends were confirmed. See
    /// `RakomiAuthController.signOut(endBrowserSession:)`.
    @discardableResult
    public func signOut(endBrowserSession: Bool = true) async -> SignOutResult {
        await controller.signOut(endBrowserSession: endBrowserSession)
    }

    /// Browser sign-in with a provider hint. Requires `clientId` on the
    /// configuration; without one this reports `not_configured` rather than
    /// opening a browser on a request the server must reject.
    /// `additionalParameters` go on the authorization request; a reserved key
    /// (`RakomiAuthConfiguration.reservedAuthorizationParameters`) is refused.
    /// `authentication` adds `acr_values`, `prompt` and `max_age`, for
    /// example `AuthenticationRequest(acrValues: ["aal2"])`; a negative
    /// `maxAge` reports `invalidConfig` (`max_age_invalid`).
    public func signIn(
        withProvider provider: SocialProvider,
        authentication: AuthenticationRequest? = nil,
        additionalParameters: [String: String] = [:]
    ) async {
        await socialAuth.signIn(
            provider: provider,
            authentication: authentication,
            additionalParameters: additionalParameters
        )
    }

    /// Browser sign-in with no provider hint — the hosted page offers whatever
    /// the tenant has configured. `authentication` and `additionalParameters`
    /// as for `signIn(withProvider:authentication:additionalParameters:)`.
    public func signInWithBrowser(
        authentication: AuthenticationRequest? = nil,
        additionalParameters: [String: String] = [:]
    ) async {
        await socialAuth.signIn(authentication: authentication, additionalParameters: additionalParameters)
    }

    public func verifyMfa(challengeId: String, code: String) async {
        await mfa.verifyTotp(challengeId: challengeId, code: code)
    }

    public func currentUser() async -> User? {
        let state = await controller.currentState()
        return state.user
    }

    public func getToken() async throws -> String {
        return try await controller.getToken()
    }

    public func refreshTokens() async throws {
        _ = try await controller.refresh(force: true)
    }

    public func hasValidSession() async -> Bool {
        return await controller.hasValidSession()
    }

    public func handleCallbackURL(_ url: URL) async {
        await deepLink.handle(url)
    }

    public func startDeviceAuthorization() async throws -> DeviceAuthorizationStart {
        return try await deviceCode.start()
    }

    public func unlockWithBiometric(reason: String) async {
        let adapter = controller.adapter
        let result = await adapter.requestBiometric(reason: reason)
        switch result {
        case .success:
            await controller.hydrateAfterBiometricUnlock()
        case .cancelled:
            await controller.emit(
                .error(
                    SdkError(
                        code: .biometricError,
                        reason: .biometricCancelled,
                        errorMessage: "biometric_cancelled"
                    )
                )
            )
        case .lockout:
            await controller.emit(
                .error(
                    SdkError(
                        code: .biometricError,
                        reason: .biometricLockout,
                        errorMessage: "biometric_lockout"
                    )
                )
            )
        case .notEnrolled:
            await controller.emit(
                .error(
                    SdkError(
                        code: .biometricError,
                        reason: .biometricNotEnrolled,
                        errorMessage: "biometric_not_enrolled"
                    )
                )
            )
        case .unavailable(let reason):
            await controller.emit(
                .error(
                    SdkError(
                        code: .biometricError,
                        reason: .biometricUnavailable,
                        errorMessage: reason ?? "biometric_unavailable"
                    )
                )
            )
        }
    }

    /// Force JWKS cache invalidation. Forward-compat seam for SSE/CAEP.
    public func invalidateJWKS() async {
        await controller.invalidateJWKS()
    }

    public func hydrate() async {
        await controller.hydrate()
    }
}
