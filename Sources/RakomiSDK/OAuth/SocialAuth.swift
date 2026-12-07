// Browser sign-in: RFC 8252 authorization-code with PKCE.
//
// The system browser goes to the authorization endpoint the server PUBLISHES
// (RFC 8414 discovery — the API host is not the host that renders the login
// page), comes back to this app's redirect URI (a claimed `https` URI or a
// private-use scheme), and the code is
// exchanged at the published token endpoint. `ASWebAuthenticationSession`
// intercepts the redirect; no in-app web view is involved, ever.

import Foundation

public struct SocialAuth: Sendable {
    public let controller: RakomiAuthController

    public init(controller: RakomiAuthController) {
        self.controller = controller
    }

    /// Browser sign-in with a provider hint. `additionalParameters` are added
    /// to the authorization request after the configuration's
    /// `additionalAuthorizationParameters` (a key in both takes this value); a
    /// reserved key (`RakomiAuthConfiguration.reservedAuthorizationParameters`)
    /// is refused with `authorization_parameter_reserved` before any browser
    /// opens.
    public func signIn(provider: SocialProvider, additionalParameters: [String: String] = [:]) async {
        await controller.emit(.loading)
        do {
            try await performFlow(provider: provider, additionalParameters: additionalParameters)
        } catch let err as SdkError {
            await controller.emit(.error(err))
        } catch {
            await controller.emit(
                .error(
                    SdkError(
                        code: .oauthCallbackError,
                        reason: .oauthProviderError,
                        errorMessage: "social_unknown_error"
                    )
                )
            )
        }
    }

    private func performFlow(provider: SocialProvider?, additionalParameters: [String: String]) async throws {
        let configuration = controller.configuration
        // The SDK's own parameters are never the caller's to set or override.
        if !RakomiAuthConfiguration.allParameterNamesValid(additionalParameters) {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "authorization_parameter_invalid"
            )
        }
        if RakomiAuthConfiguration.firstReservedParameter(in: additionalParameters) != nil {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "authorization_parameter_reserved"
            )
        }
        guard let clientId = configuration.clientId, !clientId.isEmpty else {
            // Fail closed and say which value is missing. Starting a browser on
            // a request the server must reject is worse than not starting one.
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "oauth_client_id_missing"
            )
        }

        let metadata = try await controller.authorizationServerMetadata()
        let flow = try await controller.oauthStore.mint()

        var pairs: [(String, String)] = [
            ("response_type", "code"),
            ("client_id", clientId),
            ("redirect_uri", configuration.redirectURI.absoluteString),
            ("state", flow.state),
            ("code_challenge", flow.challenge),
            ("code_challenge_method", PKCE.challengeMethod),
            ("scope", configuration.scope),
        ]
        // RFC 8707 §2: one `resource` per indicator.
        pairs.append(contentsOf: configuration.resources.map { ("resource", $0.absoluteString) })
        if let provider {
            // A hint, not a requirement: the hosted page decides what it offers.
            pairs.append(("provider", provider.wire))
        }
        // The call's value replaces the configuration's for the same name,
        // compared case-insensitively, so one name never goes out twice.
        var extras = configuration.additionalAuthorizationParameters
        for (name, value) in additionalParameters {
            for key in extras.keys where key.lowercased() == name.lowercased() { extras[key] = nil }
            extras[name] = value
        }
        pairs.append(contentsOf: extras.sorted { $0.key < $1.key }.map { ($0.key, $0.value) })

        guard let authURL = QueryEncoding.appending(pairs, to: metadata.authorizationEndpoint) else {
            throw SdkError(
                code: .invalidConfig,
                reason: .invalidCredentials,
                errorMessage: "authorize_url_build_failed"
            )
        }

        let result = await controller.adapter.launchSystemBrowser(
            url: authURL,
            callbackURL: configuration.redirectURI,
            prefersEphemeral: configuration.prefersEphemeralWebBrowserSession
        )
        switch result {
        case .cancelled:
            throw SdkError(
                code: .oauthCallbackError,
                reason: .oauthUserCancelled,
                errorMessage: "user_cancelled"
            )
        case .failed(let err):
            throw err
        case .success(let callbackURL):
            try await processCallback(
                callbackURL: callbackURL,
                oneTimeId: flow.oneTimeId,
                expectedState: flow.state
            )
        }
    }

    /// Start a browser sign-in with no provider hint — the hosted page offers
    /// whatever the tenant has configured.
    public func signIn(additionalParameters: [String: String] = [:]) async {
        await controller.emit(.loading)
        do {
            try await performFlow(provider: nil, additionalParameters: additionalParameters)
        } catch let err as SdkError {
            await controller.emit(.error(err))
        } catch {
            await controller.emit(
                .error(
                    SdkError(
                        code: .oauthCallbackError,
                        reason: .oauthProviderError,
                        errorMessage: "social_unknown_error"
                    )
                )
            )
        }
    }

    public func processCallback(callbackURL: URL, oneTimeId: String, expectedState: String) async throws {
        // The answer must arrive at the redirect URI this flow sent: same
        // scheme, host, port and path (the browser matches a private-use
        // callback on its scheme alone).
        guard RedirectURIMatch.matches(callbackURL, redirectURI: controller.configuration.redirectURI) else {
            throw SdkError(
                code: .oauthCallbackError,
                reason: .oauthRedirectMismatch,
                errorMessage: "callback_redirect_mismatch"
            )
        }
        guard let comps = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false) else {
            throw SdkError(
                code: .oauthCallbackError,
                reason: .oauthMissingParams,
                errorMessage: "callback_url_unparseable"
            )
        }
        let items = comps.queryItems ?? []
        let getter: (String) -> String? = { name in items.first { $0.name == name }?.value }

        // RFC 9700 §4.4 / RFC 9207 — issuer mix-up defence, against the configured
        // issuer (a tenant issuer included), on error responses too (RFC 9207 §2):
        // an error from another issuer is not this flow's. A server that announces
        // `iss` on every authorization response gets no answer without it.
        let configuration = controller.configuration
        let metadata = try await controller.authorizationServerMetadata()
        if items.filter({ $0.name == "iss" }).count > 1 {
            // Two `iss` values: which one the response means is not decidable.
            throw SdkError(
                code: .oauthCallbackError,
                reason: .oauthStateMismatch,
                errorMessage: "iss_duplicate"
            )
        }
        if let iss = getter("iss") {
            // RFC 9207 §2.4: simple string comparison, no normalisation.
            guard iss == configuration.issuer.absoluteString else {
                throw SdkError(
                    code: .oauthCallbackError,
                    reason: .oauthStateMismatch,
                    errorMessage: "iss_mismatch"
                )
            }
        } else if metadata.authorizationResponseIssParameterSupported == true {
            throw SdkError(
                code: .oauthCallbackError,
                reason: .oauthStateMismatch,
                errorMessage: "iss_missing"
            )
        }

        if let err = getter("error") {
            let reason: SdkErrorReason
            switch err {
            case "access_denied": reason = .oauthUserCancelled
            case "server_error", "temporarily_unavailable": reason = .oauthProviderError
            default: reason = .oauthProviderError
            }
            throw SdkError(
                code: .oauthCallbackError,
                reason: reason,
                errorMessage: getter("error_description") ?? err
            )
        }

        guard let code = getter("code"), let state = getter("state") else {
            throw SdkError(
                code: .oauthCallbackError,
                reason: .oauthMissingParams,
                errorMessage: "callback_missing_code_or_state"
            )
        }

        // Constant-time, single-use state validation.
        guard let stored = await controller.oauthStore.consume(oneTimeId: oneTimeId) else {
            throw SdkError(
                code: .oauthCallbackError,
                reason: .oauthStateMismatch,
                errorMessage: "state_not_found"
            )
        }
        if !constantTimeEquals(state, stored.state) || !constantTimeEquals(stored.state, expectedState) {
            throw SdkError(
                code: .oauthCallbackError,
                reason: .oauthStateMismatch,
                errorMessage: "state_mismatch"
            )
        }

        guard let clientId = configuration.clientId, !clientId.isEmpty else {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "oauth_client_id_missing"
            )
        }

        // RFC 6749 §4.1.3 — form-encoded, at the published token endpoint.
        // The resource indicators of the authorization request are repeated, as
        // RFC 8707 §2.2 allows; the server binds the token to the granted one.
        var pairs: [(String, String)] = [
            ("client_id", clientId),
            ("code", code),
            ("code_verifier", stored.verifier),
            ("grant_type", "authorization_code"),
            ("redirect_uri", configuration.redirectURI.absoluteString),
        ]
        pairs.append(contentsOf: configuration.resources.map { ("resource", $0.absoluteString) })
        let resp = try await controller.httpClient.postForm(
            url: metadata.tokenEndpoint,
            pairs: pairs,
            as: APITokenResponse.self
        )
        // The session is this client's: it refreshes at the token endpoint with this client_id.
        try await controller.completeSignIn(from: resp, fallbackReason: .codeExchangeFailed, oauthClientId: clientId)
    }
}
