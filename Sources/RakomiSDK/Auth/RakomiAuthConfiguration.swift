// Public configuration entry point.
//
// `throws` initializer per Swift idiom: invalid configuration MUST surface
// synchronously, not via `authStateChanges`. Programmer errors only —
// runtime auth failures still go through the AsyncStream.

import Foundation

/// Default expected `iss`/`aud` when a caller derives neither from its own
/// configuration. Mirrors `rakomi_flutter`'s `kRakomiPlatformIssuerDefault`/
/// `kRakomiPlatformAudienceDefault` and `@rakomi/react-native`'s
/// `RAKOMI_PLATFORM_ISSUER_DEFAULT`/`RAKOMI_PLATFORM_AUDIENCE_DEFAULT`
/// (`packages/react-native/src/internal/token-runtime.ts`).
let kRakomiPlatformIssuerDefault = URL(string: "https://api.rakomi.com")!
let kRakomiPlatformAudienceDefault = "https://api.rakomi.com"

/// Top-level configuration for `RakomiAuth`. Multiple instances are
/// supported (per-tenant test harnesses, multi-issuer apps); the SDK
/// does NOT enforce process-global singleton semantics.
public struct RakomiAuthConfiguration: Sendable {
    /// Tenant-scoped publishable key. Format: `pk_(test|live)_<...>`.
    ///
    /// Optional: an app that signs in only through the browser flow (an OAuth
    /// client with `clientId`, PKCE) needs no publishable key. The first-party
    /// endpoints (password, sign-up, email verification, MFA, native Apple
    /// sign-in, device code) do, and report `invalidConfig` /
    /// `publishable_key_missing` without it.
    public let publishableKey: String?

    /// Custom URL scheme for OAuth callback. iOS/macOS/visionOS only —
    /// tvOS uses RFC 8628 device-code flow and ignores this value.
    public let redirectURI: URL

    /// API base URL — defaults to `https://api.rakomi.com`. Self-managed
    /// + on-prem deployments override this.
    public let apiBaseURL: URL

    /// JWT issuer claim. Defaults to a value DERIVED from `apiBaseURL` (see
    /// `deriveDefaultIssuer(from:)`) — a tenant that has bound its own custom
    /// domain as its issuer host is issued tokens whose `iss` is that host
    /// (RFC 8414 §3.3), not a shared platform constant. A PLATFORM host
    /// (`isPlatformHost(_:)` — `rakomi.com`/any subdomain of it, or a
    /// local-dev host) always degrades to the frozen platform constant
    /// instead, since the server's issuer identity is frozen there in every
    /// environment. Multi-issuer test harnesses override it explicitly.
    public let issuer: URL

    /// Override where signing keys are read from. `nil` (the default) reads
    /// the `jwks_uri` named in the expected issuer's discovery document, so
    /// only that issuer's keys are trusted. Rare in production (a JWKS proxy).
    public let jwksURL: URL?

    /// OAuth client id for the browser sign-in flow (RFC 6749 §2.2). Required
    /// for `signIn(withProvider:)`, which is an authorization-code exchange with
    /// PKCE against the tenant's hosted login; the publishable key identifies the
    /// tenant and is not a substitute for it.
    ///
    /// The client must be a PUBLIC client — a native app cannot keep a secret —
    /// and must have this configuration's `redirectURI` registered on it, byte
    /// for byte. Leave it `nil` if the app signs in with a password only: the
    /// prebuilt sign-in form then renders no provider buttons, rather than
    /// offering an action that cannot complete.
    public let clientId: String?

    /// Where the issuer returns after RP-initiated logout
    /// (`post_logout_redirect_uri`). `nil` uses `redirectURI`. It must be
    /// registered on the OAuth client as a post-logout redirect URI; the same
    /// scheme rules as `redirectURI` apply.
    public let postLogoutRedirectURI: URL?

    /// How long, in seconds, sign-out waits for the issuer's logout page to
    /// return to the app before it closes the browser sheet and returns.
    /// Defaults to 30. The page returns at once when the post-logout redirect
    /// URI is registered on the client; when it is not, the server shows its
    /// own page and only this limit (or the user closing the sheet) ends the
    /// wait. The local session is already cleared either way.
    public let endSessionTimeout: TimeInterval

    /// Scopes requested on the browser flow. Defaults to `openid profile email`.
    public let scope: String

    /// RFC 8707 resource indicators sent as `resource` on the browser flow's
    /// authorization and token requests: the API the access token is for. It
    /// must be an absolute `https` URI without a fragment, query or user
    /// information. At most one: the
    /// server's token endpoint binds a token to a single resource and refuses
    /// several, so more than one is refused here rather than after the user has
    /// signed in. With one, the default `audience` is that resource (in the
    /// server's canonical form).
    public let resources: [URL]

    /// Extra query parameters for every authorization request of the browser
    /// flow (for example `prompt` or `login_hint`). A parameter the SDK sets
    /// itself (`reservedAuthorizationParameters`) is refused at construction.
    public let additionalAuthorizationParameters: [String: String]

    /// Authorization-request parameters the SDK sets itself or whose effect it
    /// must control, which a caller can never supply or override, compared
    /// case-insensitively. `resource` is set through `resources`, because it
    /// decides the token's audience, and `audience` would do the same;
    /// `request`, `request_uri` and `response_mode` would replace or redirect
    /// the whole request; `nonce` and `id_token_hint` belong to the ID token,
    /// which the SDK verifies itself.
    public static let reservedAuthorizationParameters: Set<String> = [
        "response_type", "client_id", "redirect_uri", "state", "code_challenge",
        "code_challenge_method", "scope", "resource", "provider", "request",
        "request_uri", "response_mode", "audience", "nonce", "id_token_hint",
    ]

    /// Optional Keychain access group for app-extension / app-group sharing.
    public let keychainAccessGroup: String?

    /// Whether this configuration can start a browser sign-in at all.
    public var supportsBrowserSignIn: Bool {
        guard let clientId else { return false }
        return !clientId.isEmpty
    }

    /// Whether this configuration can sign in with email and password (and the
    /// other first-party endpoints): only with a publishable key.
    public var supportsPasswordSignIn: Bool { publishableKey != nil }

    /// How long, in seconds, a successful biometric prompt keeps the biometric
    /// lock open. Read only when `requireBiometricUnlock` is `true`; with the
    /// lock off it has no effect.
    ///
    /// Inside the window, hydration and token refreshes use the stored
    /// credential without prompting again. Once it has elapsed, the next
    /// operation that needs the stored credential prompts first. `0` prompts
    /// on every such operation. A successful `unlockWithBiometric(reason:)`
    /// also opens the window.
    public let freshAuthWindow: TimeInterval

    /// Optional SHA-256 certificate fingerprints for pinning. Accepted forms:
    /// base64 (the canonical one in the published contract), hex, or hex with
    /// colons — all normalised before comparison. Nil or empty disables
    /// pinning; it never widens what is accepted.
    public let certificateFingerprints: [String]?

    /// Expected `aud` of access tokens. Defaults to the single configured
    /// resource (`resources`, canonical form: lower-case scheme and host,
    /// default port dropped, an empty path as `/`, no trailing slash otherwise,
    /// no query) — the audience the server binds such a token to. Without one
    /// resource it defaults to `kRakomiPlatformAudienceDefault`
    /// (`https://api.rakomi.com`), the platform audience, independent of
    /// `apiBaseURL` and of the tenant issuer. Pass it explicitly when the
    /// resource's canonical form differs from the one above.
    public let audience: String?

    /// Opt-in biometric lock. Defaults to `false`, which keeps the stored
    /// credential usable without a prompt.
    ///
    /// When `true`, the SDK shows the system biometric prompt BEFORE it reads
    /// or uses the stored refresh credential: on `hydrate()` (cold start),
    /// on `getToken()` when it has to restore or refresh the session, and on
    /// every refresh — unless a biometric prompt already succeeded within
    /// `freshAuthWindow`. An access token already held in memory after a
    /// successful unlock is returned without prompting.
    ///
    /// A cancelled, failed or unavailable prompt yields no token: `getToken()`
    /// and `refreshTokens()` throw an `SdkError` with code `.biometricError`
    /// (reason `.biometricCancelled`, `.biometricLockout`,
    /// `.biometricNotEnrolled` or `.biometricUnavailable`), and hydration
    /// settles on `AuthState.error` with that error. The stored credential is
    /// kept, so a later `getToken()` or `unlockWithBiometric(reason:)` can
    /// retry. Hydration prompts only when a stored credential exists.
    public let requireBiometricUnlock: Bool

    /// Reason shown in the system biometric dialog when the lock prompts.
    public let biometricPromptReason: String

    /// Throws on:
    ///   - neither a `publishableKey` nor a `clientId` (`publishable_key_or_client_id_required`)
    ///   - an empty `publishableKey` (`publishable_key_empty`)
    ///   - `redirectURI.scheme` in {http, https, javascript, data, file, vbscript, about}
    ///   - `apiBaseURL.scheme != "https"` — plain `http` is accepted only for
    ///     local development hosts (see `isAcceptableAPIBaseURL`).
    ///
    /// On tvOS the `redirectURI` scheme guard is relaxed because the device-code
    /// flow does not use it; pass `URL(string: "tvos://placeholder")!` if needed.
    public init(
        publishableKey: String? = nil,
        redirectURI: URL,
        apiBaseURL: URL = URL(string: "https://api.rakomi.com")!,
        issuer: URL? = nil,
        jwksURL: URL? = nil,
        clientId: String? = nil,
        postLogoutRedirectURI: URL? = nil,
        endSessionTimeout: TimeInterval = 30,
        scope: String = "openid profile email",
        resources: [URL] = [],
        additionalAuthorizationParameters: [String: String] = [:],
        keychainAccessGroup: String? = nil,
        freshAuthWindow: TimeInterval = defaultFreshAuthWindow,
        certificateFingerprints: [String]? = nil,
        audience: String? = nil,
        requireBiometricUnlock: Bool = false,
        biometricPromptReason: String = defaultBiometricPromptReason
    ) throws {
        if let publishableKey, publishableKey.isEmpty {
            throw SdkError(
                code: .invalidConfig,
                reason: .invalidCredentials,
                errorMessage: "publishable_key_empty"
            )
        }
        // One of the two must name the app to the server: the publishable key
        // (first-party endpoints) or the OAuth client (browser sign-in).
        if publishableKey == nil, (clientId ?? "").isEmpty {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "publishable_key_or_client_id_required"
            )
        }

        // TLS-only enforcement; the local-development exception is anchored on
        // strict host equality / IPv4 form, never on a substring.
        if !Self.isAcceptableAPIBaseURL(apiBaseURL) {
            throw SdkError(
                code: .invalidConfig,
                reason: .invalidCredentials,
                errorMessage: "api_base_url_must_be_https"
            )
        }

        // tvOS does NOT use redirectURI but we still enforce non-empty for
        // forward-compat. Other platforms enforce the scheme allowlist.
        #if os(tvOS)
        // Skip scheme guard.
        #else
        if !Self.isAcceptableRedirectScheme(redirectURI)
            || postLogoutRedirectURI.map({ !Self.isAcceptableRedirectScheme($0) }) == true
        {
            throw SdkError(
                code: .invalidConfig,
                reason: .oauthRedirectMismatch,
                errorMessage: "redirect_uri_scheme_forbidden"
            )
        }
        #endif

        guard endSessionTimeout > 0, endSessionTimeout.isFinite else {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "end_session_timeout_invalid"
            )
        }
        // RFC 8707 §2: an absolute URI without a fragment; the server accepts
        // https only, one per request.
        if resources.count > 1 {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "resource_multiple_unsupported"
            )
        }
        if resources.contains(where: { Self.canonicalResource($0) == nil }) {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "resource_invalid"
            )
        }
        if !Self.allParameterNamesValid(additionalAuthorizationParameters) {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "authorization_parameter_invalid"
            )
        }
        if Self.firstReservedParameter(in: additionalAuthorizationParameters) != nil {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "authorization_parameter_reserved"
            )
        }

        // A pin that cannot be normalised can never match, so every pinned
        // connection would fail with a mismatch — a configuration typo shown to
        // the operator as an active MITM. Reject it where it is entered.
        // Mirrors the Flutter port, which throws on the same input.
        if let pins = certificateFingerprints, !pins.isEmpty,
            pins.contains(where: { CertificatePinningDelegate.normalise($0) == nil })
        {
            throw SdkError(
                code: .invalidConfig,
                reason: .invalidCredentials,
                errorMessage: "certificate_fingerprint_malformed"
            )
        }

        self.publishableKey = publishableKey
        self.redirectURI = redirectURI
        self.apiBaseURL = apiBaseURL
        // Default expected `iss` is DERIVED from `apiBaseURL`, not unconditionally
        // hardcoded to the platform constant: a tenant that has bound its own custom
        // domain as its issuer host is issued tokens whose `iss` is that host (RFC
        // 8414 §3.3) — a custom domain is NOT routing-only. A PLATFORM host
        // (`isPlatformHost(_:)`), by contrast, always expects the frozen platform
        // constant regardless of which platform host `apiBaseURL` names — the
        // server's own issuer identity is frozen there in every environment, so
        // deriving the expectation from the host itself would reject every real
        // token a staging/dev deployment mints. See `deriveDefaultIssuer(from:)`'s
        // doc comment for the exact host classification.
        let resolvedIssuer = issuer ?? Self.deriveDefaultIssuer(from: apiBaseURL)
        // The issuer anchors discovery, the token endpoint and every token
        // check: over plain http a network attacker could serve a document that
        // names it and collect the code, the PKCE verifier and the ID token.
        // A derived issuer obeys the same rule (an http LAN `apiBaseURL` needs an
        // explicit https `issuer`).
        guard Self.isSecureOrLoopback(resolvedIssuer) else {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "issuer_must_be_https"
            )
        }
        self.issuer = resolvedIssuer
        self.jwksURL = jwksURL
        self.clientId = clientId
        self.postLogoutRedirectURI = postLogoutRedirectURI
        self.endSessionTimeout = endSessionTimeout
        self.scope = scope
        self.resources = resources
        self.additionalAuthorizationParameters = additionalAuthorizationParameters
        self.keychainAccessGroup = keychainAccessGroup
        self.freshAuthWindow = freshAuthWindow
        self.certificateFingerprints = certificateFingerprints
        // Default audience is the frozen platform constant
        // `kRakomiPlatformAudienceDefault`, independent of `apiBaseURL` — Rakomi
        // user-flow access tokens never vary `aud` with the resolved per-tenant
        // `iss` (confirmed server-side). A customer-supplied override is preserved
        // for test harnesses.
        // With exactly one resource the server binds the token's `aud` to it, in
        // its canonical form.
        if let audience {
            self.audience = audience
        } else if resources.count == 1, let canonical = Self.canonicalResource(resources[0]) {
            self.audience = canonical
        } else {
            self.audience = kRakomiPlatformAudienceDefault
        }
        self.requireBiometricUnlock = requireBiometricUnlock
        self.biometricPromptReason = biometricPromptReason
    }

    // MARK: - Issuer derivation

    /// True iff `host` is a PLATFORM host — the server's own JWT issuer
    /// identity is FROZEN to `kRakomiPlatformIssuerDefault` in every
    /// environment (dev, staging, prod alike), so any base URL resolving to
    /// one of these hosts MUST expect the frozen constant, never a value
    /// derived from the host itself.
    ///
    /// - `rakomi.com` or any subdomain of it (`api.rakomi.com`,
    ///   `accounts.rakomi.com`, an environment-qualified `api.` subdomain, …)
    ///   — matched on a DNS LABEL boundary
    ///   (`host == "rakomi.com" || host.hasSuffix(".rakomi.com")`), NEVER by
    ///   substring: `evilrakomi.com` and `rakomi.com.evil.net` must both be
    ///   REJECTED as platform hosts (see the should-FAIL tests).
    /// - `localhost` / `127.0.0.1` / `::1` — the local dev API also mints
    ///   under the same frozen issuer identity.
    ///
    /// `host` is compared lowercase — defensive, since `URL.host` already
    /// lowercases, but this function must not assume that stays true forever.
    static func isPlatformHost(_ host: String) -> Bool {
        let h = host.lowercased()
        if h == "localhost" || h == "127.0.0.1" || h == "::1" { return true }
        return h == "rakomi.com" || h.hasSuffix(".rakomi.com")
    }

    /// Derive the default expected `iss` for offline verification from
    /// [apiBaseURL] — the value this configuration was constructed with.
    ///
    /// **A PLATFORM host** ([isPlatformHost]) always expects
    /// [kRakomiPlatformIssuerDefault] — the server's issuer identity is
    /// frozen there regardless of which platform host the app happens to be
    /// pointed at, so deriving the expectation from the host itself would
    /// reject every real token a staging/dev deployment mints.
    ///
    /// **Any other host** (a tenant's bound custom domain) expects
    /// `baseURL` itself; the derived value strips query/fragment and a
    /// trailing slash so `https://host/env` and `https://host/env/` compare
    /// equal — the ONE leniency this comparison allows, never a
    /// prefix/suffix match. Falls back to [kRakomiPlatformIssuerDefault]
    /// when `baseURL` carries no scheme or host — construction never throws
    /// on this path since `apiBaseURL` was already validated by
    /// `isAcceptableAPIBaseURL` above. Mirrors `rakomi_flutter`'s
    /// `deriveDefaultIssuer` and `@rakomi/react-native`'s
    /// `deriveDefaultIssuer`
    /// (`packages/react-native/src/internal/token-runtime.ts`).
    static func deriveDefaultIssuer(from baseURL: URL) -> URL {
        guard let scheme = baseURL.scheme, let host = baseURL.host, !host.isEmpty else {
            return kRakomiPlatformIssuerDefault
        }
        if isPlatformHost(host) {
            return kRakomiPlatformIssuerDefault
        }
        var authority = host
        if let port = baseURL.port {
            authority += ":\(port)"
        }
        var path = baseURL.path
        if path.count > 1, path.hasSuffix("/") {
            path.removeLast()
        } else if path == "/" {
            path = ""
        }
        guard let derived = URL(string: "\(scheme)://\(authority)\(path)") else {
            return kRakomiPlatformIssuerDefault
        }
        return derived
    }

    // MARK: - Validation helpers

    /// True iff `url` is `https` with a host, or `http` on a loopback host
    /// (`localhost`, `127.x.x.x`, `::1`) — the only exception, for local
    /// development. Applied to the issuer and to every endpoint its discovery
    /// document names.
    static func isSecureOrLoopback(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(), let host = url.host?.lowercased(), !host.isEmpty else {
            return false
        }
        if scheme == "https" { return true }
        guard scheme == "http" else { return false }
        if host == "localhost" || host == "::1" || host == "[::1]" { return true }
        let octets = host.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4, octets[0] == "127" else { return false }
        return octets.allSatisfy { octet in
            !octet.isEmpty && octet.count <= 3 && octet.allSatisfy(\.isASCII) && Int(octet).map { $0 <= 255 } == true
        }
    }

    /// The first key of `parameters` the SDK reserves for itself, compared
    /// case-insensitively; `nil` when there is none.
    static func firstReservedParameter(in parameters: [String: String]) -> String? {
        parameters.keys.sorted().first { reservedAuthorizationParameters.contains($0.lowercased()) }
    }

    /// True iff every name is a plain parameter name: 1-64 characters of
    /// letters, digits, `-`, `.`, `_` or `~`.
    static func allParameterNamesValid(_ parameters: [String: String]) -> Bool {
        parameters.keys.allSatisfy { name in
            !name.isEmpty && name.count <= 64
                && name.unicodeScalars.allSatisfy { scalar in
                    scalar.isASCII
                        && (CharacterSet.alphanumerics.contains(scalar) || "-._~".unicodeScalars.contains(scalar))
                }
        }
    }

    /// The canonical form the server gives a resource indicator: lower-case
    /// scheme and host (a trailing root dot dropped), the port only when it is
    /// not 443, the path with one trailing slash dropped (an empty path as
    /// `/`). `nil` for anything but an absolute `https` URI with a host and no
    /// fragment, query or user information (the server drops a query when it
    /// binds the audience, so the token would name another value).
    static func canonicalResource(_ url: URL) -> String? {
        guard url.scheme?.lowercased() == "https", url.fragment == nil, url.query == nil,
            url.user == nil, url.password == nil,
            var host = url.host?.lowercased(), !host.isEmpty
        else { return nil }
        if host.hasSuffix(".") { host.removeLast() }
        var authority = host
        if let port = url.port, port != 443 { authority += ":\(port)" }
        var path = url.path
        if path.isEmpty { path = "/" }
        if path.count > 1, path.hasSuffix("/") { path.removeLast() }
        return "https://\(authority)\(path)"
    }

    /// True iff `url.scheme == "https"`, OR `url` is a local-development host:
    /// the exact host `localhost`, or a 127.x / 10.x IPv4 dotted-quad. Host
    /// equality and the IPv4 form are matched strictly and fully anchored —
    /// a hostname that merely CONTAINS one of these is rejected.
    static func isAcceptableAPIBaseURL(_ url: URL) -> Bool {
        if url.scheme?.lowercased() == "https" { return true }
        guard url.scheme?.lowercased() == "http", let host = url.host else { return false }
        if host == "localhost" { return true }
        let ipv4: NSRegularExpression
        do {
            ipv4 = try NSRegularExpression(
                pattern: #"^(127|10)\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$"#
            )
        } catch { return false }
        let range = NSRange(location: 0, length: host.utf16.count)
        return ipv4.firstMatch(in: host, options: [], range: range) != nil
    }

    /// Accepted redirect URI schemes: anything BUT
    /// `http`, `https`, `javascript`, `data`, `file`, `vbscript`, `about`.
    static func isAcceptableRedirectScheme(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased() else { return false }
        let banned: Set<String> = [
            "http", "https", "javascript", "data", "file", "vbscript", "about",
        ]
        return !banned.contains(scheme) && !scheme.isEmpty
    }

    /// The key this configuration is registered under (`RakomiAuth.instance(for:)`):
    /// the publishable key when there is one. Without one it names every value
    /// that decides where the session lives and whose it is:
    /// `<issuer>#<clientId>#<apiBaseURL>#<redirectURI>` (one trailing slash of
    /// the issuer and of `apiBaseURL` dropped), so a production and a staging
    /// configuration of the same client never share a slot or stored
    /// credentials. Exists in both modes.
    public var instanceKey: String {
        if let publishableKey { return publishableKey }
        return [
            Self.withoutTrailingSlash(issuer.absoluteString),
            clientId ?? "",
            Self.withoutTrailingSlash(apiBaseURL.absoluteString),
            redirectURI.absoluteString,
        ].joined(separator: "#")
    }

    private static func withoutTrailingSlash(_ value: String) -> String {
        value.hasSuffix("/") ? String(value.dropLast()) : value
    }

    /// Storage namespace of this configuration. With a publishable key it is
    /// derived from the key; without one, from `instanceKey` (issuer, client id,
    /// API base URL and redirect URI), so two OAuth clients, or one client
    /// against two deployments, never share stored credentials. A real,
    /// dashboard-issued key never carries a parseable tenant id, so this
    /// resolves via a stable hash on every call site.
    public var tenantId: String {
        if let publishableKey {
            let parts = publishableKey.split(separator: "_", maxSplits: 2, omittingEmptySubsequences: true)
            if parts.count == 3, parts[0] == "pk" {
                return String(parts[2])
            }
        }
        // SHA-256 hex prefix. `String.hashValue` is randomized per process since
        // Swift 4.2 and would fragment Keychain namespacing across launches.
        let digest = PKCE.sha256(Data(instanceKey.utf8))
        return digest.prefix(16).map { String(format: "%02x", $0) }.joined()
    }
}
