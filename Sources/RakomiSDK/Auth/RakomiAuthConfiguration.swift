// Public configuration entry point.
//
// `throws` initializer per Swift idiom: invalid configuration MUST surface
// synchronously, not via `authStateChanges`. Programmer errors only —
// runtime auth failures still go through the AsyncStream.

import Foundation

/// Default expected `aud` when the configuration names no resource and no
/// explicit `audience`. The issuer has no default: it is always configured.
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

    /// OAuth callback URI. Either a claimed `https` URI (RFC 8252 §7.2, e.g.
    /// `https://app.example.com/oauth/callback`) — recommended: the app proves
    /// it owns the domain (an `apple-app-site-association` file with a
    /// `webcredentials` entry), so the server may reuse the user's stored
    /// consent and skip the consent screen on later sign-ins; needs iOS 17.4,
    /// macOS 14.4 or visionOS 1.1 — or a reverse-DNS private-use scheme
    /// (RFC 8252 §7.1, e.g. `com.example.app:/callback`), for which the server
    /// shows the consent screen on every sign-in (RFC 8252 §8.6).
    /// iOS/macOS/visionOS only — tvOS uses RFC 8628 device-code flow and
    /// ignores this value.
    public let redirectURI: URL

    /// API base URL — defaults to `https://api.rakomi.com`. Self-managed
    /// + on-prem deployments override this.
    public let apiBaseURL: URL

    /// The exact `iss` of the environment this app signs in to, for example
    /// `https://api.rakomi.com/t/<tenant public id>` (or the tenant's bound
    /// custom domain). Required: there is no default and it is never derived
    /// from `apiBaseURL`. Authorization-server metadata, signing keys (the
    /// `jwks_uri` of this issuer's discovery document), the RFC 9207 `iss`
    /// check and every token check are anchored on it, so a token issued for
    /// another tenant or environment is refused. It must be `https` (`http` is
    /// accepted only on a loopback host).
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
    /// rules as `redirectURI` apply (a claimed `https` URI such as
    /// `https://app.example.com/oauth/logout`, or a reverse-DNS private-use
    /// scheme such as `com.example.app:/logout`).
    public let postLogoutRedirectURI: URL?

    /// How long, in seconds, sign-out waits for the issuer's logout page to
    /// return to the app before it closes the browser sheet and returns.
    /// Defaults to 30. The page returns at once when the post-logout redirect
    /// URI is registered on the client; when it is not, the server shows its
    /// own page and only this limit (or the user closing the sheet) ends the
    /// wait. The local session is already cleared either way.
    public let endSessionTimeout: TimeInterval

    /// Whether the browser sheet runs as an ephemeral session
    /// (`ASWebAuthenticationSession.prefersEphemeralWebBrowserSession`).
    /// Defaults to `true`, like `browserPreferEphemeralSession` of the React
    /// Native SDK.
    ///
    /// `true`: the sheet shares no cookies with Safari and keeps none after it
    /// closes, and iOS shows no "wants to use … to sign in" prompt. The hosted
    /// login does not remember the user between sign-ins. Sign-out ends the
    /// server session by revoking the refresh token (RFC 7009), which ends the
    /// session it belongs to; it opens no end-session sheet, because an
    /// ephemeral sheet has no login cookie to clear and the server ends a
    /// session from the login cookie, not from `id_token_hint` alone.
    ///
    /// `false`: the sheet shares Safari's cookies (single sign-on with other
    /// apps and the web), iOS asks the user before each sheet opens, and
    /// sign-out also opens the issuer's end-session endpoint to clear the
    /// login cookie.
    public let prefersEphemeralWebBrowserSession: Bool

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
    /// flow (for example `login_hint` or `ui_locales`). A reserved parameter
    /// (`reservedAuthorizationParameters`) is refused at construction.
    public let additionalAuthorizationParameters: [String: String]

    /// Authorization-request parameters the SDK sets itself or whose effect it
    /// must control, which a caller can never supply or override, compared
    /// case-insensitively; the same list in every Rakomi SDK. `resource` is
    /// set through `resources`, because it decides the token's audience, and
    /// `audience` would do the same; `request`, `request_uri` and
    /// `response_mode` would replace or redirect the whole request; `nonce`
    /// and `id_token_hint` belong to the ID token, which the SDK verifies
    /// itself; `acr_values`, `prompt` and `max_age` go through
    /// `AuthenticationRequest` only (a `max_age` passed any other way would
    /// escape the `auth_time` check).
    public static let reservedAuthorizationParameters: Set<String> = [
        "response_type", "client_id", "redirect_uri", "state", "code_challenge",
        "code_challenge_method", "scope", "resource", "provider", "request",
        "request_uri", "response_mode", "audience", "nonce", "id_token_hint",
        "acr_values", "prompt", "max_age",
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
    ///   - `redirectURI.scheme` in {http, javascript, data, file, vbscript, about}, or
    ///     an `https` URI whose host is not a dotted DNS name an app can claim
    ///     (`localhost`, an IP literal, a single label) or that carries a port or
    ///     user information
    ///     (`redirect_uri_scheme_forbidden`), and the same for `postLogoutRedirectURI`
    ///   - an `https` `redirectURI` or `postLogoutRedirectURI` on an OS without
    ///     `https` callbacks for `ASWebAuthenticationSession` (before iOS 17.4,
    ///     macOS 14.4, visionOS 1.1) (`redirect_uri_https_unsupported_os`)
    ///   - a `redirectURI` or `postLogoutRedirectURI` the server would not register
    ///     (`redirect_uri_not_registrable: <reason>`): `https` with a host, or a
    ///     private-use scheme that is a reverse-DNS name (RFC 8252 §7.1, e.g.
    ///     `com.example.app:/callback`, never a bare `myapp:`) with a host or a
    ///     path, and no fragment and no `*`
    ///   - an `issuer` that is not `https` (`http` only on loopback) (`issuer_must_be_https`)
    ///   - `apiBaseURL.scheme != "https"` — plain `http` is accepted only for
    ///     local development hosts (see `isAcceptableAPIBaseURL`).
    ///
    /// On tvOS the `redirectURI` scheme guard is relaxed because the device-code
    /// flow does not use it; pass `URL(string: "tvos://placeholder")!` if needed.
    public init(
        publishableKey: String? = nil,
        redirectURI: URL,
        apiBaseURL: URL = URL(string: "https://api.rakomi.com")!,
        issuer: URL,
        jwksURL: URL? = nil,
        clientId: String? = nil,
        postLogoutRedirectURI: URL? = nil,
        endSessionTimeout: TimeInterval = 30,
        prefersEphemeralWebBrowserSession: Bool = true,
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
        // A claimed `https` callback needs `ASWebAuthenticationSession.Callback`
        // (iOS 17.4); before it the sheet cannot intercept the redirect and
        // sign-in would never return.
        if ([redirectURI] + (postLogoutRedirectURI.map { [$0] } ?? [])).contains(where: Self.isHTTPS),
            !Self.supportsHTTPSCallback
        {
            throw SdkError(
                code: .invalidConfig,
                reason: .oauthRedirectMismatch,
                errorMessage: "redirect_uri_https_unsupported_os"
            )
        }
        // The shape the server requires to register the URI on the client
        // (RFC 8252 §7.1 reverse-DNS scheme with a path, no fragment, no
        // wildcard). A bare `myapp:` scheme would leave sign-in or sign-out
        // on a server error page; refuse it here with the reason.
        for uri in [redirectURI] + (postLogoutRedirectURI.map { [$0] } ?? []) {
            if let reason = RedirectURIShape.error(for: uri.absoluteString) {
                throw SdkError(
                    code: .invalidConfig,
                    reason: .oauthRedirectMismatch,
                    errorMessage: "redirect_uri_not_registrable: \(reason)"
                )
            }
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
        // The issuer anchors discovery, the token endpoint and every token
        // check: over plain http a network attacker could serve a document that
        // names it and collect the code, the PKCE verifier and the ID token.
        guard Self.isSecureOrLoopback(issuer) else {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "issuer_must_be_https"
            )
        }
        self.issuer = issuer
        self.jwksURL = jwksURL
        self.clientId = clientId
        self.postLogoutRedirectURI = postLogoutRedirectURI
        self.endSessionTimeout = endSessionTimeout
        self.prefersEphemeralWebBrowserSession = prefersEphemeralWebBrowserSession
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

    /// Accepted native redirect URIs: a claimed `https` URI (RFC 8252 §7.2)
    /// on a host that is a dotted DNS name the app can claim (not `localhost`
    /// or a name below it, not an IP literal), with no port and no user
    /// information, or any scheme BUT `http`, `javascript`, `data`,
    /// `file`, `vbscript`, `about` (the reverse-DNS private-use rule is
    /// `RedirectURIShape`'s). A native app never receives a plain `http`
    /// redirect; Universal Links and App Links are associated with a domain on
    /// the default port only.
    static func isAcceptableRedirectScheme(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(), !scheme.isEmpty else { return false }
        if scheme == "https" {
            guard let host = url.host, !host.isEmpty, url.user == nil, url.password == nil, url.port == nil,
                !url.absoluteString.contains("\\")
            else { return false }
            // The host as the URI is sent (`absoluteString`): `URL.host` decodes a
            // percent-encoded host. Foundation already writes a Unicode host in
            // its ASCII (`xn--`) form, the only form the React Native and Flutter
            // guards accept.
            _ = host
            return isClaimableDNSName(writtenAuthority(url.absoluteString))
        }
        let banned: Set<String> = [
            "http", "javascript", "data", "file", "vbscript", "about",
        ]
        return !banned.contains(scheme)
    }

    /// The authority of an absolute URI string as written: between `://` and
    /// the first `/`, `?` or `#`.
    static func writtenAuthority(_ raw: String) -> String {
        guard let start = raw.range(of: "://") else { return "" }
        let rest = raw[start.upperBound...]
        let end = rest.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) ?? rest.endIndex
        return String(rest[..<end])
    }

    /// True iff `url` is a claimed `https` callback.
    static func isHTTPS(_ url: URL) -> Bool {
        url.scheme?.lowercased() == "https"
    }

    /// True iff `ASWebAuthenticationSession` can intercept an `https`
    /// redirect on this OS (`ASWebAuthenticationSession.Callback.https`).
    static var supportsHTTPSCallback: Bool {
        if #available(iOS 17.4, macOS 14.4, visionOS 1.1, watchOS 10.4, tvOS 17.4, *) { return true }
        return false
    }

    /// True iff `host` is a DNS name of at least two labels (one trailing
    /// root dot dropped) of ASCII letters, digits and inner hyphens, whose last
    /// label is not all digits (an IPv4 literal) and that is not `localhost`
    /// or below it. An IPv6 literal, a single label (`intranet`) and an empty
    /// host are refused: no app can claim them.
    static func isClaimableDNSName(_ host: String) -> Bool {
        var name = host.lowercased()
        if name.hasSuffix(".") { name.removeLast() }
        let labels = name.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        let wellFormed = labels.allSatisfy { label in
            !label.isEmpty && label.count <= 63 && label.first != "-" && label.last != "-"
                && label.unicodeScalars.allSatisfy { c in
                    ("a"..."z").contains(c) || ("0"..."9").contains(c) || c == "-"
                }
        }
        guard wellFormed, let last = labels.last else { return false }
        if last.unicodeScalars.allSatisfy({ ("0"..."9").contains($0) }) { return false }
        return last != "localhost"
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
