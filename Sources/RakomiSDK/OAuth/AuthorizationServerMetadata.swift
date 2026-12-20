// RFC 8414 authorization-server metadata.
//
// The host that serves the API is not necessarily the host that renders the
// hosted login page, and a native app must send the SYSTEM BROWSER to the second
// one. Guessing `<apiBaseURL>/oauth/authorize` produces a JSON API response
// rather than a login form, so the endpoints are discovered rather than
// constructed — the same discipline the other Rakomi SDKs follow.
//
// The document is the one of the CONFIGURED issuer (a tenant issuer such as
// `https://<api-host>/t/<tenant>` included), read from
// `<issuer>/.well-known/openid-configuration` (OpenID Connect Discovery 1.0
// §4), and its `issuer` must equal the configured one (§4.3).

import Foundation

/// The endpoints the browser flow, the refresh of its session and its
/// revocation need, as the authorization server publishes them.
public struct AuthorizationServerMetadata: Sendable, Equatable, Decodable {
    public let issuer: String
    public let authorizationEndpoint: URL
    public let tokenEndpoint: URL
    /// RFC 7009 revocation endpoint (RFC 8414 `revocation_endpoint`); `nil` when
    /// the server publishes none.
    public let revocationEndpoint: URL?
    /// OpenID Connect RP-Initiated Logout 1.0 `end_session_endpoint`; `nil` when
    /// the server publishes none.
    public var endSessionEndpoint: URL? = nil
    /// RFC 9207 `authorization_response_iss_parameter_supported`: when `true`,
    /// an authorization response without `iss` is refused.
    public var authorizationResponseIssParameterSupported: Bool? = nil

    enum CodingKeys: String, CodingKey {
        case issuer
        case authorizationEndpoint = "authorization_endpoint"
        case tokenEndpoint = "token_endpoint"
        case revocationEndpoint = "revocation_endpoint"
        case endSessionEndpoint = "end_session_endpoint"
        case authorizationResponseIssParameterSupported = "authorization_response_iss_parameter_supported"
    }

    /// The OpenID Connect discovery document of `issuer`, fetched from
    /// `discoveryOrigin` when one is given (same path), else from the issuer.
    static func discoveryURL(issuer: URL, discoveryOrigin: URL?) -> URL? {
        let source = discoveryOrigin ?? issuer
        guard let origin = IssuerDiscovery.origin(of: source) else { return nil }
        var path = issuer.path
        if path.hasSuffix("/") { path.removeLast() }
        return URL(string: "\(origin)\(path)/.well-known/openid-configuration")
    }

    /// Every endpoint the browser flow, refresh, revocation and logout use is
    /// https (plain http only on a loopback host). A document that names an
    /// http endpoint is refused whole.
    var usesSecureEndpoints: Bool {
        guard let issuerURL = URL(string: issuer) else { return false }
        let endpoints =
            [issuerURL, authorizationEndpoint, tokenEndpoint]
            + [revocationEndpoint, endSessionEndpoint].compactMap { $0 }
        return endpoints.allSatisfy(RakomiAuthConfiguration.isSecureOrLoopback)
    }

    /// Whether the endpoints that receive credentials, codes or tokens (`token_endpoint`,
    /// `revocation_endpoint`) are on `origin`, the origin the document was read from. A document served by
    /// one origin must not send the client secret, a code or a refresh token to another.
    func credentialEndpointsAreOn(origin: String) -> Bool {
        [tokenEndpoint, revocationEndpoint].compactMap { $0 }.allSatisfy {
            IssuerDiscovery.origin(of: $0)?.lowercased() == origin.lowercased()
        }
    }
}

/// Fetches and caches the metadata document for one configuration.
///
/// The cache is per-instance and has no expiry: the endpoints of an
/// authorization server do not move within the lifetime of an app launch, and a
/// stale value would be corrected by the next launch. `invalidate()` exists for
/// a caller that knows otherwise.
actor AuthorizationServerMetadataCache {
    private let httpClient: HTTPClient
    private let issuer: URL
    private let discoveryOrigin: URL?
    private var cached: AuthorizationServerMetadata?

    init(httpClient: HTTPClient, issuer: URL, discoveryOrigin: URL?) {
        self.httpClient = httpClient
        self.issuer = issuer
        self.discoveryOrigin = discoveryOrigin
    }

    func metadata() async throws -> AuthorizationServerMetadata {
        if let cached { return cached }
        guard let url = AuthorizationServerMetadata.discoveryURL(issuer: issuer, discoveryOrigin: discoveryOrigin)
        else {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "authorization_server_metadata_unavailable"
            )
        }
        let fetched: AuthorizationServerMetadata
        do {
            fetched = try await httpClient.get(url: url, as: AuthorizationServerMetadata.self)
        } catch let error as SdkError {
            throw error
        } catch {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "authorization_server_metadata_unavailable"
            )
        }
        // A document naming another issuer is not this issuer's: using its
        // endpoints would sign the user in somewhere the app did not configure.
        // RFC 8414 §3.3: identical, so a trailing slash is another issuer.
        guard fetched.issuer == issuer.absoluteString else {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "authorization_server_issuer_mismatch"
            )
        }
        guard fetched.usesSecureEndpoints else {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "authorization_server_endpoint_insecure"
            )
        }
        guard let origin = IssuerDiscovery.origin(of: url), fetched.credentialEndpointsAreOn(origin: origin) else {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "authorization_server_endpoint_off_origin"
            )
        }
        cached = fetched
        return fetched
    }

    func invalidate() {
        cached = nil
    }

    /// Replace the cached document (tests only).
    func seed(_ metadata: AuthorizationServerMetadata) {
        cached = metadata
    }
}
