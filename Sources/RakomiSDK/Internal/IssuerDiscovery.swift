// Issuer → jwks_uri resolution.
//
// Each issuer publishes its own signing keys at the `jwks_uri` its discovery
// document names, so keys are resolved from the issuer the client expects —
// never from a fixed JWKS path. A key of a different issuer is then never in
// the set a token is checked against.

import Foundation

enum IssuerDiscovery {
    /// Discovery document URLs to try for `issuer`, in order: OAuth 2.0
    /// Authorization Server Metadata (RFC 8414 §3.1, well-known segment
    /// inserted before the issuer path), then OpenID Connect Discovery 1.0 §4
    /// (well-known segment appended to the issuer). `discoveryOrigin` fetches
    /// the same paths from another origin; the document's `issuer` must still
    /// equal `issuer`.
    static func discoveryURLs(issuer: URL, discoveryOrigin: URL?) -> [URL] {
        let source = discoveryOrigin ?? issuer
        guard let origin = origin(of: source) else { return [] }
        var path = issuer.path
        if path.hasSuffix("/") { path.removeLast() }
        return [
            URL(string: "\(origin)/.well-known/oauth-authorization-server\(path)"),
            URL(string: "\(origin)\(path)/.well-known/openid-configuration"),
        ].compactMap { $0 }
    }

    /// `true` only when both origins parse and are equal. Two URLs whose origin cannot be read are NOT the same
    /// origin (fail closed).
    static func sameOrigin(_ a: URL, _ b: URL) -> Bool {
        guard let first = origin(of: a)?.lowercased(), let second = origin(of: b)?.lowercased() else { return false }
        return first == second
    }

    /// Normalised origin of `url`: lowercase `scheme://host[:port]`, an IPv6 literal host in brackets, the
    /// scheme's default port (https 443, http 80) left out so `https://x` and `https://x:443` are one origin.
    /// `nil` (fail closed) for any other scheme, an empty host, userinfo, or a port that does not parse.
    static func origin(of url: URL) -> String? {
        guard let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http",
            let host = url.host, !host.isEmpty
        else { return nil }
        // Authority exactly as written: whatever follows the host must be a valid `:port`, else refuse.
        let afterScheme = url.absoluteString.dropFirst(scheme.count + 3)
        let authority = afterScheme.prefix { $0 != "/" && $0 != "?" && $0 != "#" }
        guard !authority.contains("@") else { return nil }
        let hostPart = authority.hasPrefix("[")
            ? authority.prefix { $0 != "]" } + "]"
            : String(authority.prefix { $0 != ":" })
        let rest = authority.dropFirst(hostPart.count)
        var port: Int?
        if !rest.isEmpty {
            guard rest.hasPrefix(":"), rest.count > 1, rest.dropFirst().allSatisfy({ $0.isASCII && $0.isNumber }),
                let parsed = Int(rest.dropFirst()), (1...65535).contains(parsed)
            else { return nil }
            port = parsed
        }
        let lowerHost = host.lowercased()
        let authorityHost = lowerHost.contains(":") && !lowerHost.hasPrefix("[") ? "[\(lowerHost)]" : lowerHost
        var origin = "\(scheme)://\(authorityHost)"
        if let port, port != (scheme == "https" ? 443 : 80) { origin += ":\(port)" }
        return origin
    }

    /// Read `jwks_uri` from a discovery document fetched for `issuer`. Its
    /// `issuer` must be identical to the expected one (OIDC Discovery §4.3; a
    /// trailing slash is another issuer); `jwks_uri` must be https (plain http
    /// only on a loopback host), the rule every discovered endpoint follows.
    static func extractJWKSURI(document: Data, issuer: URL, documentURL: URL) throws -> URL {
        let object = try? JSONSerialization.jsonObject(with: document) as? [String: Any]
        guard let docIssuer = object?["issuer"] as? String,
            docIssuer == issuer.absoluteString
        else {
            throw SdkError(
                code: .networkError,
                reason: .network,
                errorMessage: "jwks_discovery_issuer_mismatch"
            )
        }
        guard let raw = object?["jwks_uri"] as? String, let jwksURI = URL(string: raw),
            RakomiAuthConfiguration.isSecureOrLoopback(jwksURI)
        else {
            throw SdkError(
                code: .networkError,
                reason: .network,
                errorMessage: "jwks_discovery_jwks_uri_invalid"
            )
        }
        // The keys come from the origin that served the document: another origin would let that document
        // choose who vouches for the issuer's tokens.
        guard sameOrigin(jwksURI, documentURL) else {
            throw SdkError(
                code: .networkError,
                reason: .network,
                errorMessage: "jwks_discovery_jwks_uri_off_origin"
            )
        }
        return jwksURI
    }

    /// Resolve the `jwks_uri` of `issuer`, trying each discovery form in turn.
    /// A missing document (HTTP 404) moves on to the next form; a document
    /// naming another issuer stops immediately.
    static func resolveJWKSURI(issuer: URL, discoveryOrigin: URL?, session: URLSession) async throws -> URL {
        var lastError: Error?
        for url in discoveryURLs(issuer: issuer, discoveryOrigin: discoveryOrigin) {
            var request = URLRequest(url: url)
            request.timeoutInterval = 10
            request.setValue("application/json", forHTTPHeaderField: "Accept")
            request.setValue(rakomiUserAgent, forHTTPHeaderField: "User-Agent")
            let data: Data
            let response: URLResponse
            do {
                (data, response) = try await session.data(for: request, timeout: rakomiDefaultRequestTimeout)
            } catch {
                lastError = error
                continue
            }
            guard let http = response as? HTTPURLResponse else { continue }
            if http.statusCode == 404 { continue }
            guard (200..<300).contains(http.statusCode) else {
                lastError = SdkError(
                    code: .networkError,
                    reason: .network,
                    errorMessage: "jwks_discovery_http_\(http.statusCode)"
                )
                continue
            }
            return try extractJWKSURI(document: data, issuer: issuer, documentURL: url)
        }
        if let sdkError = lastError as? SdkError { throw sdkError }
        throw SdkError(
            code: .networkError,
            reason: .network,
            errorMessage: "jwks_discovery_unavailable"
        )
    }

    /// Where to fetch `issuer`'s discovery document from. The issuer is always
    /// the configured one; this only picks the host that serves its document.
    /// A platform-hosted issuer (`rakomi.com` or a subdomain, or a local
    /// development host) is served by whichever deployment the client is
    /// configured for (`apiBaseURL`); any other issuer is its own origin
    /// (`nil`). The document's `issuer` must still equal the configured one.
    static func discoveryOrigin(for issuer: URL, apiBaseURL: URL) -> URL? {
        guard let host = issuer.host else { return nil }
        return isPlatformHost(host) ? apiBaseURL : nil
    }

    /// True iff `host` is `rakomi.com` or a subdomain of it (matched on a DNS
    /// label boundary, never a substring), or a local development host.
    static func isPlatformHost(_ host: String) -> Bool {
        let h = host.lowercased()
        if h == "localhost" || h == "127.0.0.1" || h == "::1" { return true }
        return h == "rakomi.com" || h.hasSuffix(".rakomi.com")
    }
}
