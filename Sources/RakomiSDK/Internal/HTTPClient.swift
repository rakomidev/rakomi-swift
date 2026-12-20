// ONE long-lived URLSession per `RakomiAuthConfiguration`, never per call.
//
// Bridges W3C Trace Context: if the calling `Task` has a `traceparent`
// task-local value, propagate it as the `traceparent` header (opt-in).

import Foundation

/// Build a `URLSession` that honours `certificateFingerprints`.
///
/// EVERY session the SDK creates comes from here — this is the only place that
/// attaches the pinning delegate, and no API in the SDK takes a session it did
/// not build. `URLSession.shared` is not usable for a pinned session: it
/// carries no delegate, so it cannot enforce a pin.
///
/// `nil` or an empty fingerprint list means the integrator did not ask for
/// pinning, and the session uses default trust evaluation.
///
/// Every session also refuses to follow a redirect of a request that carries
/// credentials (see `RakomiSessionDelegate`).
///
/// `ephemeral` builds a session that keeps nothing: no URL cache, no cookies, no stored credentials. It carries
/// requests whose URL is itself a credential (the public invitation lookup), so the URL and its answer never land
/// in a cache on the device.
///
/// `protocolClasses` replaces the session's URL loading (tests only).
func makeRakomiURLSession(
    certificateFingerprints: [String]?,
    additionalHeaders: [String: String]? = nil,
    protocolClasses: [AnyClass]? = nil,
    ephemeral: Bool = false
) -> URLSession {
    let config = ephemeral ? URLSessionConfiguration.ephemeral : URLSessionConfiguration.default
    if ephemeral {
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    }
    config.timeoutIntervalForRequest = 15
    config.timeoutIntervalForResource = 30
    if let additionalHeaders {
        config.httpAdditionalHeaders = additionalHeaders
    }
    if let protocolClasses {
        config.protocolClasses = protocolClasses
    }

    let pinning = certificateFingerprints.flatMap { fingerprints in
        fingerprints.isEmpty ? nil : CertificatePinningDelegate(allowedFingerprints: fingerprints)
    }
    let delegate = RakomiSessionDelegate(pinning: pinning)
    return URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
}

/// The delegate of every session the SDK builds.
///
/// A redirect of a request that carries credentials is not followed: URLSession
/// would send the same headers (an access token, a DPoP proof, the publishable
/// key) and, on 307 or 308, the same body (a refresh token, a code, a password)
/// to wherever the `Location` header points. The 3xx answer is returned to the
/// caller instead, which treats it as a failed request. A request whose path
/// is itself the credential (the public invitation lookup) is marked with
/// `pathCredentialKey` and is not followed either; a path under
/// `/v1/auth/org-invitations/` counts as one even without the mark. A request without
/// credentials (a GET of a public document, such as a key set) follows
/// redirects as usual.
///
/// Server-trust challenges go to the pinning delegate when pinning is set, and
/// to URLSession's default handling otherwise.
final class RakomiSessionDelegate: NSObject, URLSessionTaskDelegate {
    let pinning: CertificatePinningDelegate?

    init(pinning: CertificatePinningDelegate?) {
        self.pinning = pinning
    }

    /// Header names whose value is a credential, compared case-insensitively.
    private static let credentialHeaders: Set<String> = [
        "authorization", "proxy-authorization", "dpop", "cookie", "x-api-key",
    ]

    /// The `URLProtocol` property that marks a request whose path carries a credential.
    static let pathCredentialKey = "com.rakomi.sdk.path-credential"

    /// Path prefixes whose next segment is a credential (an invitation token), matched without the mark too: a
    /// request rebuilt by a `URLProtocol` or a proxy library may lose its properties, never its URL.
    static let credentialPathPrefixes = ["/v1/auth/org-invitations/"]

    /// Whether `request` carries credentials: a method other than GET or HEAD,
    /// a body, a credential header, a path marked with `pathCredentialKey` or a
    /// path under one of `credentialPathPrefixes`. An unknown request counts as
    /// carrying them.
    static func carriesCredentials(_ request: URLRequest?) -> Bool {
        guard let request else { return true }
        if URLProtocol.property(forKey: pathCredentialKey, in: request) != nil { return true }
        let url = request.url
        let encodedPath = url.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false)?.percentEncodedPath }
        let path = encodedPath ?? url?.path ?? ""
        if credentialPathPrefixes.contains(where: { path.contains($0) }) { return true }
        let method = (request.httpMethod ?? "GET").uppercased()
        if method != "GET" && method != "HEAD" { return true }
        if request.httpBody != nil || request.httpBodyStream != nil { return true }
        let names = (request.allHTTPHeaderFields ?? [:]).keys
        return names.contains { credentialHeaders.contains($0.lowercased()) }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(Self.carriesCredentials(task.originalRequest) ? nil : request)
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard let pinning else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        pinning.urlSession(session, didReceive: challenge, completionHandler: completionHandler)
    }
}

/// Default total time of one request to an issuer or API endpoint: connect, response and body.
let rakomiDefaultRequestTimeout: TimeInterval = 10

/// Total time of a refresh-token grant. Shorter than the server's 10 s window for a lost rotation, so a
/// retry of the same token after a timeout still lands inside it.
let rakomiRefreshRequestTimeout: TimeInterval = 6

extension URLSession {
    /// `data(for:)` with a TOTAL deadline of `timeout` seconds (`URLRequest.timeoutInterval` only bounds idle
    /// time, so a server that keeps trickling bytes would never trip it). A deadline that passes ends the
    /// transfer and throws `URLError(.timedOut)`; a cancelled caller throws `URLError(.cancelled)`.
    func data(for request: URLRequest, timeout: TimeInterval) async throws -> (Data, URLResponse) {
        do {
            return try await withThrowingTaskGroup(of: (Data, URLResponse)?.self) { group in
                group.addTask { try await self.data(for: request) }
                group.addTask {
                    try await Task.sleep(nanoseconds: UInt64(max(timeout, 0) * 1_000_000_000))
                    return nil
                }
                defer { group.cancelAll() }
                guard let first = try await group.next() else { throw URLError(.cancelled) }
                if let result = first { return result }
                throw URLError(.timedOut)
            }
        } catch is CancellationError {
            throw URLError(.cancelled)
        }
    }
}

actor HTTPClient {
    let session: URLSession
    /// The session of anonymous calls whose path is the credential (the invitation lookup): ephemeral, so the URL
    /// and its answer stay out of the URL cache and no cookie is sent or stored. A session passed in (tests) is used
    /// for both.
    let anonymousSession: URLSession
    let baseURL: URL
    /// `nil` when the app runs without a publishable key (browser sign-in with
    /// an OAuth client only): the OAuth endpoints still work, the first-party
    /// `/v1` endpoints are refused locally.
    let publishableKey: String?
    let userAgent: String
    /// Total time allowed to one request (connect + response + body).
    let requestTimeout: TimeInterval
    /// Whether this client built `session` (and so ends it on deinit).
    private let ownsSession: Bool

    /// A URLSession keeps its delegate until it is invalidated, so a session this
    /// client built is ended with it: requests in flight finish, nothing new starts.
    deinit {
        if ownsSession {
            session.finishTasksAndInvalidate()
            anonymousSession.finishTasksAndInvalidate()
        }
    }

    init(
        baseURL: URL,
        publishableKey: String?,
        certificateFingerprints: [String]? = nil,
        userAgent: String = rakomiUserAgent,
        session: URLSession? = nil,
        requestTimeout: TimeInterval = rakomiDefaultRequestTimeout
    ) {
        self.requestTimeout = requestTimeout
        // `session` replaces the pinned session (tests only).
        self.ownsSession = session == nil
        if let session {
            self.session = session
            self.anonymousSession = session
        } else {
            self.anonymousSession = makeRakomiURLSession(
                certificateFingerprints: certificateFingerprints,
                additionalHeaders: ["Accept": "application/json"],
                ephemeral: true
            )
            // The publishable key is set per request (`X-API-Key`), never as a
            // session header: only requests to `baseURL`'s origin carry it.
            self.session = makeRakomiURLSession(
                certificateFingerprints: certificateFingerprints,
                additionalHeaders: [
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                ]
            )
        }
        self.baseURL = baseURL
        self.publishableKey = publishableKey
        self.userAgent = userAgent
    }

    func post<T: Decodable>(
        path: String,
        body: [String: Any],
        bearer: String? = nil,
        extraHeaders: [String: String]? = nil,
        as: T.Type
    ) async throws -> T {
        let (data, http) = try await sendRequest(
            method: "POST",
            path: path,
            body: body,
            bearer: bearer,
            extraHeaders: extraHeaders
        )
        // RFC 9449 §7.1: a refused proof is a 401 with a `DPoP` challenge, not a bad credential.
        if http.statusCode == 401, extraHeaders?["DPoP"] != nil,
            (http.value(forHTTPHeaderField: "WWW-Authenticate") ?? "").lowercased().hasPrefix("dpop")
        {
            throw SdkError(
                code: .signInFailed,
                reason: .invalidDpopProof,
                errorMessage: "invalid_dpop_proof",
                httpStatus: 401
            )
        }
        return try decode(data, status: http.statusCode, as: T.self)
    }

    func get<T: Decodable>(
        path: String,
        bearer: String? = nil,
        as: T.Type
    ) async throws -> T {
        let (data, http) = try await sendRequest(method: "GET", path: path, body: nil, bearer: bearer)
        return try decode(data, status: http.statusCode, as: T.self)
    }

    /// GET of a public document at an ABSOLUTE url (discovery metadata). Needs
    /// no publishable key: the document is public and may live on another host.
    func get<T: Decodable>(url: URL, as: T.Type) async throws -> T {
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request, timeout: requestTimeout)
        } catch let urlError as URLError {
            throw SdkError(
                code: .networkError,
                reason: .network,
                errorMessage: "url_error_\(urlError.code.rawValue)"
            )
        }
        guard let http = response as? HTTPURLResponse else {
            throw SdkError(code: .networkError, reason: .network, errorMessage: "non_http_response")
        }
        return try decode(data, status: http.statusCode, as: T.self)
    }

    /// Form-encoded POST to an ABSOLUTE url.
    ///
    /// RFC 6749 §4.1.3 specifies the token request as
    /// `application/x-www-form-urlencoded`, and the token endpoint is discovered
    /// rather than derived — it need not sit on `baseURL`'s host — so this takes
    /// a whole URL and sets its own content type.
    func postForm<T: Decodable>(
        url: URL,
        pairs: [(String, String)],
        as: T.Type
    ) async throws -> T {
        let (data, http) = try await sendForm(url: url, pairs: pairs)
        return try decode(data, status: http.statusCode, as: T.self)
    }

    /// Form-encoded POST to an ABSOLUTE url, returning the raw response for
    /// callers that classify it themselves (the token-endpoint refresh, RFC 7009
    /// revocation). `extraHeaders` carries a DPoP proof; its value is never logged.
    func sendForm(
        url: URL,
        fields: [String: String],
        extraHeaders: [String: String]? = nil,
        timeout: TimeInterval? = nil
    ) async throws -> (Data, HTTPURLResponse) {
        try await sendForm(
            url: url,
            pairs: fields.sorted { $0.key < $1.key }.map { ($0.key, $0.value) },
            extraHeaders: extraHeaders,
            timeout: timeout
        )
    }

    /// Form-encoded POST of ordered pairs; a name may repeat (RFC 8707 sends
    /// one `resource` per indicator).
    func sendForm(
        url: URL,
        pairs: [(String, String)],
        extraHeaders: [String: String]? = nil,
        timeout: TimeInterval? = nil
    ) async throws -> (Data, HTTPURLResponse) {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        if let publishableKey, sameOrigin(url, baseURL) {
            request.setValue(publishableKey, forHTTPHeaderField: "X-API-Key")
        }
        if let extraHeaders {
            for (k, v) in extraHeaders { request.setValue(v, forHTTPHeaderField: k) }
        }
        if let traceparent = TraceContext.current {
            request.setValue(traceparent, forHTTPHeaderField: "traceparent")
        }
        request.httpBody = Data(Self.formEncode(pairs: pairs).utf8)

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request, timeout: timeout ?? requestTimeout)
        } catch let urlError as URLError {
            throw SdkError(
                code: .networkError,
                reason: .network,
                errorMessage: "url_error_\(urlError.code.rawValue)"
            )
        }
        guard let http = response as? HTTPURLResponse else {
            throw SdkError(code: .networkError, reason: .network, errorMessage: "non_http_response")
        }
        return (data, http)
    }

    /// The publishable key, though public, names this app to the Rakomi API
    /// only: a discovered endpoint on another origin (a tenant's custom
    /// domain) does not get it.
    private func sameOrigin(_ a: URL, _ b: URL) -> Bool {
        IssuerDiscovery.sameOrigin(a, b)
    }

    /// `application/x-www-form-urlencoded`. Every character outside the RFC 3986
    /// unreserved set is percent-encoded, space included, which every form
    /// parser decodes; the `+`-for-space spelling is the other legal one and is
    /// not used here. Keys are sorted so the body is byte-stable and testable.
    static func formEncode(_ fields: [String: String]) -> String {
        formEncode(pairs: fields.sorted { $0.key < $1.key }.map { ($0.key, $0.value) })
    }

    /// `formEncode` over ordered pairs, kept in the given order.
    static func formEncode(pairs: [(String, String)]) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return
            pairs
            .map { key, value in
                let k = key.addingPercentEncoding(withAllowedCharacters: allowed) ?? key
                let v = value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
                return "\(k)=\(v)"
            }
            .joined(separator: "&")
    }

    /// Lower-level send returning (data, response) for callers that need
    /// the response headers (e.g. JWKS ETag, server `Date` for clock-skew).
    ///
    /// `extraHeaders` is additive — used by the DPoP refresh path to attach the
    /// `DPoP` proof header. The header
    /// VALUE (the proof JWT) is never logged.
    func send(
        method: String,
        path: String,
        body: [String: Any]? = nil,
        bearer: String? = nil,
        extraHeaders: [String: String]? = nil,
        query: [(String, String)] = [],
        pathIsEncoded: Bool = false,
        anonymous: Bool = false,
        timeout: TimeInterval? = nil
    ) async throws -> (Data, HTTPURLResponse) {
        return try await sendRequest(
            method: method,
            path: path,
            body: body,
            bearer: bearer,
            extraHeaders: extraHeaders,
            query: query,
            pathIsEncoded: pathIsEncoded,
            anonymous: anonymous,
            timeout: timeout
        )
    }

    private func sendRequest(
        method: String,
        path: String,
        body: [String: Any]?,
        bearer: String?,
        extraHeaders: [String: String]? = nil,
        query: [(String, String)] = [],
        pathIsEncoded: Bool = false,
        anonymous: Bool = false,
        timeout: TimeInterval? = nil
    ) async throws -> (Data, HTTPURLResponse) {
        // Every path-addressed call is a first-party `/v1` endpoint, which
        // identifies the tenant by its publishable key. Without one the request
        // cannot succeed, so it is refused here with a configuration error.
        // `anonymous` is a public call whose own path token is the credential: no key, no bearer.
        guard anonymous || publishableKey != nil else {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "publishable_key_missing"
            )
        }
        let trimmedPath = path.trimmingCharacters(in: ["/"])
        var builtURL: URL?
        if pathIsEncoded {
            // `path` is already percent-encoded segment by segment: it is joined as is, never encoded again.
            if var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: false) {
                var basePath = components.percentEncodedPath
                if basePath.hasSuffix("/") { basePath.removeLast() }
                components.percentEncodedPath = "\(basePath)/\(trimmedPath)"
                builtURL = components.url
            }
        } else {
            builtURL = baseURL.appendingPathComponent(trimmedPath)
        }
        if let base = builtURL, !query.isEmpty { builtURL = QueryEncoding.appending(query, to: base) }
        guard let url = builtURL else {
            throw SdkError(code: .invalidConfig, reason: .notConfigured, errorMessage: "request_url_invalid")
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        // The tenant-scoped publishable key travels as `X-API-Key`, the header
        // the API reads and the one the other Rakomi SDKs send.
        if !anonymous { request.setValue(publishableKey, forHTTPHeaderField: "X-API-Key") }
        if let bearer, !anonymous { request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization") }
        if let extraHeaders {
            for (k, v) in extraHeaders { request.setValue(v, forHTTPHeaderField: k) }
        }
        if let body {
            request.httpBody = try JSONSerialization.data(withJSONObject: body)
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        if let traceparent = TraceContext.current {
            request.setValue(traceparent, forHTTPHeaderField: "traceparent")
        }
        if anonymous {
            // Nothing about the call is kept: no cookie is sent or stored, no cached answer is read or written.
            request.httpShouldHandleCookies = false
            request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            // The path token is the credential: a redirect would carry it to the `Location` host.
            if let mutable = (request as NSURLRequest).mutableCopy() as? NSMutableURLRequest {
                URLProtocol.setProperty(true, forKey: RakomiSessionDelegate.pathCredentialKey, in: mutable)
                request = mutable as URLRequest
            }
        }
        let data: Data
        let response: URLResponse
        do {
            let chosen = anonymous ? anonymousSession : session
            (data, response) = try await chosen.data(for: request, timeout: timeout ?? requestTimeout)
        } catch let urlError as URLError {
            // Transport failures used to escape as bare `URLError`s. Every caller
            // catches `SdkError` and falls through to a generic "unknown" branch,
            // so an unreachable host, a rejected certificate and a timeout all
            // reported themselves as an unexplained sign-in failure. Map them
            // once, here, where the underlying code is still available.
            throw SdkError(
                code: .networkError,
                reason: .network,
                errorMessage: "url_error_\(urlError.code.rawValue)"
            )
        }
        guard let http = response as? HTTPURLResponse else {
            throw SdkError(code: .networkError, reason: .network, errorMessage: "non_http_response")
        }
        return (data, http)
    }

    func decode<T: Decodable>(_ data: Data, status: Int, as: T.Type) throws -> T {
        if (200..<300).contains(status) {
            do {
                return try JSONDecoder().decode(T.self, from: data)
            } catch {
                throw SdkError(
                    code: .codeExchangeFailed,
                    reason: .invalidCredentials,
                    errorMessage: "response_decode_failed"
                )
            }
        }
        // No `httpStatus` here: the sign-in, refresh and hydration paths read `httpStatus` to decide
        // whether a failure keeps the session (`RefreshFailure.keepsSession`, `isLostAnswer`), so an error
        // from this path keeps the shape those decisions were written for. `mapErrorStatus` (with the
        // status, the API code and `Retry-After`) is for the authenticated API calls.
        throw Self.classifyErrorStatus(status: status, data: data)
    }

    /// `/v1/*` errors are RFC 9457 `application/problem+json`: `code`/`detail` at the top level of
    /// the body, endpoint-specific extras (e.g. `next_action`) nested under `details`.
    ///
    /// `retryAfter` is the raw `Retry-After` header; on a 429 or 503 it is parsed (RFC 9110 §10.2.3) onto
    /// `SdkError.retryAfter`. Nothing is retried here. Used by the organizations calls only: `errorMessage` is
    /// `organizations_http_<status>`.
    static func mapErrorStatus(
        status: Int,
        data: Data,
        retryAfter retryAfterHeader: String? = nil,
        now: Date = Date()
    ) -> SdkError {
        let inner = classifyErrorStatus(status: status, data: data)
        let payload = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        // RFC 9457 `code` first; the legacy `{error:{code}}` envelope second.
        let apiCode = (payload?["code"] as? String) ?? ((payload?["error"] as? [String: Any])?["code"] as? String)
        var retryAfter = inner.retryAfter
        if status == 429 || status == 503 {
            retryAfter = RefreshFailure.parseRetryAfter(retryAfterHeader, now: now) ?? retryAfter
        }
        // The message is machine-readable, as in every Rakomi SDK: the server's `detail` is free text that may name a
        // person, so it never reaches `errorMessage` (or a log line built from it). The API code is `apiCode`.
        return SdkError(
            code: inner.code,
            reason: inner.reason,
            errorMessage: "organizations_http_\(status)",
            providerError: inner.providerError,
            httpStatus: status,
            retryAfter: retryAfter,
            apiCode: apiCode
        )
    }

    static func classifyErrorStatus(status: Int, data: Data) -> SdkError {
        let payload = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        let legacy = payload?["error"] as? [String: Any]
        let code = (payload?["code"] as? String) ?? (legacy?["code"] as? String)
        let detail = (payload?["detail"] as? String) ?? (legacy?["message"] as? String)
        let details = payload?["details"] as? [String: Any]
        let nextAction = details?["next_action"] as? String
        if nextAction == "verify_mfa" {
            return SdkError(
                code: .mfaStepUpRequired,
                reason: .mfaStepUpRequired,
                errorMessage: "verify_mfa"
            )
        }
        if status == 401 {
            return SdkError(
                code: .signInFailed,
                reason: .invalidCredentials,
                errorMessage: "unauthorized"
            )
        }
        if status == 403 {
            let msg = detail ?? "forbidden"
            if (code ?? "").contains("mfa") {
                return SdkError(
                    code: .mfaStepUpUnavailable,
                    reason: .mfaStepUpUnavailable,
                    errorMessage: msg
                )
            }
            return SdkError(code: .signInFailed, reason: .invalidCredentials, errorMessage: msg)
        }
        if status == 429 {
            return SdkError(code: .rateLimited, reason: .rateLimited, errorMessage: "rate_limited")
        }
        if (500...599).contains(status) {
            return SdkError(
                code: .networkError,
                reason: .network,
                errorMessage: "server_error_\(status)"
            )
        }
        // Everything below carries the server's OWN error code and detail. They
        // used to be parsed and then dropped for every status but 403, so a
        // caller looking at a rejected request saw `http_400` and had no way to
        // learn which field the API refused.
        let described = [code, detail].compactMap { $0 }.joined(separator: ": ")
        return SdkError(
            code: .signInFailed,
            reason: .unknown,
            errorMessage: described.isEmpty ? "http_\(status)" : "http_\(status) \(described)"
        )
    }
}

/// Trace Context (W3C) bridge — opt-in. Consumer apps set
/// `TraceContext.$current.withValue("00-...")` before calling SDK methods;
/// the HTTP client adds the `traceparent` header.
///
/// Internal — not part of the public API surface today. The task-local
/// cannot be set from outside the module; re-exposing it is a non-breaking
/// MINOR bump once it is documented.
enum TraceContext {
    @TaskLocal static var current: String?
}

/// SHA-256 certificate pinning delegate.
final class CertificatePinningDelegate: NSObject, URLSessionDelegate {
    /// Canonical form: lowercase hex of SHA-256(cert.der).
    let allowedFingerprints: Set<String>

    init(allowedFingerprints: [String]) {
        self.allowedFingerprints = Set(allowedFingerprints.compactMap(Self.normalise))
    }

    /// Accepts every form the published `certificateFingerprints` contract
    /// documents — base64 (the canonical one), hex, and hex with colons — and
    /// reduces them to one. Accepting only hex meant an integrator following
    /// the documented base64 format had EVERY pinned connection rejected,
    /// indistinguishable from an active MITM. The Flutter port already
    /// normalises all three.
    static func normalise(_ raw: String) -> String? {
        let trimmed = raw.replacingOccurrences(of: ":", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()
        if lower.count == 64, lower.allSatisfy({ $0.isHexDigit }) { return lower }
        if let data = Data(base64Encoded: Self.padBase64(trimmed)), data.count == 32 {
            return data.map { String(format: "%02x", $0) }.joined()
        }
        return nil
    }

    private static func padBase64(_ s: String) -> String {
        let pad = (4 - s.count % 4) % 4
        return s + String(repeating: "=", count: pad)
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
            let trust = challenge.protectionSpace.serverTrust
        else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        #if canImport(Security)
        // STEP 1 — default trust evaluation FIRST, and it is not optional.
        // Answering `.useCredential` REPLACES URLSession's own evaluation, so a
        // delegate that only compares a fingerprint has silently switched off
        // hostname verification, expiry and revocation for the pinned path.
        // Pinning is meant to NARROW what is accepted, never to widen it.
        guard SecTrustEvaluateWithError(trust, nil) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        // STEP 2 — pin the LEAF only. Index 0 of the chain is the server's own
        // certificate; the rest are the CAs that signed it. Accepting a match
        // anywhere in the chain turns a pin on an intermediate or root into
        // "any certificate that CA ever issues, for any hostname" — which is
        // the property pinning exists to remove. The Flutter SDK pins the leaf
        // (`SecureSocket.peerCertificate`), so this is also the parity fix.
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
            let leaf = chain.first
        else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let der = SecCertificateCopyData(leaf) as Data
        if allowedFingerprints.contains(sha256Hex(der).lowercased()) {
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }
        #endif
        completionHandler(.cancelAuthenticationChallenge, nil)
    }

    private func sha256Hex(_ data: Data) -> String {
        return PKCE.sha256(data).map { String(format: "%02x", $0) }.joined()
    }
}
