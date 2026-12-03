// Sign-out ends the session wherever the controller stands.
//
// The refresh token is read from storage, so sign-out reaches the server from
// any state, not only `authenticated`. The local session is cleared before any
// network call, so it is gone whatever the network does. Hydration that gets
// tokens it cannot use does not leave the rotated refresh token stored. A
// refresh that outlives its session neither stores its rotated token nor signs
// the user back in, and the tokens the server issued it are ended.

import XCTest

@testable import RakomiSDK

/// What happened, in order: storage deletes of the refresh token and the
/// requests the stub answered.
private final class Timeline: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [String] = []
    func append(_ entry: String) {
        lock.lock()
        entries.append(entry)
        lock.unlock()
    }
    var all: [String] {
        lock.lock()
        defer { lock.unlock() }
        return entries
    }
}

/// Answers 200 `{}` (the key set for the JWKS path) and records each request's
/// path and form body.
private final class LifecycleURLProtocol: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var jwks = Data()
    nonisolated(unsafe) private static var seen: [(path: String, body: String)] = []
    nonisolated(unsafe) static var timeline = Timeline()

    static func reset(jwks: Data, timeline: Timeline) {
        lock.lock()
        self.jwks = jwks
        self.timeline = timeline
        seen = []
        lock.unlock()
    }

    static func requests(_ path: String) -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return seen.filter { $0.path == path }.map(\.body)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url,
            let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])
        else { return }
        let body = String(decoding: Self.bodyData(of: request), as: UTF8.self)
        Self.lock.lock()
        Self.seen.append((url.path, body))
        let payload = url.path.hasSuffix("jwks.json") ? Self.jwks : Data("{}".utf8)
        let timeline = Self.timeline
        Self.lock.unlock()
        if !url.path.hasSuffix("jwks.json") { timeline.append("request:\(url.path)") }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: payload)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    private static func bodyData(of request: URLRequest) -> Data {
        if let body = request.httpBody { return body }
        guard let stream = request.httpBodyStream else { return Data() }
        stream.open()
        defer { stream.close() }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable {
            let read = stream.read(&buffer, maxLength: buffer.count)
            if read <= 0 { break }
            data.append(buffer, count: read)
        }
        return data
    }
}

/// `TestAdapter` at the fixture tokens' mint time that records refresh-token deletes.
private actor TimelineAdapter: RakomiNativeAdapter {
    let inner = TestAdapter()
    let at: Date
    let timeline: Timeline
    let refreshKey: String

    init(at: Date, timeline: Timeline, refreshKey: String) {
        self.at = at
        self.timeline = timeline
        self.refreshKey = refreshKey
    }

    func storageRead(key: String) async -> String? { await inner.storageRead(key: key) }
    func storageWrite(key: String, value: String) async -> StorageWriteResult {
        await inner.storageWrite(key: key, value: value)
    }
    func storageDelete(key: String) async {
        if key == refreshKey { timeline.append("delete:refresh") }
        await inner.storageDelete(key: key)
    }
    func storageDeleteAll(prefix: String) async { await inner.storageDeleteAll(prefix: prefix) }
    func storageHas(key: String) async -> Bool { await inner.storageHas(key: key) }
    func userDefaultsRead(key: String) async -> String? { await inner.userDefaultsRead(key: key) }
    func userDefaultsWrite(key: String, value: String) async { await inner.userDefaultsWrite(key: key, value: value) }
    func userDefaultsDelete(key: String) async { await inner.userDefaultsDelete(key: key) }
    func launchSystemBrowser(url: URL, callbackURL: URL, prefersEphemeral: Bool) async -> BrowserAuthSessionResult {
        await inner.launchSystemBrowser(url: url, callbackURL: callbackURL, prefersEphemeral: prefersEphemeral)
    }
    func biometricAvailable() async -> Bool { true }
    func requestBiometric(reason: String) async -> BiometricResult { .success }
    func supportsNativePasskey() async -> Bool { false }
    nonisolated var connectivityStream: AsyncStream<ConnectivityState> { inner.connectivityStream }
    nonisolated var lifecycleStream: AsyncStream<AppLifecycleEvent> { inner.lifecycleStream }
    nonisolated func now() -> Date { at }
}

/// A refresh transport that answers from a script, or holds the request until
/// the test releases it.
private actor GatedRefreshTransport: DpopRefreshTransport {
    private var answer: DpopRefreshHTTPResult
    private var gate: CheckedContinuation<Void, Never>?
    private let holds: Bool
    private(set) var presented: [String] = []

    init(answer: DpopRefreshHTTPResult, holds: Bool) {
        self.answer = answer
        self.holds = holds
    }

    func sendRefresh(
        refreshToken: String,
        endpoint: RefreshEndpoint,
        dpopProof: String?
    ) async throws -> DpopRefreshHTTPResult {
        presented.append(refreshToken)
        if holds {
            await withCheckedContinuation { gate = $0 }
        }
        return answer
    }

    func isHolding() -> Bool { gate != nil }

    func release() {
        gate?.resume()
        gate = nil
    }
}

private struct Fixtures {
    let happy: String
    let issWrong: String
    let issuer: String
    let audience: String
    let jwks: Data
    let mintedAt: Date

    static func load() throws -> Fixtures {
        let bundle = Bundle.module
        guard
            let url = bundle.url(forResource: "jwt_fixtures", withExtension: "json", subdirectory: "Fixtures")
                ?? bundle.url(forResource: "Fixtures/jwt_fixtures", withExtension: "json")
                ?? bundle.url(forResource: "jwt_fixtures", withExtension: "json")
        else { throw MissingFixture(name: "jwt_fixtures.json") }
        let root = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let tokens = try XCTUnwrap(root["tokens"] as? [String: Any])
        let happy = try XCTUnwrap(tokens["happy"] as? String)
        let segments = happy.split(separator: ".")
        var b64 = String(segments[1]).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64.append("=") }
        let payload = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: XCTUnwrap(Data(base64Encoded: b64))) as? [String: Any]
        )
        return Fixtures(
            happy: happy,
            issWrong: try XCTUnwrap(tokens["issWrong"] as? String),
            issuer: try XCTUnwrap(root["issuer"] as? String),
            audience: try XCTUnwrap(root["audience"] as? String),
            jwks: try JSONSerialization.data(withJSONObject: try XCTUnwrap(root["jwks"])),
            mintedAt: Date(timeIntervalSince1970: try XCTUnwrap(payload["iat"] as? Double) + 1)
        )
    }

    func tokenAnswer(accessToken: String, refreshToken: String) -> DpopRefreshHTTPResult {
        let obj: [String: Any] = [
            "access_token": accessToken,
            "refresh_token": refreshToken,
            "expires_in": 3600,
            "token_type": "Bearer",
        ]
        return DpopRefreshHTTPResult(
            statusCode: 200,
            body: try! JSONSerialization.data(withJSONObject: obj),
            dpopNonce: nil,
            useDpopNonceChallenge: false,
            dpopProofRejected: false
        )
    }
}

final class SignOutTokenLifecycleTests: XCTestCase {

    private struct Harness {
        let controller: RakomiAuthController
        let adapter: TimelineAdapter
        let timeline: Timeline
        let configuration: RakomiAuthConfiguration
        let clientId: String

        var refreshKey: String { StorageKeys.refreshToken(tenantId: configuration.tenantId) }
        var clientKey: String { StorageKeys.oauthClientId(tenantId: configuration.tenantId) }
        var idTokenKey: String { StorageKeys.idToken(tenantId: configuration.tenantId) }
        var keys: [String] { [refreshKey, clientKey, idTokenKey] }
    }

    /// A controller whose storage holds `storedRefresh` (and, for a client
    /// session, the client marker and an ID token), as a previous launch left it.
    private func harness(
        _ f: Fixtures,
        storedRefresh: String = "rt_stored",
        clientSession: Bool = true,
        transport: GatedRefreshTransport? = nil,
        endSessionEndpoint: URL? = nil
    ) async throws -> Harness {
        let timeline = Timeline()
        LifecycleURLProtocol.reset(jwks: f.jwks, timeline: timeline)
        let configuration = try RakomiAuthConfiguration(
            publishableKey: "pk_test_lifecycle_\(UUID().uuidString.prefix(8))",
            redirectURI: URL(string: "com.example.app://callback")!,
            apiBaseURL: URL(string: f.issuer)!,
            issuer: URL(string: f.issuer)!,
            jwksURL: URL(string: "https://jwks.lifecycle.test/.well-known/jwks.json")!,
            clientId: f.audience,
            // The end-session sheet opens only for a shared (non-ephemeral) browser session.
            prefersEphemeralWebBrowserSession: false,
            audience: f.audience
        )
        let adapter = TimelineAdapter(
            at: f.mintedAt,
            timeline: timeline,
            refreshKey: StorageKeys.refreshToken(tenantId: configuration.tenantId)
        )
        let stub = URLSessionConfiguration.ephemeral
        stub.protocolClasses = [LifecycleURLProtocol.self]
        let controller = RakomiAuthController(
            configuration: configuration,
            adapter: adapter,
            jwksSession: URLSession(configuration: stub),
            apiSession: URLSession(configuration: stub)
        )
        var metadata = AuthorizationServerMetadata(
            issuer: f.issuer,
            authorizationEndpoint: URL(string: "https://accounts.lifecycle.test/authorize")!,
            tokenEndpoint: URL(string: "https://api.lifecycle.test/oauth/token")!,
            revocationEndpoint: URL(string: "https://api.lifecycle.test/oauth/revoke")!
        )
        metadata.endSessionEndpoint = endSessionEndpoint
        await controller.seedAuthorizationServerMetadata(metadata)
        await controller.setRefreshBackoff([])
        if let transport { await controller.setDpopTransport(transport) }
        let h = Harness(
            controller: controller,
            adapter: adapter,
            timeline: timeline,
            configuration: configuration,
            clientId: f.audience
        )
        _ = await adapter.storageWrite(key: h.refreshKey, value: storedRefresh)
        if clientSession {
            _ = await adapter.storageWrite(key: h.clientKey, value: h.clientId)
            _ = await adapter.storageWrite(key: h.idTokenKey, value: f.happy)
        }
        return h
    }

    private func assertNothingStored(_ h: Harness, file: StaticString = #filePath, line: UInt = #line) async {
        for key in h.keys {
            let value = await h.adapter.storageRead(key: key)
            XCTAssertNil(value, key, file: file, line: line)
        }
    }

    private func assertSignedOut(_ h: Harness, file: StaticString = #filePath, line: UInt = #line) async {
        let state = await h.controller.currentState()
        guard case .signedOut = state else {
            return XCTFail("expected signedOut, got \(state)", file: file, line: line)
        }
    }

    // MARK: (1) Sign-out revokes the stored token in every state

    func testSignOutRevokesTheStoredRefreshTokenWhateverTheState() async throws {
        let f = try Fixtures.load()
        let states: [(String, AuthState?)] = [
            ("loading (hydration not finished)", nil),
            ("error", .error(SdkError(code: .refreshFailed, reason: .unknown, errorMessage: "refresh_rejected_403"))),
            ("signedOut with a token left in storage", .signedOut),
        ]
        for (name, state) in states {
            let h = try await harness(f)
            if let state { await h.controller.emit(state) }

            await h.controller.signOut(endBrowserSession: false)

            let revoked = LifecycleURLProtocol.requests("/oauth/revoke")
            XCTAssertEqual(revoked.count, 1, "\(name): the stored refresh token was not revoked")
            XCTAssertTrue(revoked.first?.contains("token=rt_stored") ?? false, "\(name): \(revoked)")
            XCTAssertTrue(revoked.first?.contains("client_id=") ?? false, "\(name): \(revoked)")
            await assertNothingStored(h)
            await assertSignedOut(h)
        }
    }

    func testSignOutOutsideTheAuthenticatedStateStillEndsTheBrowserSession() async throws {
        let f = try Fixtures.load()
        let endSession = URL(string: "https://accounts.lifecycle.test/logout")!
        let h = try await harness(f, endSessionEndpoint: endSession)
        await h.controller.emit(
            .error(SdkError(code: .refreshFailed, reason: .unknown, errorMessage: "refresh_rejected_403"))
        )

        await h.controller.signOut()

        let lastURL = await h.adapter.inner.lastBrowserURL
        let opened = try XCTUnwrap(lastURL, "no browser was opened")
        XCTAssertEqual(opened.host, endSession.host)
        XCTAssertEqual(opened.path, endSession.path)
        var q: [String: String] = [:]
        for item in URLComponents(url: opened, resolvingAgainstBaseURL: false)?.queryItems ?? [] {
            q[item.name] = item.value
        }
        XCTAssertEqual(q["id_token_hint"], f.happy)
        XCTAssertEqual(q["client_id"], h.clientId)
        XCTAssertEqual(q["post_logout_redirect_uri"], h.configuration.redirectURI.absoluteString)
        XCTAssertGreaterThanOrEqual(q["state"]?.count ?? 0, 43, "state must carry 256 bits")
        await assertNothingStored(h)
        await assertSignedOut(h)
    }

    // MARK: (2) Local sign-out first, then the network

    func testTheLocalSessionIsClearedBeforeTheRevocationIsSent() async throws {
        let f = try Fixtures.load()
        let h = try await harness(f)
        try await h.controller.completeSignIn(
            accessToken: f.happy,
            refreshToken: "rt_signed_in",
            expiresIn: 3600,
            oauthClientId: h.clientId,
            idToken: nil
        )
        let signedIn = await h.controller.currentState()
        guard case .authenticated = signedIn else { return XCTFail("substrate: expected authenticated") }
        LifecycleURLProtocol.reset(jwks: f.jwks, timeline: h.timeline)
        let mark = h.timeline.all.count

        await h.controller.signOut(endBrowserSession: false)

        let events = Array(h.timeline.all.dropFirst(mark))
        let deleted = try XCTUnwrap(events.firstIndex(of: "delete:refresh"), "\(events)")
        let revoked = try XCTUnwrap(events.firstIndex(of: "request:/oauth/revoke"), "\(events)")
        XCTAssertLessThan(deleted, revoked, "the revocation ran before the local clear: \(events)")
        XCTAssertTrue(
            LifecycleURLProtocol.requests("/oauth/revoke").first?.contains("token=rt_signed_in") ?? false,
            "the revocation must carry the token read before the clear"
        )
        await assertNothingStored(h)
    }

    // MARK: (3) Hydration with tokens it cannot use

    func testHydrationThatCannotVerifyTheRefreshedTokenClearsTheStoredSession() async throws {
        let f = try Fixtures.load()
        // The server rotates the token, but the access token names another issuer.
        let transport = GatedRefreshTransport(
            answer: f.tokenAnswer(accessToken: f.issWrong, refreshToken: "rt_rotated"),
            holds: false
        )
        let h = try await harness(f, transport: transport)

        await h.controller.hydrate()

        let presented = await transport.presented
        XCTAssertEqual(presented, ["rt_stored"], "substrate: hydration refreshed once")
        await assertNothingStored(h)
        await assertSignedOut(h)
        let revoked = LifecycleURLProtocol.requests("/oauth/revoke")
        XCTAssertTrue(revoked.contains { $0.contains("token=rt_rotated") }, "rotated token not revoked: \(revoked)")
    }

    func testFirstPartyHydrationThatCannotVerifyTheRefreshedTokenLogsOutOnTheServer() async throws {
        let f = try Fixtures.load()
        let transport = GatedRefreshTransport(
            answer: f.tokenAnswer(accessToken: f.issWrong, refreshToken: "rt_rotated"),
            holds: false
        )
        let h = try await harness(f, clientSession: false, transport: transport)

        await h.controller.hydrate()

        let presented = await transport.presented
        XCTAssertEqual(presented, ["rt_stored"], "substrate: hydration refreshed once")
        await assertNothingStored(h)
        await assertSignedOut(h)
        XCTAssertEqual(
            LifecycleURLProtocol.requests("/v1/auth/logout").count,
            1,
            "the server session the refresh answered with was not ended"
        )
        XCTAssertTrue(LifecycleURLProtocol.requests("/oauth/revoke").isEmpty, "a first-party session has no client")
    }

    // MARK: (4) A refresh that outlives its session

    private func waitUntilHolding(_ transport: GatedRefreshTransport) async throws {
        for _ in 0..<500 {
            if await transport.isHolding() { return }
            try await Task.sleep(nanoseconds: 2_000_000)
        }
        XCTFail("the refresh never reached the transport")
    }

    func testARefreshInFlightAcrossSignOutStoresNothingAndRevokesTheRotatedToken() async throws {
        let f = try Fixtures.load()
        let transport = GatedRefreshTransport(
            answer: f.tokenAnswer(accessToken: f.happy, refreshToken: "rt_rotated"),
            holds: true
        )
        let h = try await harness(f, transport: transport)
        let controller = h.controller
        let refresh = Task { () -> Result<Session, Error> in
            do { return .success(try await controller.refresh(force: true)) } catch { return .failure(error) }
        }
        try await waitUntilHolding(transport)

        await controller.signOut(endBrowserSession: false)
        await transport.release()
        let outcome = await refresh.value

        guard case .failure(let error) = outcome else {
            return XCTFail("a refresh that outlived its session must fail, got \(outcome)")
        }
        XCTAssertEqual((error as? SdkError)?.redactedMessage, "session_ended_during_refresh")
        await assertNothingStored(h)
        await assertSignedOut(h)
        let revoked = LifecycleURLProtocol.requests("/oauth/revoke")
        XCTAssertTrue(revoked.contains { $0.contains("token=rt_stored") }, "sign-out revoked nothing: \(revoked)")
        XCTAssertTrue(revoked.contains { $0.contains("token=rt_rotated") }, "rotated token not revoked: \(revoked)")
    }

    func testAFirstPartyRefreshInFlightAcrossSignOutLogsOutWithTheNewAccessToken() async throws {
        let f = try Fixtures.load()
        let transport = GatedRefreshTransport(
            answer: f.tokenAnswer(accessToken: f.happy, refreshToken: "rt_rotated"),
            holds: true
        )
        let h = try await harness(f, clientSession: false, transport: transport)
        let controller = h.controller
        let refresh = Task { () -> Result<Session, Error> in
            do { return .success(try await controller.refresh(force: true)) } catch { return .failure(error) }
        }
        try await waitUntilHolding(transport)

        await controller.signOut(endBrowserSession: false)
        await transport.release()
        let outcome = await refresh.value

        guard case .failure = outcome else { return XCTFail("expected a failed refresh, got \(outcome)") }
        await assertNothingStored(h)
        await assertSignedOut(h)
        XCTAssertEqual(
            LifecycleURLProtocol.requests("/v1/auth/logout").count,
            1,
            "the session the rotation created was not ended"
        )
    }
}
