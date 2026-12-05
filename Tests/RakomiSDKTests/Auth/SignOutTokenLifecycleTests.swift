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
    /// A revocation of this token is refused (400).
    nonisolated(unsafe) private static var refusedRevocation: String?
    /// When set, a JWKS answer waits for it (a token verification in progress).
    nonisolated(unsafe) static var jwksGate: DispatchSemaphore?

    static func reset(jwks: Data, timeline: Timeline) {
        lock.lock()
        self.jwks = jwks
        self.timeline = timeline
        seen = []
        refusedRevocation = nil
        jwksGate = nil
        lock.unlock()
    }

    static func refuseRevocation(of token: String) {
        lock.lock()
        refusedRevocation = token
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
        guard let url = request.url else { return }
        let body = String(decoding: Self.bodyData(of: request), as: UTF8.self)
        Self.lock.lock()
        let refused =
            url.path == "/oauth/revoke"
            && Self.refusedRevocation.map { body.contains("token=\($0)") } == true
        Self.lock.unlock()
        guard
            let response = HTTPURLResponse(
                url: url,
                statusCode: refused ? 400 : 200,
                httpVersion: "HTTP/1.1",
                headerFields: [:]
            )
        else { return }
        Self.lock.lock()
        Self.seen.append((url.path, body))
        let payload = url.path.hasSuffix("jwks.json") ? Self.jwks : Data("{}".utf8)
        let timeline = Self.timeline
        let gate = url.path.hasSuffix("jwks.json") ? Self.jwksGate : nil
        Self.lock.unlock()
        if !url.path.hasSuffix("jwks.json") { timeline.append("request:\(url.path)") }
        let deliver = { [self] in
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: payload)
            client?.urlProtocolDidFinishLoading(self)
        }
        if let gate {
            // Held without blocking the loading thread: other requests keep flowing.
            DispatchQueue.global().async {
                gate.wait()
                deliver()
            }
        } else {
            deliver()
        }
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

    func storageRead(key: String) async -> String? {
        if key == refreshKey, let left = refreshReadsBeforeHold {
            if left == 0 {
                refreshReadsBeforeHold = nil
                await withCheckedContinuation { readGate = $0 }
            } else {
                refreshReadsBeforeHold = left - 1
            }
        }
        return await inner.storageRead(key: key)
    }
    /// Reads of the refresh token answered at once before one is held (nil: none is held).
    private var refreshReadsBeforeHold: Int?
    private var readGate: CheckedContinuation<Void, Never>?
    func holdRefreshRead(after reads: Int) { refreshReadsBeforeHold = reads }
    func isHoldingRead() -> Bool { readGate != nil }
    func releaseRead() {
        readGate?.resume()
        readGate = nil
    }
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
    /// Prompts answered at once before one is held (nil: none is held).
    private var promptsBeforeHold: Int?
    private var biometricGate: CheckedContinuation<Void, Never>?
    func holdBiometric(after prompts: Int) { promptsBeforeHold = prompts }
    func isHoldingBiometric() -> Bool { biometricGate != nil }
    func releaseBiometric() {
        biometricGate?.resume()
        biometricGate = nil
    }
    func requestBiometric(reason: String) async -> BiometricResult {
        if let left = promptsBeforeHold {
            if left == 0 {
                promptsBeforeHold = nil
                await withCheckedContinuation { biometricGate = $0 }
            } else {
                promptsBeforeHold = left - 1
            }
        }
        return .success
    }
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
    /// Only the first request is held; later ones are answered at once.
    private let holdsFirstOnly: Bool
    /// After the gate opens, the request fails without an answer (a transport failure).
    private let failsAfterRelease: Bool
    private(set) var presented: [String] = []

    init(answer: DpopRefreshHTTPResult, holds: Bool, holdsFirstOnly: Bool = false, failsAfterRelease: Bool = false) {
        self.answer = answer
        self.holds = holds
        self.holdsFirstOnly = holdsFirstOnly
        self.failsAfterRelease = failsAfterRelease
    }

    func sendRefresh(
        refreshToken: String,
        endpoint: RefreshEndpoint,
        dpopProof: String?
    ) async throws -> DpopRefreshHTTPResult {
        presented.append(refreshToken)
        if holds, !holdsFirstOnly || presented.count == 1 {
            await withCheckedContinuation { gate = $0 }
        }
        if failsAfterRelease { throw URLError(.networkConnectionLost) }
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
        endSessionEndpoint: URL? = nil,
        requireBiometricUnlock: Bool = false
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
            // With the lock on, every refresh prompts.
            freshAuthWindow: requireBiometricUnlock ? 0 : defaultFreshAuthWindow,
            audience: f.audience,
            requireBiometricUnlock: requireBiometricUnlock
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

    /// Until the sign-out has started (its epoch moved), deterministically.
    private func waitUntilSignOutStarted(_ controller: RakomiAuthController, since before: UInt64) async throws {
        for _ in 0..<2000 {
            if await controller.sessionEpochForTesting != before { return }
            try await Task.sleep(nanoseconds: 1_000_000)
        }
        XCTFail("the sign-out never started")
    }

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

        // The sign-out waits for the answer of the refresh in flight.
        let epochBefore = await controller.sessionEpochForTesting
        let signOut = Task { await controller.signOut(endBrowserSession: false) }
        try await waitUntilSignOutStarted(controller, since: epochBefore)
        await transport.release()
        let result = await signOut.value
        let outcome = await refresh.value

        XCTAssertEqual(result.serverSession, .ended)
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

        let epochBefore = await controller.sessionEpochForTesting
        let signOut = Task { await controller.signOut(endBrowserSession: false) }
        try await waitUntilSignOutStarted(controller, since: epochBefore)
        await transport.release()
        _ = await signOut.value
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

    func testTheRotatedTokenOfALateRefreshThatCannotBeRevokedMakesTheEndNotConfirmed() async throws {
        let f = try Fixtures.load()
        let transport = GatedRefreshTransport(
            answer: f.tokenAnswer(accessToken: f.happy, refreshToken: "rt_rotated"),
            holds: true
        )
        let h = try await harness(f, transport: transport)
        LifecycleURLProtocol.refuseRevocation(of: "rt_rotated")
        let controller = h.controller
        let refresh = Task { () -> Result<Session, Error> in
            do { return .success(try await controller.refresh(force: true)) } catch { return .failure(error) }
        }
        try await waitUntilHolding(transport)

        let epochBefore = await controller.sessionEpochForTesting
        let signOut = Task { await controller.signOut(endBrowserSession: false) }
        try await waitUntilSignOutStarted(controller, since: epochBefore)
        await transport.release()
        let result = await signOut.value
        _ = await refresh.value

        guard case .notConfirmed = result.serverSession else {
            return XCTFail("the rotated session was not ended, yet reported \(result.serverSession)")
        }
    }

    func testARefreshThatNeverAnswersDoesNotHoldTheSignOut() async throws {
        let f = try Fixtures.load()
        let transport = GatedRefreshTransport(
            answer: f.tokenAnswer(accessToken: f.happy, refreshToken: "rt_rotated"),
            holds: true
        )
        let h = try await harness(f, transport: transport)
        let controller = h.controller
        await controller.setSignOutRefreshWait(0.05)
        let refresh = Task { () -> Result<Session, Error> in
            do { return .success(try await controller.refresh(force: true)) } catch { return .failure(error) }
        }
        try await waitUntilHolding(transport)

        let result = await controller.signOut(endBrowserSession: false)

        guard case .notConfirmed(let error) = result.serverSession else {
            return XCTFail("a refresh whose answer never came was reported \(result.serverSession)")
        }
        XCTAssertEqual(error.errorMessage, "refresh_outcome_unknown")
        await transport.release()
        _ = await refresh.value
        await assertNothingStored(h)
    }

    func testARefreshThatSentNothingYetDoesNotHoldTheSignOutAfterAnEarlierRefreshSentItsToken() async throws {
        let f = try Fixtures.load()
        let transport = GatedRefreshTransport(
            answer: f.tokenAnswer(accessToken: f.happy, refreshToken: "rt_rotated"),
            holds: false
        )
        let h = try await harness(f, transport: transport, requireBiometricUnlock: true)
        let controller = h.controller
        await controller.setSignOutRefreshWait(5)
        // An earlier refresh of this session sent its token and was answered.
        _ = try await controller.refresh(force: true)
        // The next one waits at the biometric prompt: it has sent nothing.
        await h.adapter.holdBiometric(after: 0)
        let refresh = Task { () -> Result<Session, Error> in
            do { return .success(try await controller.refresh(force: true)) } catch { return .failure(error) }
        }
        for _ in 0..<500 where !(await h.adapter.isHoldingBiometric()) {
            try await Task.sleep(nanoseconds: 2_000_000)
        }

        let started = Date()
        let result = await controller.signOut(endBrowserSession: false)

        XCTAssertLessThan(Date().timeIntervalSince(started), 4, "the sign-out waited for a refresh that sent nothing")
        XCTAssertEqual(result.serverSession, .ended)
        await h.adapter.releaseBiometric()
        _ = await refresh.value
        let presented = await transport.presented
        XCTAssertEqual(presented, ["rt_stored"], "the held refresh presented a token after the sign-out")
    }

    func testARefreshThatNeverAnsweredIsNotSharedWithTheNextSessionNorHoldsItsSignOut() async throws {
        let f = try Fixtures.load()
        let transport = GatedRefreshTransport(
            answer: f.tokenAnswer(accessToken: f.happy, refreshToken: "rt_rotated"),
            holds: true,
            holdsFirstOnly: true
        )
        let h = try await harness(f, transport: transport)
        let controller = h.controller
        await controller.setSignOutRefreshWait(0.05)
        let hung = Task { () -> Result<Session, Error> in
            do { return .success(try await controller.refresh(force: true)) } catch { return .failure(error) }
        }
        try await waitUntilHolding(transport)
        let first = await controller.signOut(endBrowserSession: false)
        guard case .notConfirmed = first.serverSession else {
            return XCTFail("a refresh whose answer never came was reported \(first.serverSession)")
        }

        try await controller.completeSignIn(
            accessToken: f.happy,
            refreshToken: "rt_next",
            expiresIn: 900,
            oauthClientId: f.audience
        )
        await controller.setSignOutRefreshWait(2)
        let next = Task { () -> Result<Session, Error> in
            do { return .success(try await controller.refresh(force: true)) } catch { return .failure(error) }
        }
        for _ in 0..<500 where await transport.presented.count < 2 {
            try await Task.sleep(nanoseconds: 2_000_000)
        }
        let presented = await transport.presented
        XCTAssertEqual(presented, ["rt_stored", "rt_next"], "the new session's refresh was not sent")

        let started = Date()
        let second = await controller.signOut(endBrowserSession: false)
        XCTAssertLessThan(Date().timeIntervalSince(started), 1.5, "the sign-out waited for the old session's refresh")
        XCTAssertEqual(second.serverSession, .ended)
        await transport.release()
        _ = await hung.value
        _ = await next.value
    }

    func testARefreshWhoseOutcomeIsUnknownAfterSignOutIsNotConfirmedAndNeverRetried() async throws {
        let f = try Fixtures.load()
        let transport = GatedRefreshTransport(
            answer: f.tokenAnswer(accessToken: f.happy, refreshToken: "rt_rotated"),
            holds: true,
            failsAfterRelease: true
        )
        let h = try await harness(f, transport: transport)
        let controller = h.controller
        await controller.setRefreshBackoff([0, 0])
        let refresh = Task { () -> Result<Session, Error> in
            do { return .success(try await controller.refresh(force: true)) } catch { return .failure(error) }
        }
        try await waitUntilHolding(transport)

        let signOut = Task { await controller.signOut(endBrowserSession: false) }
        // The sign-out has started (its epoch moved) once its revocation is on the wire.
        for _ in 0..<500 where LifecycleURLProtocol.requests("/oauth/revoke").isEmpty {
            try await Task.sleep(nanoseconds: 2_000_000)
        }
        await transport.release()
        let result = await signOut.value
        _ = await refresh.value

        guard case .notConfirmed(let error) = result.serverSession else {
            return XCTFail("an unknown refresh outcome was reported \(result.serverSession)")
        }
        XCTAssertEqual(error.errorMessage, "refresh_outcome_unknown")
        let presented = await transport.presented
        XCTAssertEqual(presented, ["rt_stored"], "the token was presented again after the sign-out started")
    }

    func testAFailedSignInLeavesTheLiveSessionAndItsRefreshAlone() async throws {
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

        do {
            try await controller.completeSignIn(
                accessToken: f.issWrong,
                refreshToken: "rt_refused",
                expiresIn: 900,
                oauthClientId: f.audience
            )
            XCTFail("a token that fails verification was accepted")
        } catch {}
        await transport.release()
        let refreshed = await refresh.value

        guard case .success(let session) = refreshed else {
            return XCTFail("the live session's refresh was ended by a failed sign-in: \(refreshed)")
        }
        XCTAssertEqual(session.refreshToken, "rt_rotated")
        let stored = await h.adapter.storageRead(key: h.refreshKey)
        XCTAssertEqual(stored, "rt_rotated", "the consumed refresh token stayed stored")
        let revoked = LifecycleURLProtocol.requests("/oauth/revoke")
        XCTAssertFalse(revoked.contains { $0.contains("token=rt_rotated") }, "the live session was revoked: \(revoked)")
    }

    func testASignOutWhileTheSignInVerifiesItsTokenLeavesNoSession() async throws {
        let f = try Fixtures.load()
        let h = try await harness(f, storedRefresh: "rt_old")
        let gate = DispatchSemaphore(value: 0)
        LifecycleURLProtocol.jwksGate = gate
        let controller = h.controller
        let signIn = Task { () -> Error? in
            do {
                try await controller.completeSignIn(
                    accessToken: f.happy,
                    refreshToken: "rt_new",
                    expiresIn: 900,
                    oauthClientId: f.audience
                )
                return nil
            } catch {
                return error
            }
        }
        for _ in 0..<500 where LifecycleURLProtocol.requests("/.well-known/jwks.json").isEmpty {
            try await Task.sleep(nanoseconds: 2_000_000)
        }
        XCTAssertFalse(
            LifecycleURLProtocol.requests("/.well-known/jwks.json").isEmpty,
            "substrate: the sign-in never verified"
        )

        _ = await controller.signOut(endBrowserSession: false)
        gate.signal()
        let error = await signIn.value

        XCTAssertEqual((error as? SdkError)?.errorMessage, "session_ended_during_sign_in")
        await assertNothingStored(h)
        await assertSignedOut(h)
        let revoked = LifecycleURLProtocol.requests("/oauth/revoke")
        XCTAssertTrue(revoked.contains { $0.contains("token=rt_new") }, "the issued token was not revoked: \(revoked)")
    }

    func testThePreviousSessionEndingOnItsOwnRefreshWhileTheSignInVerifiesDoesNotRefuseTheSignIn() async throws {
        let f = try Fixtures.load()
        let refused = DpopRefreshHTTPResult(
            statusCode: 400,
            body: Data(#"{"error":"invalid_grant"}"#.utf8),
            dpopNonce: nil,
            useDpopNonceChallenge: false,
            dpopProofRejected: false
        )
        let transport = GatedRefreshTransport(answer: refused, holds: false)
        let h = try await harness(f, storedRefresh: "rt_old", transport: transport)
        let gate = DispatchSemaphore(value: 0)
        LifecycleURLProtocol.jwksGate = gate
        let controller = h.controller
        let signIn = Task { () -> Error? in
            do {
                try await controller.completeSignIn(
                    accessToken: f.happy,
                    refreshToken: "rt_new",
                    expiresIn: 900,
                    oauthClientId: f.audience
                )
                return nil
            } catch {
                return error
            }
        }
        for _ in 0..<500 where LifecycleURLProtocol.requests("/.well-known/jwks.json").isEmpty {
            try await Task.sleep(nanoseconds: 2_000_000)
        }
        XCTAssertFalse(
            LifecycleURLProtocol.requests("/.well-known/jwks.json").isEmpty,
            "substrate: the sign-in never verified"
        )

        // The previous session's refresh is refused definitively: that session ends locally.
        _ = try? await controller.refresh(force: true)
        let presented = await transport.presented
        XCTAssertEqual(presented, ["rt_old"], "substrate: the previous session never refreshed")
        let cleared = await h.adapter.storageRead(key: h.refreshKey)
        XCTAssertNil(cleared, "substrate: the previous session did not end")
        gate.signal()
        let error = await signIn.value

        XCTAssertNil(error, "the sign-in was refused: \(String(describing: error))")
        let state = await controller.currentState()
        guard case .authenticated = state else { return XCTFail("expected authenticated, got \(state)") }
        let stored = await h.adapter.storageRead(key: h.refreshKey)
        XCTAssertEqual(stored, "rt_new")
        let client = await h.adapter.storageRead(key: h.clientKey)
        XCTAssertEqual(client, h.clientId)
        let revoked = LifecycleURLProtocol.requests("/oauth/revoke")
        XCTAssertFalse(revoked.contains { $0.contains("token=rt_new") }, "the new session was revoked: \(revoked)")
    }

    // MARK: A Retry-After belongs to the session it was answered for

    private func busy() -> DpopRefreshHTTPResult {
        DpopRefreshHTTPResult(
            statusCode: 503,
            body: Data(#"{"error":"temporarily_unavailable"}"#.utf8),
            dpopNonce: nil,
            useDpopNonceChallenge: false,
            dpopProofRejected: false,
            retryAfter: "60"
        )
    }

    func testARetryAfterAnsweredToTheOldSessionAfterASignInDoesNotHoldTheNewSession() async throws {
        let f = try Fixtures.load()
        let transport = GatedRefreshTransport(answer: busy(), holds: true, holdsFirstOnly: true)
        let h = try await harness(f, transport: transport)
        let controller = h.controller
        let old = Task { () -> Error? in
            do {
                _ = try await controller.refresh(force: true)
                return nil
            } catch { return error }
        }
        try await waitUntilHolding(transport)
        try await controller.completeSignIn(
            accessToken: f.happy,
            refreshToken: "rt_new",
            expiresIn: 900,
            oauthClientId: f.audience
        )
        await transport.release()
        _ = await old.value

        _ = try? await controller.refresh(force: true)
        let presented = await transport.presented
        XCTAssertEqual(
            presented,
            ["rt_stored", "rt_new"],
            "the new session's refresh was held by the old session's Retry-After"
        )
    }

    func testARetryAfterHoldOfThePreviousSessionEndsWithASignIn() async throws {
        let f = try Fixtures.load()
        let transport = GatedRefreshTransport(answer: busy(), holds: false)
        let h = try await harness(f, transport: transport)
        let controller = h.controller
        do {
            _ = try await controller.refresh(force: true)
            XCTFail("a 503 refreshed")
        } catch {
            XCTAssertEqual((error as? SdkError)?.retryAfter, 60)
        }
        // Held: the previous session sends nothing inside the pause.
        _ = try? await controller.refresh(force: true)
        let held = await transport.presented
        XCTAssertEqual(held, ["rt_stored"], "substrate: the Retry-After did not hold")

        try await controller.completeSignIn(
            accessToken: f.happy,
            refreshToken: "rt_new",
            expiresIn: 900,
            oauthClientId: f.audience
        )
        _ = try? await controller.refresh(force: true)
        let presented = await transport.presented
        XCTAssertEqual(
            presented,
            ["rt_stored", "rt_new"],
            "the new session's refresh was held by the previous session's Retry-After"
        )
    }

    // MARK: A hydration ending the previous session while a sign-in verifies

    func testASignInWaitsForAHydrationThatIsEndingThePreviousSession() async throws {
        let f = try Fixtures.load()
        // The stored session refreshes to tokens that fail verification: hydration ends it.
        let transport = GatedRefreshTransport(
            answer: f.tokenAnswer(accessToken: f.issWrong, refreshToken: "rt_rotated"),
            holds: false
        )
        let h = try await harness(f, transport: transport)
        let controller = h.controller
        // Hold the end's read of the stored session (the refresh's own read is the first).
        await h.adapter.holdRefreshRead(after: 1)
        let hydration = Task { await controller.hydrate() }
        for _ in 0..<500 where !(await h.adapter.isHoldingRead()) {
            try await Task.sleep(nanoseconds: 2_000_000)
        }
        let holding = await h.adapter.isHoldingRead()
        XCTAssertTrue(holding, "substrate: the hydration never started ending the session")

        let signIn = Task { () -> Error? in
            do {
                try await controller.completeSignIn(
                    accessToken: f.happy,
                    refreshToken: "rt_new",
                    expiresIn: 900,
                    oauthClientId: f.audience
                )
                return nil
            } catch {
                return error
            }
        }
        // A sign-in that did not wait would be published by now.
        for _ in 0..<100 {
            if case .authenticated = await controller.currentState() { break }
            try await Task.sleep(nanoseconds: 2_000_000)
        }
        await h.adapter.releaseRead()
        await hydration.value
        let error = await signIn.value

        XCTAssertNil(error, "the sign-in was refused: \(String(describing: error))")
        let state = await controller.currentState()
        guard case .authenticated = state else { return XCTFail("expected authenticated, got \(state)") }
        let stored = await h.adapter.storageRead(key: h.refreshKey)
        XCTAssertEqual(stored, "rt_new")
        let client = await h.adapter.storageRead(key: h.clientKey)
        XCTAssertEqual(client, h.clientId)
        let revoked = LifecycleURLProtocol.requests("/oauth/revoke")
        XCTAssertTrue(
            revoked.contains { $0.contains("token=rt_rotated") },
            "the previous session was not ended: \(revoked)"
        )
        XCTAssertFalse(revoked.contains { $0.contains("token=rt_new") }, "the new session was revoked: \(revoked)")
    }
}
