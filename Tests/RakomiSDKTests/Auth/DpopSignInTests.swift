// DPoP from sign-in on, with a key that survives a restart (RFC 9449).
//
// The first-party sign-in routes and the OAuth code exchange present a proof, the server's
// `token_type` decides whether the session is bound, and a bound session stores its key and `jkt`
// so the next launch refreshes with a proof from the same key. A bound session whose key is gone
// ends with `dpopKeyLost`; it is never refreshed without a proof.

import XCTest

@testable import RakomiSDK

#if canImport(CryptoKit)
import CryptoKit
#endif
#if canImport(Crypto)
import Crypto
#endif

// MARK: - Test doubles

private struct SeenRequest: Sendable {
    let path: String
    let headers: [String: String]
    let body: String
    var dpop: String? { headers["Dpop"] ?? headers["DPoP"] }
}

private struct Answer: Sendable {
    var status = 200
    var headers: [String: String] = [:]
    var body: Data = Data("{}".utf8)
}

/// Serves queued answers by the path's suffix and records every request. The last answer of a
/// path repeats; a path with none fails at the transport.
private final class StubProtocol: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var queues: [String: [Answer]] = [:]
    nonisolated(unsafe) private static var seen: [SeenRequest] = []
    nonisolated(unsafe) private static var jwks = Data()

    static func reset(jwks: Data) {
        lock.lock()
        queues = [:]
        seen = []
        self.jwks = jwks
        lock.unlock()
    }

    static func enqueue(_ suffix: String, _ answers: Answer...) {
        lock.lock()
        queues[suffix, default: []].append(contentsOf: answers)
        lock.unlock()
    }

    static func requests(_ suffix: String) -> [SeenRequest] {
        lock.lock()
        defer { lock.unlock() }
        return seen.filter { $0.path.hasSuffix(suffix) }
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url else { return }
        var body = request.httpBody ?? Data()
        if body.isEmpty, let stream = request.httpBodyStream {
            stream.open()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let n = stream.read(&buffer, maxLength: buffer.count)
                if n <= 0 { break }
                body.append(buffer, count: n)
            }
            stream.close()
        }
        Self.lock.lock()
        let isJwks = url.path.hasSuffix("jwks.json")
        var answer: Answer?
        if isJwks {
            answer = Answer(body: Self.jwks)
        } else {
            Self.seen.append(
                SeenRequest(
                    path: url.path,
                    headers: request.allHTTPHeaderFields ?? [:],
                    body: String(decoding: body, as: UTF8.self)
                )
            )
            if let key = Self.queues.keys.first(where: { url.path.hasSuffix($0) }) {
                answer = Self.queues[key]?.first
                if (Self.queues[key]?.count ?? 0) > 1 { Self.queues[key]?.removeFirst() }
            }
        }
        Self.lock.unlock()
        guard let answer,
            let response = HTTPURLResponse(
                url: url,
                statusCode: answer.status,
                httpVersion: "HTTP/1.1",
                headerFields: answer.headers
            )
        else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: answer.body)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

/// `TestAdapter` whose clock stands at the fixture token's mint time; the storage is the inner one's,
/// so a second controller on the same inner adapter is the next launch.
private actor ClockAdapter: RakomiNativeAdapter {
    let inner: TestAdapter
    let at: Date
    init(at: Date, inner: TestAdapter) {
        self.at = at
        self.inner = inner
    }
    func storageRead(key: String) async -> String? { await inner.storageRead(key: key) }
    func storageWrite(key: String, value: String) async -> StorageWriteResult {
        await inner.storageWrite(key: key, value: value)
    }
    func storageDelete(key: String) async { await inner.storageDelete(key: key) }
    func storageDeleteAll(prefix: String) async { await inner.storageDeleteAll(prefix: prefix) }
    func storageHas(key: String) async -> Bool { await inner.storageHas(key: key) }
    func userDefaultsRead(key: String) async -> String? { await inner.userDefaultsRead(key: key) }
    func userDefaultsWrite(key: String, value: String) async { await inner.userDefaultsWrite(key: key, value: value) }
    func userDefaultsDelete(key: String) async { await inner.userDefaultsDelete(key: key) }
    func launchSystemBrowser(url: URL, callbackURL: URL, prefersEphemeral: Bool) async -> BrowserAuthSessionResult {
        await inner.launchSystemBrowser(url: url, callbackURL: callbackURL, prefersEphemeral: prefersEphemeral)
    }
    func biometricAvailable() async -> Bool { false }
    func requestBiometric(reason: String) async -> BiometricResult { .success }
    func supportsNativePasskey() async -> Bool { false }
    nonisolated var connectivityStream: AsyncStream<ConnectivityState> { inner.connectivityStream }
    nonisolated var lifecycleStream: AsyncStream<AppLifecycleEvent> { inner.lifecycleStream }
    nonisolated func now() -> Date { at }
}

/// A prover that cannot sign.
private struct BrokenProver: DpopProver {
    func createProof(htm: String, htu: String, nonce: String?, ath: String?) async throws -> String {
        throw DpopProverError("no signer")
    }
    func jktHint() async throws -> String { "jkt_broken" }
}

private final class DowngradeLog: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    func record() {
        lock.lock()
        count += 1
        lock.unlock()
    }
    var total: Int {
        lock.lock()
        defer { lock.unlock() }
        return count
    }
}

private struct Fixtures {
    let token: String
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
        let happy = try XCTUnwrap((root["tokens"] as? [String: Any])?["happy"] as? String)
        let payload = try XCTUnwrap(segment(happy, 1))
        return Fixtures(
            token: happy,
            issuer: try XCTUnwrap(root["issuer"] as? String),
            audience: try XCTUnwrap(root["audience"] as? String),
            jwks: try JSONSerialization.data(withJSONObject: try XCTUnwrap(root["jwks"])),
            mintedAt: Date(timeIntervalSince1970: try XCTUnwrap(payload["iat"] as? Double) + 1)
        )
    }

    func tokens(type: String, refresh: String = "rt_1") -> Answer {
        let obj: [String: Any] = [
            "next_step": "authenticated",
            "access_token": token,
            "refresh_token": refresh,
            "expires_in": 3600,
            "token_type": type,
        ]
        return Answer(body: try! JSONSerialization.data(withJSONObject: obj))
    }
}

private func segment(_ jwt: String, _ index: Int) -> [String: Any]? {
    let parts = jwt.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count > index else { return nil }
    var b64 = String(parts[index]).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while b64.count % 4 != 0 { b64.append("=") }
    guard let data = Data(base64Encoded: b64) else { return nil }
    return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
}

/// RFC 7638 thumbprint of the key a proof's header carries.
private func thumbprint(ofProof proof: String) throws -> String {
    let jwk = try XCTUnwrap(segment(proof, 0)?["jwk"] as? [String: String])
    let x = try XCTUnwrap(jwk["x"])
    let y = try XCTUnwrap(jwk["y"])
    let canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"\(x)\",\"y\":\"\(y)\"}"
    return base64URLEncode(Data(SHA256.hash(data: Data(canonical.utf8))))
}

// MARK: - Tests

final class DpopSignInTests: XCTestCase {

    private struct Launch {
        let controller: RakomiAuthController
        let inner: TestAdapter
        let configuration: RakomiAuthConfiguration
        let fixtures: Fixtures
        var keyKey: String { StorageKeys.dpopKey(tenantId: configuration.tenantId) }
        var jktKey: String { StorageKeys.dpopBoundJkt(tenantId: configuration.tenantId) }
        var refreshKey: String { StorageKeys.refreshToken(tenantId: configuration.tenantId) }
    }

    private let publishableKey = "pk_test_dpop_signin"

    /// One launch of the app. Passing the previous launch's `inner` adapter is a restart.
    private func launch(_ f: Fixtures, inner: TestAdapter = TestAdapter(), scope: String = "profile") throws -> Launch {
        let configuration = try RakomiAuthConfiguration(
            publishableKey: publishableKey,
            redirectURI: URL(string: "com.example.app://callback")!,
            apiBaseURL: URL(string: f.issuer)!,
            issuer: URL(string: f.issuer)!,
            jwksURL: URL(string: "https://jwks.dpop-signin.test/.well-known/jwks.json")!,
            clientId: f.audience,
            scope: scope,
            audience: f.audience
        )
        let stub = URLSessionConfiguration.ephemeral
        stub.protocolClasses = [StubProtocol.self]
        let controller = RakomiAuthController(
            configuration: configuration,
            adapter: ClockAdapter(at: f.mintedAt, inner: inner),
            jwksSession: URLSession(configuration: stub),
            apiSession: URLSession(configuration: stub)
        )
        return Launch(controller: controller, inner: inner, configuration: configuration, fixtures: f)
    }

    private func prepare() throws -> Fixtures {
        let f = try Fixtures.load()
        StubProtocol.reset(jwks: f.jwks)
        return f
    }

    private func heapProver() throws -> CryptoKitDpopProver { try CryptoKitDpopProver(preferSecureEnclave: false) }

    private func assertAuthenticated(_ l: Launch, file: StaticString = #filePath, line: UInt = #line) async {
        let state = await l.controller.currentState()
        guard case .authenticated = state else {
            return XCTFail("expected authenticated, got \(state)", file: file, line: line)
        }
    }

    // MARK: First-party sign-in

    func testPasswordSignInPresentsAProofAndTheBoundSessionIsStored() async throws {
        let f = try prepare()
        StubProtocol.enqueue("/v1/auth/login", f.tokens(type: "DPoP"))
        let l = try launch(f)
        let dpop = try await l.controller.enableDpop(prover: heapProver())

        await l.controller.signInPassword(email: "a@example.com", password: "pw")

        await assertAuthenticated(l)
        let login = try XCTUnwrap(StubProtocol.requests("/v1/auth/login").first)
        let proof = try XCTUnwrap(login.dpop, "the login request carried no DPoP proof")
        let claims = try XCTUnwrap(segment(proof, 1))
        XCTAssertEqual(claims["htm"] as? String, "POST")
        XCTAssertEqual(claims["htu"] as? String, "\(f.issuer)/v1/auth/login")
        XCTAssertNil(claims["ath"], "a sign-in has no access token to hash")
        XCTAssertNil(claims["nonce"])
        let isBound = await dpop.isBound
        XCTAssertTrue(isBound)
        let storedJkt = await l.inner.storageRead(key: l.jktKey)
        XCTAssertEqual(storedJkt, try thumbprint(ofProof: proof))
        let storedKey = await l.inner.storageRead(key: l.keyKey)
        XCTAssertNotNil(storedKey, "the key of a bound session is stored")
        let storedRefresh = await l.inner.storageRead(key: l.refreshKey)
        XCTAssertEqual(storedRefresh, "rt_1")
    }

    func testSignInWithoutDpopSendsNoProofAndStoresNoBinding() async throws {
        let f = try prepare()
        StubProtocol.enqueue("/v1/auth/login", f.tokens(type: "Bearer"))
        let l = try launch(f)

        await l.controller.signInPassword(email: "a@example.com", password: "pw")

        await assertAuthenticated(l)
        XCTAssertNil(StubProtocol.requests("/v1/auth/login").first?.dpop)
        let jkt = await l.inner.storageRead(key: l.jktKey)
        let key = await l.inner.storageRead(key: l.keyKey)
        XCTAssertNil(jkt)
        XCTAssertNil(key)
    }

    func testABearerAnswerToAProofIsADowngradeAndNothingIsStoredAsBound() async throws {
        let f = try prepare()
        StubProtocol.enqueue("/v1/auth/login", f.tokens(type: "Bearer"))
        let l = try launch(f)
        let log = DowngradeLog()
        let dpop = try await l.controller.enableDpop(prover: heapProver(), onDowngrade: { _ in log.record() })

        await l.controller.signInPassword(email: "a@example.com", password: "pw")

        XCTAssertNotNil(StubProtocol.requests("/v1/auth/login").first?.dpop)
        let downgraded = await dpop.isDowngraded
        let bound = await dpop.isBound
        XCTAssertTrue(downgraded)
        XCTAssertFalse(bound)
        XCTAssertEqual(log.total, 1)
        let jkt = await l.inner.storageRead(key: l.jktKey)
        XCTAssertNil(jkt)
    }

    func testMfaVerifyLoginPresentsAProof() async throws {
        let f = try prepare()
        StubProtocol.enqueue("/v1/auth/mfa/verify-login", f.tokens(type: "DPoP"))
        let l = try launch(f)
        let dpop = try await l.controller.enableDpop(prover: heapProver())

        await MFA(controller: l.controller).verifyTotp(challengeId: "challenge", code: "123456")

        await assertAuthenticated(l)
        let request = try XCTUnwrap(StubProtocol.requests("/v1/auth/mfa/verify-login").first)
        let proof = try XCTUnwrap(request.dpop, "the MFA verification carried no DPoP proof")
        XCTAssertEqual(segment(proof, 1)?["htu"] as? String, "\(f.issuer)/v1/auth/mfa/verify-login")
        let isBound = await dpop.isBound
        XCTAssertTrue(isBound)
    }

    func testAProofThatCannotBeBuiltFailsTheSignInAndNothingIsSent() async throws {
        let f = try prepare()
        StubProtocol.enqueue("/v1/auth/login", f.tokens(type: "Bearer"))
        let l = try launch(f)
        try await l.controller.enableDpop(prover: BrokenProver())

        await l.controller.signInPassword(email: "a@example.com", password: "pw")

        let state = await l.controller.currentState()
        guard case .error(let err) = state else { return XCTFail("expected error, got \(state)") }
        XCTAssertEqual(err.reason, .dpopProverUnavailable)
        XCTAssertEqual(StubProtocol.requests("/v1/auth/login").count, 0, "a proof-less sign-in was sent")
    }

    // MARK: Code exchange

    private func exchange(_ l: Launch) async throws {
        let metadata = AuthorizationServerMetadata(
            issuer: l.fixtures.issuer,
            authorizationEndpoint: URL(string: "https://accounts.dpop-signin.test/authorize")!,
            tokenEndpoint: URL(string: "\(l.fixtures.issuer)/oauth/token")!,
            revocationEndpoint: URL(string: "\(l.fixtures.issuer)/oauth/revoke")!
        )
        await l.controller.seedAuthorizationServerMetadata(metadata)
        let flow = try await l.controller.oauthStore.mint()
        let callback = URL(string: "com.example.app://callback?code=c&state=\(flow.state)")!
        try await SocialAuth(controller: l.controller).processCallback(
            callbackURL: callback,
            oneTimeId: flow.oneTimeId,
            expectedState: flow.state
        )
    }

    func testCodeExchangePresentsAProofAndRetriesOnceWithTheServerNonce() async throws {
        let f = try prepare()
        let challenge = Answer(
            status: 400,
            headers: ["DPoP-Nonce": "server-nonce-1"],
            body: Data(#"{"error":"use_dpop_nonce"}"#.utf8)
        )
        StubProtocol.enqueue("/oauth/token", challenge, f.tokens(type: "DPoP"))
        let l = try launch(f)
        let dpop = try await l.controller.enableDpop(prover: heapProver())

        try await exchange(l)

        let requests = StubProtocol.requests("/oauth/token")
        XCTAssertEqual(requests.count, 2, "one request and exactly one retry")
        let first = try XCTUnwrap(requests[0].dpop, "the code exchange carried no proof")
        let second = try XCTUnwrap(requests[1].dpop)
        XCTAssertNil(segment(first, 1)?["nonce"])
        XCTAssertEqual(segment(second, 1)?["nonce"] as? String, "server-nonce-1")
        for proof in [first, second] {
            XCTAssertEqual(segment(proof, 1)?["htm"] as? String, "POST")
            XCTAssertEqual(segment(proof, 1)?["htu"] as? String, "\(f.issuer)/oauth/token")
        }
        XCTAssertNotEqual(segment(first, 1)?["jti"] as? String, segment(second, 1)?["jti"] as? String)
        await assertAuthenticated(l)
        let isBound = await dpop.isBound
        XCTAssertTrue(isBound)
        let storedJkt = await l.inner.storageRead(key: l.jktKey)
        XCTAssertEqual(storedJkt, try thumbprint(ofProof: second))
    }

    func testASecondNonceChallengeIsTerminal() async throws {
        let f = try prepare()
        let challenge = Answer(
            status: 400,
            headers: ["DPoP-Nonce": "n"],
            body: Data(#"{"error":"use_dpop_nonce"}"#.utf8)
        )
        StubProtocol.enqueue("/oauth/token", challenge)
        let l = try launch(f)
        try await l.controller.enableDpop(prover: heapProver())

        do {
            try await exchange(l)
            XCTFail("a repeated nonce challenge must fail the exchange")
        } catch let err as SdkError {
            XCTAssertEqual(err.reason, .invalidDpopProof)
        }
        XCTAssertEqual(StubProtocol.requests("/oauth/token").count, 2, "the retry happens at most once")
    }

    func testCodeExchangeWithoutDpopSendsNoProof() async throws {
        let f = try prepare()
        StubProtocol.enqueue("/oauth/token", f.tokens(type: "Bearer"))
        let l = try launch(f)

        try await exchange(l)

        XCTAssertNil(StubProtocol.requests("/oauth/token").first?.dpop)
    }

    // MARK: Restart

    private func signedInBound(_ f: Fixtures) async throws -> Launch {
        StubProtocol.enqueue("/v1/auth/login", f.tokens(type: "DPoP"))
        let first = try launch(f)
        try await first.controller.enableDpop(prover: heapProver())
        await first.controller.signInPassword(email: "a@example.com", password: "pw")
        await assertAuthenticated(first)
        return first
    }

    /// A sign-in the SDK refuses (an access token that does not verify) after a `Bearer` answer
    /// leaves the binding of the live bound session alone: its next refresh still carries a proof.
    func testARefusedBearerSignInLeavesTheLiveSessionBound() async throws {
        let f = try prepare()
        let l = try await signedInBound(f)
        let current = await l.controller.currentDpopSession()
        let dpop = try XCTUnwrap(current)
        let refused = try JSONSerialization.data(withJSONObject: [
            "next_step": "authenticated",
            "access_token": String(f.token.dropLast(4)) + "AAAA",
            "refresh_token": "rt_refused",
            "expires_in": 3600,
            "token_type": "Bearer",
        ])
        StubProtocol.enqueue("/v1/auth/mfa/verify-login", Answer(body: refused))
        StubProtocol.enqueue("/v1/auth/logout", Answer())
        StubProtocol.enqueue("/v1/auth/refresh", f.tokens(type: "DPoP", refresh: "rt_2"))

        await MFA(controller: l.controller).verifyTotp(challengeId: "challenge", code: "123456")

        let storedRefresh = await l.inner.storageRead(key: l.refreshKey)
        XCTAssertEqual(storedRefresh, "rt_1", "the refused sign-in replaced the live session's refresh token")
        XCTAssertEqual(StubProtocol.requests("/v1/auth/logout").count, 1, "the refused session was not ended")
        let stillBound = await dpop.isBound
        XCTAssertTrue(stillBound, "a refused sign-in cleared the live session's bound flag")
        let jkt = await l.inner.storageRead(key: l.jktKey)
        XCTAssertNotNil(jkt)
        _ = try await l.controller.refresh(force: true)
        let refresh = try XCTUnwrap(StubProtocol.requests("/v1/auth/refresh").first)
        XCTAssertNotNil(refresh.dpop, "the live session was refreshed without a proof")
    }

    func testARestartRefreshesWithAProofFromTheStoredKey() async throws {
        let f = try prepare()
        let first = try await signedInBound(f)
        let signInProof = try XCTUnwrap(StubProtocol.requests("/v1/auth/login").first?.dpop)
        StubProtocol.enqueue("/v1/auth/refresh", f.tokens(type: "DPoP", refresh: "rt_2"))

        // The next launch: a new controller on the same storage, no prover given.
        let second = try launch(f, inner: first.inner)
        let dpop = try await second.controller.enableDpop()
        let restoredBound = await dpop.isBound
        XCTAssertTrue(restoredBound, "the stored bound state was not restored")
        await second.controller.hydrate()

        await assertAuthenticated(second)
        let refresh = try XCTUnwrap(StubProtocol.requests("/v1/auth/refresh").first)
        let proof = try XCTUnwrap(refresh.dpop, "the refresh after a restart carried no proof")
        XCTAssertEqual(try thumbprint(ofProof: proof), try thumbprint(ofProof: signInProof), "another key signed it")
        let stored = await second.inner.storageRead(key: second.refreshKey)
        XCTAssertEqual(stored, "rt_2")
    }

    func testALostKeyEndsTheSessionWithATypedReasonAndNoProoflessRefresh() async throws {
        let f = try prepare()
        let first = try await signedInBound(f)
        await first.inner.storageDelete(key: first.keyKey)

        let second = try launch(f, inner: first.inner)
        let dpop = try await second.controller.enableDpop()
        let lost = await dpop.bindingLost
        XCTAssertTrue(lost)
        do {
            _ = try await second.controller.refresh(force: true)
            XCTFail("a session whose key is gone must not refresh")
        } catch let err as SdkError {
            XCTAssertEqual(err.reason, .dpopKeyLost)
        }

        XCTAssertEqual(StubProtocol.requests("/v1/auth/refresh").count, 0, "a proof-less refresh was sent")
        let state = await second.controller.currentState()
        guard case .signedOut = state else { return XCTFail("expected signedOut, got \(state)") }
        for key in [second.refreshKey, second.keyKey, second.jktKey] {
            let value = await second.inner.storageRead(key: key)
            XCTAssertNil(value, key)
        }
    }

    func testAHydrationWithALostKeyReportsSignedOutWithTheReason() async throws {
        let f = try prepare()
        let first = try await signedInBound(f)
        await first.inner.storageDelete(key: first.keyKey)

        let second = try launch(f, inner: first.inner)
        try await second.controller.enableDpop()
        let events = second.controller.eventStream
        let reasonTask = Task { () -> SdkErrorReason? in
            for await event in events {
                if case .signedOut(let reason) = event { return reason }
            }
            return nil
        }
        let timeout = Task {
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            reasonTask.cancel()
        }
        await second.controller.hydrate()

        let reason = await reasonTask.value
        timeout.cancel()
        XCTAssertEqual(reason, .dpopKeyLost)
        XCTAssertEqual(StubProtocol.requests("/v1/auth/refresh").count, 0)
    }

    func testABoundSessionIsEndedWhileTheAppHasNotEnabledDpop() async throws {
        let f = try prepare()
        let first = try await signedInBound(f)

        let second = try launch(f, inner: first.inner)
        do {
            _ = try await second.controller.refresh(force: true)
            XCTFail("a bound session must not be refreshed without DPoP")
        } catch let err as SdkError {
            XCTAssertEqual(err.reason, .dpopKeyLost)
            XCTAssertEqual(err.errorMessage, "dpop_not_configured")
        }

        XCTAssertEqual(StubProtocol.requests("/v1/auth/refresh").count, 0, "a proof-less refresh was sent")
        for key in [second.refreshKey, second.keyKey, second.jktKey] {
            let value = await second.inner.storageRead(key: key)
            XCTAssertNil(value, key)
        }
        let state = await second.controller.currentState()
        guard case .signedOut = state else { return XCTFail("expected signedOut, got \(state)") }
    }

    // MARK: A new session, a new key

    func testASecondBoundSessionInOneLaunchBindsAnotherKey() async throws {
        let f = try prepare()
        let l = try await signedInBound(f)
        StubProtocol.enqueue("/v1/auth/logout", Answer())
        _ = await l.controller.signOut(endBrowserSession: false)

        await l.controller.signInPassword(email: "a@example.com", password: "pw")

        await assertAuthenticated(l)
        let logins = StubProtocol.requests("/v1/auth/login")
        XCTAssertEqual(logins.count, 2)
        let firstJkt = try thumbprint(ofProof: try XCTUnwrap(logins[0].dpop))
        let secondJkt = try thumbprint(ofProof: try XCTUnwrap(logins[1].dpop))
        XCTAssertNotEqual(firstJkt, secondJkt, "two sessions were bound to one key")
        let stored = await l.inner.storageRead(key: l.jktKey)
        XCTAssertEqual(stored, secondJkt)
    }

    // MARK: A refused proof

    func testARefusedProofAtLoginIsNotAWrongPassword() async throws {
        let f = try prepare()
        StubProtocol.enqueue(
            "/v1/auth/login",
            Answer(status: 401, headers: ["WWW-Authenticate": #"DPoP error="invalid_dpop_proof""#])
        )
        let l = try launch(f)
        try await l.controller.enableDpop(prover: heapProver())

        await l.controller.signInPassword(email: "a@example.com", password: "pw")

        let state = await l.controller.currentState()
        guard case .error(let err) = state else { return XCTFail("expected error, got \(state)") }
        XCTAssertEqual(err.reason, .invalidDpopProof)
    }

    func testARefusedProofAtMfaVerifyIsNotAWrongCode() async throws {
        let f = try prepare()
        StubProtocol.enqueue(
            "/v1/auth/mfa/verify-login",
            Answer(status: 401, headers: ["WWW-Authenticate": #"DPoP error="invalid_dpop_proof""#])
        )
        let l = try launch(f)
        try await l.controller.enableDpop(prover: heapProver())

        await MFA(controller: l.controller).verifyTotp(challengeId: "c", code: "123456")

        let state = await l.controller.currentState()
        guard case .error(let err) = state else { return XCTFail("expected error, got \(state)") }
        XCTAssertEqual(err.reason, .invalidDpopProof)
    }

    func testAWrongPasswordWithAProofStaysInvalidCredentials() async throws {
        let f = try prepare()
        StubProtocol.enqueue("/v1/auth/login", Answer(status: 401))
        let l = try launch(f)
        try await l.controller.enableDpop(prover: heapProver())

        await l.controller.signInPassword(email: "a@example.com", password: "pw")

        let state = await l.controller.currentState()
        guard case .error(let err) = state else { return XCTFail("expected error, got \(state)") }
        XCTAssertEqual(err.reason, .invalidCredentials)
    }

    // MARK: End of the session

    func testSignOutDeletesTheStoredKeyAndBoundState() async throws {
        let f = try prepare()
        let l = try await signedInBound(f)
        StubProtocol.enqueue("/v1/auth/logout", Answer())
        let before = await l.inner.storageRead(key: l.keyKey)
        XCTAssertNotNil(before)

        _ = await l.controller.signOut(endBrowserSession: false)

        let key = await l.inner.storageRead(key: l.keyKey)
        let jkt = await l.inner.storageRead(key: l.jktKey)
        XCTAssertNil(key)
        XCTAssertNil(jkt)
    }

    func testARefreshThatEndsTheSessionDeletesTheStoredKeyAndBoundState() async throws {
        let f = try prepare()
        let l = try await signedInBound(f)
        StubProtocol.enqueue(
            "/v1/auth/refresh",
            Answer(status: 401, body: Data(#"{"code":"auth/invalid_refresh_token"}"#.utf8))
        )

        _ = try? await l.controller.refresh(force: true)

        let key = await l.inner.storageRead(key: l.keyKey)
        let jkt = await l.inner.storageRead(key: l.jktKey)
        let refresh = await l.inner.storageRead(key: l.refreshKey)
        XCTAssertNil(refresh)
        XCTAssertNil(key)
        XCTAssertNil(jkt)
    }

    func testARefreshAnsweredBearerDeletesTheStoredBoundState() async throws {
        let f = try prepare()
        let l = try await signedInBound(f)
        StubProtocol.enqueue("/v1/auth/refresh", f.tokens(type: "Bearer", refresh: "rt_2"))

        _ = try await l.controller.refresh(force: true)

        let jkt = await l.inner.storageRead(key: l.jktKey)
        let key = await l.inner.storageRead(key: l.keyKey)
        XCTAssertNil(jkt, "a session the server now serves as Bearer is no longer stored as bound")
        XCTAssertNil(key)
        let refresh = await l.inner.storageRead(key: l.refreshKey)
        XCTAssertEqual(refresh, "rt_2")
    }

    // MARK: The prover's key export

    func testAnExportedKeyRestoresTheSameKey() async throws {
        let prover = try heapProver()
        let restored = try CryptoKitDpopProver(restoring: try prover.exportKey())
        let a = try await prover.jktHint()
        let b = try await restored.jktHint()
        XCTAssertEqual(a, b)
        let proof = try await restored.createProof(htm: "POST", htu: "https://api.example/x", nonce: nil, ath: nil)
        XCTAssertEqual(try thumbprint(ofProof: proof), a)
    }

    func testAnUnreadableExportIsRefused() {
        XCTAssertThrowsError(try CryptoKitDpopProver(restoring: "heap:not-a-key"))
        XCTAssertThrowsError(try CryptoKitDpopProver(restoring: "garbage"))
    }
}
