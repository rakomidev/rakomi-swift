// Sign-out of a browser sign-in session ends the hosted login session too.
//
// The ID token of the code exchange is verified (issuer, signature, `aud` =
// the client) and kept as the `id_token_hint` of OpenID Connect RP-Initiated
// Logout. Sign-out revokes the refresh token, clears the local session, then
// opens the issuer's `end_session_endpoint` in the system browser.

import XCTest

@testable import RakomiSDK

/// Answers 200 `{}` for every request and records the URLs; the revocation
/// endpoint answers the queued statuses first.
private final class LogoutURLProtocol: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var jwks = Data()
    nonisolated(unsafe) private static var seen: [URL] = []
    nonisolated(unsafe) private static var revokeFails = false
    nonisolated(unsafe) private static var revokeStatuses: [Int] = []
    nonisolated(unsafe) private static var revokeBodies: [String] = []

    static func reset(jwks: Data) {
        lock.lock()
        self.jwks = jwks
        seen = []
        revokeFails = false
        revokeStatuses = []
        revokeBodies = []
        lock.unlock()
    }

    /// The statuses the next revocation requests answer, in order.
    static func answerRevocation(_ statuses: [Int]) {
        lock.lock()
        revokeStatuses = statuses
        lock.unlock()
    }

    /// The form bodies of the revocation requests, in order.
    static func revocationBodies() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return revokeBodies
    }

    static func revocationCount() -> Int {
        requested().filter { $0.path == "/oauth/revoke" }.count
    }

    /// Make every revocation request fail at the transport.
    static func failRevocation() {
        lock.lock()
        revokeFails = true
        lock.unlock()
    }

    static func requested() -> [URL] {
        lock.lock()
        defer { lock.unlock() }
        return seen
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url else { return }
        let isRevoke = url.path == "/oauth/revoke"
        var sent = request.httpBody ?? Data()
        if sent.isEmpty, let stream = request.httpBodyStream {
            stream.open()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let n = stream.read(&buffer, maxLength: buffer.count)
                if n <= 0 { break }
                sent.append(buffer, count: n)
            }
            stream.close()
        }
        Self.lock.lock()
        Self.seen.append(url)
        let body = url.path.hasSuffix("jwks.json") ? Self.jwks : Data("{}".utf8)
        let fail = Self.revokeFails && isRevoke
        var status = 200
        if isRevoke {
            Self.revokeBodies.append(String(decoding: sent, as: UTF8.self))
            if !Self.revokeStatuses.isEmpty { status = Self.revokeStatuses.removeFirst() }
        }
        Self.lock.unlock()
        guard
            let response = HTTPURLResponse(
                url: url,
                statusCode: status,
                httpVersion: "HTTP/1.1",
                headerFields: status == 429 ? ["Retry-After": "0"] : [:]
            )
        else { return }
        if fail {
            client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

/// `TestAdapter` whose clock stands at the fixture tokens' mint time.
private actor MintTimeAdapter: RakomiNativeAdapter {
    let inner: TestAdapter
    let at: Date

    init(at: Date, inner: TestAdapter = TestAdapter()) {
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
        let result = await inner.launchSystemBrowser(
            url: url,
            callbackURL: callbackURL,
            prefersEphemeral: prefersEphemeral
        )
        if let returnState = returnsToApp {
            // A logout page that returns to the app with `state`.
            let sent =
                URLComponents(url: url, resolvingAgainstBaseURL: false)?
                .queryItems?.first { $0.name == "state" }?.value ?? ""
            var back = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false)!
            back.queryItems = [URLQueryItem(name: "state", value: returnState ?? sent)]
            return .success(callbackURL: back.url!)
        }
        guard hangsBrowser else { return result }
        // A logout page that never returns: only a dismissal ends the call.
        return await withCheckedContinuation { pending = $0 }
    }
    func dismissSystemBrowser() async {
        dismissCount += 1
        pending?.resume(returning: .cancelled)
        pending = nil
    }
    private(set) var hangsBrowser = false
    /// When set, the browser returns to the app: with the `state` it was sent
    /// (`.some(nil)`) or with the given one.
    private(set) var returnsToApp: String?? = .none
    func setReturnsToApp(state: String?) { returnsToApp = .some(state) }
    private(set) var dismissCount = 0
    private var pending: CheckedContinuation<BrowserAuthSessionResult, Never>?
    func setHangsBrowser(_ value: Bool) { hangsBrowser = value }
    func biometricAvailable() async -> Bool { true }
    func requestBiometric(reason: String) async -> BiometricResult { .success }
    func supportsNativePasskey() async -> Bool { false }
    nonisolated var connectivityStream: AsyncStream<ConnectivityState> { inner.connectivityStream }
    nonisolated var lifecycleStream: AsyncStream<AppLifecycleEvent> { inner.lifecycleStream }
    nonisolated func now() -> Date { at }
}

private struct LogoutFixtures {
    let happy: String
    let audWrong: String
    let issWrong: String
    let expired: String
    let issuer: String
    let audience: String
    let jwks: Data
    let mintedAt: Date

    static func load() throws -> LogoutFixtures {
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
        return LogoutFixtures(
            happy: happy,
            audWrong: try XCTUnwrap(tokens["audWrong"] as? String),
            issWrong: try XCTUnwrap(tokens["issWrong"] as? String),
            expired: try XCTUnwrap(tokens["expired"] as? String),
            issuer: try XCTUnwrap(root["issuer"] as? String),
            audience: try XCTUnwrap(root["audience"] as? String),
            jwks: try JSONSerialization.data(withJSONObject: try XCTUnwrap(root["jwks"])),
            mintedAt: Date(timeIntervalSince1970: try XCTUnwrap(payload["iat"] as? Double) + 1)
        )
    }
}

final class RPInitiatedLogoutTests: XCTestCase {

    private let endSession = URL(string: "https://accounts.logout.test/logout")!
    private let postLogout = URL(string: "com.example.app://signed-out")!

    private struct Harness {
        let controller: RakomiAuthController
        let adapter: MintTimeAdapter
        let configuration: RakomiAuthConfiguration
        let clientId: String

        var keys: [String] {
            [
                StorageKeys.refreshToken(tenantId: configuration.tenantId),
                StorageKeys.oauthClientId(tenantId: configuration.tenantId),
                StorageKeys.idToken(tenantId: configuration.tenantId),
            ]
        }
        var idTokenKey: String { StorageKeys.idToken(tenantId: configuration.tenantId) }
    }

    private func harness(
        _ f: LogoutFixtures,
        endSessionEndpoint: URL? = nil,
        endSessionTimeout: TimeInterval = 30,
        postLogoutRedirect: URL?? = .none,
        apiBaseURL: String? = nil,
        storage: TestAdapter = TestAdapter(),
        ephemeral: Bool = false,
        revocationEndpoint: Bool = true,
        seedMetadata: Bool = true
    ) async throws -> Harness {
        LogoutURLProtocol.reset(jwks: f.jwks)
        // The fixture tokens name `audience` as their `aud`, so it doubles as the
        // client id an ID token must be issued to.
        let configuration = try RakomiAuthConfiguration(
            redirectURI: URL(string: "com.example.app://callback")!,
            apiBaseURL: URL(string: apiBaseURL ?? f.issuer)!,
            issuer: URL(string: f.issuer)!,
            jwksURL: URL(string: "https://jwks.logout.test/.well-known/jwks.json")!,
            clientId: f.audience,
            postLogoutRedirectURI: postLogoutRedirect ?? postLogout,
            endSessionTimeout: endSessionTimeout,
            prefersEphemeralWebBrowserSession: ephemeral,
            audience: f.audience
        )
        let stub = URLSessionConfiguration.ephemeral
        stub.protocolClasses = [LogoutURLProtocol.self]
        let adapter = MintTimeAdapter(at: f.mintedAt, inner: storage)
        let controller = RakomiAuthController(
            configuration: configuration,
            adapter: adapter,
            jwksSession: URLSession(configuration: stub),
            apiSession: URLSession(configuration: stub)
        )
        var metadata = AuthorizationServerMetadata(
            issuer: f.issuer,
            authorizationEndpoint: URL(string: "https://accounts.logout.test/authorize")!,
            tokenEndpoint: URL(string: "https://api.logout.test/oauth/token")!,
            revocationEndpoint: URL(string: "https://api.logout.test/oauth/revoke")!
        )
        metadata.endSessionEndpoint = endSessionEndpoint
        if seedMetadata {
            await controller.seedAuthorizationServerMetadata(
                revocationEndpoint
                    ? metadata
                    : AuthorizationServerMetadata(
                        issuer: metadata.issuer,
                        authorizationEndpoint: metadata.authorizationEndpoint,
                        tokenEndpoint: metadata.tokenEndpoint,
                        revocationEndpoint: nil,
                        endSessionEndpoint: endSessionEndpoint
                    )
            )
        }
        await controller.setSignOutBackoff([0.01, 0.01])
        return Harness(controller: controller, adapter: adapter, configuration: configuration, clientId: f.audience)
    }

    private func signInWithClient(_ h: Harness, _ f: LogoutFixtures, idToken: String?) async throws {
        try await h.controller.completeSignIn(
            accessToken: f.happy,
            refreshToken: "rt_client",
            expiresIn: 3600,
            oauthClientId: h.clientId,
            idToken: idToken
        )
    }

    private func query(_ url: URL?) throws -> [String: String] {
        let url = try XCTUnwrap(url, "no browser was opened")
        var out: [String: String] = [:]
        for item in URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? [] {
            out[item.name] = item.value
        }
        return out
    }

    // MARK: The ID token

    func testAVerifiedIdTokenIsKeptForAClientSession() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f)
        try await signInWithClient(h, f, idToken: f.happy)
        let stored = await h.adapter.storageRead(key: h.idTokenKey)
        XCTAssertEqual(stored, f.happy)
    }

    func testAnIdTokenForAnotherClientFailsTheSignIn() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f)
        do {
            try await signInWithClient(h, f, idToken: f.audWrong)
            XCTFail("an ID token issued to another client must not be accepted")
        } catch let err as SdkError {
            XCTAssertEqual(err.redactedMessage, "jwt_aud_mismatch")
        }
        for key in h.keys {
            let value = await h.adapter.storageRead(key: key)
            XCTAssertNil(value, key)
        }
    }

    /// The sign-in fails with `message`, and nothing of the session is stored.
    private func assertIdTokenRefused(
        _ idToken: String,
        message: String?,
        file: StaticString = #filePath,
        line: UInt = #line
    )
        async throws
    {
        let f = try LogoutFixtures.load()
        let h = try await harness(f)
        do {
            try await signInWithClient(h, f, idToken: idToken)
            XCTFail("the ID token must not be accepted", file: file, line: line)
        } catch let err as SdkError {
            if let message {
                XCTAssertEqual(err.redactedMessage, message, file: file, line: line)
            } else {
                XCTAssertTrue(err.redactedMessage.hasPrefix("jwt_"), err.redactedMessage, file: file, line: line)
            }
        }
        for key in h.keys {
            let value = await h.adapter.storageRead(key: key)
            XCTAssertNil(value, key, file: file, line: line)
        }
    }

    func testAnIdTokenOfAnotherIssuerFailsTheSignIn() async throws {
        let f = try LogoutFixtures.load()
        try await assertIdTokenRefused(f.issWrong, message: "jwt_iss_mismatch")
    }

    func testAnExpiredIdTokenFailsTheSignIn() async throws {
        let f = try LogoutFixtures.load()
        try await assertIdTokenRefused(f.expired, message: "jwt_exp_passed")
    }

    func testAnIdTokenWithABrokenSignatureFailsTheSignIn() async throws {
        let f = try LogoutFixtures.load()
        let parts = f.happy.split(separator: ".").map(String.init)
        var signature = Array(parts[2])
        signature[signature.count / 2] = signature[signature.count / 2] == "A" ? "B" : "A"
        let forged = [parts[0], parts[1], String(signature)].joined(separator: ".")
        try await assertIdTokenRefused(forged, message: "jwt_signature_invalid")
    }

    func testAnIdTokenWithAPayloadChangedAfterSigningFailsTheSignIn() async throws {
        let f = try LogoutFixtures.load()
        let parts = f.happy.split(separator: ".").map(String.init)
        let other = f.audWrong.split(separator: ".").map(String.init)
        // A validly signed header and signature over a different payload.
        let spliced = [parts[0], other[1], parts[2]].joined(separator: ".")
        try await assertIdTokenRefused(spliced, message: nil)
    }

    func testAFirstPartySessionKeepsNoIdToken() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f)
        try await h.controller.completeSignIn(
            accessToken: f.happy,
            refreshToken: "rt_first_party",
            expiresIn: 3600,
            oauthClientId: nil,
            idToken: f.happy
        )
        let stored = await h.adapter.storageRead(key: h.idTokenKey)
        XCTAssertNil(stored)
    }

    // MARK: Sign-out

    func testSignOutEndsTheBrowserSessionAtTheEndSessionEndpoint() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession)
        try await signInWithClient(h, f, idToken: f.happy)

        await h.controller.signOut()

        let opened = await h.adapter.inner.lastBrowserURL
        let url = try XCTUnwrap(opened)
        XCTAssertEqual(url.host, endSession.host)
        XCTAssertEqual(url.path, endSession.path)
        let q = try query(url)
        XCTAssertEqual(q["id_token_hint"], f.happy)
        XCTAssertEqual(q["client_id"], h.clientId)
        XCTAssertEqual(q["post_logout_redirect_uri"], postLogout.absoluteString)
        XCTAssertGreaterThanOrEqual(q["state"]?.count ?? 0, 43, "state must carry 256 bits")
        XCTAssertTrue(
            LogoutURLProtocol.requested().contains { $0.path == "/oauth/revoke" },
            "the refresh token was not revoked"
        )
        // The browser stub answers `cancelled`: the local session is gone anyway.
        for key in h.keys {
            let value = await h.adapter.storageRead(key: key)
            XCTAssertNil(value, key)
        }
        let state = await h.controller.currentState()
        guard case .signedOut = state else { return XCTFail("expected signedOut, got \(state)") }
    }

    func testAFailedRevocationStillEndsTheLocalAndTheBrowserSession() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession)
        try await signInWithClient(h, f, idToken: f.happy)
        LogoutURLProtocol.failRevocation()

        await h.controller.signOut()

        XCTAssertTrue(
            LogoutURLProtocol.requested().contains { $0.path == "/oauth/revoke" },
            "substrate: the revocation was attempted"
        )
        for key in h.keys {
            let value = await h.adapter.storageRead(key: key)
            XCTAssertNil(value, key)
        }
        let opened = await h.adapter.inner.lastBrowserURL
        XCTAssertEqual(opened?.path, endSession.path, "the browser logout must not depend on the revocation")
        let state = await h.controller.currentState()
        guard case .signedOut = state else { return XCTFail("expected signedOut, got \(state)") }
    }

    func testThePostLogoutRedirectDefaultsToTheRedirectUri() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession, postLogoutRedirect: .some(nil))
        XCTAssertNil(h.configuration.postLogoutRedirectURI)
        try await signInWithClient(h, f, idToken: f.happy)

        await h.controller.signOut()

        let q = try query(await h.adapter.inner.lastBrowserURL)
        XCTAssertEqual(q["post_logout_redirect_uri"], h.configuration.redirectURI.absoluteString)
    }

    func testAClaimedHttpsPostLogoutRedirectIsAccepted() throws {
        let configuration = try RakomiAuthConfiguration(
            redirectURI: URL(string: "com.example.app://callback")!,
            issuer: testTenantIssuer,
            clientId: "client_app",
            postLogoutRedirectURI: URL(string: "https://example.test/out")!
        )
        XCTAssertEqual(configuration.postLogoutRedirectURI?.absoluteString, "https://example.test/out")
    }

    func testAClaimedHttpsPostLogoutRedirectIsTheBrowserCallback() async throws {
        let f = try LogoutFixtures.load()
        let claimed = URL(string: "https://app.example.com/oauth/logout")!
        let h = try await harness(f, endSessionEndpoint: endSession, postLogoutRedirect: .some(claimed))
        try await signInWithClient(h, f, idToken: f.happy)

        await h.controller.signOut()

        let q = try query(await h.adapter.inner.lastBrowserURL)
        XCTAssertEqual(q["post_logout_redirect_uri"], claimed.absoluteString)
        let callback = await h.adapter.inner.lastCallbackURL
        XCTAssertEqual(callback, claimed)
    }

    // MARK: Ephemeral browser session (the default)

    func testTheBrowserSessionIsEphemeralByDefault() throws {
        let configuration = try RakomiAuthConfiguration(
            redirectURI: URL(string: "com.example.app://callback")!,
            issuer: testTenantIssuer,
            clientId: "client_app"
        )
        XCTAssertTrue(configuration.prefersEphemeralWebBrowserSession)
    }

    /// An ephemeral sheet keeps no login cookie, so there is nothing for the
    /// end-session page to clear and the server ends no session from
    /// `id_token_hint` alone: sign-out revokes the refresh token (which ends
    /// its session) and opens no sheet, so iOS shows no prompt.
    func testAnEphemeralSignOutRevokesAndOpensNoBrowser() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession, ephemeral: true)
        try await signInWithClient(h, f, idToken: f.happy)

        await h.controller.signOut()

        let launches = await h.adapter.inner.browserLaunchCount
        XCTAssertEqual(launches, 0)
        XCTAssertTrue(
            LogoutURLProtocol.requested().contains { $0.path == "/oauth/revoke" },
            "the refresh token is revoked"
        )
        for key in h.keys {
            let value = await h.adapter.storageRead(key: key)
            XCTAssertNil(value, key)
        }
    }

    func testANonEphemeralEndSessionSheetSharesCookies() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession, ephemeral: false)
        try await signInWithClient(h, f, idToken: f.happy)

        await h.controller.signOut()

        let ephemeral = await h.adapter.inner.lastPrefersEphemeral
        XCTAssertEqual(ephemeral, false)
    }

    func testAnHttpPostLogoutRedirectIsRefused() {
        XCTAssertThrowsError(
            try RakomiAuthConfiguration(
                redirectURI: URL(string: "com.example.app://callback")!,
                issuer: testTenantIssuer,
                clientId: "client_app",
                postLogoutRedirectURI: URL(string: "http://example.test/out")!
            )
        ) { error in
            XCTAssertEqual((error as? SdkError)?.redactedMessage, "redirect_uri_scheme_forbidden")
        }
    }

    func testSignOutWithoutEndingTheBrowserSessionOpensNoBrowser() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession)
        try await signInWithClient(h, f, idToken: f.happy)

        await h.controller.signOut(endBrowserSession: false)

        let launches = await h.adapter.inner.browserLaunchCount
        XCTAssertEqual(launches, 0)
        let stored = await h.adapter.storageRead(key: h.idTokenKey)
        XCTAssertNil(stored)
    }

    func testNoEndSessionEndpointMeansNoBrowser() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: nil)
        try await signInWithClient(h, f, idToken: f.happy)

        await h.controller.signOut()

        let launches = await h.adapter.inner.browserLaunchCount
        XCTAssertEqual(launches, 0)
    }

    /// A client session without an ID token (a refresh that returned none, a
    /// session stored before one was kept) still ends the browser login:
    /// `client_id` names the client whose registered post-logout URI the server
    /// returns to (OpenID Connect RP-Initiated Logout 1.0 §2).
    func testAClientSessionWithoutAnIdTokenEndsTheBrowserSessionWithClientId() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession)
        try await signInWithClient(h, f, idToken: nil)

        await h.controller.signOut()

        let launches = await h.adapter.inner.browserLaunchCount
        XCTAssertEqual(launches, 1)
        let opened = await h.adapter.inner.lastBrowserURL
        let url = try XCTUnwrap(opened)
        XCTAssertEqual(url.host, endSession.host)
        XCTAssertEqual(url.path, endSession.path)
        let q = try query(url)
        XCTAssertNil(q["id_token_hint"])
        XCTAssertEqual(q["client_id"], h.clientId)
        XCTAssertEqual(q["post_logout_redirect_uri"], postLogout.absoluteString)
        XCTAssertGreaterThanOrEqual(q["state"]?.count ?? 0, 43, "state must carry 256 bits")
    }

    func testAClientSessionWithoutAnIdTokenReportsTheBrowserEnd() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession)
        try await signInWithClient(h, f, idToken: nil)
        await h.adapter.setReturnsToApp(state: nil)

        let result = await h.controller.signOut()

        XCTAssertEqual(result.browserSession, .ended)
    }

    // MARK: A logout page that never returns

    func testSignOutReturnsAndClosesTheSheetAfterTheTimeout() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession, endSessionTimeout: 0.2)
        try await signInWithClient(h, f, idToken: f.happy)
        await h.adapter.setHangsBrowser(true)

        let started = Date()
        await h.controller.signOut()
        let elapsed = Date().timeIntervalSince(started)

        XCTAssertLessThan(elapsed, 5, "sign-out must not wait on a sheet that never returns")
        let dismissed = await h.adapter.dismissCount
        XCTAssertEqual(dismissed, 1, "the sheet left open by the logout page was not closed")
        let state = await h.controller.currentState()
        guard case .signedOut = state else { return XCTFail("expected signedOut, got \(state)") }
    }

    func testAReturningLogoutPageIsNotDismissed() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession, endSessionTimeout: 0.2)
        try await signInWithClient(h, f, idToken: f.happy)

        await h.controller.signOut()
        try await Task.sleep(nanoseconds: 400_000_000)

        let dismissed = await h.adapter.dismissCount
        XCTAssertEqual(dismissed, 0, "the timer must stop once the page has returned")
    }

    func testANonPositiveTimeoutIsRefused() {
        for value in [0, -1, TimeInterval.infinity] {
            XCTAssertThrowsError(
                try RakomiAuthConfiguration(
                    redirectURI: URL(string: "com.example.app://callback")!,
                    issuer: testTenantIssuer,
                    clientId: "client_app",
                    endSessionTimeout: value
                )
            ) { error in
                XCTAssertEqual((error as? SdkError)?.redactedMessage, "end_session_timeout_invalid")
            }
        }
    }

    // MARK: Two instances on one device

    func testTwoKeylessInstancesKeepSeparateSessions() async throws {
        let f = try LogoutFixtures.load()
        // One Keychain, one client, one issuer; two deployments of the API.
        let shared = TestAdapter()
        let prod = try await harness(f, apiBaseURL: "https://api.prod.logout.test", storage: shared)
        let staging = try await harness(f, apiBaseURL: "https://api.staging.logout.test", storage: shared)
        XCTAssertNotEqual(prod.configuration.tenantId, staging.configuration.tenantId)

        try await signInWithClient(prod, f, idToken: f.happy)
        try await staging.controller.completeSignIn(
            accessToken: f.happy,
            refreshToken: "rt_staging",
            expiresIn: 3600,
            oauthClientId: staging.clientId,
            idToken: f.happy
        )
        let prodRefresh = await shared.storageRead(key: StorageKeys.refreshToken(tenantId: prod.configuration.tenantId))
        let stagingRefresh = await shared.storageRead(
            key: StorageKeys.refreshToken(tenantId: staging.configuration.tenantId)
        )
        XCTAssertEqual(prodRefresh, "rt_client")
        XCTAssertEqual(stagingRefresh, "rt_staging", "the second sign-in overwrote the first one's session")

        await staging.controller.signOut(endBrowserSession: false)

        for key in staging.keys {
            let value = await shared.storageRead(key: key)
            XCTAssertNil(value, key)
        }
        for key in prod.keys {
            let value = await shared.storageRead(key: key)
            XCTAssertNotNil(value, "signing out one instance cleared the other's \(key)")
        }
        let prodState = await prod.controller.currentState()
        guard case .authenticated = prodState else { return XCTFail("expected authenticated, got \(prodState)") }
    }

    // MARK: What sign-out reports

    func testSignOutReportsBothEndsWhenTheLogoutPageReturns() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession)
        try await signInWithClient(h, f, idToken: f.happy)
        await h.adapter.setReturnsToApp(state: nil)

        let result = await h.controller.signOut()

        XCTAssertEqual(result, SignOutResult(serverSession: .ended, browserSession: .ended))
    }

    func testALogoutPageReturningAnotherStateIsNotAnEnd() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession)
        try await signInWithClient(h, f, idToken: f.happy)
        await h.adapter.setReturnsToApp(state: "forged")

        let result = await h.controller.signOut()

        XCTAssertEqual(result.browserSession, .notEnded(reason: "callback_mismatch"))
    }

    func testACancelledLogoutPageIsReported() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession)
        try await signInWithClient(h, f, idToken: f.happy)

        let result = await h.controller.signOut()

        XCTAssertEqual(result.browserSession, .notEnded(reason: "cancelled"))
        XCTAssertEqual(result.serverSession, .ended)
    }

    func testATimedOutLogoutPageIsReported() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession, endSessionTimeout: 0.2)
        try await signInWithClient(h, f, idToken: f.happy)
        await h.adapter.setHangsBrowser(true)

        let result = await h.controller.signOut()

        XCTAssertEqual(result.browserSession, .notEnded(reason: "timed_out"))
    }

    func testTheBrowserSkipsAreReportedNotSilent() async throws {
        let f = try LogoutFixtures.load()

        let noEndpoint = try await harness(f, endSessionEndpoint: nil)
        try await signInWithClient(noEndpoint, f, idToken: f.happy)
        let a = await noEndpoint.controller.signOut()
        XCTAssertEqual(a.browserSession, .notEnded(reason: "end_session_endpoint_missing"))

        let notRequested = try await harness(f, endSessionEndpoint: endSession)
        try await signInWithClient(notRequested, f, idToken: f.happy)
        let c = await notRequested.controller.signOut(endBrowserSession: false)
        XCTAssertEqual(c.browserSession, .notRequested)

        let ephemeral = try await harness(f, endSessionEndpoint: endSession, ephemeral: true)
        try await signInWithClient(ephemeral, f, idToken: f.happy)
        let d = await ephemeral.controller.signOut()
        XCTAssertEqual(d.browserSession, .notNeeded)
    }

    func testSigningOutWithNoSessionEndsNothingOnTheServer() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession)

        let result = await h.controller.signOut()

        XCTAssertEqual(result, SignOutResult(serverSession: .none, browserSession: .notNeeded))
        XCTAssertEqual(LogoutURLProtocol.revocationCount(), 0)
    }

    // MARK: The revocation

    /// The ephemeral sign-out ends the session by the revocation alone: the
    /// request names the refresh token, its type and the client.
    func testAnEphemeralSignOutRevokesTheStoredRefreshTokenOfTheClient() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, endSessionEndpoint: endSession, ephemeral: true)
        try await signInWithClient(h, f, idToken: f.happy)

        let result = await h.controller.signOut()

        XCTAssertEqual(result, SignOutResult(serverSession: .ended, browserSession: .notNeeded))
        let bodies = LogoutURLProtocol.revocationBodies()
        XCTAssertEqual(bodies.count, 1)
        let fields = Set((bodies.first ?? "").split(separator: "&").map(String.init))
        XCTAssertTrue(fields.contains("token=rt_client"), bodies.first ?? "")
        XCTAssertTrue(fields.contains("token_type_hint=refresh_token"), bodies.first ?? "")
        let clientField = "client_id=" + (h.clientId.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "")
        XCTAssertTrue(
            fields.contains { $0.removingPercentEncoding == clientField.removingPercentEncoding },
            bodies.first ?? ""
        )
    }

    func testATransientRevocationFailureIsRetried() async throws {
        for statuses in [[503, 200], [429, 200], [500, 502, 200]] {
            let f = try LogoutFixtures.load()
            let h = try await harness(f, ephemeral: true)
            try await signInWithClient(h, f, idToken: f.happy)
            LogoutURLProtocol.answerRevocation(statuses)

            let result = await h.controller.signOut()

            XCTAssertEqual(result.serverSession, .ended, "\(statuses)")
            XCTAssertEqual(LogoutURLProtocol.revocationCount(), statuses.count, "\(statuses)")
        }
    }

    func testARevocationThatKeepsFailingIsReported() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, ephemeral: true)
        try await signInWithClient(h, f, idToken: f.happy)
        LogoutURLProtocol.answerRevocation([503, 503, 503, 503])

        let result = await h.controller.signOut()

        guard case .notConfirmed(let error) = result.serverSession else {
            return XCTFail("expected notConfirmed, got \(result.serverSession)")
        }
        XCTAssertEqual(error.httpStatus, 503)
        XCTAssertEqual(error.code, .networkError)
        XCTAssertEqual(LogoutURLProtocol.revocationCount(), 3, "one attempt and two retries")
        for key in h.keys {
            let value = await h.adapter.storageRead(key: key)
            XCTAssertNil(value, "the local session ends whatever the server answers: \(key)")
        }
    }

    func testARefusedRevocationIsReportedWithoutARetry() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, ephemeral: true)
        try await signInWithClient(h, f, idToken: f.happy)
        LogoutURLProtocol.answerRevocation([400])

        let result = await h.controller.signOut()

        guard case .notConfirmed(let error) = result.serverSession else {
            return XCTFail("expected notConfirmed, got \(result.serverSession)")
        }
        XCTAssertEqual(error.httpStatus, 400)
        XCTAssertEqual(LogoutURLProtocol.revocationCount(), 1)
    }

    func testAnOfflineRevocationIsRetriedThenReported() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, ephemeral: true)
        try await signInWithClient(h, f, idToken: f.happy)
        LogoutURLProtocol.failRevocation()

        let result = await h.controller.signOut()

        guard case .notConfirmed(let error) = result.serverSession else {
            return XCTFail("expected notConfirmed, got \(result.serverSession)")
        }
        XCTAssertEqual(error.code, .networkError)
        XCTAssertEqual(LogoutURLProtocol.revocationCount(), 3)
    }

    func testNoPublishedRevocationEndpointIsReportedNotGuessed() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, ephemeral: true, revocationEndpoint: false)
        try await signInWithClient(h, f, idToken: f.happy)

        let result = await h.controller.signOut()

        guard case .notConfirmed(let error) = result.serverSession else {
            return XCTFail("expected notConfirmed, got \(result.serverSession)")
        }
        XCTAssertEqual(error.redactedMessage, "revocation_endpoint_missing")
        XCTAssertEqual(LogoutURLProtocol.revocationCount(), 0)
    }

    func testUnreadableDiscoveryIsRetriedThenReported() async throws {
        let f = try LogoutFixtures.load()
        let h = try await harness(f, ephemeral: true, seedMetadata: false)
        try await signInWithClient(h, f, idToken: nil)

        let result = await h.controller.signOut()

        guard case .notConfirmed = result.serverSession else {
            return XCTFail("expected notConfirmed, got \(result.serverSession)")
        }
        XCTAssertEqual(LogoutURLProtocol.revocationCount(), 0)
        let discoveryReads = LogoutURLProtocol.requested().filter {
            $0.path.hasSuffix("/.well-known/openid-configuration")
        }.count
        XCTAssertEqual(discoveryReads, 3, "discovery is retried like the revocation")
    }
}
