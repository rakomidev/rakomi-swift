// The browser flow follows the CONFIGURED issuer, a tenant issuer included.
//
// The endpoints come from `<issuer>/.well-known/openid-configuration`, the
// document must name that issuer, and the authorization response's `iss` is
// compared with it (and required when the server announces it on every
// response).

import XCTest

@testable import RakomiSDK

/// Serves canned bodies by `host + path`; anything else fails at the transport.
private final class DiscoveryURLProtocol: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var responses: [String: Data] = [:]
    nonisolated(unsafe) private static var seen: [URL] = []

    static func reset() {
        lock.lock()
        responses = [:]
        seen = []
        lock.unlock()
    }

    static func respond(_ url: String, json: String) {
        let u = URL(string: url)!
        lock.lock()
        responses["\(u.host ?? "")\(u.path)"] = Data(json.utf8)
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
        Self.lock.lock()
        Self.seen.append(url)
        let body = Self.responses["\(url.host ?? "")\(url.path)"]
        Self.lock.unlock()
        guard let body,
            let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])
        else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

/// Where a browser sign-in keeps its flow in these tests: in memory, so what a flow leaves
/// behind can be read (the Keychain of a test host cannot be relied on to show it).
private actor RecordingFlowStorage: OAuthFlowStorage {
    private var values: [String: String] = [:]
    private(set) var writes = 0

    func read(key: String) -> String? { values[key] }
    func write(key: String, value: String) -> StorageWriteResult {
        writes += 1
        values[key] = value
        return .success
    }
    func delete(key: String) { values[key] = nil }
    var keys: [String] { Array(values.keys) }
}

final class TenantIssuerDiscoveryTests: XCTestCase {

    private let tenantIssuer = "https://api.rakomi.com/t/tn_0123456789abcdef0123456789abcdef"
    private let apiBase = "https://api.rakomi.com"

    override func setUp() {
        super.setUp()
        DiscoveryURLProtocol.reset()
    }

    private func document(issuer: String, issSupported: Bool = true) -> String {
        """
        {"issuer":"\(issuer)",
         "authorization_endpoint":"https://accounts.rakomi.com/authorize",
         "token_endpoint":"https://api.rakomi.com/oauth/token",
         "revocation_endpoint":"https://api.rakomi.com/oauth/revoke",
         "end_session_endpoint":"https://accounts.rakomi.com/logout",
         "authorization_response_iss_parameter_supported":\(issSupported)}
        """
    }

    private func controller(
        issuer: String,
        adapter: TestAdapter = TestAdapter(),
        flowStorage: (any OAuthFlowStorage)? = nil
    ) throws -> RakomiAuthController {
        let configuration = try RakomiAuthConfiguration(
            redirectURI: URL(string: "com.example.app://callback")!,
            apiBaseURL: URL(string: apiBase)!,
            issuer: URL(string: issuer)!,
            clientId: "client_app"
        )
        let stub = URLSessionConfiguration.ephemeral
        stub.protocolClasses = [DiscoveryURLProtocol.self]
        return RakomiAuthController(
            configuration: configuration,
            adapter: adapter,
            jwksSession: URLSession(configuration: stub),
            apiSession: URLSession(configuration: stub),
            oauthFlowStorage: flowStorage
        )
    }

    // MARK: Where the document is read

    func testATenantIssuerOnAPlatformHostIsDiscoveredUnderItsPath() {
        let url = AuthorizationServerMetadata.discoveryURL(
            issuer: URL(string: tenantIssuer)!,
            discoveryOrigin: IssuerDiscovery.discoveryOrigin(
                for: URL(string: tenantIssuer)!,
                apiBaseURL: URL(string: apiBase)!
            )
        )
        XCTAssertEqual(url?.absoluteString, "\(tenantIssuer)/.well-known/openid-configuration")
    }

    func testACustomDomainIssuerIsDiscoveredOnItsOwnHost() {
        let issuer = URL(string: "https://login.example.test")!
        let url = AuthorizationServerMetadata.discoveryURL(
            issuer: issuer,
            discoveryOrigin: IssuerDiscovery.discoveryOrigin(for: issuer, apiBaseURL: URL(string: apiBase)!)
        )
        XCTAssertEqual(url?.absoluteString, "https://login.example.test/.well-known/openid-configuration")
    }

    func testTheTenantDocumentIsFetchedAndDecoded() async throws {
        DiscoveryURLProtocol.respond(
            "\(tenantIssuer)/.well-known/openid-configuration",
            json: document(issuer: tenantIssuer)
        )
        let ctrl = try controller(issuer: tenantIssuer)

        let metadata = try await ctrl.authorizationServerMetadata()

        XCTAssertEqual(metadata.issuer, tenantIssuer)
        XCTAssertEqual(metadata.endSessionEndpoint?.absoluteString, "https://accounts.rakomi.com/logout")
        XCTAssertEqual(metadata.authorizationResponseIssParameterSupported, true)
        XCTAssertEqual(
            DiscoveryURLProtocol.requested().map(\.path),
            ["/t/tn_0123456789abcdef0123456789abcdef/.well-known/openid-configuration"],
            "the platform root document must not be read for a tenant issuer"
        )
    }

    private let productionShapedDocument = """
        {"issuer":"https://api.rakomi.com",
         "authorization_endpoint":"https://accounts.rakomi.com/authorize",
         "token_endpoint":"https://api.rakomi.com/oauth/token",
         "revocation_endpoint":"https://api.rakomi.com/oauth/revoke",
         "jwks_uri":"https://api.rakomi.com/.well-known/jwks.json",
         "device_authorization_endpoint":"https://api.rakomi.com/oauth/device/code",
         "backchannel_authentication_endpoint":"https://api.rakomi.com/oauth/bc-authorize",
         "registration_endpoint":"https://api.rakomi.com/oauth/register",
         "userinfo_endpoint":"https://api.rakomi.com/oauth/userinfo",
         "end_session_endpoint":"https://accounts.rakomi.com/logout"}
        """

    func testProductionShapedDiscoveryDocumentApiAndAccountsHostsParses() async throws {
        DiscoveryURLProtocol.respond(
            "https://api.rakomi.com/.well-known/openid-configuration",
            json: productionShapedDocument
        )
        let ctrl = try controller(issuer: "https://api.rakomi.com")

        let metadata = try await ctrl.authorizationServerMetadata()

        XCTAssertEqual(metadata.authorizationEndpoint.absoluteString, "https://accounts.rakomi.com/authorize")
        XCTAssertEqual(metadata.endSessionEndpoint?.absoluteString, "https://accounts.rakomi.com/logout")
        XCTAssertEqual(metadata.tokenEndpoint.absoluteString, "https://api.rakomi.com/oauth/token")
        XCTAssertEqual(metadata.revocationEndpoint?.absoluteString, "https://api.rakomi.com/oauth/revoke")
    }

    func testProductionShapedDiscoveryDocumentApiAndAccountsHostsYieldsTheApiJwksUri() throws {
        let issuer = URL(string: "https://api.rakomi.com")!
        let jwks = try IssuerDiscovery.extractJWKSURI(
            document: Data(productionShapedDocument.utf8),
            issuer: issuer,
            documentURL: URL(string: "https://api.rakomi.com/.well-known/openid-configuration")!
        )
        XCTAssertEqual(jwks.absoluteString, "https://api.rakomi.com/.well-known/jwks.json")
    }

    func testADocumentNamingAnotherIssuerIsRefused() async throws {
        DiscoveryURLProtocol.respond(
            "\(tenantIssuer)/.well-known/openid-configuration",
            json: document(issuer: apiBase)
        )
        let ctrl = try controller(issuer: tenantIssuer)
        do {
            _ = try await ctrl.authorizationServerMetadata()
            XCTFail("a document of another issuer must not be used")
        } catch let err as SdkError {
            XCTAssertEqual(err.code, .invalidConfig)
            XCTAssertEqual(err.redactedMessage, "authorization_server_issuer_mismatch")
        }
    }

    /// RFC 8414 §3.3: identical, so a trailing slash names another issuer.
    func testADocumentNamingTheIssuerWithATrailingSlashIsRefused() async throws {
        DiscoveryURLProtocol.respond(
            "\(tenantIssuer)/.well-known/openid-configuration",
            json: document(issuer: tenantIssuer + "/")
        )
        let ctrl = try controller(issuer: tenantIssuer)
        do {
            _ = try await ctrl.authorizationServerMetadata()
            XCTFail("a document whose issuer differs by a trailing slash must not be used")
        } catch let err as SdkError {
            XCTAssertEqual(err.code, .invalidConfig)
            XCTAssertEqual(err.redactedMessage, "authorization_server_issuer_mismatch")
        }
    }

    func testARefreshUnderAnUntrustedDocumentIsAConfigurationErrorNotATransientOne() async throws {
        DiscoveryURLProtocol.respond(
            "\(tenantIssuer)/.well-known/openid-configuration",
            json: document(issuer: apiBase)
        )
        let adapter = TestAdapter()
        let ctrl = try controller(issuer: tenantIssuer, adapter: adapter)
        let tenantId = ctrl.configuration.tenantId
        _ = await adapter.storageWrite(key: StorageKeys.oauthClientId(tenantId: tenantId), value: "client_app")
        _ = await adapter.storageWrite(key: StorageKeys.refreshToken(tenantId: tenantId), value: "rt_kept")

        do {
            _ = try await ctrl.refresh(force: true)
            XCTFail("a refresh must not use a document of another issuer")
        } catch let err as SdkError {
            XCTAssertEqual(err.code, .invalidConfig)
            XCTAssertEqual(err.redactedMessage, "authorization_server_issuer_mismatch")
            XCTAssertFalse(RefreshFailure.keepsSession(err), "retrying cannot fix a refused document")
        }
        XCTAssertFalse(
            DiscoveryURLProtocol.requested().contains { $0.path == "/oauth/token" },
            "nothing may reach the token endpoint"
        )
        let kept = await adapter.storageRead(key: StorageKeys.refreshToken(tenantId: tenantId))
        XCTAssertEqual(kept, "rt_kept")
    }

    // MARK: The authorization response's `iss`

    private func callbackError(
        issuer: String,
        query: String,
        issSupported: Bool = true,
        response: String = "code=c"
    ) async throws -> SdkError? {
        DiscoveryURLProtocol.respond(
            "\(tenantIssuer)/.well-known/openid-configuration",
            json: document(issuer: issuer, issSupported: issSupported)
        )
        let ctrl = try controller(issuer: issuer)
        let flow = try await ctrl.oauthStore.mint()
        let callback = URL(string: "com.example.app://callback?\(response)&state=\(flow.state)\(query)")!
        do {
            try await SocialAuth(controller: ctrl).processCallback(
                callbackURL: callback,
                oneTimeId: flow.oneTimeId,
                expectedState: flow.state
            )
            return nil
        } catch let err as SdkError {
            return err
        }
    }

    func testAnIssOfAnotherIssuerIsRefused() async throws {
        let err = try await callbackError(issuer: tenantIssuer, query: "&iss=https%3A%2F%2Fapi.rakomi.com")
        XCTAssertEqual(err?.redactedMessage, "iss_mismatch")
    }

    /// A callback refused before its state is checked, and whether the flow's
    /// stored state and verifier are gone afterwards.
    private func refusedCallback(_ callback: (String) -> String) async throws -> (SdkError?, consumed: Bool) {
        DiscoveryURLProtocol.respond(
            "\(tenantIssuer)/.well-known/openid-configuration",
            json: document(issuer: tenantIssuer, issSupported: true)
        )
        let ctrl = try controller(issuer: tenantIssuer)
        let flow = try await ctrl.oauthStore.mint()
        var error: SdkError?
        do {
            try await SocialAuth(controller: ctrl).processCallback(
                callbackURL: URL(string: callback(flow.state))!,
                oneTimeId: flow.oneTimeId,
                expectedState: flow.state
            )
        } catch let err as SdkError {
            error = err
        }
        let consumed = await ctrl.oauthStore.consume(oneTimeId: flow.oneTimeId) == nil
        return (error, consumed)
    }

    func testAnIssRefusalSpendsTheFlow() async throws {
        let (err, consumed) = try await refusedCallback {
            "com.example.app://callback?code=c&state=\($0)&iss=https%3A%2F%2Fapi.rakomi.com"
        }
        XCTAssertEqual(err?.redactedMessage, "iss_mismatch")
        XCTAssertTrue(consumed, "a refused callback leaves no state or verifier behind")
    }

    func testACallbackAtAnotherRedirectURISpendsTheFlow() async throws {
        let (err, consumed) = try await refusedCallback { "com.other.app://callback?code=c&state=\($0)" }
        XCTAssertEqual(err?.reason, .oauthRedirectMismatch)
        XCTAssertTrue(consumed)
    }

    func testTwoIssValuesAreRefusedWhicheverComesFirst() async throws {
        let encoded = tenantIssuer.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        let err = try await callbackError(
            issuer: tenantIssuer,
            query: "&iss=\(encoded)&iss=https%3A%2F%2Fevil.example"
        )
        XCTAssertEqual(err?.redactedMessage, "iss_duplicate")
        XCTAssertFalse(DiscoveryURLProtocol.requested().contains { $0.path == "/oauth/token" })
    }

    /// RFC 9207 §2.4: `iss` is compared by simple string comparison.
    func testAnIssDifferingOnlyByATrailingSlashIsRefused() async throws {
        let encoded = (tenantIssuer + "/").addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        let err = try await callbackError(issuer: tenantIssuer, query: "&iss=\(encoded)")
        XCTAssertEqual(err?.redactedMessage, "iss_mismatch")
        XCTAssertFalse(DiscoveryURLProtocol.requested().contains { $0.path == "/oauth/token" })
    }

    func testAMissingIssIsRefusedWhenTheServerAnnouncesIt() async throws {
        let err = try await callbackError(issuer: tenantIssuer, query: "")
        XCTAssertEqual(err?.redactedMessage, "iss_missing")
    }

    func testTheTenantIssPassesTheIssuerCheck() async throws {
        let encoded = tenantIssuer.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        let err = try await callbackError(issuer: tenantIssuer, query: "&iss=\(encoded)")
        // Past the issuer check the flow reaches the token endpoint, which the
        // stub does not serve.
        XCTAssertNotEqual(err?.redactedMessage, "iss_mismatch")
        XCTAssertNotEqual(err?.redactedMessage, "iss_missing")
        XCTAssertTrue(
            DiscoveryURLProtocol.requested().contains { $0.path == "/oauth/token" },
            "the code exchange was not attempted"
        )
    }

    func testAnErrorResponseOfAnotherIssuerIsRefusedAsAMixUp() async throws {
        let err = try await callbackError(
            issuer: tenantIssuer,
            query: "&iss=https%3A%2F%2Fapi.rakomi.com",
            response: "error=access_denied"
        )
        XCTAssertEqual(err?.redactedMessage, "iss_mismatch")
    }

    func testAnErrorResponseWithoutIssIsRefusedWhenTheServerAnnouncesIt() async throws {
        let err = try await callbackError(issuer: tenantIssuer, query: "", response: "error=access_denied")
        XCTAssertEqual(err?.redactedMessage, "iss_missing")
    }

    func testAnErrorResponseOfTheIssuerIsReportedAsItsError() async throws {
        let encoded = tenantIssuer.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        let err = try await callbackError(
            issuer: tenantIssuer,
            query: "&iss=\(encoded)",
            response: "error=access_denied"
        )
        XCTAssertEqual(err?.reason, .oauthUserCancelled)
        XCTAssertEqual(err?.redactedMessage, "access_denied")
    }

    /// RFC 6749 §4.1.2.1: an error response carries the request's `state`
    /// too. It is checked, and the stored flow consumed, before the error is
    /// read. `state` nil sends none.
    private func errorResponse(state: (String) -> String?) async throws -> (SdkError?, consumed: Bool) {
        DiscoveryURLProtocol.respond(
            "\(tenantIssuer)/.well-known/openid-configuration",
            json: document(issuer: tenantIssuer, issSupported: true)
        )
        let ctrl = try controller(issuer: tenantIssuer)
        let flow = try await ctrl.oauthStore.mint()
        let encoded = tenantIssuer.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        let statePair = state(flow.state).map { "&state=\($0)" } ?? ""
        let callback = URL(string: "com.example.app://callback?error=access_denied&iss=\(encoded)\(statePair)")!
        var error: SdkError?
        do {
            try await SocialAuth(controller: ctrl).processCallback(
                callbackURL: callback,
                oneTimeId: flow.oneTimeId,
                expectedState: flow.state
            )
        } catch let err as SdkError {
            error = err
        }
        let consumed = await ctrl.oauthStore.consume(oneTimeId: flow.oneTimeId) == nil
        return (error, consumed)
    }

    func testAnErrorResponseWithAnotherStateIsAStateMismatch() async throws {
        let (err, consumed) = try await errorResponse { _ in "other-state" }
        XCTAssertEqual(err?.reason, .oauthStateMismatch)
        XCTAssertEqual(err?.redactedMessage, "state_mismatch")
        XCTAssertTrue(consumed, "the stored state and verifier are single use")
    }

    func testAnErrorResponseWithoutStateIsAStateMismatch() async throws {
        let (err, consumed) = try await errorResponse { _ in nil }
        XCTAssertEqual(err?.reason, .oauthStateMismatch)
        XCTAssertEqual(err?.redactedMessage, "state_mismatch")
        XCTAssertTrue(consumed)
    }

    func testAnErrorResponseWithItsStateIsItsErrorAndConsumesTheFlow() async throws {
        let (err, consumed) = try await errorResponse { $0 }
        XCTAssertEqual(err?.reason, .oauthUserCancelled)
        XCTAssertTrue(consumed)
        XCTAssertFalse(DiscoveryURLProtocol.requested().contains { $0.path == "/oauth/token" })
    }

    // MARK: A failed sign-in and the session that is there

    /// A browser sign-in that fails (here: the error response of this very
    /// request) with `signedIn` holding a session first.
    private func failedSignIn(signedIn: Bool) async throws -> (RakomiAuthController, [AuthEvent]) {
        DiscoveryURLProtocol.respond(
            "\(tenantIssuer)/.well-known/openid-configuration",
            json: document(issuer: tenantIssuer, issSupported: true)
        )
        let adapter = TestAdapter()
        let ctrl = try controller(issuer: tenantIssuer, adapter: adapter)
        if signedIn {
            await ctrl.emit(
                .authenticated(
                    User(id: "usr_1"),
                    Session(
                        accessToken: "at",
                        refreshToken: "rt",
                        expiresAt: Date().addingTimeInterval(600),
                        tenantId: "tn_1"
                    )
                )
            )
        }
        await adapter.setBrowserResult(.cancelled)
        let events = ctrl.eventStream
        let collected = Task { () -> [AuthEvent] in
            var seen: [AuthEvent] = []
            for await event in events {
                seen.append(event)
                if case .signInFailed = event { break }
            }
            return seen
        }
        await SocialAuth(controller: ctrl).signIn(provider: .google)
        // Without a session the failure is the state, not an event: nothing to wait for.
        guard signedIn else {
            collected.cancel()
            return (ctrl, await collected.value)
        }
        // The subscription buffers from the moment `eventStream` was read, so the
        // event sent before signIn returned is already waiting; the timeout only
        // ends a stream that never sees it, and the test then fails on the events.
        let timeout = Task {
            try await Task.sleep(nanoseconds: 2_000_000_000)
            collected.cancel()
        }
        let seen = await collected.value
        timeout.cancel()
        return (ctrl, seen)
    }

    // MARK: A browser that ends before its callback spends the flow

    /// A browser sign-in whose browser ends with `result`: the flow was stored, and nothing of it
    /// (its state and PKCE verifier) is left after the sign-in returns.
    private func assertBrowserEndSpendsTheFlow(
        _ result: BrowserAuthSessionResult,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async throws {
        DiscoveryURLProtocol.respond(
            "\(tenantIssuer)/.well-known/openid-configuration",
            json: document(issuer: tenantIssuer, issSupported: true)
        )
        let adapter = TestAdapter()
        let storage = RecordingFlowStorage()
        let ctrl = try controller(issuer: tenantIssuer, adapter: adapter, flowStorage: storage)
        await adapter.setBrowserResult(result)

        await SocialAuth(controller: ctrl).signIn(provider: .google)

        let launched = await adapter.browserLaunchCount
        XCTAssertEqual(launched, 1, "the browser was not opened", file: file, line: line)
        let writes = await storage.writes
        XCTAssertEqual(writes, 1, "no flow was stored", file: file, line: line)
        let left = await storage.keys
        XCTAssertEqual(left, [], "the flow's state and verifier were left behind", file: file, line: line)
    }

    func testACancelledBrowserSpendsTheFlow() async throws {
        try await assertBrowserEndSpendsTheFlow(.cancelled)
    }

    func testAFailedBrowserSpendsTheFlow() async throws {
        try await assertBrowserEndSpendsTheFlow(
            .failed(SdkError(code: .oauthCallbackError, reason: .oauthProviderError, errorMessage: "browser_failed"))
        )
    }

    func testAFailedStepUpKeepsTheSessionAndReportsTheFailureAsAnEvent() async throws {
        let (ctrl, events) = try await failedSignIn(signedIn: true)
        guard case .authenticated(let user, _) = await ctrl.currentState() else {
            return XCTFail("the session was replaced: \(await ctrl.currentState())")
        }
        XCTAssertEqual(user.id, "usr_1")
        guard case .signInFailed(let error) = events.last else { return XCTFail("no signInFailed event: \(events)") }
        XCTAssertEqual(error.reason, .oauthUserCancelled)
    }

    /// A deep-link callback that is refused (here: it arrives at another
    /// redirect URI) while a session is signed in.
    func testARefusedDeepLinkCallbackKeepsTheSessionAndReportsTheFailureAsAnEvent() async throws {
        let ctrl = try controller(issuer: tenantIssuer)
        await ctrl.emit(
            .authenticated(
                User(id: "usr_1"),
                Session(
                    accessToken: "at",
                    refreshToken: "rt",
                    expiresAt: Date().addingTimeInterval(600),
                    tenantId: "tn_1"
                )
            )
        )
        let events = ctrl.eventStream
        await DeepLinkHandler(controller: ctrl).handle(URL(string: "com.other.app://callback?state=s1&ott=o1")!)
        let first = Task { () -> AuthEvent? in
            for await event in events { return event }
            return nil
        }
        let timeout = Task {
            try await Task.sleep(nanoseconds: 2_000_000_000)
            first.cancel()
        }
        let event = await first.value
        timeout.cancel()
        guard case .authenticated(let user, _) = await ctrl.currentState() else {
            return XCTFail("the session was replaced: \(await ctrl.currentState())")
        }
        XCTAssertEqual(user.id, "usr_1")
        guard case .signInFailed(let error) = event else {
            return XCTFail("no signInFailed event: \(String(describing: event))")
        }
        XCTAssertEqual(error.reason, .oauthRedirectMismatch)
    }

    func testARefusedDeepLinkCallbackWithoutASessionLeavesTheStateAsTheError() async throws {
        let ctrl = try controller(issuer: tenantIssuer)
        await DeepLinkHandler(controller: ctrl).handle(URL(string: "com.other.app://callback?state=s1&ott=o1")!)
        guard case .error(let error) = await ctrl.currentState() else {
            return XCTFail("expected the error state: \(await ctrl.currentState())")
        }
        XCTAssertEqual(error.reason, .oauthRedirectMismatch)
    }

    func testAFailedFirstSignInLeavesTheStateAsTheError() async throws {
        let (ctrl, _) = try await failedSignIn(signedIn: false)
        guard case .error(let error) = await ctrl.currentState() else {
            return XCTFail("expected the error state: \(await ctrl.currentState())")
        }
        XCTAssertEqual(error.reason, .oauthUserCancelled)
    }

    // MARK: A server that does not announce `iss`

    func testWithoutTheAnnouncementAMissingIssIsAccepted() async throws {
        let err = try await callbackError(issuer: tenantIssuer, query: "", issSupported: false)
        XCTAssertNotEqual(err?.redactedMessage, "iss_missing")
        XCTAssertTrue(
            DiscoveryURLProtocol.requested().contains { $0.path == "/oauth/token" },
            "a response without iss must reach the code exchange when the server does not announce iss"
        )
    }

    func testWithoutTheAnnouncementAWrongIssIsStillRefused() async throws {
        let err = try await callbackError(
            issuer: tenantIssuer,
            query: "&iss=https%3A%2F%2Fapi.rakomi.com",
            issSupported: false
        )
        XCTAssertEqual(err?.redactedMessage, "iss_mismatch")
        XCTAssertFalse(DiscoveryURLProtocol.requested().contains { $0.path == "/oauth/token" })
    }
}
