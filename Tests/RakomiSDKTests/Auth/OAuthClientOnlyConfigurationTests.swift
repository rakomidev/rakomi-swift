// A configuration with an OAuth client and no publishable key.
//
// Browser sign-in (authorization code with PKCE) identifies the app by its
// `client_id`; the publishable key is needed only by the first-party `/v1`
// endpoints. Without a key those endpoints are refused locally with a clear
// configuration error, and the OAuth endpoints work as before.

import XCTest

@testable import RakomiSDK

/// Serves 200 `{}` for every request and records the headers it saw.
private final class HeaderRecordingURLProtocol: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var seen: [(URL, [String: String])] = []

    static func reset() {
        lock.lock()
        seen = []
        lock.unlock()
    }

    static func requests() -> [(URL, [String: String])] {
        lock.lock()
        defer { lock.unlock() }
        return seen
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url,
            let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])
        else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        Self.lock.lock()
        Self.seen.append((url, request.allHTTPHeaderFields ?? [:]))
        Self.lock.unlock()
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

final class OAuthClientOnlyConfigurationTests: XCTestCase {

    private let issuer = URL(string: "https://api.example.test/t/tn_0123456789abcdef0123456789abcdef")!
    private let redirect = URL(string: "com.example.app://callback")!

    override func setUp() {
        super.setUp()
        HeaderRecordingURLProtocol.reset()
    }

    private func clientOnly(clientId: String = "client_app") throws -> RakomiAuthConfiguration {
        try RakomiAuthConfiguration(
            redirectURI: redirect,
            apiBaseURL: URL(string: "https://api.example.test")!,
            issuer: issuer,
            clientId: clientId
        )
    }

    private func stubSession() -> URLSession {
        let stub = URLSessionConfiguration.ephemeral
        stub.protocolClasses = [HeaderRecordingURLProtocol.self]
        return URLSession(configuration: stub)
    }

    // MARK: Construction

    func testAClientIdAloneIsAValidConfiguration() throws {
        let configuration = try clientOnly()
        XCTAssertNil(configuration.publishableKey)
        XCTAssertTrue(configuration.supportsBrowserSignIn)
        XCTAssertFalse(configuration.supportsPasswordSignIn, "the prebuilt form must not offer password fields")
        let keyed = try RakomiAuthConfiguration(
            publishableKey: "pk_test_x",
            redirectURI: URL(string: "com.example.app://callback")!,
            issuer: testTenantIssuer
        )
        XCTAssertTrue(keyed.supportsPasswordSignIn)
        XCTAssertEqual(
            configuration.instanceKey,
            "\(issuer.absoluteString)#client_app#https://api.example.test#com.example.app://callback"
        )
    }

    func testNeitherAKeyNorAClientIdIsRefused() {
        XCTAssertThrowsError(try RakomiAuthConfiguration(redirectURI: redirect, issuer: testTenantIssuer)) { error in
            let err = error as? SdkError
            XCTAssertEqual(err?.code, .invalidConfig)
            XCTAssertEqual(err?.redactedMessage, "publishable_key_or_client_id_required")
        }
        XCTAssertThrowsError(try RakomiAuthConfiguration(redirectURI: redirect, issuer: testTenantIssuer, clientId: ""))
        { error in
            XCTAssertEqual((error as? SdkError)?.redactedMessage, "publishable_key_or_client_id_required")
        }
    }

    func testAnEmptyPublishableKeyIsStillRefused() {
        XCTAssertThrowsError(
            try RakomiAuthConfiguration(
                publishableKey: "",
                redirectURI: redirect,
                issuer: testTenantIssuer,
                clientId: "client_app"
            )
        ) { error in
            XCTAssertEqual((error as? SdkError)?.redactedMessage, "publishable_key_empty")
        }
    }

    func testTheStorageNamespaceIsStableAndPerClient() throws {
        let a1 = try clientOnly(clientId: "client_a")
        let a2 = try clientOnly(clientId: "client_a")
        let b = try clientOnly(clientId: "client_b")
        XCTAssertEqual(a1.tenantId, a2.tenantId, "the namespace must survive a relaunch")
        XCTAssertNotEqual(a1.tenantId, b.tenantId, "two OAuth clients must not share stored credentials")
        XCTAssertEqual(a1.tenantId.count, 32)
    }

    func testTheNamespaceSeparatesDeploymentsAndRedirects() throws {
        let base = try clientOnly()
        let staging = try RakomiAuthConfiguration(
            redirectURI: redirect,
            apiBaseURL: URL(string: "https://api-staging.example.test")!,
            issuer: issuer,
            clientId: "client_app"
        )
        let otherRedirect = try RakomiAuthConfiguration(
            redirectURI: URL(string: "com.example.other://callback")!,
            apiBaseURL: URL(string: "https://api.example.test")!,
            issuer: issuer,
            clientId: "client_app"
        )
        XCTAssertNotEqual(base.instanceKey, staging.instanceKey)
        XCTAssertNotEqual(base.tenantId, staging.tenantId, "two deployments must not share a Keychain namespace")
        XCTAssertNotEqual(base.instanceKey, otherRedirect.instanceKey)
        XCTAssertNotEqual(base.tenantId, otherRedirect.tenantId)
    }

    func testATrailingSlashDoesNotMoveTheNamespace() throws {
        let plain = try clientOnly()
        let slashed = try RakomiAuthConfiguration(
            redirectURI: redirect,
            apiBaseURL: URL(string: "https://api.example.test/")!,
            issuer: URL(string: issuer.absoluteString + "/")!,
            clientId: "client_app"
        )
        XCTAssertEqual(plain.instanceKey, slashed.instanceKey)
        XCTAssertEqual(plain.tenantId, slashed.tenantId)
    }

    func testWithAKeyTheInstanceKeyIsTheKey() throws {
        let configuration = try RakomiAuthConfiguration(
            publishableKey: "pk_test_both",
            redirectURI: redirect,
            issuer: testTenantIssuer,
            clientId: "client_app"
        )
        XCTAssertEqual(configuration.instanceKey, "pk_test_both")
    }

    func testTheRegistryFindsAnInstanceWithoutAKey() throws {
        let configuration = try clientOnly(clientId: "client_registry_\(UUID().uuidString.prefix(6))")
        let auth = RakomiAuth(configuration: configuration, adapter: TestAdapter())
        RakomiAuth._setDefault(auth)
        XCTAssertTrue(RakomiAuth.instance(for: configuration.instanceKey) === auth)
    }

    // MARK: Transport

    func testFirstPartyEndpointsAreRefusedWithoutAKeyAndNeverReachTheNetwork() async throws {
        let client = HTTPClient(
            baseURL: URL(string: "https://api.example.test")!,
            publishableKey: nil,
            session: stubSession()
        )
        do {
            _ = try await client.post(path: "/v1/auth/login", body: [:], as: APITokenResponse.self)
            XCTFail("a first-party call without a publishable key must not be sent")
        } catch let err as SdkError {
            XCTAssertEqual(err.code, .invalidConfig)
            XCTAssertEqual(err.reason, .notConfigured)
            XCTAssertEqual(err.redactedMessage, "publishable_key_missing")
        }
        XCTAssertTrue(HeaderRecordingURLProtocol.requests().isEmpty)
    }

    func testOAuthFormRequestsGoOutWithoutAnApiKeyHeader() async throws {
        let client = HTTPClient(
            baseURL: URL(string: "https://api.example.test")!,
            publishableKey: nil,
            session: stubSession()
        )
        let tokenURL = URL(string: "https://api.example.test/oauth/token")!
        let (_, http) = try await client.sendForm(url: tokenURL, fields: ["client_id": "client_app"])
        XCTAssertEqual(http.statusCode, 200)
        let seen = try XCTUnwrap(HeaderRecordingURLProtocol.requests().last)
        XCTAssertEqual(seen.0, tokenURL)
        XCTAssertNil(seen.1["X-API-Key"])
    }

    func testWithAKeyFormRequestsCarryIt() async throws {
        let client = HTTPClient(
            baseURL: URL(string: "https://api.example.test")!,
            publishableKey: "pk_test_header",
            session: stubSession()
        )
        _ = try await client.sendForm(url: URL(string: "https://api.example.test/oauth/token")!, fields: [:])
        let seen = try XCTUnwrap(HeaderRecordingURLProtocol.requests().last)
        XCTAssertEqual(seen.1["X-API-Key"], "pk_test_header")
    }

    func testTheKeyIsSentOnlyToTheApiOrigin() async throws {
        let client = HTTPClient(
            baseURL: URL(string: "https://api.example.test")!,
            publishableKey: "pk_test_header",
            session: stubSession()
        )
        _ = try? await client.send(method: "POST", path: "/v1/auth/login")
        _ = try await client.sendForm(url: URL(string: "https://login.customer.test/oauth/token")!, fields: [:])
        _ = try await client.sendForm(url: URL(string: "https://api.example.test:8443/oauth/token")!, fields: [:])
        let document = URL(string: "https://api.example.test/.well-known/x")!
        _ = try? await client.get(url: document, as: [String: String].self)
        let seen = HeaderRecordingURLProtocol.requests()
        XCTAssertEqual(seen.count, 4, "substrate: every request reached the transport")
        XCTAssertEqual(seen[0].1["X-API-Key"], "pk_test_header", "a first-party call carries the key")
        XCTAssertNil(seen[1].1["X-API-Key"], "another host must not get the key")
        XCTAssertNil(seen[2].1["X-API-Key"], "another port is another origin")
        XCTAssertNil(seen[3].1["X-API-Key"], "a public document needs no key")
    }

    // MARK: Features that need the key

    func testDeviceCodeNeedsAPublishableKey() async throws {
        let auth = RakomiAuth(configuration: try clientOnly(), adapter: TestAdapter())
        do {
            _ = try await auth.startDeviceAuthorization()
            XCTFail("device code without a publishable key must fail")
        } catch let err as SdkError {
            XCTAssertEqual(err.code, .invalidConfig)
            XCTAssertEqual(err.redactedMessage, "publishable_key_missing")
        }
    }

    func testPasswordSignInReportsTheMissingKey() async throws {
        let auth = RakomiAuth(configuration: try clientOnly(), adapter: TestAdapter())
        let recorder = StateCollector()
        let observer = Task { for await s in auth.authStateChanges() { await recorder.record(s) } }
        defer { observer.cancel() }
        try await Task.sleep(nanoseconds: 100_000_000)

        await auth.signIn(email: "person@example.test", password: "correct horse")
        try await Task.sleep(nanoseconds: 200_000_000)

        let errors = await recorder.errors
        XCTAssertEqual(errors.last?.code, .invalidConfig)
        XCTAssertEqual(errors.last?.redactedMessage, "publishable_key_missing")
    }
}
