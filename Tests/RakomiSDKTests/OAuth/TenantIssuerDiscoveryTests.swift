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

    private func controller(issuer: String, adapter: TestAdapter = TestAdapter()) throws -> RakomiAuthController {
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
            apiSession: URLSession(configuration: stub)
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
