// The issuer and every endpoint its discovery document names are https.
//
// Plain http is accepted only on a loopback host (local development). An http
// issuer, or a document naming an http endpoint, would let a network attacker
// collect the authorization code, the PKCE verifier and the ID token.

import XCTest

@testable import RakomiSDK

/// Serves one canned discovery document for every request.
private final class OneDocumentURLProtocol: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var body = Data()

    static func serve(_ json: String) {
        lock.lock()
        body = Data(json.utf8)
        lock.unlock()
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url,
            let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])
        else { return }
        Self.lock.lock()
        let data = Self.body
        Self.lock.unlock()
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

final class SecureIssuerTests: XCTestCase {

    private let redirect = URL(string: "com.example.app://callback")!

    private func configuration(
        issuer: String?,
        apiBaseURL: String = "https://api.example.test"
    ) throws
        -> RakomiAuthConfiguration
    {
        try RakomiAuthConfiguration(
            redirectURI: redirect,
            apiBaseURL: URL(string: apiBaseURL)!,
            issuer: issuer.map { URL(string: $0)! },
            clientId: "client_app"
        )
    }

    // MARK: Configuration

    func testAnHttpIssuerIsRefused() {
        for issuer in ["http://login.example.test", "http://10.1.0.5:3001", "http://localhost.example.test"] {
            XCTAssertThrowsError(try configuration(issuer: issuer), issuer) { error in
                XCTAssertEqual((error as? SdkError)?.redactedMessage, "issuer_must_be_https")
            }
        }
    }

    func testALoopbackIssuerIsTheOnlyHttpException() {
        for issuer in ["http://localhost:3001", "http://127.0.0.1:3001", "http://127.1.2.3", "http://[::1]:3001"] {
            XCTAssertNoThrow(try configuration(issuer: issuer), issuer)
        }
        XCTAssertNoThrow(try configuration(issuer: "https://login.example.test"))
    }

    func testADerivedHttpIssuerIsRefusedToo() {
        // An http LAN API host derives an http issuer; it needs an explicit https one.
        XCTAssertThrowsError(try configuration(issuer: nil, apiBaseURL: "http://10.1.0.5:3001")) { error in
            XCTAssertEqual((error as? SdkError)?.redactedMessage, "issuer_must_be_https")
        }
        XCTAssertNoThrow(
            try configuration(issuer: "https://login.example.test", apiBaseURL: "http://10.1.0.5:3001")
        )
    }

    func testTheLoopbackPredicateIsAnchored() {
        let refused = ["http://127.0.0.1.example.test", "http://1270.0.0.1", "http://127.0.0", "ftp://localhost"]
        for raw in refused {
            XCTAssertFalse(RakomiAuthConfiguration.isSecureOrLoopback(URL(string: raw)!), raw)
        }
    }

    // MARK: Discovered endpoints

    private func metadataError(_ overrides: [String: String]) async throws -> SdkError? {
        var document: [String: String] = [
            "issuer": "https://login.example.test",
            "authorization_endpoint": "https://login.example.test/authorize",
            "token_endpoint": "https://login.example.test/oauth/token",
            "revocation_endpoint": "https://login.example.test/oauth/revoke",
            "end_session_endpoint": "https://login.example.test/logout",
        ]
        for (k, v) in overrides { document[k] = v }
        let json = String(decoding: try JSONSerialization.data(withJSONObject: document), as: UTF8.self)
        OneDocumentURLProtocol.serve(json)
        let stub = URLSessionConfiguration.ephemeral
        stub.protocolClasses = [OneDocumentURLProtocol.self]
        let controller = RakomiAuthController(
            configuration: try configuration(issuer: "https://login.example.test"),
            adapter: TestAdapter(),
            jwksSession: URLSession(configuration: stub),
            apiSession: URLSession(configuration: stub)
        )
        do {
            _ = try await controller.authorizationServerMetadata()
            return nil
        } catch let err as SdkError {
            return err
        }
    }

    func testAnHttpsDocumentIsAccepted() async throws {
        let err = try await metadataError([:])
        XCTAssertNil(err)
    }

    func testEveryHttpEndpointRefusesTheWholeDocument() async throws {
        for key in ["authorization_endpoint", "token_endpoint", "revocation_endpoint", "end_session_endpoint"] {
            let err = try await metadataError([key: "http://login.example.test/x"])
            XCTAssertEqual(err?.redactedMessage, "authorization_server_endpoint_insecure", key)
        }
    }

    // MARK: Discovery URL of an IPv6 loopback issuer

    func testAnIpv6LoopbackIssuerBuildsAValidDiscoveryUrl() {
        let url = AuthorizationServerMetadata.discoveryURL(
            issuer: URL(string: "http://[::1]:3001/t/tn_abc")!,
            discoveryOrigin: nil
        )
        XCTAssertEqual(url?.absoluteString, "http://[::1]:3001/t/tn_abc/.well-known/openid-configuration")
    }
}
