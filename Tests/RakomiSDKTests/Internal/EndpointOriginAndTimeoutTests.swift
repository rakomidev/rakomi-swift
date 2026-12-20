// A hung issuer endpoint ends the call; a discovery document cannot send credentials, codes, tokens or
// the key set to an origin other than the one that served it.

import XCTest

@testable import RakomiSDK

/// Answers `/.well-known/openid-configuration` with `document`; every other request never completes.
private final class HangingURLProtocol: URLProtocol {
    nonisolated(unsafe) static var document: String?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url, url.path.hasSuffix("/.well-known/openid-configuration"),
            let body = Self.document,
            let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])
        else { return }  // never answers
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

final class EndpointOriginAndTimeoutTests: XCTestCase {
    private let base = "https://issuer.example.test"
    private var issuer: String { "\(base)/t/tn_0123456789abcdef0123456789abcdef" }

    override func setUp() {
        super.setUp()
        HangingURLProtocol.document = nil
    }

    private func client(requestTimeout: TimeInterval) -> HTTPClient {
        let stub = URLSessionConfiguration.ephemeral
        stub.protocolClasses = [HangingURLProtocol.self]
        return HTTPClient(
            baseURL: URL(string: base)!,
            publishableKey: nil,
            session: URLSession(configuration: stub),
            requestTimeout: requestTimeout
        )
    }

    private func document(token: String, revocation: String) -> String {
        """
        {"issuer":"\(issuer)",
         "authorization_endpoint":"https://accounts.example.test/authorize",
         "token_endpoint":"\(token)",
         "revocation_endpoint":"\(revocation)"}
        """
    }

    private func metadata(_ doc: String) async throws -> AuthorizationServerMetadata {
        HangingURLProtocol.document = doc
        let cache = AuthorizationServerMetadataCache(
            httpClient: client(requestTimeout: 5),
            issuer: URL(string: issuer)!,
            discoveryOrigin: URL(string: base)!
        )
        return try await cache.metadata()
    }

    // MARK: Timeout

    func testAHungTokenEndpointEndsWithTheNetworkError() async {
        let started = Date()
        do {
            _ = try await client(requestTimeout: 0.3).sendForm(
                url: URL(string: "\(base)/oauth/token")!,
                fields: ["grant_type": "refresh_token"]
            )
            XCTFail("a hung endpoint must not return")
        } catch let err as SdkError {
            XCTAssertEqual(err.code, .networkError)
            XCTAssertEqual(err.redactedMessage, "url_error_\(URLError.timedOut.rawValue)")
        } catch {
            XCTFail("expected SdkError, got \(error)")
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 5)
    }

    func testTheDefaultTotalTimeoutIsTenSeconds() async {
        XCTAssertEqual(rakomiDefaultRequestTimeout, 10)
        let c = HTTPClient(baseURL: URL(string: base)!, publishableKey: nil)
        let timeout = await c.requestTimeout
        XCTAssertEqual(timeout, 10)
        XCTAssertEqual(rakomiRefreshRequestTimeout, 6, "a refresh grant must time out inside the lost-rotation window")
    }

    func testCallerCancellationEndsTheCallAsCancelledNotTimedOut() async {
        let c = client(requestTimeout: 30)
        let url = URL(string: "\(base)/oauth/token")!
        let task = Task { () -> String? in
            do {
                _ = try await c.sendForm(url: url, fields: ["grant_type": "refresh_token"])
                return nil
            } catch let err as SdkError {
                return err.redactedMessage
            } catch {
                return "\(error)"
            }
        }
        try? await Task.sleep(nanoseconds: 200_000_000)
        task.cancel()
        let message = await task.value
        XCTAssertEqual(message, "url_error_\(URLError.cancelled.rawValue)")
    }

    // MARK: Origin pin

    func testADocumentWithTheTokenEndpointOnAnotherOriginIsRefused() async {
        do {
            _ = try await metadata(
                document(token: "https://evil.example.test/oauth/token", revocation: "\(base)/oauth/revoke")
            )
            XCTFail("a token endpoint on another origin must be refused")
        } catch let err as SdkError {
            XCTAssertEqual(err.redactedMessage, "authorization_server_endpoint_off_origin")
        } catch {
            XCTFail("expected SdkError, got \(error)")
        }
    }

    func testADocumentWithTheRevocationEndpointOnAnotherOriginIsRefused() async {
        do {
            _ = try await metadata(
                document(token: "\(base)/oauth/token", revocation: "\(base):8443/oauth/revoke")
            )
            XCTFail("a revocation endpoint on another origin must be refused")
        } catch let err as SdkError {
            XCTAssertEqual(err.redactedMessage, "authorization_server_endpoint_off_origin")
        } catch {
            XCTFail("expected SdkError, got \(error)")
        }
    }

    func testDefaultPortsAndCaseAreTheSameOrigin() {
        func o(_ s: String) -> String? { URL(string: s).flatMap(IssuerDiscovery.origin(of:)) }
        XCTAssertEqual(o("https://issuer.example.test"), o("https://issuer.example.test:443/x"))
        XCTAssertEqual(o("http://localhost"), o("http://localhost:80"))
        XCTAssertEqual(o("HTTPS://Issuer.Example.TEST/x"), "https://issuer.example.test")
        XCTAssertNotEqual(o("https://issuer.example.test"), o("https://issuer.example.test:8443"))
        XCTAssertNotEqual(o("https://issuer.example.test"), o("https://issuer.example.test:80"))
        XCTAssertNotEqual(o("http://localhost"), o("http://localhost:443"))
        XCTAssertEqual(o("https://[::1]:443/a"), "https://[::1]")
    }

    func testAnUnparsableOriginFailsClosed() {
        for s in ["https://issuer.example.test:abc/x", "https://issuer.example.test:/x",
            "https://issuer.example.test:99999/x", "https://user@issuer.example.test/x", "ftp://issuer.example.test/x"]
        {
            if let url = URL(string: s) { XCTAssertNil(IssuerDiscovery.origin(of: url), s) }
        }
    }

    func testADocumentWithTheTokenEndpointOnTheExplicitDefaultPortIsUsed() async throws {
        let m = try await metadata(document(token: "\(base):443/oauth/token", revocation: "\(base)/oauth/revoke"))
        XCTAssertEqual(m.revocationEndpoint?.absoluteString, "\(base)/oauth/revoke")
    }

    func testADocumentWithEveryCredentialEndpointOnItsOriginIsUsed() async throws {
        let m = try await metadata(document(token: "\(base)/oauth/token", revocation: "\(base)/oauth/revoke"))
        XCTAssertEqual(m.tokenEndpoint.absoluteString, "\(base)/oauth/token")
    }

    func testAJWKSURIOnAnotherOriginThanTheDocumentIsRefused() throws {
        let doc = Data(#"{"issuer":"\#(issuer)","jwks_uri":"https://keys.example.test/jwks"}"#.utf8)
        let docURL = URL(string: "\(issuer)/.well-known/openid-configuration")!
        XCTAssertThrowsError(
            try IssuerDiscovery.extractJWKSURI(document: doc, issuer: URL(string: issuer)!, documentURL: docURL)
        ) {
            XCTAssertEqual(($0 as? SdkError)?.redactedMessage, "jwks_discovery_jwks_uri_off_origin")
        }
        let same = Data(#"{"issuer":"\#(issuer)","jwks_uri":"\#(base)/.well-known/jwks.json"}"#.utf8)
        XCTAssertEqual(
            try IssuerDiscovery.extractJWKSURI(document: same, issuer: URL(string: issuer)!, documentURL: docURL)
                .absoluteString,
            "\(base)/.well-known/jwks.json"
        )
    }

    /// The document URL is required: one whose origin cannot be read refuses the key set (fail closed).
    func testAJWKSURIIsRefusedWhenTheDocumentOriginCannotBeRead() throws {
        let doc = Data(#"{"issuer":"\#(issuer)","jwks_uri":"\#(base)/.well-known/jwks.json"}"#.utf8)
        for bad in ["ftp://api.example.test/doc", "https://u@api.example.test/doc", "file:///doc"] {
            XCTAssertThrowsError(
                try IssuerDiscovery.extractJWKSURI(
                    document: doc, issuer: URL(string: issuer)!, documentURL: URL(string: bad)!)
            ) {
                XCTAssertEqual(($0 as? SdkError)?.redactedMessage, "jwks_discovery_jwks_uri_off_origin")
            }
        }
    }

    func testTwoUnreadableOriginsAreNotTheSameOrigin() {
        let a = URL(string: "ftp://a.example.test/x")!
        let b = URL(string: "https://u@b.example.test/x")!
        XCTAssertFalse(IssuerDiscovery.sameOrigin(a, b))
        XCTAssertFalse(IssuerDiscovery.sameOrigin(a, a))
        XCTAssertTrue(
            IssuerDiscovery.sameOrigin(URL(string: "https://H.example.test/x")!, URL(string: "https://h.example.test:443/y")!))
        XCTAssertFalse(
            IssuerDiscovery.sameOrigin(URL(string: "https://a.example.test")!, URL(string: "https://b.example.test")!))
    }
}
