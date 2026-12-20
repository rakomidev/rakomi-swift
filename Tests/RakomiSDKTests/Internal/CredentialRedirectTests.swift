import Foundation
import XCTest

@testable import RakomiSDK

/// Every session the SDK builds refuses to follow a redirect of a request that
/// carries credentials, so a 307 or 308 cannot carry a token, a proof or a
/// request body to another host. A request without credentials still follows.
final class CredentialRedirectTests: XCTestCase {
    override func setUp() {
        super.setUp()
        RedirectingURLProtocol.reset()
    }

    private func session(pinned: Bool = false) -> URLSession {
        makeRakomiURLSession(
            certificateFingerprints: pinned ? [String(repeating: "ab", count: 32)] : nil,
            protocolClasses: [RedirectingURLProtocol.self]
        )
    }

    private func request(_ method: String, headers: [String: String] = [:], body: Data? = nil) -> URLRequest {
        var request = URLRequest(url: URL(string: "https://api.example.com/oauth/token")!)
        request.httpMethod = method
        for (name, value) in headers { request.setValue(value, forHTTPHeaderField: name) }
        request.httpBody = body
        return request
    }

    func testA307OfAPostWithABodyIsNotFollowed() async throws {
        RedirectingURLProtocol.redirectStatus = 307
        let (_, response) = try await session().data(
            for: request("POST", body: Data("grant_type=refresh_token&refresh_token=rt".utf8))
        )
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 307)
        XCTAssertEqual(RedirectingURLProtocol.requests(to: "elsewhere.example.net"), 0)
    }

    func testA308OfAPostIsNotFollowedOnAPinnedSessionEither() async throws {
        RedirectingURLProtocol.redirectStatus = 308
        let (_, response) = try await session(pinned: true).data(for: request("POST", body: Data("code=c".utf8)))
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 308)
        XCTAssertEqual(RedirectingURLProtocol.requests(to: "elsewhere.example.net"), 0)
    }

    func testARedirectOfAGetWithACredentialHeaderIsNotFollowed() async throws {
        for header in ["Authorization", "Proxy-Authorization", "DPoP", "X-API-Key", "Cookie"] {
            RedirectingURLProtocol.reset()
            RedirectingURLProtocol.redirectStatus = 302
            let (_, response) = try await session().data(for: request("GET", headers: [header: "secret"]))
            XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 302, header)
            XCTAssertEqual(RedirectingURLProtocol.requests(to: "elsewhere.example.net"), 0, header)
        }
    }

    func testARedirectOfAGetWithoutCredentialsIsFollowed() async throws {
        RedirectingURLProtocol.redirectStatus = 302
        let (_, response) = try await session().data(for: request("GET", headers: ["Accept": "application/json"]))
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual(RedirectingURLProtocol.requests(to: "elsewhere.example.net"), 1)
    }

    func testTheSDKClientDoesNotSendAnAuthenticatedRequestToTheRedirectTarget() async throws {
        RedirectingURLProtocol.redirectStatus = 307
        let client = HTTPClient(
            baseURL: URL(string: "https://api.example.com")!,
            publishableKey: "pk_test_x",
            session: session()
        )
        let (_, http) = try await client.send(
            method: "POST",
            path: "/v1/auth/logout",
            body: ["all": false],
            bearer: "access-token"
        )
        XCTAssertEqual(http.statusCode, 307)
        XCTAssertEqual(RedirectingURLProtocol.requests(to: "elsewhere.example.net"), 0)
    }

    func testAnAnonymousLookupWithItsTokenInThePathIsNotFollowed() async throws {
        for status in [301, 302, 303, 307, 308] {
            RedirectingURLProtocol.reset()
            RedirectingURLProtocol.redirectStatus = status
            let client = HTTPClient(
                baseURL: URL(string: "https://api.example.com")!,
                publishableKey: "pk_test_x",
                session: session()
            )
            let (_, http) = try await client.send(
                method: "GET",
                path: "/v1/auth/org-invitations/secret-invitation-token",
                pathIsEncoded: true,
                anonymous: true
            )
            XCTAssertEqual(http.statusCode, status)
            XCTAssertEqual(RedirectingURLProtocol.requests(to: "elsewhere.example.net"), 0, "\(status)")
        }
    }

    func testAnInvitationPathWithoutTheMarkIsStillNotFollowed() async throws {
        for status in [302, 307, 308] {
            RedirectingURLProtocol.reset()
            RedirectingURLProtocol.redirectStatus = status
            let url = URL(string: "https://api.example.com/v1/auth/org-invitations/secret-invitation-token")!
            let (_, response) = try await session().data(for: URLRequest(url: url))
            XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, status)
            XCTAssertEqual(RedirectingURLProtocol.requests(to: "elsewhere.example.net"), 0, "\(status)")
        }
        let underABasePath = URL(string: "https://api.example.com/rakomi/v1/auth/org-invitations/t")!
        XCTAssertTrue(RakomiSessionDelegate.carriesCredentials(URLRequest(url: underABasePath)))
        let elsewhere = URL(string: "https://api.example.com/v1/auth/org-invitations-help")!
        XCTAssertFalse(RakomiSessionDelegate.carriesCredentials(URLRequest(url: elsewhere)))
    }

    func testTheLookupSessionKeepsNoCacheCookiesOrCredentials() async {
        let client = HTTPClient(baseURL: URL(string: "https://api.example.com")!, publishableKey: nil)
        let lookup = await client.anonymousSession
        let main = await client.session
        let config = lookup.configuration
        XCTAssertNil(config.urlCache)
        XCTAssertNil(config.httpCookieStorage)
        XCTAssertFalse(config.httpShouldSetCookies)
        XCTAssertNil(config.urlCredentialStorage)
        XCTAssertEqual(config.requestCachePolicy, .reloadIgnoringLocalAndRemoteCacheData)
        XCTAssertFalse(lookup === main, "the lookup never shares the main session")
    }

    func testAPathCredentialMarkCountsAsCredentials() throws {
        let mutable = try XCTUnwrap((request("GET") as NSURLRequest).mutableCopy() as? NSMutableURLRequest)
        URLProtocol.setProperty(true, forKey: RakomiSessionDelegate.pathCredentialKey, in: mutable)
        XCTAssertTrue(RakomiSessionDelegate.carriesCredentials(mutable as URLRequest))
    }

    func testCredentialClassification() {
        XCTAssertTrue(RakomiSessionDelegate.carriesCredentials(nil))
        XCTAssertTrue(RakomiSessionDelegate.carriesCredentials(request("POST")))
        XCTAssertTrue(RakomiSessionDelegate.carriesCredentials(request("GET", headers: ["authorization": "x"])))
        XCTAssertTrue(RakomiSessionDelegate.carriesCredentials(request("GET", headers: ["Proxy-Authorization": "x"])))
        XCTAssertFalse(RakomiSessionDelegate.carriesCredentials(request("GET")))
        XCTAssertFalse(RakomiSessionDelegate.carriesCredentials(request("HEAD", headers: ["Accept": "*/*"])))
    }
}

/// Answers every request to `api.example.com` with a redirect to
/// `elsewhere.example.net`, and every request there with 200. Counts requests per host.
final class RedirectingURLProtocol: URLProtocol {
    nonisolated(unsafe) static var redirectStatus = 307
    nonisolated(unsafe) private static var counts: [String: Int] = [:]
    private static let lock = NSLock()

    static func reset() {
        lock.lock()
        defer { lock.unlock() }
        counts = [:]
        redirectStatus = 307
    }

    static func requests(to host: String) -> Int {
        lock.lock()
        defer { lock.unlock() }
        return counts[host, default: 0]
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url, let host = url.host else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        Self.lock.lock()
        Self.counts[host, default: 0] += 1
        Self.lock.unlock()

        if host == "api.example.com" {
            let target = URL(string: "https://elsewhere.example.net/collect")!
            let response = HTTPURLResponse(
                url: url,
                statusCode: Self.redirectStatus,
                httpVersion: "HTTP/1.1",
                headerFields: ["Location": target.absoluteString]
            )!
            var next = request
            next.url = target
            client?.urlProtocol(self, wasRedirectedTo: next, redirectResponse: response)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocolDidFinishLoading(self)
            return
        }
        let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
