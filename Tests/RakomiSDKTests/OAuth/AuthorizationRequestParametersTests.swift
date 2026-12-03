// RFC 8707 resource indicators and caller-supplied authorization parameters.
//
// `resource` goes on the authorization and the token request; the caller's
// extra parameters go on the authorization request and can never set or
// override a parameter the SDK sets itself.

import XCTest

@testable import RakomiSDK

/// Records request bodies and answers 200 `{}`.
private final class BodyRecordingURLProtocol: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var bodies: [(URL, String)] = []

    static func reset() {
        lock.lock()
        bodies = []
        lock.unlock()
    }

    static func requests() -> [(URL, String)] {
        lock.lock()
        defer { lock.unlock() }
        return bodies
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url,
            let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])
        else { return }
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
        Self.bodies.append((url, String(decoding: body, as: UTF8.self)))
        Self.lock.unlock()
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

final class AuthorizationRequestParametersTests: XCTestCase {

    private let issuer = URL(string: "https://api.example.test/t/tn_0123456789abcdef0123456789abcdef")!
    private let redirect = URL(string: "com.example.app://callback")!
    private let resource = URL(string: "https://api.app.example")!

    override func setUp() {
        super.setUp()
        BodyRecordingURLProtocol.reset()
    }

    private func configuration(
        resources: [URL] = [],
        extras: [String: String] = [:],
        audience: String? = nil,
        redirectURI: URL? = nil
    ) throws -> RakomiAuthConfiguration {
        try RakomiAuthConfiguration(
            redirectURI: redirectURI ?? redirect,
            apiBaseURL: URL(string: "https://api.example.test")!,
            issuer: issuer,
            clientId: "client_app",
            resources: resources,
            additionalAuthorizationParameters: extras,
            audience: audience
        )
    }

    private func metadata() -> AuthorizationServerMetadata {
        AuthorizationServerMetadata(
            issuer: issuer.absoluteString,
            authorizationEndpoint: URL(string: "https://accounts.example.test/authorize")!,
            tokenEndpoint: URL(string: "https://api.example.test/oauth/token")!,
            revocationEndpoint: nil
        )
    }

    private func queryItems(_ url: URL?) throws -> [URLQueryItem] {
        let url = try XCTUnwrap(url, "no browser was opened")
        return URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
    }

    // MARK: Configuration

    func testAResourceMustBeAnAbsoluteHttpsUriWithoutAFragment() {
        for bad in [
            "http://api.app.example", "https://api.app.example/#frag", "urn:example:api", "/relative",
            "https://api.app.example/v1?tenant=a", "https://user:pw@api.app.example",
        ] {
            XCTAssertThrowsError(try configuration(resources: [URL(string: bad)!]), bad) { error in
                XCTAssertEqual((error as? SdkError)?.redactedMessage, "resource_invalid")
            }
        }
        XCTAssertNoThrow(try configuration(resources: [resource]))
    }

    func testAReservedParameterIsRefusedInTheConfiguration() {
        for key in [
            "response_type", "client_id", "Client_ID", "redirect_uri", "state", "code_challenge",
            "code_challenge_method", "scope", "resource", "request_uri", "audience", "nonce", "id_token_hint",
        ] {
            XCTAssertThrowsError(try configuration(extras: [key: "x"]), key) { error in
                XCTAssertEqual((error as? SdkError)?.redactedMessage, "authorization_parameter_reserved")
            }
        }
        XCTAssertNoThrow(try configuration(extras: ["prompt": "login", "login_hint": "a@example.test"]))
    }

    func testTheCanonicalResourceMatchesTheServersForm() {
        let cases: [(String, String)] = [
            ("https://api.app.example", "https://api.app.example/"),
            ("https://API.App.Example/", "https://api.app.example/"),
            ("https://api.app.example:443/v1/", "https://api.app.example/v1"),
            ("https://api.app.example:8443/v1", "https://api.app.example:8443/v1"),
        ]
        for (raw, expected) in cases {
            XCTAssertEqual(RakomiAuthConfiguration.canonicalResource(URL(string: raw)!), expected, raw)
        }
    }

    func testMoreThanOneResourceIsRefusedAtConstruction() {
        XCTAssertThrowsError(
            try configuration(resources: [resource, URL(string: "https://other.app.example")!])
        ) { error in
            XCTAssertEqual((error as? SdkError)?.redactedMessage, "resource_multiple_unsupported")
        }
    }

    func testOneResourceIsTheDefaultAudience() throws {
        XCTAssertEqual(try configuration(resources: [resource]).audience, "https://api.app.example/")
        XCTAssertEqual(try configuration().audience, "https://api.rakomi.com")
        XCTAssertEqual(try configuration(resources: [resource], audience: "explicit").audience, "explicit")
    }

    // MARK: The authorization request

    /// RFC 8252 §7.2: a claimed `https` redirect is sent as `redirect_uri` and
    /// is the URI the browser session waits for (host and path, not a scheme).
    func testAClaimedHttpsRedirectIsTheBrowserCallback() async throws {
        let claimed = URL(string: "https://app.example.com/oauth/callback")!
        let adapter = TestAdapter()
        let auth = RakomiAuth(
            configuration: try configuration(resources: [resource], redirectURI: claimed),
            adapter: adapter
        )
        await auth.controller.seedAuthorizationServerMetadata(metadata())

        await auth.signInWithBrowser()

        let items = try queryItems(await adapter.lastBrowserURL)
        XCTAssertEqual(items.first { $0.name == "redirect_uri" }?.value, claimed.absoluteString)
        let callback = await adapter.lastCallbackURL
        XCTAssertEqual(callback, claimed)
    }

    func testTheSignInSheetIsEphemeralByDefaultAndConfigurable() async throws {
        let adapter = TestAdapter()
        let auth = RakomiAuth(configuration: try configuration(), adapter: adapter)
        await auth.controller.seedAuthorizationServerMetadata(metadata())
        await auth.signInWithBrowser()
        let byDefault = await adapter.lastPrefersEphemeral
        XCTAssertEqual(byDefault, true)

        let shared = TestAdapter()
        let sharedAuth = RakomiAuth(
            configuration: try RakomiAuthConfiguration(
                redirectURI: redirect,
                apiBaseURL: URL(string: "https://api.example.test")!,
                issuer: issuer,
                clientId: "client_app",
                prefersEphemeralWebBrowserSession: false
            ),
            adapter: shared
        )
        await sharedAuth.controller.seedAuthorizationServerMetadata(metadata())
        await sharedAuth.signIn(withProvider: .google)
        let configured = await shared.lastPrefersEphemeral
        XCTAssertEqual(configured, false)
    }

    func testTheAuthorizationRequestCarriesTheResourceAndTheExtraParameters() async throws {
        let adapter = TestAdapter()
        let auth = RakomiAuth(
            configuration: try configuration(
                resources: [resource],
                extras: ["prompt": "consent", "ui_locales": "pl"]
            ),
            adapter: adapter
        )
        await auth.controller.seedAuthorizationServerMetadata(metadata())

        await auth.signInWithBrowser(additionalParameters: ["prompt": "login", "login_hint": "a@example.test"])

        let items = try queryItems(await adapter.lastBrowserURL)
        XCTAssertEqual(items.filter { $0.name == "resource" }.map(\.value), [resource.absoluteString])
        XCTAssertEqual(items.filter { $0.name == "prompt" }.map(\.value), ["login"], "the call's value wins")
        XCTAssertEqual(items.first { $0.name == "ui_locales" }?.value, "pl")
        XCTAssertEqual(items.first { $0.name == "login_hint" }?.value, "a@example.test")
        for name in ["response_type", "client_id", "redirect_uri", "state", "code_challenge", "scope"] {
            XCTAssertEqual(items.filter { $0.name == name }.count, 1, name)
        }
        XCTAssertEqual(items.first { $0.name == "client_id" }?.value, "client_app")
    }

    func testAReservedParameterOnTheCallIsRefusedAndNoBrowserOpens() async throws {
        let adapter = TestAdapter()
        let auth = RakomiAuth(configuration: try configuration(), adapter: adapter)
        await auth.controller.seedAuthorizationServerMetadata(metadata())
        let recorder = StateCollector()
        let observer = Task { for await s in auth.authStateChanges() { await recorder.record(s) } }
        defer { observer.cancel() }
        try await Task.sleep(nanoseconds: 100_000_000)

        await auth.signInWithBrowser(additionalParameters: ["redirect_uri": "https://evil.example/cb"])
        await auth.signIn(withProvider: .google, additionalParameters: ["STATE": "fixed"])
        try await Task.sleep(nanoseconds: 200_000_000)

        let errors = await recorder.errors
        XCTAssertEqual(
            errors.map(\.redactedMessage),
            ["authorization_parameter_reserved", "authorization_parameter_reserved"]
        )
        let launches = await adapter.browserLaunchCount
        XCTAssertEqual(launches, 0)
    }

    // MARK: The token request

    func testTheTokenRequestCarriesTheResource() async throws {
        let stub = URLSessionConfiguration.ephemeral
        stub.protocolClasses = [BodyRecordingURLProtocol.self]
        let controller = RakomiAuthController(
            configuration: try configuration(resources: [resource]),
            adapter: TestAdapter(),
            jwksSession: URLSession(configuration: stub),
            apiSession: URLSession(configuration: stub)
        )
        await controller.seedAuthorizationServerMetadata(metadata())
        let flow = try await controller.oauthStore.mint()

        _ = try? await SocialAuth(controller: controller).processCallback(
            callbackURL: URL(string: "com.example.app://callback?code=the_code&state=\(flow.state)")!,
            oneTimeId: flow.oneTimeId,
            expectedState: flow.state
        )

        let token = try XCTUnwrap(BodyRecordingURLProtocol.requests().first { $0.0.path == "/oauth/token" })
        XCTAssertTrue(token.1.contains("resource=https%3A%2F%2Fapi.app.example"), token.1)
        XCTAssertTrue(token.1.contains("grant_type=authorization_code"))
        XCTAssertTrue(token.1.contains("client_id=client_app"))
    }

    func testRepeatedFormNamesKeepTheirOrder() {
        XCTAssertEqual(
            HTTPClient.formEncode(pairs: [("resource", "https://a.example"), ("resource", "https://b.example")]),
            "resource=https%3A%2F%2Fa.example&resource=https%3A%2F%2Fb.example"
        )
    }

    // MARK: Names and values cannot smuggle parameters

    func testAValueCannotAddAParameter() async throws {
        let adapter = TestAdapter()
        let auth = RakomiAuth(configuration: try configuration(), adapter: adapter)
        await auth.controller.seedAuthorizationServerMetadata(metadata())
        let smuggled = "a@example.test&state=fixed&client_id=other+x"

        await auth.signInWithBrowser(additionalParameters: ["login_hint": smuggled])

        let items = try queryItems(await adapter.lastBrowserURL)
        XCTAssertEqual(items.filter { $0.name == "state" }.count, 1)
        XCTAssertNotEqual(items.first { $0.name == "state" }?.value, "fixed")
        XCTAssertEqual(items.filter { $0.name == "client_id" }.map(\.value), ["client_app"])
        XCTAssertEqual(items.first { $0.name == "login_hint" }?.value, smuggled, "the value must arrive intact")
    }

    func testANameThatIsNotAPlainParameterNameIsRefused() async throws {
        for name in ["x=1&state", "state ", "", "na\u{00EF}ve", "a#b"] {
            XCTAssertThrowsError(try configuration(extras: [name: "v"]), name) { error in
                XCTAssertEqual((error as? SdkError)?.redactedMessage, "authorization_parameter_invalid")
            }
        }
        let adapter = TestAdapter()
        let auth = RakomiAuth(configuration: try configuration(), adapter: adapter)
        await auth.controller.seedAuthorizationServerMetadata(metadata())
        await auth.signInWithBrowser(additionalParameters: ["x=1&state": "fixed"])
        let launches = await adapter.browserLaunchCount
        XCTAssertEqual(launches, 0)
    }

    func testANameDifferingOnlyInCaseIsSentOnce() async throws {
        let adapter = TestAdapter()
        let auth = RakomiAuth(configuration: try configuration(extras: ["Prompt": "consent"]), adapter: adapter)
        await auth.controller.seedAuthorizationServerMetadata(metadata())

        await auth.signInWithBrowser(additionalParameters: ["prompt": "login"])

        let items = try queryItems(await adapter.lastBrowserURL)
        let prompts = items.filter { $0.name.lowercased() == "prompt" }
        XCTAssertEqual(prompts.map(\.value), ["login"])
    }

    func testTheEndpointsOwnQueryIsKept() async throws {
        let adapter = TestAdapter()
        let auth = RakomiAuth(configuration: try configuration(), adapter: adapter)
        await auth.controller.seedAuthorizationServerMetadata(
            AuthorizationServerMetadata(
                issuer: issuer.absoluteString,
                authorizationEndpoint: URL(string: "https://accounts.example.test/authorize?tenant=t%26x")!,
                tokenEndpoint: URL(string: "https://api.example.test/oauth/token")!,
                revocationEndpoint: nil
            )
        )

        await auth.signInWithBrowser()

        let items = try queryItems(await adapter.lastBrowserURL)
        XCTAssertEqual(items.first?.name, "tenant")
        XCTAssertEqual(items.first?.value, "t&x")
    }
}
