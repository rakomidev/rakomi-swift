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
        for key in Array(RakomiAuthConfiguration.reservedAuthorizationParameters) + ["Client_ID", "Max_Age", "PROMPT"] {
            XCTAssertThrowsError(try configuration(extras: [key: "x"]), key) { error in
                XCTAssertEqual((error as? SdkError)?.redactedMessage, "authorization_parameter_reserved")
            }
        }
        XCTAssertNoThrow(try configuration(extras: ["ui_locales": "pl", "login_hint": "a@example.test"]))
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
                extras: ["login_hint": "configured@example.test", "ui_locales": "pl"]
            ),
            adapter: adapter
        )
        await auth.controller.seedAuthorizationServerMetadata(metadata())

        await auth.signInWithBrowser(additionalParameters: ["login_hint": "a@example.test"])

        let items = try queryItems(await adapter.lastBrowserURL)
        XCTAssertEqual(items.filter { $0.name == "resource" }.map(\.value), [resource.absoluteString])
        XCTAssertEqual(
            items.filter { $0.name == "login_hint" }.map(\.value),
            ["a@example.test"],
            "the call's value wins"
        )
        XCTAssertEqual(items.first { $0.name == "ui_locales" }?.value, "pl")
        XCTAssertEqual(items.first { $0.name == "login_hint" }?.value, "a@example.test")
        for name in ["response_type", "client_id", "redirect_uri", "state", "nonce", "code_challenge", "scope"] {
            XCTAssertEqual(items.filter { $0.name == name }.count, 1, name)
        }
        XCTAssertEqual(items.first { $0.name == "client_id" }?.value, "client_app")
        // OpenID Connect Core §3.1.2.1: 32 random bytes, base64url without padding.
        let nonce = try XCTUnwrap(items.first { $0.name == "nonce" }?.value)
        XCTAssertEqual(nonce.count, 43)
        XCTAssertNil(nonce.range(of: "[^A-Za-z0-9_-]", options: .regularExpression))
        XCTAssertNotEqual(nonce, items.first { $0.name == "state" }?.value)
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
        // max_age (and acr_values, prompt) only through AuthenticationRequest: never sent unchecked.
        await auth.signInWithBrowser(additionalParameters: ["max_age": "600"])
        try await Task.sleep(nanoseconds: 200_000_000)

        let errors = await recorder.errors
        XCTAssertEqual(
            errors.map(\.redactedMessage),
            [
                "authorization_parameter_reserved", "authorization_parameter_reserved",
                "authorization_parameter_reserved",
            ]
        )
        let launches = await adapter.browserLaunchCount
        XCTAssertEqual(launches, 0)
    }

    // MARK: acr_values, prompt and max_age

    func testTheAuthenticationRequestAddsAcrValuesPromptAndMaxAge() async throws {
        let adapter = TestAdapter()
        let auth = RakomiAuth(configuration: try configuration(), adapter: adapter)
        await auth.controller.seedAuthorizationServerMetadata(metadata())

        await auth.signInWithBrowser(
            authentication: AuthenticationRequest(acrValues: ["aal2", "aal1"], prompt: "login", maxAge: 0)
        )

        let opened = await adapter.lastBrowserURL
        let url = try XCTUnwrap(opened)
        XCTAssertTrue(url.absoluteString.contains("acr_values=aal2%20aal1"), url.absoluteString)
        let items = try queryItems(url)
        XCTAssertEqual(items.filter { $0.name == "acr_values" }.map(\.value), ["aal2 aal1"])
        XCTAssertEqual(items.filter { $0.name == "prompt" }.map(\.value), ["login"])
        XCTAssertEqual(items.filter { $0.name == "max_age" }.map(\.value), ["0"])
    }

    func testUnsetOrEmptyAuthenticationValuesAreNotSent() async throws {
        for authentication in [nil, AuthenticationRequest(), AuthenticationRequest(acrValues: [" "], prompt: "")] {
            let adapter = TestAdapter()
            let auth = RakomiAuth(configuration: try configuration(), adapter: adapter)
            await auth.controller.seedAuthorizationServerMetadata(metadata())
            await auth.signIn(withProvider: .google, authentication: authentication)
            let names = Set(try queryItems(await adapter.lastBrowserURL).map(\.name))
            XCTAssertTrue(names.isDisjoint(with: ["acr_values", "prompt", "max_age"]), "\(names)")
        }
    }

    func testMaxAgeMustBeANonNegativeSafeInteger() {
        XCTAssertNil(AuthenticationRequest(maxAge: -1).parameters())
        XCTAssertNil(AuthenticationRequest(maxAge: 9_007_199_254_740_992).parameters())
        XCTAssertNil(AuthenticationRequest(maxAge: Int.max).parameters())
        XCTAssertEqual(
            AuthenticationRequest(maxAge: 9_007_199_254_740_991).parameters()?["max_age"],
            "9007199254740991"
        )
    }

    func testMaxAgeWithoutTheOpenIdScopeIsRefusedAndNoBrowserOpens() async throws {
        let adapter = TestAdapter()
        let configuration = try RakomiAuthConfiguration(
            redirectURI: redirect,
            apiBaseURL: URL(string: "https://api.example.test")!,
            issuer: issuer,
            clientId: "client_app",
            scope: "profile email"
        )
        let auth = RakomiAuth(configuration: configuration, adapter: adapter)
        await auth.controller.seedAuthorizationServerMetadata(metadata())
        let recorder = StateCollector()
        let observer = Task { for await s in auth.authStateChanges() { await recorder.record(s) } }
        defer { observer.cancel() }
        try await Task.sleep(nanoseconds: 100_000_000)

        await auth.signInWithBrowser(authentication: AuthenticationRequest(maxAge: 60))
        try await Task.sleep(nanoseconds: 200_000_000)

        let errors = await recorder.errors
        XCTAssertEqual(errors.map(\.redactedMessage), ["max_age_requires_openid"])
        let launches = await adapter.browserLaunchCount
        XCTAssertEqual(launches, 0)
    }

    func testANegativeMaxAgeIsRefusedAndNoBrowserOpens() async throws {
        let adapter = TestAdapter()
        let auth = RakomiAuth(configuration: try configuration(), adapter: adapter)
        await auth.controller.seedAuthorizationServerMetadata(metadata())
        let recorder = StateCollector()
        let observer = Task { for await s in auth.authStateChanges() { await recorder.record(s) } }
        defer { observer.cancel() }
        try await Task.sleep(nanoseconds: 100_000_000)

        await auth.signInWithBrowser(authentication: AuthenticationRequest(maxAge: -1))
        try await Task.sleep(nanoseconds: 200_000_000)

        let errors = await recorder.errors
        XCTAssertEqual(errors.map(\.redactedMessage), ["max_age_invalid"])
        let launches = await adapter.browserLaunchCount
        XCTAssertEqual(launches, 0)
    }

    func testPromptNoneCannotBeCombinedWithAnotherValue() {
        for prompt in ["none login", "consent none", " none  select_account "] {
            let request = AuthenticationRequest(prompt: prompt)
            XCTAssertNil(request.parameters(), prompt)
            XCTAssertEqual(request.invalidReason, "prompt_invalid", prompt)
        }
        XCTAssertEqual(AuthenticationRequest(prompt: "none").parameters()?["prompt"], "none")
        XCTAssertEqual(AuthenticationRequest(prompt: " login   consent ").parameters()?["prompt"], "login consent")
    }

    func testValuesAreSeparatedByExactlyTheCharactersJavaScriptWhitespaceMatches() {
        // WhiteSpace and LineTerminator of ECMAScript: what \s matches in the
        // JavaScript and Dart SDKs.
        let javascriptWhitespace = Set<UInt32>(
            [0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0xA0, 0x1680] + Array(0x2000...0x200A)
                + [0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF]
        )
        for code in UInt32(0)...0xFFFF {
            guard let scalar = Unicode.Scalar(code) else { continue }
            let c = String(Character(scalar))
            let label = String(format: "U+%04X", code)
            let sent = AuthenticationRequest(acrValues: ["aal2\(c)aal1"], prompt: "login\(c)consent").parameters()
            if javascriptWhitespace.contains(code) {
                XCTAssertEqual(sent?["prompt"], "login consent", label)
                XCTAssertEqual(sent?["acr_values"], "aal2 aal1", label)
            } else {
                XCTAssertEqual(sent?["prompt"], "login\(c)consent", label)
                XCTAssertEqual(sent?["acr_values"], "aal2\(c)aal1", label)
            }
        }
        // U+FEFF separates, U+0085 does not: none with U+0085 is one unknown
        // value, not none with another.
        XCTAssertEqual(AuthenticationRequest(prompt: "none\u{FEFF}login").invalidReason, "prompt_invalid")
        XCTAssertNil(AuthenticationRequest(prompt: "none\u{0085}login").invalidReason)
    }

    func testPromptNoneWithAnotherValueIsRefusedAndNoBrowserOpens() async throws {
        let adapter = TestAdapter()
        let auth = RakomiAuth(configuration: try configuration(), adapter: adapter)
        await auth.controller.seedAuthorizationServerMetadata(metadata())
        let recorder = StateCollector()
        let observer = Task { for await s in auth.authStateChanges() { await recorder.record(s) } }
        defer { observer.cancel() }
        try await Task.sleep(nanoseconds: 100_000_000)

        await auth.signInWithBrowser(authentication: AuthenticationRequest(prompt: "none login"))
        try await Task.sleep(nanoseconds: 200_000_000)

        let errors = await recorder.errors
        XCTAssertEqual(errors.map(\.redactedMessage), ["prompt_invalid"])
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
        let auth = RakomiAuth(configuration: try configuration(extras: ["Login_Hint": "configured"]), adapter: adapter)
        await auth.controller.seedAuthorizationServerMetadata(metadata())

        await auth.signInWithBrowser(additionalParameters: ["login_hint": "call"])

        let items = try queryItems(await adapter.lastBrowserURL)
        let hints = items.filter { $0.name.lowercased() == "login_hint" }
        XCTAssertEqual(hints.map(\.value), ["call"])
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
