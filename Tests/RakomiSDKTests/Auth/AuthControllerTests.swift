// Controller-level state machine smoke tests.

import XCTest

@testable import RakomiSDK

final class AuthControllerTests: XCTestCase {

    func testInitialStateIsLoading() async throws {
        let configuration = try RakomiAuthConfiguration(
            publishableKey: "pk_test_t1",
            redirectURI: URL(string: "com.rakomi.test://callback")!,
            apiBaseURL: URL(string: "https://api.rakomi.test")!,
            issuer: testTenantIssuer
        )
        let auth = RakomiAuth(configuration: configuration, adapter: TestAdapter())
        let state = await auth.controller.currentState()
        XCTAssertEqual(state, .loading)
    }

    func testTenantIdParsedFromPublishableKey() throws {
        let cfg = try RakomiAuthConfiguration(
            publishableKey: "pk_live_acme_inc",
            redirectURI: URL(string: "com.example.myapp://callback")!,
            apiBaseURL: URL(string: "https://api.rakomi.test")!,
            issuer: testTenantIssuer
        )
        XCTAssertEqual(cfg.tenantId, "acme_inc")
    }

    /// RFC 8252 §7.2: a claimed `https` redirect is accepted (the app proves
    /// it owns the domain, so the server may reuse stored consent).
    func testRedirectURIClaimedHttpsIsAccepted() throws {
        let cfg = try RakomiAuthConfiguration(
            publishableKey: "pk_test_t1",
            redirectURI: URL(string: "https://app.example.com/oauth/callback")!,
            apiBaseURL: URL(string: "https://api.rakomi.test")!,
            issuer: testTenantIssuer,
            postLogoutRedirectURI: URL(string: "https://app.example.com/oauth/logout")!
        )
        XCTAssertEqual(cfg.redirectURI.absoluteString, "https://app.example.com/oauth/callback")
    }

    func testRedirectURISchemeGuardRejectsHttpAndLocalHttps() {
        for uri in [
            "http://app.example.com/callback",
            "http://127.0.0.1:8080/callback",
            "https://localhost/callback",
            "https://127.0.0.1/callback",
            "https://[::1]/callback",
            "https://user:pw@app.example.com/callback",
        ] {
            XCTAssertThrowsError(
                try RakomiAuthConfiguration(
                    publishableKey: "pk_test_t1",
                    redirectURI: URL(string: uri)!,
                    apiBaseURL: URL(string: "https://api.rakomi.test")!,
                    issuer: testTenantIssuer
                ),
                uri
            ) { error in
                XCTAssertEqual((error as? SdkError)?.redactedMessage, "redirect_uri_scheme_forbidden", uri)
            }
        }
    }

    func testRedirectURIHttpsWithFragmentIsRefused() {
        XCTAssertThrowsError(
            try RakomiAuthConfiguration(
                publishableKey: "pk_test_t1",
                redirectURI: URL(string: "https://app.example.com/callback#x")!,
                apiBaseURL: URL(string: "https://api.rakomi.test")!,
                issuer: testTenantIssuer
            )
        ) { error in
            XCTAssertTrue(
                (error as? SdkError)?.redactedMessage.hasPrefix("redirect_uri_not_registrable") == true
            )
        }
    }

    func testRedirectURISchemeGuardRejectsJavascript() {
        XCTAssertThrowsError(
            try RakomiAuthConfiguration(
                publishableKey: "pk_test_t1",
                redirectURI: URL(string: "javascript://x")!,
                apiBaseURL: URL(string: "https://api.rakomi.test")!,
                issuer: testTenantIssuer
            )
        )
    }

    func testApiBaseURLMustBeHttps() {
        XCTAssertThrowsError(
            try RakomiAuthConfiguration(
                publishableKey: "pk_test_t1",
                redirectURI: URL(string: "com.example.myapp://callback")!,
                apiBaseURL: URL(string: "http://evil.example")!,
                issuer: testTenantIssuer
            )
        )
    }

    func testApiBaseURLLoopbackBypass() {
        XCTAssertNoThrow(
            try RakomiAuthConfiguration(
                publishableKey: "pk_test_t1",
                redirectURI: URL(string: "com.example.myapp://callback")!,
                apiBaseURL: URL(string: "http://localhost:3001")!,
                issuer: testTenantIssuer
            )
        )
        XCTAssertNoThrow(
            try RakomiAuthConfiguration(
                publishableKey: "pk_test_t1",
                redirectURI: URL(string: "com.example.myapp://callback")!,
                apiBaseURL: URL(string: "http://127.0.0.1:3001")!,
                issuer: testTenantIssuer
            )
        )
    }

    func testApiBaseURLLoopbackRegexAnchored() {
        // Regression: an unanchored regex allowed `localhost.evil.com`. Confirm
        // the Swift port rejects this attack vector.
        XCTAssertThrowsError(
            try RakomiAuthConfiguration(
                publishableKey: "pk_test_t1",
                redirectURI: URL(string: "com.example.myapp://callback")!,
                apiBaseURL: URL(string: "http://attacker.localhost.example.com")!,
                issuer: testTenantIssuer
            )
        )
        XCTAssertThrowsError(
            try RakomiAuthConfiguration(
                publishableKey: "pk_test_t1",
                redirectURI: URL(string: "com.example.myapp://callback")!,
                apiBaseURL: URL(string: "http://10.example.com")!,
                issuer: testTenantIssuer
            )
        )
    }

    func testEmptyPublishableKeyRejected() {
        XCTAssertThrowsError(
            try RakomiAuthConfiguration(
                publishableKey: "",
                redirectURI: URL(string: "com.example.myapp://callback")!,
                apiBaseURL: URL(string: "https://api.rakomi.test")!,
                issuer: testTenantIssuer
            )
        )
    }
}
