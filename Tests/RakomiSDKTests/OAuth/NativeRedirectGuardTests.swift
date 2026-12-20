// The native redirect URI guard and the callback check.
//
// A claimed https redirect needs a domain the app can associate (Universal
// Links, App Links): a dotted DNS name on the default port, no user
// information. The URL the browser hands back must be the redirect URI the
// flow sent: the browser matches a private-use callback on its scheme alone.

import XCTest

@testable import RakomiSDK

final class NativeRedirectGuardTests: XCTestCase {

    #if !os(tvOS)
    private func configuration(redirect: String, postLogout: String? = nil) throws -> RakomiAuthConfiguration {
        try RakomiAuthConfiguration(
            redirectURI: try XCTUnwrap(URL(string: redirect), redirect),
            issuer: testTenantIssuer,
            clientId: "client_app",
            postLogoutRedirectURI: try postLogout.map { try XCTUnwrap(URL(string: $0), $0) }
        )
    }

    /// https redirects no app can claim, and look-alikes of a claimed one.
    private let unclaimable = [
        "https://app.example.com:8443/callback",
        "https://app.example.com:443/callback",
        "https://intranet/callback",
        "https://localhost./callback",
        "https://app.localhost/callback",
        "https://10.0.0.1/callback",
        "https://[2001:db8::1]/callback",
        "https://-app.example.com/callback",
        "https://127.0.0.1@evil.example/callback",
        "https://app.example.com@evil.example/callback",
        "https://app.example.com:@evil.example/callback",
    ]

    func testAnUnclaimableHttpsRedirectIsRefused() {
        for uri in unclaimable {
            XCTAssertThrowsError(try configuration(redirect: uri), uri) { error in
                XCTAssertEqual((error as? SdkError)?.redactedMessage, "redirect_uri_scheme_forbidden", uri)
            }
        }
    }

    func testAnUnclaimableHttpsPostLogoutRedirectIsRefused() {
        for uri in unclaimable {
            XCTAssertThrowsError(try configuration(redirect: "com.example.app:/callback", postLogout: uri), uri) {
                error in
                XCTAssertEqual((error as? SdkError)?.redactedMessage, "redirect_uri_scheme_forbidden", uri)
            }
        }
    }

    /// A backslash is a path separator to WHATWG parsers, so
    /// `https://evil.example\@app.example.com` reads as a different host there
    /// than here. Foundation refuses the string or keeps the backslash; either
    /// way no configuration is built.
    func testABackslashInAnHttpsRedirectIsRefused() {
        let raw = "https://evil.example\\@app.example.com/callback"
        guard let url = URL(string: raw) else { return }
        XCTAssertThrowsError(
            try RakomiAuthConfiguration(redirectURI: url, issuer: testTenantIssuer, clientId: "client_app"),
            url.absoluteString
        )
    }

    /// Authority forms a WHATWG parser repairs (extra or missing slashes, an
    /// empty user part) and a percent-encoded host: the React Native and
    /// Flutter guards refuse the same strings. Foundation refuses the string or
    /// the configuration.
    func testARepairedOrNonAsciiAuthorityIsRefused() {
        var checkedByConfiguration = 0
        for raw in [
            "https:///app.example.com/cb",
            "https:app.example.com/cb",
            "https://@app.example.com/cb",
            "https://%61pp.example.com/cb",
        ] {
            // Foundation refusing the string is a refusal too; the configuration
            // check must refuse every string Foundation does parse.
            if let url = URL(string: raw) {
                checkedByConfiguration += 1
                XCTAssertThrowsError(
                    try RakomiAuthConfiguration(redirectURI: url, issuer: testTenantIssuer, clientId: "client_app"),
                    raw
                )
            }
        }
        // Non-vacuity: at least one string reaches the configuration's own guard.
        XCTAssertGreaterThan(
            checkedByConfiguration,
            0,
            "every string was refused by Foundation: the guard was never exercised"
        )
    }

    func testAnUppercaseOrAsciiEncodedInternationalHostIsAccepted() {
        for uri in ["https://EXAMPLE.com/cb", "https://xn--bcher-kva.example/cb"] {
            XCTAssertNoThrow(try configuration(redirect: uri), uri)
        }
    }

    /// A Unicode host is accepted only as Foundation sends it: in its `xn--`
    /// form (an ASCII redirect URI, as the React Native and Flutter guards
    /// require of the string they are given). A Foundation that keeps it
    /// Unicode or refuses the string builds no configuration.
    func testAUnicodeHostIsOnlyAcceptedInItsAsciiForm() {
        guard let url = URL(string: "https://bücher.example/cb") else { return }
        if url.absoluteString == "https://xn--bcher-kva.example/cb" {
            XCTAssertNoThrow(
                try RakomiAuthConfiguration(redirectURI: url, issuer: testTenantIssuer, clientId: "client_app")
            )
        } else {
            XCTAssertThrowsError(
                try RakomiAuthConfiguration(redirectURI: url, issuer: testTenantIssuer, clientId: "client_app")
            )
        }
    }

    func testAClaimableHttpsRedirectIsAccepted() throws {
        for uri in ["https://app.example.com/callback", "https://login.app-1.example.co.uk/oauth/callback"] {
            XCTAssertNoThrow(try configuration(redirect: uri), uri)
        }
    }

    func testTheClaimableNameRule() {
        XCTAssertTrue(RakomiAuthConfiguration.isClaimableDNSName("app.example.com"))
        XCTAssertTrue(RakomiAuthConfiguration.isClaimableDNSName("App.Example.com."))
        for host in [
            "localhost", "localhost.", "a.localhost", "intranet", "127.0.0.1", "::1", "[::1]", "", "a..b", "a.b-",
        ] {
            XCTAssertFalse(RakomiAuthConfiguration.isClaimableDNSName(host), host)
        }
    }
    #endif

    // MARK: The callback

    func testTheCallbackMustMatchTheRedirectURI() throws {
        let custom = try XCTUnwrap(URL(string: "com.example.app:/callback"))
        let https = try XCTUnwrap(URL(string: "https://app.example.com/oauth/callback"))
        let matches: [(String, URL)] = [
            ("com.example.app:/callback?code=c&state=s", custom),
            ("COM.EXAMPLE.APP:/callback?code=c", custom),
            ("https://APP.example.com/oauth/callback?code=c", https),
        ]
        for (raw, redirect) in matches {
            XCTAssertTrue(RedirectURIMatch.matches(try XCTUnwrap(URL(string: raw)), redirectURI: redirect), raw)
        }
        let mismatches: [(String, URL)] = [
            ("com.example.app:/other?code=c", custom),
            ("com.example.app://evil/callback?code=c", custom),
            ("com.example.other:/callback?code=c", custom),
            ("https://evil.example/oauth/callback?code=c", https),
            ("https://app.example.com/oauth/callback/x?code=c", https),
            ("https://app.example.com:8443/oauth/callback?code=c", https),
            ("https://user@app.example.com/oauth/callback?code=c", https),
            ("http://app.example.com/oauth/callback?code=c", https),
        ]
        for (raw, redirect) in mismatches {
            XCTAssertFalse(RedirectURIMatch.matches(try XCTUnwrap(URL(string: raw)), redirectURI: redirect), raw)
        }
    }

    func testACallbackToAnotherPathOfTheSchemeIsRefusedBeforeTheState() async throws {
        let configuration = try RakomiAuthConfiguration(
            redirectURI: URL(string: "com.example.app:/callback")!,
            issuer: testTenantIssuer,
            clientId: "client_app"
        )
        let controller = RakomiAuthController(configuration: configuration, adapter: TestAdapter())
        let flow = try await controller.oauthStore.mint()
        do {
            try await SocialAuth(controller: controller).processCallback(
                callbackURL: URL(string: "com.example.app:/elsewhere?code=c&state=\(flow.state)")!,
                oneTimeId: flow.oneTimeId,
                expectedState: flow.state
            )
            XCTFail("a callback to another path must be refused")
        } catch let error as SdkError {
            XCTAssertEqual(error.redactedMessage, "callback_redirect_mismatch")
            XCTAssertEqual(error.reason, .oauthRedirectMismatch)
        }
        // The refused callback spends the flow: its state and PKCE verifier cannot be used again.
        let stored = await controller.oauthStore.consume(oneTimeId: flow.oneTimeId)
        XCTAssertNil(stored)
    }
}
