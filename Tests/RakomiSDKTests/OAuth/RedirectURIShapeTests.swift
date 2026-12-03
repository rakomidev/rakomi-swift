// The redirect URI shape rules, over the same table as the JavaScript and
// Flutter SDKs and the server's registration check.

import XCTest
@testable import RakomiSDK

final class RedirectURIShapeTests: XCTestCase {
    private let accepted = [
        "https://app.example.com/cb",
        "http://127.0.0.1:51234/cb",
        "http://[::1]/cb",
        "http://localhost:3000/cb",
        "com.cre8eve.forkhub:/logout",
        "com.example.app://callback",
        "Com.Example.App:/cb",
    ]

    private let refused = [
        "not a url",
        "https://app.example.com/cb#x",
        "com.example.app:/cb#x",
        "https://*.example.com/cb",
        "http://app.example.com/cb",
        "http://127.0.0.2/cb",
        "myapp:/cb",
        "myapp:",
        "myapp://callback",
        "javascript:alert(1)",
        "data:text/html,x",
        "file:///etc/passwd",
        "com.example.app://",
        "com.example.app:/",
    ]

    func testAcceptsTheRegistrableShapes() {
        for uri in accepted {
            XCTAssertNil(RedirectURIShape.error(for: uri), uri)
        }
    }

    func testRefusesEveryShapeTheServerRefuses() {
        for uri in refused {
            XCTAssertNotNil(RedirectURIShape.error(for: uri), uri)
        }
    }

    func testABareSchemeNamesTheReverseDNSRule() {
        XCTAssertTrue(RedirectURIShape.error(for: "myapp:")?.contains("reverse-DNS") == true)
    }

    func testEveryDenylistedSchemeIsDotlessAndRefused() {
        for scheme in RedirectURIShape.privateUseSchemeDenylist {
            XCTAssertFalse(scheme.contains("."), scheme)
            XCTAssertNotNil(RedirectURIShape.error(for: "\(scheme):/x"), scheme)
        }
    }

    #if !os(tvOS)
    func testABareSchemePostLogoutRedirectIsRefusedByTheConfiguration() {
        XCTAssertThrowsError(
            try RakomiAuthConfiguration(
                redirectURI: URL(string: "com.example.app:/callback")!,
                issuer: testTenantIssuer,
                clientId: "client_app",
                postLogoutRedirectURI: URL(string: "myapp:")!
            )
        ) { error in
            let message = (error as? SdkError)?.redactedMessage ?? ""
            XCTAssertTrue(message.hasPrefix("redirect_uri_not_registrable: "), message)
        }
    }

    func testABareSchemeRedirectIsRefusedByTheConfiguration() {
        XCTAssertThrowsError(
            try RakomiAuthConfiguration(
                redirectURI: URL(string: "myapp://callback")!,
                issuer: testTenantIssuer,
                clientId: "client_app"
            )
        ) { error in
            XCTAssertEqual((error as? SdkError)?.code, .invalidConfig)
        }
    }

    func testAReverseDNSPostLogoutRedirectWithAPathIsAccepted() throws {
        let configuration = try RakomiAuthConfiguration(
            redirectURI: URL(string: "com.example.app:/callback")!,
            issuer: testTenantIssuer,
            clientId: "client_app",
            postLogoutRedirectURI: URL(string: "com.example.app:/logout")!
        )
        XCTAssertEqual(configuration.postLogoutRedirectURI?.absoluteString, "com.example.app:/logout")
    }
    #endif
}
