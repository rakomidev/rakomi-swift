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
        "com.applesauce.app:/cb",
        "com.googleusercontent.apps.123-abc:/oauth2redirect",
        "msauth.com.example.app://auth",
        "org.example.windows:/cb",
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
        "microsoft.windows.camera:/x",
        "Microsoft.Windows.Camera:/x",
        "microsoft.windows.photos.crop:/x",
        "com.microsoft.edge:/x",
        "windows.immersivecontrolpanel:/x",
        "ms-settings.display:/x",
        "com.apple.mobilenotes:/x",
        "x-apple.systempreferences:/x",
        "x-apple-reminderkit.x:/x",
        "com.google.android.gm:/x",
        "android.intent.action:/x",
        "android-app.example:/x",
        "org.chromium.chrome:/x",
        "org.mozilla.firefox:/x",
    ]

    /// Look-alike loopback hosts: a loopback literal as a label prefix of
    /// another host is no loopback host.
    private let lookAlikeLoopback = [
        "http://127.0.0.1.evil.com/cb",
        "http://localhost.evil.com/cb",
        "http://[::1].evil/cb",
        "http://[::ffff:127.0.0.1]/cb",
        "http://127.0.0.1.evil.example/cb",
        "http://localhost.evil/cb",
        "http://127.0.0.1@evil.example/cb",
        "http://localhost@evil.example/cb",
        "http://localhost./cb",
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

    func testALookAlikeLoopbackHostIsRefused() {
        for uri in lookAlikeLoopback {
            XCTAssertNotNil(RedirectURIShape.error(for: uri), uri)
        }
    }

    /// Every vendor namespace and handler prefix the rule lists, not a hand
    /// table: each is refused by the vendor rule, a scheme of another domain
    /// that merely contains one is not.
    func testEveryListedVendorNamespaceAndPrefixIsRefused() {
        XCTAssertFalse(RedirectURIShape.platformSchemeNamespaces.isEmpty)
        XCTAssertFalse(RedirectURIShape.platformSchemeLabelPrefixes.isEmpty)
        for namespace in RedirectURIShape.platformSchemeNamespaces {
            XCTAssertTrue(RedirectURIShape.isPlatformReservedScheme(namespace), namespace)
            XCTAssertTrue(
                RedirectURIShape.error(for: "\(namespace).app:/x")?.contains("vendor") == true,
                namespace
            )
            XCTAssertNil(RedirectURIShape.error(for: "com.example.\(namespace):/x"), namespace)
        }
        for prefix in RedirectURIShape.platformSchemeLabelPrefixes {
            XCTAssertTrue(
                RedirectURIShape.error(for: "\(prefix)x.example:/x")?.contains("vendor") == true,
                prefix
            )
        }
    }

    func testAPlatformVendorSchemeNamesTheVendorRule() {
        XCTAssertTrue(RedirectURIShape.error(for: "microsoft.windows.camera:/x")?.contains("vendor") == true)
    }

    func testThePlatformVendorRuleIsCaseInsensitive() {
        XCTAssertTrue(RedirectURIShape.isPlatformReservedScheme("Microsoft.Windows.Camera"))
        XCTAssertTrue(RedirectURIShape.isPlatformReservedScheme("MS-Settings"))
        XCTAssertFalse(RedirectURIShape.isPlatformReservedScheme("Com.Example.App"))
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
