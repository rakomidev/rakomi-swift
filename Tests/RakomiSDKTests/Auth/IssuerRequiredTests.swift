// The issuer is explicit. `RakomiAuthConfiguration` takes the exact `iss` of the
// environment and never derives one from `apiBaseURL`: a base URL on a platform
// host (`api.rakomi.com`, localhost) names the platform tenant's issuer, whose
// tokens (dashboard users) must never verify for an app of another environment.
//
// The verification tests run the REAL `JWTVerifier.verify` with the configured
// issuer, over a REAL RS256 keypair, never a hand-written string standing in
// for a signature.

import XCTest

@testable import RakomiSDK

#if canImport(Security)
import Security
#endif

final class IssuerRequiredTests: XCTestCase {

    private let tenantIssuer = URL(string: "https://api.rakomi.com/t/tn_abc123")!
    private let platformIssuer = "https://api.rakomi.com"

    private func configuration(apiBaseURL: String, issuer: URL) throws -> RakomiAuthConfiguration {
        try RakomiAuthConfiguration(
            publishableKey: "pk_test_issuer_required",
            redirectURI: URL(string: "com.example.myapp://callback")!,
            apiBaseURL: URL(string: apiBaseURL)!,
            issuer: issuer
        )
    }

    // MARK: - The configured issuer is used verbatim

    func testConfiguredIssuerIsUsedVerbatimForPlatformAndLocalBaseURLs() throws {
        for base in [
            "https://api.rakomi.com", "https://accounts.rakomi.com", "http://localhost:3001",
            "http://127.0.0.1:3001", "https://tenant-a.example.com",
        ] {
            let config = try configuration(apiBaseURL: base, issuer: tenantIssuer)
            XCTAssertEqual(config.issuer, tenantIssuer, base)
        }
    }

    func testIssuerIsNotNormalisedOrDerived() throws {
        let slashed = URL(string: "https://login.example.test/env/")!
        let config = try configuration(apiBaseURL: "https://api.rakomi.com", issuer: slashed)
        XCTAssertEqual(config.issuer.absoluteString, "https://login.example.test/env/")
    }

    func testInsecureIssuerIsRefused() {
        XCTAssertThrowsError(
            try configuration(apiBaseURL: "https://api.rakomi.com", issuer: URL(string: "http://login.example.test")!)
        ) { error in
            XCTAssertEqual((error as? SdkError)?.errorMessage, "issuer_must_be_https")
        }
    }

    /// The initializer has no default issuer: nothing in it can fall back to a platform
    /// constant or derive one from `apiBaseURL`.
    func testSourceHasNoDefaultOrDerivedIssuer() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
        let source = try String(
            contentsOf: root.appendingPathComponent("Sources/RakomiSDK/Auth/RakomiAuthConfiguration.swift"),
            encoding: .utf8
        )
        XCTAssertTrue(source.contains("issuer: URL,"), "issuer must be a required parameter")
        XCTAssertFalse(source.contains("issuer: URL?"), "issuer must not be optional")
        XCTAssertFalse(source.contains("deriveDefaultIssuer"))
        XCTAssertFalse(source.contains("kRakomiPlatformIssuerDefault"))
        XCTAssertFalse(source.contains("isPlatformHost"))
    }

    // MARK: - Verification against the configured issuer

    func testAcceptsTokenIssuedForTheConfiguredIssuer() throws {
        let fixture = try SignedIssuerFixture(kid: "kid-tenant")
        let config = try configuration(apiBaseURL: "https://api.rakomi.com", issuer: tenantIssuer)
        let token = fixture.sign(iss: tenantIssuer.absoluteString, aud: "https://api.rakomi.com")
        let verified = try JWTVerifier.verify(
            token: token,
            jwks: fixture.jwks,
            expectedIssuer: config.issuer,
            expectedAudience: "https://api.rakomi.com"
        )
        XCTAssertEqual(verified.user.id, "user-1")
    }

    /// A platform-issued token (dashboard user), signed by the same key, is refused by an
    /// app configured for a tenant environment, even though `apiBaseURL` is the platform host.
    func testRejectsPlatformIssuedTokenForTenantConfiguredIssuer() throws {
        let fixture = try SignedIssuerFixture(kid: "kid-platform")
        let config = try configuration(apiBaseURL: "https://api.rakomi.com", issuer: tenantIssuer)
        let token = fixture.sign(iss: platformIssuer, aud: "https://api.rakomi.com")
        XCTAssertThrowsError(
            try JWTVerifier.verify(
                token: token,
                jwks: fixture.jwks,
                expectedIssuer: config.issuer,
                expectedAudience: "https://api.rakomi.com"
            )
        ) { err in
            XCTAssertEqual((err as? SdkError)?.reason, .oauthStateMismatch)
        }
    }

    func testRejectsTokenOfAnotherTenantOnLocalhostBaseURL() throws {
        let fixture = try SignedIssuerFixture(kid: "kid-other")
        let config = try configuration(apiBaseURL: "http://localhost:3001", issuer: tenantIssuer)
        let token = fixture.sign(iss: "https://api.rakomi.com/t/tn_other", aud: "https://api.rakomi.com")
        XCTAssertThrowsError(
            try JWTVerifier.verify(
                token: token,
                jwks: fixture.jwks,
                expectedIssuer: config.issuer,
                expectedAudience: "https://api.rakomi.com"
            )
        ) { err in
            XCTAssertEqual((err as? SdkError)?.reason, .oauthStateMismatch)
        }
    }

    // MARK: - Discovery origin only picks where the document is fetched from

    func testDiscoveryOriginClassifiesHostsOnLabelBoundary() {
        let base = URL(string: "https://api.rakomi.com")!
        XCTAssertEqual(IssuerDiscovery.discoveryOrigin(for: tenantIssuer, apiBaseURL: base), base)
        XCTAssertNil(
            IssuerDiscovery.discoveryOrigin(for: URL(string: "https://evilrakomi.com/t/x")!, apiBaseURL: base)
        )
        XCTAssertNil(
            IssuerDiscovery.discoveryOrigin(for: URL(string: "https://rakomi.com.evil.net/t/x")!, apiBaseURL: base)
        )
    }
}

// MARK: - Fixture: a real RSA-2048 keypair + matching JWKS + a real RS256 signer

/// A locally-generated RSA-2048 keypair, its JWKS document, and a signer for well-formed access
/// tokens — used above so the should-PASS/should-FAIL pair is driven through the REAL
/// `JWTVerifier.verify` (and its real `SecKeyVerifySignature` call), not a hand-written string
/// standing in for a signature.
private struct SignedIssuerFixture {
    let jwks: JWKSet
    private let privateKey: SecKey
    private let kid: String

    init(kid: String) throws {
        self.kid = kid
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
        ]
        var genError: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attrs as CFDictionary, &genError) else {
            throw genError!.takeRetainedValue() as Error
        }
        self.privateKey = privateKey
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw SdkError(code: .invalidConfig, reason: .invalidCredentials, errorMessage: "test_pubkey_missing")
        }
        var repError: Unmanaged<CFError>?
        guard
            let externalRepresentation = SecKeyCopyExternalRepresentation(publicKey, &repError) as Data?
        else {
            throw repError!.takeRetainedValue() as Error
        }
        let (n, e) = try Self.parsePKCS1RSAPublicKey(externalRepresentation)
        let jwk = JWK(
            kty: "RSA",
            kid: kid,
            use: "sig",
            alg: "RS256",
            n: Self.base64URLEncode(n),
            e: Self.base64URLEncode(e)
        )
        self.jwks = JWKSet(keys: [jwk])
    }

    /// Sign a well-formed RS256 access token with the given claims — a real signature over a real
    /// keypair, verifiable by `JWTVerifier.verify` exactly as a real access token would be.
    func sign(iss: String, aud: String, sub: String = "user-1", expiresIn: TimeInterval = 900) -> String {
        let now = Date()
        let header: [String: String] = ["alg": "RS256", "typ": "at+jwt", "kid": kid]
        let payload: [String: Any] = [
            "iss": iss,
            "aud": aud,
            "sub": sub,
            "iat": Int(now.timeIntervalSince1970),
            "exp": Int(now.addingTimeInterval(expiresIn).timeIntervalSince1970),
        ]
        // swiftlint:disable:next force_try — test-only, a fixed literal shape that always encodes.
        let headerB64 = Self.base64URLEncode(
            try! JSONSerialization.data(withJSONObject: header, options: [.sortedKeys])
        )
        let payloadB64 = Self.base64URLEncode(
            try! JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
        )
        let signingInput = "\(headerB64).\(payloadB64)"
        var sigError: Unmanaged<CFError>?
        guard
            let signature = SecKeyCreateSignature(
                privateKey,
                .rsaSignatureMessagePKCS1v15SHA256,
                Data(signingInput.utf8) as CFData,
                &sigError
            ) as Data?
        else {
            // Test-only fixture — a signing failure here is a test-environment defect, not a
            // production code path, so a fatal error surfaces it immediately rather than producing
            // a token this fixture's own callers cannot use.
            fatalError("SecKeyCreateSignature failed in test fixture: \(String(describing: sigError))")
        }
        return "\(signingInput).\(Self.base64URLEncode(signature))"
    }

    /// Minimal ASN.1 DER reader for `SEQUENCE { INTEGER n, INTEGER e }` — the exact shape
    /// `JWK.encodeRSAPublicKeyPKCS1` (production code, `Internal/JWKSCache.swift`) produces and
    /// `SecKeyCopyExternalRepresentation` returns for an RSA public key on Apple platforms. Strips a
    /// leading `0x00` sign-padding byte per RFC 7517 §4 (unsigned big-endian integers).
    private static func parsePKCS1RSAPublicKey(_ der: Data) throws -> (n: Data, e: Data) {
        let bytes = [UInt8](der)
        var index = 0

        func readLength() throws -> Int {
            guard index < bytes.count else { throw asn1Error() }
            let first = bytes[index]
            index += 1
            if first & 0x80 == 0 { return Int(first) }
            let numBytes = Int(first & 0x7f)
            var length = 0
            for _ in 0..<numBytes {
                guard index < bytes.count else { throw asn1Error() }
                length = (length << 8) | Int(bytes[index])
                index += 1
            }
            return length
        }

        func readTLV(expectedTag: UInt8) throws -> Data {
            guard index < bytes.count, bytes[index] == expectedTag else { throw asn1Error() }
            index += 1
            let length = try readLength()
            guard index + length <= bytes.count else { throw asn1Error() }
            let value = Data(bytes[index..<(index + length)])
            index += length
            return value
        }

        guard index < bytes.count, bytes[index] == 0x30 else { throw asn1Error() }  // SEQUENCE
        index += 1
        _ = try readLength()
        var n = try readTLV(expectedTag: 0x02)  // INTEGER modulus
        var e = try readTLV(expectedTag: 0x02)  // INTEGER exponent
        if n.first == 0x00 { n = n.dropFirst() }
        if e.first == 0x00 { e = e.dropFirst() }
        return (n, e)
    }

    private static func asn1Error() -> Error {
        SdkError(code: .invalidConfig, reason: .invalidCredentials, errorMessage: "test_asn1_parse_failed")
    }

    private static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
