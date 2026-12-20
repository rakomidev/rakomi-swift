import Foundation
import XCTest

@testable import RakomiSDK

#if canImport(Security)
import Security

/// Certificate pinning narrows what default trust accepts: the chain must verify
/// for the host first, then the leaf certificate must match a configured pin.
final class CertificatePinningTests: XCTestCase {
    private func pinning(_ pins: [String]) -> CertificatePinningDelegate {
        CertificatePinningDelegate(allowedFingerprints: pins)
    }

    private func disposition(
        pins: [String],
        anchored: Bool = true,
        serverName: String = PinningTestCertificate.host
    ) throws -> URLSession.AuthChallengeDisposition? {
        let trust = try PinningTestCertificate.serverTrust(anchored: anchored, serverName: serverName)
        return PinningTestCertificate.disposition(
            of: pinning(pins),
            for: PinningTestCertificate.challenge(for: trust)
        )
    }

    func testAVerifiedChainWhoseLeafMatchesAPinIsAccepted() throws {
        XCTAssertEqual(try disposition(pins: [PinningTestCertificate.sha256Hex]), .useCredential)
    }

    func testEveryDocumentedPinFormMatchesTheSameLeaf() throws {
        let forms = [
            PinningTestCertificate.sha256Base64,
            PinningTestCertificate.sha256Hex.uppercased(),
            PinningTestCertificate.sha256ColonHex,
        ]
        for form in forms {
            XCTAssertEqual(try disposition(pins: [form]), .useCredential, form)
        }
    }

    func testAVerifiedChainWhoseLeafMatchesNoPinIsRefused() throws {
        XCTAssertEqual(try disposition(pins: [String(repeating: "ab", count: 32)]), .cancelAuthenticationChallenge)
    }

    func testAMatchingPinDoesNotAcceptAChainThatFailsDefaultTrust() throws {
        // Untrusted chain, and a trusted chain presented for another host name.
        XCTAssertEqual(
            try disposition(pins: [PinningTestCertificate.sha256Hex], anchored: false),
            .cancelAuthenticationChallenge
        )
        XCTAssertEqual(
            try disposition(pins: [PinningTestCertificate.sha256Hex], serverName: "other.example"),
            .cancelAuthenticationChallenge
        )
    }

    func testAChallengeOtherThanServerTrustGetsDefaultHandling() {
        let challenge = PinningTestCertificate.basicAuthChallenge()
        XCTAssertEqual(
            PinningTestCertificate.disposition(of: pinning([PinningTestCertificate.sha256Hex]), for: challenge),
            .performDefaultHandling
        )
    }

    func testFingerprintNormalisation() {
        let hex = PinningTestCertificate.sha256Hex
        XCTAssertEqual(CertificatePinningDelegate.normalise(PinningTestCertificate.sha256Base64), hex)
        XCTAssertEqual(CertificatePinningDelegate.normalise(PinningTestCertificate.sha256ColonHex), hex)
        XCTAssertEqual(CertificatePinningDelegate.normalise("  \(hex.uppercased())\n"), hex)
        // Unpadded base64 is padded before decoding.
        let unpadded = PinningTestCertificate.sha256Base64.replacingOccurrences(of: "=", with: "")
        XCTAssertEqual(CertificatePinningDelegate.normalise(unpadded), hex)
        XCTAssertNil(CertificatePinningDelegate.normalise("not-a-fingerprint"))
        XCTAssertNil(CertificatePinningDelegate.normalise(String(hex.dropLast(2))))
    }
}
#else
/// Certificate pinning needs Security; on a platform without it the suite is
/// reported as skipped instead of silently missing.
final class CertificatePinningTests: XCTestCase {
    func testCertificatePinningNeedsSecurity() throws {
        throw XCTSkip("certificate pinning is not available without Security")
    }
}
#endif
