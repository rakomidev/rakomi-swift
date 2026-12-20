import Foundation
import XCTest

@testable import RakomiSDK

#if canImport(Security)
import Security

/// The session delegate passes server-trust challenges to certificate pinning
/// only when pins are set, and a session the SDK built is ended with its owner.
final class SessionDelegateTests: XCTestCase {
    private func untrustedChallenge() throws -> URLAuthenticationChallenge {
        PinningTestCertificate.challenge(for: try PinningTestCertificate.serverTrust(anchored: false))
    }

    private func disposition(
        of delegate: RakomiSessionDelegate,
        for challenge: URLAuthenticationChallenge
    ) -> URLSession.AuthChallengeDisposition? {
        PinningTestCertificate.disposition(of: delegate, for: challenge)
    }

    func testWithoutPinsAServerTrustChallengeGetsDefaultHandling() throws {
        let delegate = RakomiSessionDelegate(pinning: nil)
        XCTAssertEqual(disposition(of: delegate, for: try untrustedChallenge()), .performDefaultHandling)
    }

    func testWithPinsAServerTrustChallengeGoesToPinning() throws {
        let delegate = RakomiSessionDelegate(
            pinning: CertificatePinningDelegate(allowedFingerprints: [String(repeating: "ab", count: 32)])
        )
        // Pinning evaluates the chain first and cancels an untrusted one, where default
        // handling would have left the decision to URLSession.
        XCTAssertEqual(disposition(of: delegate, for: try untrustedChallenge()), .cancelAuthenticationChallenge)
    }

    func testASessionTheClientBuiltIsEndedWithTheClient() async throws {
        weak var delegate: URLSessionDelegate?
        do {
            let client = HTTPClient(baseURL: URL(string: "https://api.example.com")!, publishableKey: nil)
            delegate = await client.session.delegate
            XCTAssertNotNil(delegate)
        }
        try await waitUntil { delegate == nil }
        XCTAssertNil(delegate, "the session kept its delegate after its client was released")
    }

    func testASessionPassedInIsNotEndedWithTheClient() async throws {
        let session = makeRakomiURLSession(certificateFingerprints: nil)
        weak var delegate: URLSessionDelegate? = session.delegate
        do {
            _ = HTTPClient(baseURL: URL(string: "https://api.example.com")!, publishableKey: nil, session: session)
        }
        try await Task.sleep(nanoseconds: 200_000_000)
        XCTAssertNotNil(delegate)
        session.finishTasksAndInvalidate()
    }

    func testAKeySetSessionTheControllerBuiltIsEndedWithTheController() async throws {
        weak var delegate: URLSessionDelegate?
        do {
            let configuration = try RakomiAuthConfiguration(
                redirectURI: URL(string: "com.example.app:/callback")!,
                issuer: testTenantIssuer,
                clientId: "client_app"
            )
            let controller = RakomiAuthController(configuration: configuration, adapter: TestAdapter())
            delegate = await controller.jwksCache.session.delegate
            XCTAssertNotNil(delegate)
        }
        try await waitUntil { delegate == nil }
        XCTAssertNil(delegate, "the key-set session kept its delegate after its controller was released")
    }

    private func waitUntil(_ condition: () -> Bool) async throws {
        for _ in 0..<100 where !condition() {
            try await Task.sleep(nanoseconds: 20_000_000)
        }
    }
}

#endif
