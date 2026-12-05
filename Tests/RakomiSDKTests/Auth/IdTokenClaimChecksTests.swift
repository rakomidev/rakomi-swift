// The code exchange's ID token beyond signature, `iss` and `aud`
// (OpenID Connect Core §3.1.3.7): `exp` is required, `azp` must name the
// client when `aud` names more than one party, and `sub` must be the access
// token's. When either token fails, the refresh token the server already
// issued is revoked and nothing is stored.

import CryptoKit
import Foundation
import XCTest

@testable import RakomiSDK

/// Serves the JWKS, answers 200 `{}` to everything else and records each
/// request's URL and form body.
private final class ClaimChecksURLProtocol: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var jwks = Data()
    nonisolated(unsafe) private static var seen: [(URL, String)] = []

    static func reset(jwks: Data) {
        lock.lock()
        self.jwks = jwks
        seen = []
        lock.unlock()
    }

    static func requests() -> [(URL, String)] {
        lock.lock()
        defer { lock.unlock() }
        return seen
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
                let read = stream.read(&buffer, maxLength: buffer.count)
                if read <= 0 { break }
                body.append(buffer, count: read)
            }
            stream.close()
        }
        Self.lock.lock()
        Self.seen.append((url, String(decoding: body, as: UTF8.self)))
        let answer = url.path.hasSuffix("jwks.json") ? Self.jwks : Data("{}".utf8)
        Self.lock.unlock()
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: answer)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

/// `TestAdapter` whose Keychain refuses every write of the refresh token.
private actor RefreshWriteFailsAdapter: RakomiNativeAdapter {
    let inner = TestAdapter()

    func storageRead(key: String) async -> String? { await inner.storageRead(key: key) }
    func storageWrite(key: String, value: String) async -> StorageWriteResult {
        if key.contains("refresh") {
            return .failed(SdkError(code: .storageError, reason: .unknown, errorMessage: "keychain_write_failed"))
        }
        return await inner.storageWrite(key: key, value: value)
    }
    func storageDelete(key: String) async { await inner.storageDelete(key: key) }
    func storageDeleteAll(prefix: String) async { await inner.storageDeleteAll(prefix: prefix) }
    func storageHas(key: String) async -> Bool { await inner.storageHas(key: key) }
    func userDefaultsRead(key: String) async -> String? { await inner.userDefaultsRead(key: key) }
    func userDefaultsWrite(key: String, value: String) async { await inner.userDefaultsWrite(key: key, value: value) }
    func userDefaultsDelete(key: String) async { await inner.userDefaultsDelete(key: key) }
    func launchSystemBrowser(url: URL, callbackURL: URL, prefersEphemeral: Bool) async -> BrowserAuthSessionResult {
        .cancelled
    }
    func biometricAvailable() async -> Bool { true }
    func requestBiometric(reason: String) async -> BiometricResult { .success }
    func supportsNativePasskey() async -> Bool { false }
    nonisolated var connectivityStream: AsyncStream<ConnectivityState> { inner.connectivityStream }
    nonisolated var lifecycleStream: AsyncStream<AppLifecycleEvent> { inner.lifecycleStream }
    nonisolated func now() -> Date { Date() }
}

final class IdTokenClaimChecksTests: XCTestCase {
    private let issuer = "https://auth.claims.test"
    private let clientId = "client_app"
    private let audience = "https://api.rakomi.com"
    private let key = P256.Signing.PrivateKey()

    private static func b64url(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func jwks() throws -> Data {
        let point = key.publicKey.x963Representation
        let jwk: [String: String] = [
            "kty": "EC", "kid": "k1", "use": "sig", "alg": "ES256", "crv": "P-256",
            "x": Self.b64url(point.subdata(in: 1..<33)),
            "y": Self.b64url(point.subdata(in: 33..<65)),
        ]
        return try JSONSerialization.data(withJSONObject: ["keys": [jwk]])
    }

    private func token(_ overrides: [String: Any?]) throws -> String {
        let now = Date().timeIntervalSince1970
        var claims: [String: Any] = ["iss": issuer, "sub": "user_1", "aud": clientId, "iat": now, "exp": now + 600]
        for (name, value) in overrides { claims[name] = value }
        let header = try JSONSerialization.data(withJSONObject: ["alg": "ES256", "kid": "k1", "typ": "JWT"])
        let payload = try JSONSerialization.data(withJSONObject: claims)
        let input = "\(Self.b64url(header)).\(Self.b64url(payload))"
        let signature = try key.signature(for: Data(input.utf8)).rawRepresentation
        return "\(input).\(Self.b64url(signature))"
    }

    private func accessToken(sub: String = "user_1") throws -> String {
        try token(["aud": audience, "sub": sub])
    }

    private func makeController(storage: any RakomiNativeAdapter) async throws -> RakomiAuthController {
        ClaimChecksURLProtocol.reset(jwks: try jwks())
        let configuration = try RakomiAuthConfiguration(
            redirectURI: URL(string: "com.example.app://callback")!,
            apiBaseURL: URL(string: issuer)!,
            issuer: URL(string: issuer)!,
            jwksURL: URL(string: "https://keys.claims.test/jwks.json")!,
            clientId: clientId,
            audience: audience
        )
        let stub = URLSessionConfiguration.ephemeral
        stub.protocolClasses = [ClaimChecksURLProtocol.self]
        let controller = RakomiAuthController(
            configuration: configuration,
            adapter: storage,
            jwksSession: URLSession(configuration: stub),
            apiSession: URLSession(configuration: stub)
        )
        await controller.seedAuthorizationServerMetadata(
            AuthorizationServerMetadata(
                issuer: issuer,
                authorizationEndpoint: URL(string: "https://auth.claims.test/authorize")!,
                tokenEndpoint: URL(string: "https://auth.claims.test/oauth/token")!,
                revocationEndpoint: URL(string: "https://auth.claims.test/oauth/revoke")!
            )
        )
        return controller
    }

    /// Signs in with `idToken` and asserts it is refused with `message`, the
    /// refresh token is revoked and nothing is stored.
    private func assertRefused(
        accessToken: String? = nil,
        idToken: String,
        message: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async throws {
        let storage = TestAdapter()
        let controller = try await makeController(storage: storage)
        do {
            try await controller.completeSignIn(
                accessToken: try accessToken ?? self.accessToken(),
                refreshToken: "rt_issued",
                expiresIn: 600,
                oauthClientId: clientId,
                idToken: idToken
            )
            XCTFail("the sign-in must fail", file: file, line: line)
        } catch let err as SdkError {
            XCTAssertEqual(err.redactedMessage, message, file: file, line: line)
        }
        let revocations = ClaimChecksURLProtocol.requests().filter { $0.0.path == "/oauth/revoke" }
        XCTAssertEqual(revocations.count, 1, "the issued refresh token must be revoked", file: file, line: line)
        XCTAssertTrue(revocations.first?.1.contains("token=rt_issued") == true, file: file, line: line)
        XCTAssertTrue(revocations.first?.1.contains("client_id=client_app") == true, file: file, line: line)
        let stored = await storage.storageSnapshot()
        XCTAssertTrue(stored.isEmpty, "nothing of the session may be stored: \(stored.keys)", file: file, line: line)
    }

    func testAnIdTokenWithTheSameSubjectIsKept() async throws {
        let storage = TestAdapter()
        let controller = try await makeController(storage: storage)
        let idToken = try token([:])
        try await controller.completeSignIn(
            accessToken: try accessToken(),
            refreshToken: "rt_issued",
            expiresIn: 600,
            oauthClientId: clientId,
            idToken: idToken
        )
        let kept = await storage.storageRead(key: StorageKeys.idToken(tenantId: controller.configuration.tenantId))
        XCTAssertEqual(kept, idToken)
        XCTAssertFalse(ClaimChecksURLProtocol.requests().contains { $0.0.path == "/oauth/revoke" })
    }

    func testAnIdTokenOfAnotherSubjectIsRefused() async throws {
        try await assertRefused(idToken: try token(["sub": "user_2"]), message: "id_token_sub_mismatch")
    }

    func testAnIdTokenWithoutSubjectIsRefused() async throws {
        try await assertRefused(idToken: try token(["sub": nil]), message: "id_token_sub_mismatch")
    }

    func testAnIdTokenWithoutExpiryIsRefused() async throws {
        try await assertRefused(idToken: try token(["exp": nil]), message: "id_token_exp_missing")
    }

    func testAnAzpOfAnotherClientIsRefusedForASingleAudience() async throws {
        try await assertRefused(idToken: try token(["azp": "other_client"]), message: "id_token_azp_mismatch")
    }

    func testSeveralAudiencesNeedAnAzpNamingTheClient() async throws {
        let audiences = [clientId, "other_client"]
        try await assertRefused(idToken: try token(["aud": audiences]), message: "id_token_azp_mismatch")
        try await assertRefused(
            idToken: try token(["aud": audiences, "azp": "other_client"]),
            message: "id_token_azp_mismatch"
        )
        let storage = TestAdapter()
        let controller = try await makeController(storage: storage)
        try await controller.completeSignIn(
            accessToken: try accessToken(),
            refreshToken: "rt_issued",
            expiresIn: 600,
            oauthClientId: clientId,
            idToken: try token(["aud": audiences, "azp": clientId])
        )
    }

    func testAFailedRefreshTokenWriteStoresNoIdToken() async throws {
        let storage = RefreshWriteFailsAdapter()
        let controller = try await makeController(storage: storage)
        try await controller.completeSignIn(
            accessToken: try accessToken(),
            refreshToken: "rt_issued",
            expiresIn: 600,
            oauthClientId: clientId,
            idToken: try token([:])
        )
        let tenantId = controller.configuration.tenantId
        let idToken = await storage.storageRead(key: StorageKeys.idToken(tenantId: tenantId))
        XCTAssertNil(idToken, "an ID token must not outlive a credential that was not stored")
        let marker = await storage.storageRead(key: StorageKeys.oauthClientId(tenantId: tenantId))
        XCTAssertEqual(marker, clientId, "substrate: the marker write before it succeeded")
    }

    func testAnAccessTokenThatFailsAlsoRevokesTheRefreshToken() async throws {
        try await assertRefused(
            accessToken: try token(["aud": "https://another.api.test"]),
            idToken: try token([:]),
            message: "jwt_aud_mismatch"
        )
    }
}
