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
    nonisolated(unsafe) private static var tokenAnswer = Data("{}".utf8)
    nonisolated(unsafe) private static var refreshRevocationStatus = 200

    static func reset(jwks: Data) {
        lock.lock()
        self.jwks = jwks
        seen = []
        tokenAnswer = Data("{}".utf8)
        refreshRevocationStatus = 200
        lock.unlock()
    }

    /// The status the revocation endpoint answers a `token_type_hint=refresh_token` request with.
    static func answerRefreshTokenRevocations(with status: Int) {
        lock.lock()
        refreshRevocationStatus = status
        lock.unlock()
    }

    static func answerTokenRequests(with body: Data) {
        lock.lock()
        tokenAnswer = body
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
        guard let url = request.url else { return }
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
        let form = String(decoding: body, as: UTF8.self)
        Self.lock.lock()
        Self.seen.append((url, form))
        let status =
            url.path == "/oauth/revoke" && form.split(separator: "&").contains("token_type_hint=refresh_token")
            ? Self.refreshRevocationStatus : 200
        let answer =
            url.path.hasSuffix("jwks.json")
            ? Self.jwks : url.path == "/oauth/token" ? Self.tokenAnswer : Data("{}".utf8)
        Self.lock.unlock()
        guard let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: [:])
        else { return }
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

/// `TestAdapter` on a fixed clock, so an `auth_time` can sit exactly on an edge.
private actor FixedClockAdapter: RakomiNativeAdapter {
    let inner = TestAdapter()
    nonisolated let at: Date

    init(at: Date) { self.at = at }

    func storageRead(key: String) async -> String? { await inner.storageRead(key: key) }
    func storageWrite(key: String, value: String) async -> StorageWriteResult {
        await inner.storageWrite(key: key, value: value)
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
    nonisolated func now() -> Date { at }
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

    private func token(_ overrides: [String: Any?], typ: String = "JWT") throws -> String {
        let now = Date().timeIntervalSince1970
        var claims: [String: Any] = ["iss": issuer, "sub": "user_1", "aud": clientId, "iat": now, "exp": now + 600]
        for (name, value) in overrides { claims[name] = value }
        let header = try JSONSerialization.data(withJSONObject: ["alg": "ES256", "kid": "k1", "typ": typ])
        let payload = try JSONSerialization.data(withJSONObject: claims)
        let input = "\(Self.b64url(header)).\(Self.b64url(payload))"
        let signature = try key.signature(for: Data(input.utf8)).rawRepresentation
        return "\(input).\(Self.b64url(signature))"
    }

    private func accessToken(sub: String = "user_1") throws -> String {
        try token(["aud": audience, "sub": sub], typ: "at+jwt")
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
    /// refresh and access tokens are revoked and nothing is stored.
    private func assertRefused(
        accessToken: String? = nil,
        idToken: String?,
        maxAge: Int? = nil,
        nonce: String? = nil,
        message: String,
        code: SdkErrorCode? = nil,
        at fixedNow: Date? = nil,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async throws {
        let fixed = fixedNow.map { FixedClockAdapter(at: $0) }
        let storage = fixed?.inner ?? TestAdapter()
        let controller = try await makeController(storage: fixed ?? storage)
        let issuedAccessToken = try accessToken ?? self.accessToken()
        do {
            try await controller.completeSignIn(
                accessToken: issuedAccessToken,
                refreshToken: "rt_issued",
                expiresIn: 600,
                oauthClientId: clientId,
                idToken: idToken,
                maxAge: maxAge,
                nonce: nonce
            )
            XCTFail("the sign-in must fail", file: file, line: line)
        } catch let err as SdkError {
            XCTAssertEqual(err.redactedMessage, message, file: file, line: line)
            if let code { XCTAssertEqual(err.code, code, file: file, line: line) }
        }
        let revocations = ClaimChecksURLProtocol.requests().filter { $0.0.path == "/oauth/revoke" }
        assertBothRevoked(revocations, accessToken: issuedAccessToken, file: file, line: line)
        let stored = await storage.storageSnapshot()
        XCTAssertTrue(stored.isEmpty, "nothing of the session may be stored: \(stored.keys)", file: file, line: line)
    }

    /// RFC 7009: the refresh token, then the access token, each with its
    /// `token_type_hint` and the client's `client_id`.
    private func assertBothRevoked(
        _ revocations: [(URL, String)],
        accessToken: String? = nil,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertEqual(
            revocations.count,
            2,
            "the issued refresh and access tokens must be revoked",
            file: file,
            line: line
        )
        guard revocations.count == 2 else { return }
        let refresh = Set(revocations[0].1.split(separator: "&").map(String.init))
        let access = Set(revocations[1].1.split(separator: "&").map(String.init))
        XCTAssertTrue(refresh.contains("token=rt_issued"), "\(refresh)", file: file, line: line)
        XCTAssertTrue(refresh.contains("token_type_hint=refresh_token"), "\(refresh)", file: file, line: line)
        XCTAssertTrue(refresh.contains("client_id=client_app"), "\(refresh)", file: file, line: line)
        XCTAssertFalse(access.contains("token=rt_issued"), "\(access)", file: file, line: line)
        if let accessToken {
            XCTAssertTrue(access.contains("token=\(accessToken)"), "\(access)", file: file, line: line)
        }
        XCTAssertTrue(access.contains("token_type_hint=access_token"), "\(access)", file: file, line: line)
        XCTAssertTrue(access.contains("client_id=client_app"), "\(access)", file: file, line: line)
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

    func testARefusedRefreshTokenRevocationStillRevokesTheAccessTokenAndStoresNothing() async throws {
        ClaimChecksURLProtocol.answerRefreshTokenRevocations(with: 400)
        try await assertRefused(idToken: try token(["sub": "user_2"]), message: "id_token_sub_mismatch")
    }

    func testAnIdTokenOfAnotherSubjectIsRefused() async throws {
        try await assertRefused(idToken: try token(["sub": "user_2"]), message: "id_token_sub_mismatch")
    }

    func testAnIdTokenWithoutSubjectIsRefused() async throws {
        try await assertRefused(idToken: try token(["sub": nil]), message: "id_token_sub_mismatch")
    }

    func testAnIdTokenWithoutExpiryIsRefused() async throws {
        try await assertRefused(idToken: try token(["exp": nil]), message: "jwt_exp_missing")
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
            accessToken: try token(["aud": "https://another.api.test"], typ: "at+jwt"),
            idToken: try token([:]),
            message: "jwt_aud_mismatch"
        )
    }

    // MARK: max_age and auth_time (OpenID Connect Core §3.1.2.1, §3.1.3.7)

    private func signIn(idToken: String?, maxAge: Int?, at fixedNow: Date? = nil) async throws {
        let controller = try await makeController(
            storage: fixedNow.map { FixedClockAdapter(at: $0) as any RakomiNativeAdapter } ?? TestAdapter()
        )
        try await controller.completeSignIn(
            accessToken: try accessToken(),
            refreshToken: "rt_issued",
            expiresIn: 600,
            oauthClientId: clientId,
            idToken: idToken,
            maxAge: maxAge
        )
    }

    func testMaxAgeAcceptsAnAuthTimeWithinIt() async throws {
        let now = Date().timeIntervalSince1970
        try await signIn(idToken: try token(["auth_time": Int(now) - 100]), maxAge: 60)
        try await signIn(idToken: try token(["auth_time": Int(now) - 200]), maxAge: 0)
        try await signIn(idToken: try token(["auth_time": Int(now) - 86_400]), maxAge: nil)
    }

    func testMaxAgeRefusesAnOlderAuthTime() async throws {
        let now = Int(Date().timeIntervalSince1970)
        try await assertRefused(
            idToken: try token(["auth_time": now - 130]),
            maxAge: 60,
            message: "id_token_auth_time_too_old",
            code: .signInFailed
        )
    }

    func testMaxAgeZeroAllowsTheWindowPlusTheOneMinuteTolerance() async throws {
        let now = Int(Date().timeIntervalSince1970)
        try await signIn(idToken: try token(["auth_time": now - 300 - 60 + 10]), maxAge: 0)
        try await assertRefused(
            idToken: try token(["auth_time": now - 300 - 60 - 10]),
            maxAge: 0,
            message: "id_token_auth_time_too_old",
            code: .signInFailed
        )
    }

    func testMaxAgeRefusesAnAuthTimeInTheFuture() async throws {
        let now = Int(Date().timeIntervalSince1970)
        try await signIn(idToken: try token(["auth_time": now + 30]), maxAge: 60)
        try await assertRefused(
            idToken: try token(["auth_time": now + 600]),
            maxAge: 60,
            message: "id_token_auth_time_future",
            code: .signInFailed
        )
    }

    func testAnExtremeAuthTimeIsRefusedWithoutTrapping() async throws {
        try await assertRefused(
            idToken: try token(["auth_time": Int64.min]),
            maxAge: 60,
            message: "id_token_auth_time_too_old"
        )
        try await assertRefused(
            idToken: try token(["auth_time": Int64.max]),
            maxAge: 60,
            message: "id_token_auth_time_future"
        )
        try await assertRefused(
            idToken: try token(["auth_time": 1e300]),
            maxAge: 60,
            message: "id_token_auth_time_future"
        )
        try await assertRefused(
            idToken: try token(["auth_time": -1e300]),
            maxAge: Int.max,
            message: "id_token_auth_time_too_old"
        )
    }

    func testMaxAgeZeroRefusesAnAuthTimeOlderThanTheWindow() async throws {
        let now = Int(Date().timeIntervalSince1970)
        try await assertRefused(
            idToken: try token(["auth_time": now - 400]),
            maxAge: 0,
            message: "id_token_auth_time_too_old"
        )
    }

    /// A whole second near the real time: the tokens' `exp` stays valid.
    private func fixedNow() -> (date: Date, seconds: Int) {
        let seconds = Int(Date().timeIntervalSince1970)
        return (Date(timeIntervalSince1970: TimeInterval(seconds)), seconds)
    }

    func testTheToleranceIsSixtySecondsAndTheMaxAgeZeroWindowFiveMinutes() {
        XCTAssertEqual(authTimeClockToleranceSeconds, 60)
        XCTAssertEqual(maxAgeZeroWindowSeconds, 300)
    }

    func testAnAuthTimeExactlyMaxAgePlusSixtySecondsOldIsAcceptedOneSecondMoreIsRefused() async throws {
        let now = fixedNow()
        try await signIn(idToken: try token(["auth_time": now.seconds - 60 - 60]), maxAge: 60, at: now.date)
        try await assertRefused(
            idToken: try token(["auth_time": now.seconds - 60 - 61]),
            maxAge: 60,
            message: "id_token_auth_time_too_old",
            code: .signInFailed,
            at: now.date
        )
    }

    func testAnAuthTimeExactlySixtySecondsAheadIsAcceptedOneSecondMoreIsRefused() async throws {
        let now = fixedNow()
        try await signIn(idToken: try token(["auth_time": now.seconds + 60]), maxAge: 60, at: now.date)
        try await assertRefused(
            idToken: try token(["auth_time": now.seconds + 61]),
            maxAge: 60,
            message: "id_token_auth_time_future",
            code: .signInFailed,
            at: now.date
        )
    }

    func testMaxAgeZeroEdgeIsTheWindowPlusSixtySeconds() async throws {
        let now = fixedNow()
        try await signIn(idToken: try token(["auth_time": now.seconds - 300 - 60]), maxAge: 0, at: now.date)
        try await assertRefused(
            idToken: try token(["auth_time": now.seconds - 300 - 61]),
            maxAge: 0,
            message: "id_token_auth_time_too_old",
            code: .signInFailed,
            at: now.date
        )
    }

    func testTheCurrentTimeIsReadInWholeSeconds() async throws {
        // 0.9 s into the second: the edges are those of the whole second, as
        // in the other Rakomi SDKs. Read with its fraction, the current time
        // would make an auth_time exactly maxAge + 60 s old 120.9 s old and
        // refuse it.
        let now = fixedNow()
        XCTAssertEqual(now.date.timeIntervalSince1970, TimeInterval(now.seconds))
        for fraction in [0.1, 0.5, 0.9, 0.999] {
            let late = now.date.addingTimeInterval(fraction)
            try await signIn(idToken: try token(["auth_time": now.seconds - 60 - 60]), maxAge: 60, at: late)
            try await assertRefused(
                idToken: try token(["auth_time": now.seconds - 60 - 61]),
                maxAge: 60,
                message: "id_token_auth_time_too_old",
                code: .signInFailed,
                at: late
            )
            try await signIn(idToken: try token(["auth_time": now.seconds + 60]), maxAge: 60, at: late)
            try await assertRefused(
                idToken: try token(["auth_time": now.seconds + 61]),
                maxAge: 60,
                message: "id_token_auth_time_future",
                code: .signInFailed,
                at: late
            )
        }
    }

    func testARefusedAuthTimeRevokesTheIssuedRefreshAndAccessTokensAndStoresNothing() async throws {
        let now = fixedNow()
        let clock = FixedClockAdapter(at: now.date)
        let controller = try await makeController(storage: clock)
        let issuedAccessToken = try accessToken()
        do {
            try await controller.completeSignIn(
                accessToken: issuedAccessToken,
                refreshToken: "rt_issued",
                expiresIn: 600,
                oauthClientId: clientId,
                idToken: try token(["auth_time": now.seconds - 3_600]),
                maxAge: 60
            )
            XCTFail("the sign-in must fail")
        } catch let err as SdkError {
            XCTAssertEqual(err.redactedMessage, "id_token_auth_time_too_old")
        }
        // RFC 7009 §2.1 at the issuer's revocation_endpoint, before the call returns.
        let revocations = ClaimChecksURLProtocol.requests().filter { $0.0.path == "/oauth/revoke" }
        assertBothRevoked(revocations, accessToken: issuedAccessToken)
        let stored = await clock.inner.storageSnapshot()
        XCTAssertTrue(stored.isEmpty, "nothing of the session may be stored: \(stored.keys)")
    }

    func testARefusedSignInWithoutARefreshTokenRevokesTheAccessToken() async throws {
        let now = fixedNow()
        let controller = try await makeController(storage: FixedClockAdapter(at: now.date))
        let access = try accessToken()
        do {
            try await controller.completeSignIn(
                accessToken: access,
                refreshToken: nil,
                expiresIn: 600,
                oauthClientId: clientId,
                idToken: try token(["auth_time": now.seconds - 3_600]),
                maxAge: 60
            )
            XCTFail("the sign-in must fail")
        } catch let err as SdkError {
            XCTAssertEqual(err.redactedMessage, "id_token_auth_time_too_old")
        }
        let revocations = ClaimChecksURLProtocol.requests().filter { $0.0.path == "/oauth/revoke" }
        XCTAssertEqual(revocations.count, 1)
        let form = Set((revocations.first?.1 ?? "").split(separator: "&").map(String.init))
        XCTAssertTrue(form.contains("token=\(access)"), "\(form)")
        XCTAssertTrue(form.contains("token_type_hint=access_token"), "\(form)")
        XCTAssertTrue(form.contains("client_id=client_app"), "\(form)")
    }

    func testMaxAgeRequiresAuthTime() async throws {
        try await assertRefused(idToken: try token([:]), maxAge: 60, message: "id_token_auth_time_missing")
    }

    func testMaxAgeRequiresAnIdToken() async throws {
        try await assertRefused(idToken: nil, maxAge: 60, message: "id_token_missing", code: .signInFailed)
    }

    func testTheBrowserFlowKeepsMaxAgeUntilTheCodeExchange() async throws {
        let controller = try await makeController(storage: TestAdapter())
        let flow = try await controller.oauthStore.mint(maxAge: 60)
        let body: [String: Any] = [
            "access_token": try accessToken(), "refresh_token": "rt_issued", "expires_in": 600,
            "token_type": "Bearer", "id_token": try token(["nonce": flow.nonce]),
        ]
        ClaimChecksURLProtocol.answerTokenRequests(with: try JSONSerialization.data(withJSONObject: body))
        do {
            try await SocialAuth(controller: controller).processCallback(
                callbackURL: URL(string: "com.example.app://callback?code=the_code&state=\(flow.state)")!,
                oneTimeId: flow.oneTimeId,
                expectedState: flow.state
            )
            XCTFail("an ID token without auth_time must be refused when the flow asked for max_age")
        } catch let err as SdkError {
            XCTAssertEqual(err.redactedMessage, "id_token_auth_time_missing")
        }
    }

    // MARK: - nonce (OpenID Connect Core §3.1.2.1, §3.1.3.7 step 11)

    func testANonceMismatchIsRefused() async throws {
        try await assertRefused(
            idToken: try token(["nonce": "another-nonce"]),
            nonce: "the-nonce",
            message: "id_token_nonce_mismatch",
            code: .codeExchangeFailed
        )
    }

    func testAnIdTokenWithoutNonceIsRefusedWhenOneWasSent() async throws {
        try await assertRefused(
            idToken: try token([:]),
            nonce: "the-nonce",
            message: "id_token_nonce_mismatch",
            code: .codeExchangeFailed
        )
    }

    func testANonNonceStringClaimIsRefused() async throws {
        try await assertRefused(
            idToken: try token(["nonce": 42]),
            nonce: "42",
            message: "id_token_nonce_mismatch",
            code: .codeExchangeFailed
        )
    }

    func testASentNonceRequiresAnIdToken() async throws {
        try await assertRefused(
            idToken: nil,
            nonce: "the-nonce",
            message: "id_token_missing",
            code: .codeExchangeFailed
        )
    }

    /// Runs the browser flow's code exchange answering with `idToken(flow)`.
    private func browserSignIn(
        accessToken issuedAccessToken: String? = nil,
        idToken: (OAuthFlowState) throws -> String?
    ) async throws -> (
        RakomiAuthController, TestAdapter
    ) {
        let storage = TestAdapter()
        let controller = try await makeController(storage: storage)
        let flow = try await controller.oauthStore.mint()
        var body: [String: Any] = [
            "access_token": try issuedAccessToken ?? accessToken(), "refresh_token": "rt_issued", "expires_in": 600,
            "token_type": "Bearer",
        ]
        if let id = try idToken(flow) { body["id_token"] = id }
        ClaimChecksURLProtocol.answerTokenRequests(with: try JSONSerialization.data(withJSONObject: body))
        try await SocialAuth(controller: controller).processCallback(
            callbackURL: URL(string: "com.example.app://callback?code=the_code&state=\(flow.state)")!,
            oneTimeId: flow.oneTimeId,
            expectedState: flow.state
        )
        return (controller, storage)
    }

    func testTheBrowserFlowAcceptsAnIdTokenCarryingItsNonce() async throws {
        let (controller, storage) = try await browserSignIn { flow in try self.token(["nonce": flow.nonce]) }
        let kept = await storage.storageRead(key: StorageKeys.idToken(tenantId: controller.configuration.tenantId))
        XCTAssertNotNil(kept)
    }

    func testTheBrowserFlowRefusesAnIdTokenOfAnotherNonce() async throws {
        let issuedAccessToken = try accessToken()
        do {
            _ = try await browserSignIn(accessToken: issuedAccessToken) { _ in
                try self.token(["nonce": "replayed-from-another-flow"])
            }
            XCTFail("an ID token of another flow's nonce must be refused")
        } catch let err as SdkError {
            XCTAssertEqual(err.redactedMessage, "id_token_nonce_mismatch")
        }
        let revocations = ClaimChecksURLProtocol.requests().filter { $0.0.path == "/oauth/revoke" }
        assertBothRevoked(revocations, accessToken: issuedAccessToken)
    }

    func testAStepUpRefusedAfterTheCodeExchangeKeepsTheSessionAndRevokesOnlyItsOwnTokens() async throws {
        let storage = TestAdapter()
        let controller = try await makeController(storage: storage)
        let session = Session(
            accessToken: "at_kept",
            refreshToken: "rt_kept",
            expiresAt: Date().addingTimeInterval(600),
            tenantId: controller.configuration.tenantId ?? "tn_1"
        )
        await controller.emit(.authenticated(User(id: "user_1"), session))
        let flow = try await controller.oauthStore.mint()
        let issuedAccessToken = try accessToken()
        let body: [String: Any] = [
            "access_token": issuedAccessToken, "refresh_token": "rt_issued", "expires_in": 600, "token_type": "Bearer",
            "id_token": try token(["nonce": "replayed-from-another-flow"]),
        ]
        ClaimChecksURLProtocol.answerTokenRequests(with: try JSONSerialization.data(withJSONObject: body))
        let events = controller.eventStream
        await DeepLinkHandler(controller: controller).handle(
            URL(string: "com.example.app://callback?code=the_code&state=\(flow.state)&ott=\(flow.oneTimeId)")!
        )
        let first = Task { () -> AuthEvent? in
            for await event in events {
                if case .signInFailed = event { return event }
            }
            return nil
        }
        let timeout = Task {
            try await Task.sleep(nanoseconds: 2_000_000_000)
            first.cancel()
        }
        let event = await first.value
        timeout.cancel()
        guard case .authenticated(let user, let kept) = await controller.currentState() else {
            return XCTFail("the session was replaced: \(await controller.currentState())")
        }
        XCTAssertEqual(user.id, "user_1")
        XCTAssertEqual(kept.refreshToken, "rt_kept")
        guard case .signInFailed(let error) = event else { return XCTFail("no signInFailed event") }
        XCTAssertEqual(error.redactedMessage, "id_token_nonce_mismatch")
        let revocations = ClaimChecksURLProtocol.requests().filter { $0.0.path == "/oauth/revoke" }
        assertBothRevoked(revocations, accessToken: issuedAccessToken)
    }

    func testTheBrowserFlowRequiresAnIdTokenWithTheOpenidScope() async throws {
        do {
            _ = try await browserSignIn { _ in nil }
            XCTFail("an openid sign-in without an ID token must be refused")
        } catch let err as SdkError {
            XCTAssertEqual(err.redactedMessage, "id_token_missing")
        }
    }
}
