// The organizations client: method, path, headers and body of every call, the DPoP scheme of a bound
// session, the public invitation lookup without credentials, and the mapping of an API error.

import XCTest

@testable import RakomiSDK

private struct Seen: Sendable {
    let method: String
    let path: String
    let rawURL: String
    let query: String?
    let headers: [String: String]
    let body: String
    func header(_ name: String) -> String? {
        headers.first { $0.key.lowercased() == name.lowercased() }?.value
    }
}

private struct Reply: Sendable {
    var status = 200
    var headers: [String: String] = [:]
    var body = "{}"
}

/// Answers by `METHOD path` (the last queued answer repeats) and records every request.
private final class OrgStub: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var replies: [String: Reply] = [:]
    nonisolated(unsafe) private static var seen: [Seen] = []
    nonisolated(unsafe) private static var jwks = Data()

    static func reset(jwks: Data) {
        lock.lock()
        replies = [:]
        seen = []
        self.jwks = jwks
        lock.unlock()
    }

    static func answer(_ key: String, _ reply: Reply) {
        lock.lock()
        replies[key] = reply
        lock.unlock()
    }

    static func requests(_ method: String, _ path: String) -> [Seen] {
        lock.lock()
        defer { lock.unlock() }
        return seen.filter { $0.method == method && $0.path == path }
    }

    static var all: [Seen] {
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
                let n = stream.read(&buffer, maxLength: buffer.count)
                if n <= 0 { break }
                body.append(buffer, count: n)
            }
            stream.close()
        }
        let method = request.httpMethod ?? "GET"
        let path = URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedPath ?? url.path
        Self.lock.lock()
        var reply: Reply?
        if url.path.hasSuffix("jwks.json") {
            reply = Reply(body: String(decoding: Self.jwks, as: UTF8.self))
        } else {
            Self.seen.append(
                Seen(
                    method: method,
                    path: path,
                    rawURL: url.absoluteString,
                    query: URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedQuery,
                    headers: request.allHTTPHeaderFields ?? [:],
                    body: String(decoding: body, as: UTF8.self)
                )
            )
            reply = Self.replies["\(method) \(path)"]
        }
        Self.lock.unlock()
        guard let reply,
            let response = HTTPURLResponse(
                url: url,
                statusCode: reply.status,
                httpVersion: "HTTP/1.1",
                headerFields: reply.headers
            )
        else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(reply.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

private actor FixedClockAdapter: RakomiNativeAdapter {
    let inner = TestAdapter()
    let at: Date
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
    func biometricAvailable() async -> Bool { false }
    func requestBiometric(reason: String) async -> BiometricResult { .success }
    func supportsNativePasskey() async -> Bool { false }
    nonisolated var connectivityStream: AsyncStream<ConnectivityState> { inner.connectivityStream }
    nonisolated var lifecycleStream: AsyncStream<AppLifecycleEvent> { inner.lifecycleStream }
    nonisolated func now() -> Date { at }
}

private struct SignedIn {
    let organizations: RakomiOrganizations
    let controller: RakomiAuthController
    let token: String
}

final class OrganizationsTests: XCTestCase {
    private let org = "11111111-1111-4111-8111-111111111111"
    private let user = "22222222-2222-4222-8222-222222222222"

    private func signIn(tokenType: String = "Bearer", dpop: Bool = false) async throws -> SignedIn {
        let bundle = Bundle.module
        guard
            let url = bundle.url(forResource: "jwt_fixtures", withExtension: "json", subdirectory: "Fixtures")
                ?? bundle.url(forResource: "Fixtures/jwt_fixtures", withExtension: "json")
                ?? bundle.url(forResource: "jwt_fixtures", withExtension: "json")
        else { throw MissingFixture(name: "jwt_fixtures.json") }
        let root = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let token = try XCTUnwrap((root["tokens"] as? [String: Any])?["happy"] as? String)
        let issuer = try XCTUnwrap(root["issuer"] as? String)
        let audience = try XCTUnwrap(root["audience"] as? String)
        let jwks = try JSONSerialization.data(withJSONObject: try XCTUnwrap(root["jwks"]))
        let payloadPart = String(token.split(separator: ".")[1])
        var b64 = payloadPart.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64.append("=") }
        let claims = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: XCTUnwrap(Data(base64Encoded: b64))) as? [String: Any]
        )
        let mintedAt = Date(timeIntervalSince1970: try XCTUnwrap(claims["iat"] as? Double) + 1)

        OrgStub.reset(jwks: jwks)
        let login: [String: Any] = [
            "next_step": "authenticated", "access_token": token, "refresh_token": "rt_1",
            "expires_in": 3600, "token_type": tokenType,
        ]
        OrgStub.answer(
            "POST /v1/auth/login",
            Reply(body: String(decoding: try JSONSerialization.data(withJSONObject: login), as: UTF8.self))
        )
        let configuration = try RakomiAuthConfiguration(
            publishableKey: "pk_test_orgs",
            redirectURI: URL(string: "com.example.app://callback")!,
            apiBaseURL: URL(string: issuer)!,
            issuer: URL(string: issuer)!,
            jwksURL: URL(string: "https://jwks.orgs.test/.well-known/jwks.json")!,
            clientId: audience,
            scope: "profile",
            audience: audience
        )
        let stub = URLSessionConfiguration.ephemeral
        stub.protocolClasses = [OrgStub.self]
        let controller = RakomiAuthController(
            configuration: configuration,
            adapter: FixedClockAdapter(at: mintedAt),
            jwksSession: URLSession(configuration: stub),
            apiSession: URLSession(configuration: stub)
        )
        if dpop { _ = try await controller.enableDpop(prover: CryptoKitDpopProver(preferSecureEnclave: false)) }
        await controller.signInPassword(email: "a@example.com", password: "pw")
        guard case .authenticated = await controller.currentState() else {
            throw SdkError(reason: .unknown, errorMessage: "test sign-in failed")
        }
        return SignedIn(
            organizations: RakomiOrganizations(controller: controller),
            controller: controller,
            token: token
        )
    }

    private let membership = """
        {"org_id":"o1","org_slug":"acme","org_name":"Acme","org_role":"admin",\
        "membership_public_metadata":{"tier":"gold"},"expires_at":"2027-01-01T00:00:00Z"}
        """
    private let pagination = #""pagination":{"next_cursor":null,"has_more":false}"#
    private var memberJSON: String {
        """
        {"id":"m1","org_id":"\(org)","user_id":"\(user)","role":"admin","role_id":"r1","status":"active",\
        "joined_at":"2026-01-01T00:00:00Z","email":"a@example.com","display_name":null}
        """
    }

    // MARK: - Reads

    func testListMyOrganizations() async throws {
        let s = try await signIn()
        OrgStub.answer(
            "GET /v1/auth/me/organizations",
            Reply(
                body:
                    "{\"data\":[\(membership)],\(pagination),\"active_organization_id\":\"o1\",\"self_serve_creation_enabled\":true}"
            )
        )
        let result = try await s.organizations.listMyOrganizations(activeOrganizationId: org)
        XCTAssertEqual(result.data.first?.orgSlug, "acme")
        XCTAssertEqual(result.data.first?.membershipPublicMetadata, .object(["tier": .string("gold")]))
        XCTAssertEqual(result.activeOrganizationId, "o1")
        XCTAssertTrue(result.selfServeCreationEnabled)
        let req = try XCTUnwrap(OrgStub.requests("GET", "/v1/auth/me/organizations").first)
        XCTAssertEqual(req.query, "active_org_id=\(org)")
        XCTAssertEqual(req.header("Authorization"), "Bearer \(s.token)")
        XCTAssertNil(req.header("DPoP"))
        XCTAssertEqual(req.header("X-API-Key"), "pk_test_orgs")
    }

    func testListMyPendingOrgInvitations() async throws {
        let s = try await signIn()
        OrgStub.answer(
            "GET /v1/auth/me/organizations/invitations",
            Reply(
                body:
                    "{\"data\":[{\"id\":\"i1\",\"org_id\":\"o1\",\"org_name\":\"Acme\",\"org_slug\":\"acme\",\"role\":\"member\",\"expires_at\":\"2027-01-01T00:00:00Z\"}],\(pagination)}"
            )
        )
        let page = try await s.organizations.listMyPendingOrgInvitations()
        XCTAssertEqual(page.data.first?.id, "i1")
        XCTAssertFalse(page.pagination.hasMore)
        XCTAssertEqual(OrgStub.requests("GET", "/v1/auth/me/organizations/invitations").count, 1)
    }

    func testListMembersCarriesCursorAndLimit() async throws {
        let s = try await signIn()
        OrgStub.answer(
            "GET /v1/auth/me/organizations/\(org)/members",
            Reply(body: "{\"data\":[\(memberJSON)],\"pagination\":{\"next_cursor\":\"c2\",\"has_more\":true}}")
        )
        let page = try await s.organizations.listMyOrganizationMembers(organizationId: org, cursor: "a b&c", limit: 5)
        XCTAssertEqual(page.data.first?.userId, user)
        XCTAssertNil(page.data.first?.displayName)
        XCTAssertEqual(page.pagination.nextCursor, "c2")
        let req = try XCTUnwrap(OrgStub.requests("GET", "/v1/auth/me/organizations/\(org)/members").first)
        XCTAssertEqual(req.query, "cursor=a%20b%26c&limit=5")
    }

    func testListMyOrganizationInvitations() async throws {
        let s = try await signIn()
        OrgStub.answer(
            "GET /v1/auth/me/organizations/\(org)/invitations",
            Reply(
                body:
                    "{\"data\":[{\"id\":\"i1\",\"invited_email\":\"b@example.com\",\"role\":\"member\",\"expires_at\":\"x\",\"created_at\":\"y\"}],\(pagination)}"
            )
        )
        let page = try await s.organizations.listMyOrganizationInvitations(organizationId: org)
        XCTAssertEqual(page.data.first?.invitedEmail, "b@example.com")
    }

    // MARK: - Writes

    func testCreateMyOrganization() async throws {
        let s = try await signIn()
        OrgStub.answer(
            "POST /v1/auth/me/organizations",
            Reply(
                status: 201,
                body:
                    "{\"id\":\"o1\",\"name\":\"Acme\",\"slug\":\"acme\",\"enrollment_mode\":\"invite_only\",\"member_count\":1,\"created_by\":null,\"created_at\":\"a\",\"updated_at\":\"b\"}"
            )
        )
        let created = try await s.organizations.createMyOrganization(name: "Acme", slug: "acme")
        XCTAssertEqual(created.slug, "acme")
        XCTAssertEqual(created.memberCount, 1)
        let req = try XCTUnwrap(OrgStub.requests("POST", "/v1/auth/me/organizations").first)
        let body = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(req.body.utf8)) as? [String: String])
        XCTAssertEqual(body, ["name": "Acme", "slug": "acme"])
        XCTAssertEqual(req.header("Content-Type"), "application/json")
    }

    func testSetMyActiveOrganizationSendsNullToClear() async throws {
        let s = try await signIn()
        OrgStub.answer(
            "PUT /v1/auth/me/organizations/active",
            Reply(body: #"{"active_organization_id":null,"org_role":null}"#)
        )
        let result = try await s.organizations.setMyActiveOrganization(nil)
        XCTAssertNil(result.activeOrganizationId)
        let req = try XCTUnwrap(OrgStub.requests("PUT", "/v1/auth/me/organizations/active").first)
        XCTAssertEqual(req.body, #"{"organization_id":null}"#)
    }

    func testAcceptAndDeclineInvitationEncodeTheId() async throws {
        let s = try await signIn()
        OrgStub.answer(
            "POST /v1/auth/me/organizations/invitations/a%2Fb/accept",
            Reply(body: #"{"org_id":"o1","role":"member"}"#)
        )
        OrgStub.answer("DELETE /v1/auth/me/organizations/invitations/a%2Fb", Reply(status: 204, body: ""))
        let accepted = try await s.organizations.acceptMyOrgInvitation(id: "a/b")
        XCTAssertEqual(accepted.orgId, "o1")
        try await s.organizations.declineMyOrgInvitation(id: "a/b")
        XCTAssertEqual(OrgStub.requests("POST", "/v1/auth/me/organizations/invitations/a%2Fb/accept").count, 1)
        XCTAssertEqual(OrgStub.requests("DELETE", "/v1/auth/me/organizations/invitations/a%2Fb").count, 1)
    }

    func testInviteMember() async throws {
        let s = try await signIn()
        OrgStub.answer(
            "POST /v1/auth/me/organizations/\(org)/members/invite",
            Reply(
                status: 201,
                body:
                    "{\"id\":\"i1\",\"org_id\":\"\(org)\",\"invited_email\":\"b@example.com\",\"role\":\"admin\",\"status\":\"pending\",\"expires_at\":\"x\",\"created_at\":\"y\"}"
            )
        )
        let created = try await s.organizations.inviteMyOrganizationMember(
            organizationId: org,
            email: "b@example.com",
            role: .admin
        )
        XCTAssertEqual(created.status, "pending")
        let req = try XCTUnwrap(OrgStub.requests("POST", "/v1/auth/me/organizations/\(org)/members/invite").first)
        let body = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(req.body.utf8)) as? [String: String])
        XCTAssertEqual(body, ["email": "b@example.com", "role": "admin"])
    }

    func testUpdateMemberRoleAndExpiry() async throws {
        let s = try await signIn()
        let path = "/v1/auth/me/organizations/\(org)/members/\(user)"
        OrgStub.answer("PATCH \(path)", Reply(body: memberJSON))
        let member = try await s.organizations.updateMyOrganizationMemberRole(
            organizationId: org,
            userId: user,
            role: .admin,
            membershipExpiry: .never
        )
        XCTAssertEqual(member.role, "admin")
        let req = try XCTUnwrap(OrgStub.requests("PATCH", path).first)
        let body = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(req.body.utf8)) as? [String: Any])
        XCTAssertEqual(body["role"] as? String, "admin")
        XCTAssertTrue(body["membership_expires_at"] is NSNull)

        _ = try await s.organizations.updateMyOrganizationMemberRole(
            organizationId: org,
            userId: user,
            membershipExpiry: .endsAt(Date(timeIntervalSince1970: 0))
        )
        let second = try XCTUnwrap(OrgStub.requests("PATCH", path).last)
        XCTAssertEqual(second.body, #"{"membership_expires_at":"1970-01-01T00:00:00.000Z"}"#)
    }

    func testRemoveMemberAndLeave() async throws {
        let s = try await signIn()
        OrgStub.answer("DELETE /v1/auth/me/organizations/\(org)/members/\(user)", Reply(status: 204, body: ""))
        OrgStub.answer("DELETE /v1/auth/me/organizations/\(org)/members/me", Reply(status: 204, body: ""))
        try await s.organizations.removeMyOrganizationMember(organizationId: org, userId: user)
        try await s.organizations.leaveMyOrganization(organizationId: org)
        XCTAssertEqual(OrgStub.requests("DELETE", "/v1/auth/me/organizations/\(org)/members/\(user)").count, 1)
        XCTAssertEqual(OrgStub.requests("DELETE", "/v1/auth/me/organizations/\(org)/members/me").count, 1)
    }

    // MARK: - Public lookup

    func testValidateInvitationSendsNoCredentials() async throws {
        let s = try await signIn()
        OrgStub.answer(
            "GET /v1/auth/org-invitations/tok%2Fen",
            Reply(body: #"{"email":"b@example.com","tenant_id":"tn_1","org_name":"Acme","has_account":false}"#)
        )
        let lookup = try await s.organizations.validateOrgInvitation(token: "tok/en")
        XCTAssertEqual(lookup.email, "b@example.com")
        XCTAssertFalse(lookup.hasAccount)
        let req = try XCTUnwrap(OrgStub.requests("GET", "/v1/auth/org-invitations/tok%2Fen").first)
        XCTAssertNil(req.header("Authorization"))
        XCTAssertNil(req.header("DPoP"))
        XCTAssertNil(req.header("X-API-Key"))
    }

    /// Positive control for the capture above: an authenticated call in the same session shows the headers
    /// the lookup must not carry, so the nil assertions can fail.
    func testCaptureSeesCredentialsOnAnAuthenticatedCall() async throws {
        let s = try await signIn()
        OrgStub.answer("GET /v1/auth/me/organizations/invitations", Reply(body: "{\"data\":[],\(pagination)}"))
        _ = try await s.organizations.listMyPendingOrgInvitations()
        let req = try XCTUnwrap(OrgStub.requests("GET", "/v1/auth/me/organizations/invitations").first)
        XCTAssertEqual(req.header("Authorization"), "Bearer \(s.token)")
        XCTAssertEqual(req.header("X-API-Key"), "pk_test_orgs")
    }

    func testValidateInvitationRefusesAnEmptyToken() async throws {
        let s = try await signIn()
        do {
            _ = try await s.organizations.validateOrgInvitation(token: "")
            XCTFail("expected a throw")
        } catch let error as SdkError {
            XCTAssertEqual(error.errorMessage, "invitation_token_invalid")
        }
        XCTAssertTrue(OrgStub.requests("GET", "/v1/auth/org-invitations/").isEmpty)
    }

    func testPathIdsEmptyOrDotSegmentsAreRefusedBeforeAnyRequest() async throws {
        let s = try await signIn()
        let o = s.organizations
        for bad in ["", "  ", ".", ".."] {
            let calls: [(String, () async throws -> Void)] = [
                ("token", { _ = try await o.validateOrgInvitation(token: bad) }),
                ("accept", { _ = try await o.acceptMyOrgInvitation(id: bad) }),
                ("decline", { try await o.declineMyOrgInvitation(id: bad) }),
                ("members", { _ = try await o.listMyOrganizationMembers(organizationId: bad) }),
                ("invitations", { _ = try await o.listMyOrganizationInvitations(organizationId: bad) }),
                ("invite", { _ = try await o.inviteMyOrganizationMember(organizationId: bad, email: "a@b.c") }),
                ("role-org", { _ = try await o.updateMyOrganizationMemberRole(organizationId: bad, userId: self.user) }),
                ("role-user", { _ = try await o.updateMyOrganizationMemberRole(organizationId: self.org, userId: bad) }),
                ("remove-org", { try await o.removeMyOrganizationMember(organizationId: bad, userId: self.user) }),
                ("remove-user", { try await o.removeMyOrganizationMember(organizationId: self.org, userId: bad) }),
                ("leave", { try await o.leaveMyOrganization(organizationId: bad) }),
            ]
            for (name, call) in calls {
                do {
                    try await call()
                    XCTFail("\(name) '\(bad)': expected a throw")
                } catch let error as SdkError {
                    XCTAssertTrue(error.errorMessage?.hasSuffix("_invalid") ?? false, "\(name) '\(bad)'")
                    XCTAssertNil(error.httpStatus)
                }
            }
        }
        // Only the sign-in itself reached the transport.
        XCTAssertEqual(OrgStub.all.filter { !$0.path.hasPrefix("/v1/auth/login") }.count, 0)
    }

    func testBlankAccessTokenIsRefusedLocallyThroughTheController() async throws {
        let s = try await signIn()
        guard case .authenticated(let user, let session) = await s.controller.currentState() else {
            return XCTFail("expected a signed-in session")
        }
        for blank in ["", "   ", "\n"] {
            let blankSession = Session(
                accessToken: blank,
                refreshToken: session.refreshToken,
                expiresAt: session.expiresAt,
                tokenType: session.tokenType,
                scope: session.scope,
                tenantId: session.tenantId
            )
            await s.controller.emit(.authenticated(user, blankSession))
            do {
                _ = try await s.organizations.listMyOrganizations()
                XCTFail("expected a throw for \(blank.debugDescription)")
            } catch let error as SdkError {
                XCTAssertEqual(error.reason, .sessionExpired, blank.debugDescription)
            }
        }
        XCTAssertEqual(OrgStub.all.filter { !$0.path.hasPrefix("/v1/auth/login") }.count, 0, "nothing is sent")
    }

    /// The shared `decode()` of sign-in, refresh and session restore keeps `httpStatus` unset:
    /// `RefreshFailure.keepsSession` and `isLostAnswer` read it, and a status there kept a session that a
    /// refused refresh should end.
    func testSharedDecodeLeavesHttpStatusUnset() async throws {
        let client = HTTPClient(baseURL: URL(string: "https://api.example.com")!, publishableKey: "pk_test_x")
        for (status, body) in [
            (400, #"{"code":"invalid_grant","detail":"refresh token revoked"}"#),
            (401, #"{"error":{"code":"invalid_token","message":"m"}}"#),
            (429, "{}"),
            (503, ""),
        ] {
            do {
                _ = try await client.decode(Data(body.utf8), status: status, as: [String: String].self)
                XCTFail("expected a throw for \(status)")
            } catch let error as SdkError {
                XCTAssertNil(error.httpStatus, "\(status)")
                XCTAssertNil(error.apiCode, "\(status)")
            }
        }
    }

    // MARK: - Errors

    func testApiErrorCarriesStatusAndCode() async throws {
        let s = try await signIn()
        OrgStub.answer(
            "POST /v1/auth/me/organizations/invitations/i1/accept",
            Reply(
                status: 410,
                body:
                    #"{"type":"t","title":"Gone","status":410,"detail":"expired","instance":"/x","code":"auth/invitation_expired"}"#
            )
        )
        do {
            _ = try await s.organizations.acceptMyOrgInvitation(id: "i1")
            XCTFail("expected a throw")
        } catch let error as SdkError {
            XCTAssertEqual(error.httpStatus, 410)
            XCTAssertEqual(error.apiCode, "auth/invitation_expired")
        }
        // Not retried.
        XCTAssertEqual(OrgStub.requests("POST", "/v1/auth/me/organizations/invitations/i1/accept").count, 1)
    }

    func testForbiddenKeepsTheApiCode() async throws {
        let s = try await signIn()
        OrgStub.answer(
            "GET /v1/auth/me/organizations/\(org)/invitations",
            Reply(status: 403, body: #"{"code":"auth/oauth_client_token_refused","detail":"no scope"}"#)
        )
        do {
            _ = try await s.organizations.listMyOrganizationInvitations(organizationId: org)
            XCTFail("expected a throw")
        } catch let error as SdkError {
            XCTAssertEqual(error.httpStatus, 403)
            XCTAssertEqual(error.apiCode, "auth/oauth_client_token_refused")
        }
    }

    // MARK: - DPoP

    func testBoundSessionUsesTheDpopSchemeWithAnAccessTokenHash() async throws {
        let s = try await signIn(tokenType: "DPoP", dpop: true)
        OrgStub.answer(
            "GET /v1/auth/me/organizations/invitations",
            Reply(body: "{\"data\":[],\(pagination)}")
        )
        _ = try await s.organizations.listMyPendingOrgInvitations()
        let req = try XCTUnwrap(OrgStub.requests("GET", "/v1/auth/me/organizations/invitations").first)
        XCTAssertEqual(req.header("Authorization"), "DPoP \(s.token)")
        let proof = try XCTUnwrap(req.header("DPoP"))
        let payload = String(proof.split(separator: ".")[1])
        var b64 = payload.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64.append("=") }
        let claims = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: XCTUnwrap(Data(base64Encoded: b64))) as? [String: Any]
        )
        XCTAssertEqual(claims["htm"] as? String, "GET")
        XCTAssertTrue((claims["htu"] as? String ?? "").hasSuffix("/v1/auth/me/organizations/invitations"))
        XCTAssertNotNil(claims["ath"])
    }

    func testRefusedProofIsReportedAsInvalidDpopProof() async throws {
        let s = try await signIn(tokenType: "DPoP", dpop: true)
        OrgStub.answer(
            "GET /v1/auth/me/organizations/invitations",
            Reply(status: 401, headers: ["WWW-Authenticate": #"DPoP error="invalid_dpop_proof""#])
        )
        do {
            _ = try await s.organizations.listMyPendingOrgInvitations()
            XCTFail("expected a throw")
        } catch let error as SdkError {
            XCTAssertEqual(error.reason, .invalidDpopProof)
            XCTAssertEqual(error.httpStatus, 401)
        }
    }

    func testNoSessionThrowsWithoutSendingARequest() async throws {
        let configuration = try RakomiAuthConfiguration(
            publishableKey: "pk_test_orgs",
            redirectURI: URL(string: "com.example.app://callback")!,
            apiBaseURL: testTenantIssuer,
            issuer: testTenantIssuer
        )
        OrgStub.reset(jwks: Data())
        let stub = URLSessionConfiguration.ephemeral
        stub.protocolClasses = [OrgStub.self]
        let controller = RakomiAuthController(
            configuration: configuration,
            adapter: TestAdapter(),
            jwksSession: URLSession(configuration: stub),
            apiSession: URLSession(configuration: stub)
        )
        do {
            _ = try await RakomiOrganizations(controller: controller).listMyOrganizations()
            XCTFail("expected a throw")
        } catch let error as SdkError {
            XCTAssertEqual(error.reason, .sessionExpired)
        }
        XCTAssertTrue(OrgStub.all.isEmpty)
    }

    // MARK: - Error paths

    func testRfc9457BodyGivesStatusCodeAndMessage() async throws {
        let s = try await signIn()
        OrgStub.answer(
            "POST /v1/auth/me/organizations",
            Reply(status: 409, body: #"{"type":"t","title":"Conflict","status":409,"detail":"slug taken","code":"organization/slug_taken"}"#)
        )
        do {
            _ = try await s.organizations.createMyOrganization(name: "Acme")
            XCTFail("expected a throw")
        } catch let error as SdkError {
            XCTAssertEqual(error.httpStatus, 409)
            XCTAssertEqual(error.apiCode, "organization/slug_taken")
            XCTAssertEqual(error.errorMessage, "organizations_http_409", "the free-text detail stays out")
        }
    }

    func testLegacyEnvelopeIsReadAsASecondChoice() async throws {
        let s = try await signIn()
        OrgStub.answer(
            "GET /v1/auth/me/organizations/invitations",
            Reply(status: 400, body: #"{"error":{"code":"legacy/code","message":"old"}}"#)
        )
        do {
            _ = try await s.organizations.listMyPendingOrgInvitations()
            XCTFail("expected a throw")
        } catch let error as SdkError {
            XCTAssertEqual(error.apiCode, "legacy/code")
            XCTAssertEqual(error.errorMessage, "organizations_http_400")
        }
    }

    func testHtmlBodyOn502GivesAGenericCodeWithTheStatus() async throws {
        let s = try await signIn()
        OrgStub.answer(
            "GET /v1/auth/me/organizations",
            Reply(status: 502, headers: ["Content-Type": "text/html"], body: "<html>Bad Gateway</html>")
        )
        do {
            _ = try await s.organizations.listMyOrganizations()
            XCTFail("expected a throw")
        } catch let error as SdkError {
            XCTAssertEqual(error.code, .networkError)
            XCTAssertEqual(error.httpStatus, 502)
            XCTAssertNil(error.apiCode)
        }
    }

    func testEmptyBodyGivesAGenericCodeWithTheStatus() async throws {
        let s = try await signIn()
        OrgStub.answer("GET /v1/auth/me/organizations", Reply(status: 404, body: ""))
        do {
            _ = try await s.organizations.listMyOrganizations()
            XCTFail("expected a throw")
        } catch let error as SdkError {
            XCTAssertEqual(error.httpStatus, 404)
            XCTAssertEqual(error.errorMessage, "organizations_http_404")
            XCTAssertNil(error.apiCode)
        }
    }

    func testUnreadableSuccessBodyIsADecodeError() async throws {
        let s = try await signIn()
        OrgStub.answer("GET /v1/auth/me/organizations", Reply(body: "not json"))
        do {
            _ = try await s.organizations.listMyOrganizations()
            XCTFail("expected a throw")
        } catch let error as SdkError {
            XCTAssertEqual(error.errorMessage, "response_decode_failed")
            XCTAssertEqual(error.httpStatus, 200)
        }
    }

    func testNetworkFailureIsANetworkError() async throws {
        let s = try await signIn()
        // No answer queued for this path: the stub fails the connection.
        do {
            _ = try await s.organizations.listMyOrganizations()
            XCTFail("expected a throw")
        } catch let error as SdkError {
            XCTAssertEqual(error.code, .networkError)
            XCTAssertNil(error.httpStatus)
        }
    }

    func testRetryAfterIsCarriedOn429And503AndNeverRetried() async throws {
        let s = try await signIn()
        OrgStub.answer(
            "POST /v1/auth/me/organizations",
            Reply(status: 429, headers: ["Retry-After": "17"], body: #"{"code":"rate_limited","detail":"slow"}"#)
        )
        do {
            _ = try await s.organizations.createMyOrganization(name: "Acme")
            XCTFail("expected a throw")
        } catch let error as SdkError {
            XCTAssertEqual(error.httpStatus, 429)
            XCTAssertEqual(error.retryAfter, 17)
        }
        OrgStub.answer(
            "GET /v1/auth/org-invitations/tok",
            Reply(status: 503, headers: ["Retry-After": "5"], body: "")
        )
        do {
            _ = try await s.organizations.validateOrgInvitation(token: "tok")
            XCTFail("expected a throw")
        } catch let error as SdkError {
            XCTAssertEqual(error.httpStatus, 503)
            XCTAssertEqual(error.retryAfter, 5)
        }
        XCTAssertEqual(OrgStub.requests("POST", "/v1/auth/me/organizations").count, 1)
        XCTAssertEqual(OrgStub.requests("GET", "/v1/auth/org-invitations/tok").count, 1)
    }

    func testRetryAfterAsAnHttpDateIsAWaitFromNowAndAnUnreadableValueIsNone() async throws {
        let s = try await signIn()
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "GMT")
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss 'GMT'"
        let cases: [(String, (TimeInterval?) -> Bool)] = [
            (formatter.string(from: Date().addingTimeInterval(120)), { ($0 ?? -1) > 100 && ($0 ?? -1) <= 120 }),
            ("Wed, 21 Oct 2015 07:28:00 GMT", { $0 == 0 }),
            ("Sunday, 06-Nov-94 08:49:37 GMT", { $0 == 0 }),
            ("Sun Nov  6 08:49:37 1994", { $0 == 0 }),
            ("  12\t", { $0 == 12 }),
            ("999999999999999999999", { $0 == 86_400 }),
            ("soon", { $0 == nil }),
            ("-5", { $0 == nil }),
            ("+5", { $0 == nil }),
            ("1.5", { $0 == nil }),
            ("Wed, 1 Oct 2015 07:28:00 GMT", { $0 == nil }),
            ("Wed, 21 Oct 2015 07:28:00 +0000", { $0 == nil }),
        ]
        for (header, expected) in cases {
            OrgStub.answer(
                "GET /v1/auth/me/organizations",
                Reply(status: 429, headers: ["Retry-After": header], body: #"{"code":"rate_limited"}"#)
            )
            do {
                _ = try await s.organizations.listMyOrganizations()
                XCTFail("expected a throw")
            } catch let error as SdkError {
                XCTAssertTrue(expected(error.retryAfter), "\(header) -> \(String(describing: error.retryAfter))")
            }
        }
    }

    func testErrorEqualityComparesTheNewFields() {
        let plain = SdkError(code: .signInFailed, reason: .invalidCredentials, errorMessage: "unauthorized")
        let mapped = HTTPClient.mapErrorStatus(status: 401, data: Data())
        XCTAssertEqual(mapped.httpStatus, 401)
        XCTAssertNotEqual(plain, mapped)
        XCTAssertEqual(
            HTTPClient.mapErrorStatus(status: 401, data: Data()),
            HTTPClient.mapErrorStatus(status: 401, data: Data())
        )
    }
}
