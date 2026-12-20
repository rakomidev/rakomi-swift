// Organizations of the signed-in user (`/v1/auth/me/organizations*`).
//
// Every call but `validateOrgInvitation(token:)` acts as the signed-in user with the session's access token
// (DPoP-bound when the session is). Failures throw `SdkError`: branch on `httpStatus` and `apiCode`.
// Accepting an invitation is single-use (a second accept answers 410); no call is retried automatically.

import Foundation

public struct RakomiOrganizations: Sendable {
    private let controller: RakomiAuthController

    init(controller: RakomiAuthController) {
        self.controller = controller
    }

    private static let base = "/v1/auth/me/organizations"

    /// One path segment, percent-encoded. An empty, blank, `.` or `..` id is refused here, before any request:
    /// percent-encoding does not neutralise a dot segment, and a URL builder would resolve it away.
    static func seg(_ value: String, _ what: String) throws -> String {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty || trimmed == "." || trimmed == ".." || value == "." || value == ".." {
            throw SdkError(
                code: .invalidConfig,
                reason: .notConfigured,
                errorMessage: "\(what)_invalid"
            )
        }
        return QueryEncoding.encode(value)
    }

    private static func decode<T: Decodable>(_ data: Data, as: T.Type, status: Int = 200) throws -> T {
        do {
            return try JSONDecoder().decode(T.self, from: data)
        } catch {
            throw SdkError(
                code: .unknown,
                reason: .unknown,
                errorMessage: "response_decode_failed",
                httpStatus: status
            )
        }
    }

    private func get<T: Decodable>(_ path: String, query: [(String, String)] = [], as type: T.Type) async throws -> T {
        let data = try await controller.authorizedRequest(method: "GET", path: path, query: query)
        return try Self.decode(data, as: type)
    }

    // MARK: - The user's organizations

    /// The organizations the user belongs to. `activeOrganizationId` asks for the membership view as of that
    /// organization.
    public func listMyOrganizations(activeOrganizationId: String? = nil) async throws -> MyOrganizations {
        let query = activeOrganizationId.map { [("active_org_id", $0)] } ?? []
        return try await get(Self.base, query: query, as: MyOrganizations.self)
    }

    /// Create an organization; the user becomes its owner. Available when
    /// `MyOrganizations.selfServeCreationEnabled` is true. `slug` is derived from `name` when omitted.
    public func createMyOrganization(name: String, slug: String? = nil) async throws -> Organization {
        var body: [String: Any] = ["name": name]
        if let slug { body["slug"] = slug }
        let data = try await controller.authorizedRequest(method: "POST", path: Self.base, body: body)
        return try Self.decode(data, as: Organization.self, status: 201)
    }

    /// Make `organizationId` the organization the session acts in; `nil` clears it.
    public func setMyActiveOrganization(_ organizationId: String?) async throws -> ActiveOrganization {
        let body: [String: Any] = ["organization_id": organizationId ?? NSNull()]
        let data = try await controller.authorizedRequest(method: "PUT", path: "\(Self.base)/active", body: body)
        return try Self.decode(data, as: ActiveOrganization.self)
    }

    // MARK: - Invitations addressed to the user

    /// Invitations waiting for the user to accept or decline.
    public func listMyPendingOrgInvitations() async throws -> OrganizationPage<PendingOrganizationInvitation> {
        try await get("\(Self.base)/invitations", as: OrganizationPage<PendingOrganizationInvitation>.self)
    }

    /// Accept an invitation. Single-use: an expired or already used invitation answers 410.
    public func acceptMyOrgInvitation(id: String) async throws -> AcceptedOrganizationInvitation {
        let data = try await controller.authorizedRequest(
            method: "POST",
            path: "\(Self.base)/invitations/\(try Self.seg(id, "invitation_id"))/accept"
        )
        return try Self.decode(data, as: AcceptedOrganizationInvitation.self)
    }

    /// Decline an invitation.
    public func declineMyOrgInvitation(id: String) async throws {
        _ = try await controller.authorizedRequest(
            method: "DELETE",
            path: "\(Self.base)/invitations/\(try Self.seg(id, "invitation_id"))"
        )
    }

    // MARK: - Members and invitations of one organization

    /// Members of an organization the user belongs to. `limit` is 1 to 100 (the API's default is 20).
    public func listMyOrganizationMembers(
        organizationId: String,
        cursor: String? = nil,
        limit: Int? = nil
    ) async throws -> OrganizationPage<OrganizationMember> {
        var query: [(String, String)] = []
        if let cursor { query.append(("cursor", cursor)) }
        if let limit { query.append(("limit", String(limit))) }
        return try await get(
            "\(Self.base)/\((try Self.seg(organizationId, "organization_id")))/members",
            query: query,
            as: OrganizationPage<OrganizationMember>.self
        )
    }

    /// Pending invitations of an organization. Needs the Admin or Owner role.
    public func listMyOrganizationInvitations(
        organizationId: String
    ) async throws -> OrganizationPage<OrganizationInvitation> {
        try await get(
            "\(Self.base)/\((try Self.seg(organizationId, "organization_id")))/invitations",
            as: OrganizationPage<OrganizationInvitation>.self
        )
    }

    /// Invite `email` to an organization. Needs the Admin or Owner role.
    public func inviteMyOrganizationMember(
        organizationId: String,
        email: String,
        role: OrganizationInviteRole = .member
    ) async throws -> CreatedOrganizationInvitation {
        let data = try await controller.authorizedRequest(
            method: "POST",
            path: "\(Self.base)/\((try Self.seg(organizationId, "organization_id")))/members/invite",
            body: ["email": email, "role": role.rawValue]
        )
        return try Self.decode(data, as: CreatedOrganizationInvitation.self, status: 201)
    }

    /// Change a member's role and/or when the membership expires. Only what is given is changed.
    public func updateMyOrganizationMemberRole(
        organizationId: String,
        userId: String,
        role: OrganizationRole? = nil,
        membershipExpiry: OrganizationMembershipExpiry? = nil
    ) async throws -> OrganizationMember {
        var body: [String: Any] = [:]
        if let role { body["role"] = role.rawValue }
        switch membershipExpiry {
        case .endsAt(let date):
            let formatter = ISO8601DateFormatter()
            formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            body["membership_expires_at"] = formatter.string(from: date)
        case .never:
            body["membership_expires_at"] = NSNull()
        case nil:
            break
        }
        let data = try await controller.authorizedRequest(
            method: "PATCH",
            path: "\(Self.base)/\((try Self.seg(organizationId, "organization_id")))/members/\((try Self.seg(userId, "user_id")))",
            body: body
        )
        return try Self.decode(data, as: OrganizationMember.self)
    }

    /// Remove a member from an organization.
    public func removeMyOrganizationMember(organizationId: String, userId: String) async throws {
        _ = try await controller.authorizedRequest(
            method: "DELETE",
            path: "\(Self.base)/\((try Self.seg(organizationId, "organization_id")))/members/\((try Self.seg(userId, "user_id")))"
        )
    }

    /// Leave an organization. The last owner cannot leave (409).
    public func leaveMyOrganization(organizationId: String) async throws {
        _ = try await controller.authorizedRequest(
            method: "DELETE",
            path: "\(Self.base)/\((try Self.seg(organizationId, "organization_id")))/members/me"
        )
    }

    // MARK: - Public lookup

    /// Look up an organization invitation by the token of its link. Needs no sign-in: use it before an
    /// invitee without an account registers with the invited address (`email`). An unknown or used token
    /// answers 404. The token is never logged.
    public func validateOrgInvitation(token: String) async throws -> OrganizationInvitationLookup {
        // The token in the path is the credential: the request carries no Authorization, no `X-API-Key`, no DPoP.
        let (data, http) = try await controller.httpClient.send(
            method: "GET",
            path: "/v1/auth/org-invitations/\(try Self.seg(token, "invitation_token"))",
            pathIsEncoded: true,
            anonymous: true
        )
        guard (200..<300).contains(http.statusCode) else {
            throw HTTPClient.mapErrorStatus(
                status: http.statusCode,
                data: data,
                retryAfter: http.value(forHTTPHeaderField: "Retry-After")
            )
        }
        return try Self.decode(data, as: OrganizationInvitationLookup.self, status: http.statusCode)
    }
}
