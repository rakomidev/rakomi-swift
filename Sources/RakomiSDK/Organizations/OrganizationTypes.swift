// Wire shapes of the organization endpoints a signed-in user calls (`/v1/auth/me/organizations*`).
//
// The API answers in snake_case; every key is mapped explicitly (see `APIResponses.swift`). Timestamps
// stay as the ISO 8601 strings the API sends.

import Foundation

/// A role the inviter may give: owners are not invited.
public enum OrganizationInviteRole: String, Sendable, Equatable, CaseIterable {
    case admin
    case member
}

/// A built-in organization role.
public enum OrganizationRole: String, Sendable, Equatable, CaseIterable {
    case owner
    case admin
    case member
}

/// A change to a membership's expiry in `updateMyOrganizationMemberRole`.
public enum OrganizationMembershipExpiry: Sendable, Equatable {
    /// The membership ends at this moment.
    case endsAt(Date)
    /// The membership does not expire.
    case never
}

/// Cursor pagination of a list answer.
public struct OrganizationPagination: Sendable, Equatable, Decodable {
    /// Pass as `cursor` to fetch the next page; `nil` on the last page.
    public let nextCursor: String?
    public let hasMore: Bool

    enum CodingKeys: String, CodingKey {
        case nextCursor = "next_cursor"
        case hasMore = "has_more"
    }
}

/// One page of a list.
public struct OrganizationPage<Item: Sendable & Equatable & Decodable>: Sendable, Equatable, Decodable {
    public let data: [Item]
    public let pagination: OrganizationPagination
}

/// A membership of the signed-in user.
public struct OrganizationMembership: Sendable, Equatable, Decodable {
    public let orgId: String
    public let orgSlug: String
    public let orgName: String
    /// The user's role in the organization: a built-in role or the name of a custom role.
    public let orgRole: String
    public let membershipPublicMetadata: AnyClaim?
    public let expiresAt: String?

    enum CodingKeys: String, CodingKey {
        case orgId = "org_id"
        case orgSlug = "org_slug"
        case orgName = "org_name"
        case orgRole = "org_role"
        case membershipPublicMetadata = "membership_public_metadata"
        case expiresAt = "expires_at"
    }
}

/// The answer of `listMyOrganizations`.
public struct MyOrganizations: Sendable, Equatable, Decodable {
    public let data: [OrganizationMembership]
    public let pagination: OrganizationPagination
    /// The organization the session acts in, if one is set.
    public let activeOrganizationId: String?
    /// Whether the tenant lets users create organizations themselves (`createMyOrganization`).
    public let selfServeCreationEnabled: Bool

    enum CodingKeys: String, CodingKey {
        case data
        case pagination
        case activeOrganizationId = "active_organization_id"
        case selfServeCreationEnabled = "self_serve_creation_enabled"
    }
}

/// An organization.
public struct Organization: Sendable, Equatable, Decodable {
    public let id: String
    public let name: String
    public let slug: String
    /// `invite_only`, `public` or `public_with_approval`.
    public let enrollmentMode: String
    public let memberCount: Int
    public let createdBy: String?
    public let createdAt: String
    public let updatedAt: String
    public let logoUrl: String?
    public let metadata: AnyClaim?
    public let allowedEmailDomains: [String]?
    public let maxMembersOverride: Int?

    enum CodingKeys: String, CodingKey {
        case id, name, slug, metadata
        case enrollmentMode = "enrollment_mode"
        case memberCount = "member_count"
        case createdBy = "created_by"
        case createdAt = "created_at"
        case updatedAt = "updated_at"
        case logoUrl = "logo_url"
        case allowedEmailDomains = "allowed_email_domains"
        case maxMembersOverride = "max_members_override"
    }
}

/// The answer of `setMyActiveOrganization`.
public struct ActiveOrganization: Sendable, Equatable, Decodable {
    /// `nil` when the session no longer acts in an organization.
    public let activeOrganizationId: String?
    public let orgRole: String?

    enum CodingKeys: String, CodingKey {
        case activeOrganizationId = "active_organization_id"
        case orgRole = "org_role"
    }
}

/// An invitation addressed to the signed-in user.
public struct PendingOrganizationInvitation: Sendable, Equatable, Decodable {
    public let id: String
    public let orgId: String
    public let orgName: String
    public let orgSlug: String
    public let role: String
    public let expiresAt: String

    enum CodingKeys: String, CodingKey {
        case id, role
        case orgId = "org_id"
        case orgName = "org_name"
        case orgSlug = "org_slug"
        case expiresAt = "expires_at"
    }
}

/// The answer of `acceptMyOrgInvitation`.
public struct AcceptedOrganizationInvitation: Sendable, Equatable, Decodable {
    public let orgId: String
    public let role: String

    enum CodingKeys: String, CodingKey {
        case orgId = "org_id"
        case role
    }
}

/// A member of an organization.
public struct OrganizationMember: Sendable, Equatable, Decodable {
    public let id: String
    public let orgId: String
    public let userId: String
    public let role: String
    public let roleId: String
    /// `active` or `suspended`.
    public let status: String
    public let joinedAt: String
    public let expiresAt: String?
    public let membershipPublicMetadata: AnyClaim?
    public let email: String?
    public let displayName: String?

    enum CodingKeys: String, CodingKey {
        case id, role, status, email
        case orgId = "org_id"
        case userId = "user_id"
        case roleId = "role_id"
        case joinedAt = "joined_at"
        case expiresAt = "expires_at"
        case membershipPublicMetadata = "membership_public_metadata"
        case displayName = "display_name"
    }
}

/// A pending invitation of an organization, as its admins see it.
public struct OrganizationInvitation: Sendable, Equatable, Decodable {
    public let id: String
    public let invitedEmail: String
    public let role: String
    public let expiresAt: String
    public let createdAt: String

    enum CodingKeys: String, CodingKey {
        case id, role
        case invitedEmail = "invited_email"
        case expiresAt = "expires_at"
        case createdAt = "created_at"
    }
}

/// The answer of `inviteMyOrganizationMember`.
public struct CreatedOrganizationInvitation: Sendable, Equatable, Decodable {
    public let id: String
    public let orgId: String
    public let invitedEmail: String
    public let role: String
    public let status: String
    public let expiresAt: String
    public let createdAt: String

    enum CodingKeys: String, CodingKey {
        case id, role, status
        case orgId = "org_id"
        case invitedEmail = "invited_email"
        case expiresAt = "expires_at"
        case createdAt = "created_at"
    }
}

/// What the public invitation lookup reveals: enough to sign the invitee up with the locked e-mail.
public struct OrganizationInvitationLookup: Sendable, Equatable, Decodable {
    /// The address the invitation was sent to.
    public let email: String
    public let tenantId: String
    public let orgName: String
    /// Whether an account with `email` exists already (sign in) or not (register).
    public let hasAccount: Bool

    enum CodingKeys: String, CodingKey {
        case email
        case tenantId = "tenant_id"
        case orgName = "org_name"
        case hasAccount = "has_account"
    }
}
