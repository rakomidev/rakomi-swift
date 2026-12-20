// Single-use OAuth state lifecycle.
//
// `state` is 32 random bytes (CSPRNG), base64url-encoded, persisted to
// Keychain under `rakomi.v1.oauth.state.<oneTimeId>`, validated on
// callback (constant-time compare), deleted post-validation regardless
// of outcome (single-use enforcement).

import Foundation

/// Where a flow's `state` and PKCE verifier are kept: the Keychain in production, a seam tests
/// replace to observe what a flow leaves behind.
protocol OAuthFlowStorage: Sendable {
    func read(key: String) async -> String?
    func write(key: String, value: String) async -> StorageWriteResult
    func delete(key: String) async
}

extension KeychainStorage: OAuthFlowStorage {}

/// Authority over OAuth `state` + `verifier` pairs. Owned by `RakomiAuth`.
public actor OAuthStateStore {
    let storage: any OAuthFlowStorage
    let now: () -> Date

    public init(storage: KeychainStorage, now: @escaping () -> Date = Date.init) {
        self.storage = storage
        self.now = now
    }

    init(flowStorage storage: any OAuthFlowStorage, now: @escaping () -> Date = Date.init) {
        self.storage = storage
        self.now = now
    }

    /// Mint a fresh `state`, `nonce` and PKCE pair, persist them (with the
    /// `max_age` the request carries, if any), return the bundle. The `nonce`
    /// (OpenID Connect Core §3.1.2.1) is 32 random bytes, base64url-encoded;
    /// the code exchange requires the ID token to carry it.
    public func mint(maxAge: Int? = nil) async throws -> OAuthFlowState {
        let stateBytes = try secureRandomBytes(count: oauthStateBytes)
        let state = base64URLEncode(stateBytes)
        let nonce = base64URLEncode(try secureRandomBytes(count: oauthStateBytes))
        let oneTimeIdBytes = try secureRandomBytes(count: 16)
        let oneTimeId = base64URLEncode(oneTimeIdBytes)
        let pkce = try PKCE.generate()
        let createdAt = now()

        let bundle = StoredFlow(
            state: state,
            verifier: pkce.verifier,
            challenge: pkce.challenge,
            createdAt: createdAt,
            maxAge: maxAge,
            nonce: nonce
        )
        let encoded = try JSONEncoder().encode(bundle)
        guard let json = String(data: encoded, encoding: .utf8) else {
            throw SdkError(
                code: .storageError,
                reason: .unknown,
                errorMessage: "oauth_state_encode_failed"
            )
        }
        let res = await storage.write(key: StorageKeys.oauthState(oneTimeId: oneTimeId), value: json)
        if case .failed(let err) = res { throw err }

        return OAuthFlowState(
            oneTimeId: oneTimeId,
            state: state,
            verifier: pkce.verifier,
            challenge: pkce.challenge,
            nonce: nonce
        )
    }

    /// Consume a stored flow by `oneTimeId`. Returns nil on miss; deletes
    /// the entry regardless of outcome (single-use), AWAITED before this
    /// function returns — never fire-and-forget. `defer` cannot itself
    /// `await` in Swift, so the delete is awaited explicitly before
    /// returning, closing the single-use guarantee against a second
    /// concurrent `consume(oneTimeId:)` call with the same id (a
    /// duplicate/replayed deep-link delivery). Mirrors the Flutter twin
    /// (`validateAndConsume`), which awaits both deletes synchronously
    /// before returning.
    public func consume(oneTimeId: String) async -> StoredFlow? {
        let key = StorageKeys.oauthState(oneTimeId: oneTimeId)
        let stored = await storage.read(key: key)
        await storage.delete(key: key)
        guard let json = stored,
            let data = json.data(using: .utf8),
            let bundle = try? JSONDecoder().decode(StoredFlow.self, from: data)
        else { return nil }
        return bundle
    }

    /// Validate `incomingState` against `stored.state` constant-time.
    public func validate(incomingState: String, stored: StoredFlow) -> Bool {
        return constantTimeEquals(incomingState, stored.state)
    }
}

public struct OAuthFlowState: Sendable, Equatable {
    public let oneTimeId: String
    public let state: String
    public let verifier: String
    public let challenge: String
    /// The `nonce` the authorization request sends (OpenID Connect Core §3.1.2.1).
    public let nonce: String
}

public struct StoredFlow: Sendable, Equatable, Codable {
    public let state: String
    public let verifier: String
    public let challenge: String
    public let createdAt: Date
    /// The `max_age` the authorization request carried, or `nil`: the code
    /// exchange then requires the ID token's `auth_time` within it.
    public let maxAge: Int?
    /// The `nonce` the authorization request carried: with the `openid` scope
    /// the code exchange requires the ID token's `nonce` claim to equal it
    /// (OpenID Connect Core §3.1.3.7). A stored flow without one does not
    /// decode, so it is refused like an unknown `state`.
    public let nonce: String
}
