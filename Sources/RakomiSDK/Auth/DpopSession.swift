// DPoP session handle.
//
// Swift flavour of `@rakomi/node`'s + `@rakomi/react-native`'s `DpopSession`. Same
// single named contract across all four packages (hybrid (a)+(b), scored 16-vs-7 vs
// observe-only).
//
// A `DpopSession` bundles THREE things so "have a prover" ≡ "is bound" by
// construction (no separable prover + flag that can drift):
//
//   1. ONE prover (one keypair) per session. The SAME prover MUST serve issuance and
//      every refresh — the server binds `dpop_jkt` to the key it saw at issuance, so
//      a fresh keypair on refresh ⇒ `jkt` mismatch ⇒ 401 on every bound refresh (the
//      mass-lockout this design prevents). One `DpopSession` = one keypair = one bound
//      refresh lineage.
//
//   2. Bound-truth — re-confirmed from `token_type` on EVERY token
//      response. A proof is attached on refresh IFF the server's latest signal is
//      `token_type == "DPoP"` (case-sensitive), never from the SDK's own capability.
//      A capable SDK facing a Bearer session attaches NO proof.
//
//   3. A security-downgrade detector — a session that opted into DPoP but that the
//      server returned as `Bearer` is surfaced via `onDowngrade` / `isDowngraded`; it
//      never silently proceeds as Bearer.
//
// RESTART: the controller writes the session's key (`PersistableDpopProver.exportKey()`) and its
// bound `jkt` to the Keychain-backed storage while the session is bound, and deletes both when the
// session ends. `enableDpop` restores the key and calls `restoreBinding(persistedJkt:)`: when the
// restored key's `jkt` equals the stored one the session is bound again and the next refresh carries
// a proof from the same key. When it does not (the key is gone: a device restore, a Secure Enclave
// key that cannot be loaded, a prover the app replaced) `bindingLost` is `true`; the controller ends
// the session with `dpopKeyLost`, because its refresh token cannot be used without that key, and
// never sends a proof-less refresh for it.

import Foundation

/// Reason a DPoP-requested session was downgraded to Bearer by the server.
public enum DpopDowngradeReason: String, Sendable, Equatable {
    /// The server returned `token_type: "Bearer"` for a session that presented a proof.
    case serverReturnedBearer = "server_returned_bearer"
}

/// Opaque, session-scoped DPoP binding handle. Create ONE per logged-in session,
/// pass it to the auth ceremony AND every refresh for that session. Never share an
/// instance across distinct sessions or across a refresh-token boundary.
///
/// An `actor` so bound-truth mutation is serialized without a separate lock — the
/// single-flight refresh guard in the controller plus this actor isolation keep two
/// concurrent refreshes from racing on `_bound`.
public actor DpopSession {
    private var prover: any DpopProver
    private let baseURL: String
    private let onDowngrade: (@Sendable (DpopDowngradeReason) -> Void)?

    private var _bound = false
    private var _downgraded = false
    private var _downgradeNotified = false
    private var _boundJkt: String?
    private var _bindingLost = false

    public init(
        prover: any DpopProver,
        baseURL: String,
        onDowngrade: (@Sendable (DpopDowngradeReason) -> Void)? = nil
    ) {
        self.prover = prover
        // Normalize away a trailing slash so `baseURL + path` never doubles it.
        self.baseURL = baseURL.hasSuffix("/") ? String(baseURL.dropLast()) : baseURL
        self.onDowngrade = onDowngrade
    }

    /// `true` once the server has confirmed (`token_type == "DPoP"`) that this
    /// session's key is sender-bound. The SDK attaches a refresh proof IFF this is
    /// `true`. Starts `false`.
    public var isBound: Bool { _bound }

    /// `true` if a session that presented a DPoP proof was returned as `Bearer`.
    public var isDowngraded: Bool { _downgraded }

    /// The committed RFC 7638 thumbprint (`jkt`) of the session keypair, once bound.
    public var boundJkt: String? { _boundJkt }

    /// `true` when a stored bound session was found at launch but the session's key is not the key
    /// it was bound to (the stored `jkt` differs). Cleared by a new `DPoP` token response.
    public var bindingLost: Bool { _bindingLost }

    /// The prover's exported key, when the prover can persist one (`PersistableDpopProver`).
    func exportedKey() throws -> String? {
        try (prover as? any PersistableDpopProver)?.exportKey()
    }

    /// Re-establish the bound state stored by a previous launch. Bound again only when this
    /// session's key has the stored thumbprint; otherwise `bindingLost`.
    func restoreBinding(persistedJkt: String) async {
        let current = try? await prover.jktHint()
        if let current, constantTimeEquals(current, persistedJkt) {
            _bound = true
            _boundJkt = persistedJkt
            _bindingLost = false
        } else {
            _bound = false
            _bindingLost = true
        }
    }

    /// Replace the key with a new one once the session it was bound to has ended, and forget the
    /// bound state. Only a `PersistableDpopProver` can rotate; a custom prover keeps its key and the
    /// app that owns it decides when to replace it. Returns whether the key changed.
    @discardableResult
    func rotateKey() throws -> Bool {
        guard let persistable = prover as? any PersistableDpopProver else { return false }
        prover = try persistable.rotated()
        _bound = false
        _boundJkt = nil
        _bindingLost = false
        _downgraded = false
        return true
    }

    /// The bound state, to put back when a sign-in that was observed is then refused.
    struct BoundState: Sendable {
        let bound: Bool
        let downgraded: Bool
        let boundJkt: String?
        let bindingLost: Bool
    }

    func boundState() -> BoundState {
        BoundState(bound: _bound, downgraded: _downgraded, boundJkt: _boundJkt, bindingLost: _bindingLost)
    }

    /// Put back the state taken before a sign-in's `token_type` was observed: a sign-in the SDK
    /// refuses leaves the binding of the session that is still live as it was. A downgrade already
    /// reported to `onDowngrade` stays reported.
    func restoreBoundState(_ state: BoundState) {
        _bound = state.bound
        _downgraded = state.downgraded
        _boundJkt = state.boundJkt
        _bindingLost = state.bindingLost
    }

    /// Forget a lost binding once the session it belonged to has ended.
    func clearLostBinding() {
        _bindingLost = false
    }

    /// Resolve a finished compact proof STRING for the given method + target URL using
    /// the session's single keypair. Canonicalizes the FULL target into the RFC 9449
    /// §4.3 `htu`, then delegates signing to the prover. `target` may be an absolute
    /// URL or a `baseURL`-relative path. The transport layer only ever receives the
    /// returned string, never the prover. May throw if the signer
    /// fails or the URL is non-canonicalizable; callers map that to
    /// `dpop_prover_unavailable` and MUST NOT fall back to a proof-less call.
    ///
    /// `accessToken`: the access token the request presents (`Authorization: DPoP …`); the proof then carries its
    /// `ath` (RFC 9449 §4.2), without which the server refuses a bound access token.
    public func resolveProof(
        htm: String,
        target: String,
        nonce: String? = nil,
        accessToken: String? = nil
    ) async throws -> String {
        let absolute: String
        if let schemeRange = target.range(of: "://"),
            target[target.startIndex..<schemeRange.lowerBound].allSatisfy({
                $0.isLetter || $0.isNumber || $0 == "+" || $0 == "." || $0 == "-"
            }), !target.hasPrefix("/")
        {
            absolute = target
        } else {
            absolute = "\(baseURL)\(target)"
        }
        let htu = try CanonicalUrl.canonicalize(absolute)
        let ath = accessToken.map { base64URLEncode(PKCE.sha256(Data($0.utf8))) }
        return try await prover.createProof(htm: htm, htu: htu, nonce: nonce, ath: ath)
    }

    /// RFC 7638 thumbprint of the session keypair.
    public func jktHint() async throws -> String {
        try await prover.jktHint()
    }

    /// Update bound-truth from a token response. Called after EVERY
    /// token response while a session is attached.
    ///
    /// - Parameters:
    ///   - tokenType: the `token_type` from the response (`"DPoP"` | `"Bearer"`).
    ///   - attachedProof: whether THIS call presented a DPoP proof (opted in).
    public func observeTokenType(_ tokenType: String?, attachedProof: Bool) async {
        if tokenType == "DPoP" {
            _bound = true
            _downgraded = false
            _bindingLost = false
            if _boundJkt == nil {
                _boundJkt = try? await prover.jktHint()
            }
            return
        }
        // Server signalled Bearer (or omitted token_type) — follow the server's
        // signal, never our own capability: the session is NOT bound.
        _bound = false
        _boundJkt = nil
        if attachedProof {
            _downgraded = true
            if !_downgradeNotified {
                _downgradeNotified = true
                onDowngrade?(.serverReturnedBearer)
            }
        }
    }
}
