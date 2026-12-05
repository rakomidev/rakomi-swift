// What a sign-out achieved beyond the local session.
//
// The local session (stored tokens and state) always ends. Ending it on the
// server and in the system browser needs the network and, for the browser, the
// user: either can fail, and the app is told which one did instead of being
// left to assume the user is signed out everywhere.

import Foundation

/// The outcome of `RakomiAuth.signOut(endBrowserSession:)`. The local session
/// has ended in every outcome.
public struct SignOutResult: Sendable, Equatable {
    /// The session on the authorization server.
    public enum ServerSession: Sendable, Equatable {
        /// The server confirmed it: the RFC 7009 revocation of the refresh
        /// token, or the first-party logout, answered with success.
        case ended
        /// The SDK could not confirm the end after its retries (offline, no
        /// published revocation endpoint, a 429 or 5xx that did not clear, or a
        /// refusal). The server session lives until it expires or is ended
        /// elsewhere; tell the user, or retry sign-in and sign-out later.
        case notConfirmed(SdkError)
        /// There was nothing to end: no stored session.
        case none
    }

    /// The login the hosted pages keep in the system browser (a cookie).
    public enum BrowserSession: Sendable, Equatable {
        /// The issuer's `end_session_endpoint` ended it and returned to the app
        /// with the `state` the SDK sent.
        case ended
        /// `endBrowserSession` was `false`.
        case notRequested
        /// Nothing to end: the sign-in browser was ephemeral (it kept no
        /// cookie), or the session did not come from a browser sign-in.
        case notNeeded
        /// The browser may still remember the user, so the next browser sign-in
        /// can complete without a prompt. `reason`:
        /// `discovery_unavailable`,`end_session_endpoint_missing`,
        /// `cancelled`, `timed_out`, `callback_mismatch` or `failed`.
        case notEnded(reason: String)
    }

    /// The server session.
    public let serverSession: ServerSession
    /// The browser login.
    public let browserSession: BrowserSession

    public init(serverSession: ServerSession, browserSession: BrowserSession) {
        self.serverSession = serverSession
        self.browserSession = browserSession
    }
}
