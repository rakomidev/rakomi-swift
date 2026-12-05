// The URL the system browser hands back must be the redirect URI the request
// named. `ASWebAuthenticationSession` matches a private-use callback on its
// scheme alone, so a redirect to another host or path of the same scheme would
// otherwise be read as this flow's answer.

import Foundation

enum RedirectURIMatch {
    /// True iff `callback` has the scheme, host, port and path of
    /// `redirectURI` (scheme and host compared lower-case) and carries no user
    /// information. The query and fragment are the response and are not
    /// compared.
    static func matches(_ callback: URL, redirectURI: URL) -> Bool {
        guard let got = URLComponents(url: callback, resolvingAgainstBaseURL: false),
            let want = URLComponents(url: redirectURI, resolvingAgainstBaseURL: false)
        else { return false }
        guard got.user == nil, got.password == nil else { return false }
        return got.scheme?.lowercased() == want.scheme?.lowercased()
            && (got.host ?? "").lowercased() == (want.host ?? "").lowercased()
            && got.port == want.port
            && got.percentEncodedPath == want.percentEncodedPath
    }
}
