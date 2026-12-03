// Redirect URI shape check — the rules the authorization server applies when
// a `redirect_uri` or `post_logout_redirect_uri` is registered on an OAuth
// client, applied when the configuration is built, so a value the server
// would refuse fails at once instead of leaving the browser sheet on a server
// page:
//
// - `https:` with a host;
// - `http:` only on a loopback literal (`127.0.0.1`, `[::1]`, `localhost`;
//   RFC 8252 §7.3, §8.3);
// - a private-use scheme in reverse-DNS form (RFC 8252 §7.1, e.g.
//   `com.example.app:/callback`) with a host or a path beyond `/`, outside
//   the script and local-resource schemes and outside an operating-system or
//   browser vendor's namespace (`microsoft.windows.camera:`, `com.apple.…`,
//   `ms-…`, `x-apple…`): the app does not control those domains;
// - never a fragment (RFC 6749 §3.1.2) and never a `*`.
//
// Mirrors the JavaScript and Flutter SDKs; the test table is the same.

import Foundation

enum RedirectURIShape {
    /// Loopback hosts. Foundation reports an IPv6 literal host without its
    /// brackets, so both spellings are listed.
    static let loopbackHosts: Set<String> = ["127.0.0.1", "[::1]", "::1", "localhost"]

    /// Schemes never accepted as a redirect target. Every entry is dotless,
    /// so the reverse-DNS rule already refuses them; the set is a second,
    /// independent rule.
    static let privateUseSchemeDenylist: Set<String> = [
        "javascript", "data", "file", "blob", "about", "vbscript", "intent", "filesystem",
        "chrome", "ms-appx", "ms-appx-web",
    ]

    /// Reverse-DNS namespaces of operating-system and browser vendors
    /// (RFC 8252 §7.1: an app's scheme is under a domain it controls). A
    /// scheme equal to one or below it (`<namespace>.…`) is refused.
    static let platformSchemeNamespaces: [String] = [
        "apple", "com.apple",
        "microsoft", "com.microsoft", "windows", "com.windows",
        "google", "com.google", "android", "com.android", "chrome", "org.chromium",
        "mozilla", "org.mozilla",
    ]

    /// Leading-label prefixes naming a vendor handler family (`ms-settings`,
    /// `x-apple-reminderkit`): a scheme whose first label starts with one is
    /// refused.
    static let platformSchemeLabelPrefixes: [String] = ["ms-", "x-apple", "android-"]

    /// True iff `scheme` sits in a platform vendor's namespace; compared
    /// lower-case (RFC 3986 §3.1).
    static func isPlatformReservedScheme(_ scheme: String) -> Bool {
        let lower = scheme.lowercased()
        if platformSchemeNamespaces.contains(where: { lower == $0 || lower.hasPrefix($0 + ".") }) {
            return true
        }
        let firstLabel = lower.split(separator: ".", omittingEmptySubsequences: false).first.map(String.init) ?? ""
        return platformSchemeLabelPrefixes.contains(where: { firstLabel.hasPrefix($0) })
    }

    /// Why `uri` is refused as a redirect URI, or `nil` when its shape is
    /// registrable. Whether a client registered this exact URI is decided by
    /// the server.
    static func error(for uri: String) -> String? {
        guard let components = URLComponents(string: uri),
            let rawScheme = components.scheme, !rawScheme.isEmpty
        else { return "Invalid URL format" }
        if let fragment = components.fragment, !fragment.isEmpty {
            return "Fragments (#) are not allowed in redirect URIs"
        }
        if uri.contains("*") {
            return "Wildcards are not allowed in redirect URIs"
        }
        let scheme = rawScheme.lowercased()
        let host = (components.host ?? "").lowercased()
        if scheme == "http", loopbackHosts.contains(host) { return nil }
        if scheme != "https", scheme != "http" {
            return privateUseSchemeError(scheme: scheme, host: host, path: components.path)
        }
        if scheme != "https" {
            return "Redirect URIs must use HTTPS (except localhost for development)"
        }
        if host.isEmpty { return "Invalid URL format" }
        return nil
    }

    private static func privateUseSchemeError(scheme: String, host: String, path: String) -> String? {
        if !isValidScheme(scheme) {
            return "Redirect URI scheme is not a valid URI scheme"
        }
        if !scheme.contains(".") {
            return "A private-use redirect URI scheme must be a reverse-DNS name (RFC 8252 §7.1), e.g. "
                + "\"com.example.app\" — a bare scheme like \"myapp\" is not namespaced and can be squatted by "
                + "another app on the same device"
        }
        if privateUseSchemeDenylist.contains(scheme) {
            return "This scheme is not allowed as a redirect URI"
        }
        if isPlatformReservedScheme(scheme) {
            return "This scheme belongs to an operating-system or browser vendor; a private-use redirect URI "
                + "scheme must be a reverse-DNS name under a domain the app controls (RFC 8252 §7.1)"
        }
        if host.isEmpty, path.isEmpty || path == "/" {
            return "Redirect URI must carry a host or a path beyond \"/\""
        }
        return nil
    }

    /// RFC 3986 §3.1: `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`, lower-case.
    private static func isValidScheme(_ scheme: String) -> Bool {
        guard let first = scheme.unicodeScalars.first, ("a"..."z").contains(first) else { return false }
        return scheme.unicodeScalars.allSatisfy { c in
            ("a"..."z").contains(c) || ("0"..."9").contains(c) || c == "+" || c == "-" || c == "."
        }
    }
}
