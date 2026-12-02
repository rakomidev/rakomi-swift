// Query strings the SDK builds for the system browser.
//
// `URLComponents.queryItems` leaves `&`, `=` and `+` unescaped in names and
// values, so a value carrying `&state=…` would add a parameter of its own.
// Every name and value the SDK appends is percent-encoded over the RFC 3986
// unreserved set instead; the endpoint's own query is kept as published.

import Foundation

enum QueryEncoding {
    private static let unreserved: CharacterSet = {
        var allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        allowed.insert(charactersIn: "-._~")
        return allowed
    }()

    /// `endpoint` with `pairs` appended to its query, in order.
    static func appending(_ pairs: [(String, String)], to endpoint: URL) -> URL? {
        guard var components = URLComponents(url: endpoint, resolvingAgainstBaseURL: false) else { return nil }
        let added = pairs.map { name, value in
            "\(encode(name))=\(encode(value))"
        }
        let existing = components.percentEncodedQuery.map { [$0] } ?? []
        components.percentEncodedQuery = (existing + added).joined(separator: "&")
        return components.url
    }

    static func encode(_ value: String) -> String {
        value.addingPercentEncoding(withAllowedCharacters: unreserved) ?? ""
    }
}
