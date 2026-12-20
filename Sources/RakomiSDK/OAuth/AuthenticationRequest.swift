// OpenID Connect authentication parameters for one browser sign-in
// (OIDC Core 1.0 §3.1.2.1): `acr_values`, `prompt` and `max_age`.

import Foundation

/// What a browser sign-in asks of the user's authentication, for example a
/// second factor (`acrValues: ["aal2"]`) or a fresh sign-in
/// (`prompt: "login"`, `maxAge: 0`). Unset and empty values are not sent.
///
/// Requesting `aal2` does not enrol a second factor for a user who has none:
/// check the `acr` the tokens carry. The request passes through the browser,
/// where it can be changed: the server that relies on `acr` or `auth_time`
/// checks them on the token it verifies.
public struct AuthenticationRequest: Sendable, Equatable {
    /// Authentication Context Class References to request (`acr_values`),
    /// most preferred first. Sent space-separated. The values the issuer
    /// accepts are in its discovery document's `acr_values_supported`.
    public var acrValues: [String]?
    /// `prompt`, for example `"login"` to make the user authenticate again;
    /// several values are space-separated. `none` combined with another value
    /// (OIDC Core §3.1.2.1) fails the sign-in with `invalidConfig`
    /// (`prompt_invalid`) before a browser opens.
    public var prompt: String?
    /// `max_age` in seconds since the user last authenticated. Rakomi treats
    /// `0` like `prompt=login`: a sign-in from the last 5 minutes is accepted,
    /// an older one is asked again. A negative value or one above 2^53 - 1
    /// fails the sign-in with `invalidConfig` (`max_age_invalid`) before a
    /// browser opens, and so does a configured scope without `openid`
    /// (`max_age_requires_openid`): `auth_time` comes in the ID token. The
    /// code exchange then requires the ID token's `auth_time` within `maxAge`
    /// (5 minutes for `0`) plus one minute, and not more than one minute in
    /// the future, else `signInFailed` (`id_token_missing`,
    /// `id_token_auth_time_missing`, `id_token_auth_time_too_old`,
    /// `id_token_auth_time_future`).
    public var maxAge: Int?

    public init(acrValues: [String]? = nil, prompt: String? = nil, maxAge: Int? = nil) {
        self.acrValues = acrValues
        self.prompt = prompt
        self.maxAge = maxAge
    }

    private var promptValues: [String] { authenticationValues(prompt ?? "") }

    /// Why the request cannot be sent: `max_age_invalid` (`maxAge` negative
    /// or above 2^53 - 1) or `prompt_invalid` (`none` with another value);
    /// `nil` when it can.
    var invalidReason: String? {
        if let maxAge, maxAge < 0 || maxAge > maxAgeLimit { return "max_age_invalid" }
        let prompt = promptValues
        if prompt.contains("none") && prompt.count > 1 { return "prompt_invalid" }
        return nil
    }

    /// The wire parameters, or `nil` when the request cannot be sent
    /// (`invalidReason`).
    func parameters() -> [String: String]? {
        if invalidReason != nil { return nil }
        var out: [String: String] = [:]
        let acr = (acrValues ?? []).flatMap(authenticationValues)
        if !acr.isEmpty { out["acr_values"] = acr.joined(separator: " ") }
        let prompt = promptValues
        if !prompt.isEmpty { out["prompt"] = prompt.joined(separator: " ") }
        if let maxAge { out["max_age"] = String(maxAge) }
        return out
    }
}

/// The characters that separate the values of `prompt` and of each `acrValues`
/// entry: exactly the set JavaScript's `\s` matches (WhiteSpace and
/// LineTerminator of ECMAScript), so every Rakomi SDK reads a value list alike.
/// U+0085 is not in it, U+FEFF is. The wire form joins the values with one
/// U+0020 (RFC 6749 §3.3, OpenID Connect Core §3.1.2.1).
let authenticationValueSeparators: Set<Unicode.Scalar> = [
    "\u{0009}", "\u{000A}", "\u{000B}", "\u{000C}", "\u{000D}", "\u{0020}", "\u{00A0}", "\u{1680}",
    "\u{2000}", "\u{2001}", "\u{2002}", "\u{2003}", "\u{2004}", "\u{2005}", "\u{2006}", "\u{2007}",
    "\u{2008}", "\u{2009}", "\u{200A}", "\u{2028}", "\u{2029}", "\u{202F}", "\u{205F}", "\u{3000}",
    "\u{FEFF}",
]

/// `value` split on `authenticationValueSeparators`, scalar by scalar (a
/// separator inside a grapheme cluster still separates), without empty values.
func authenticationValues(_ value: String) -> [String] {
    value.unicodeScalars
        .split(whereSeparator: { authenticationValueSeparators.contains($0) })
        .map { String(String.UnicodeScalarView($0)) }
}
