// Refresh-failure classification and Retry-After parsing.
//
// One definition for both refresh paths (Bearer and DPoP-bound), and the same
// rules the other Rakomi SDKs apply, so every SDK agrees on which refresh
// failures end a session and which only delay it:
//
// - Definitive (the session is over; clear it, never retry): a 4xx carrying an
//   RFC 6749 §5.2 `error` of `invalid_grant`, `invalid_client`, `invalid_token`,
//   `unauthorized_client` or `access_denied`, or one of this API's own
//   session-ending codes (`invalid_refresh_token`, `session_expired`,
//   `token_reuse_detected`, `race_condition_detected`, and the 403s
//   `user_blocked` and `pending_parental_consent`), or a bare 401. A 2xx the
//   SDK cannot read is also the end of the session: the server consumed the
//   presented refresh token, and presenting it again would be a reuse, which
//   revokes every session of the user.
// - Transient (keep the session and the stored credential, retry later): a 5xx,
//   429 or 408, or a transport failure.
// - Anything else (for example a 403 with no session-ending code, which a proxy
//   in front of the API can produce) is not definitive: the session is kept and
//   the request is not retried automatically. A 401 rejecting the publishable
//   key (`invalid_api_key`, …) is one of these: the app is misconfigured, the
//   session is untouched, and the error is `invalidConfig`.

import Foundation

enum RefreshFailure {
    /// Upper bound on how long a server-supplied `Retry-After` may hold refresh
    /// attempts back, so a misconfigured or hostile server cannot park a session
    /// indefinitely.
    static let maxRetryAfter: TimeInterval = 120

    private static let definitiveErrors: Set<String> = [
        "invalid_grant",
        "invalid_client",
        "invalid_token",
        "unauthorized_client",
        "access_denied",
        // The API's own codes (`auth/…`, namespace dropped) for a refresh it
        // refused because the session is gone. The 401s are definitive by status
        // already; `user_blocked` and `pending_parental_consent` arrive as a
        // 403, and the server has revoked the session before answering.
        "invalid_refresh_token",
        "session_expired",
        "token_reuse_detected",
        "race_condition_detected",
        "user_blocked",
        "pending_parental_consent",
    ]

    /// `true` for a status that says "try again later": any 5xx, 429, 408.
    static func isTransientStatus(_ status: Int) -> Bool {
        status >= 500 || status == 429 || status == 408
    }

    // MARK: - The one rule for a refresh whose answer may have been lost
    //
    // The same in every Rakomi client SDK (see the docs page "A refresh whose answer was lost"):
    //
    // 1. The request provably never left (no connection was made: not connected, host not found,
    //    cannot connect, DNS failure, a TLS failure before the request was written): keep the
    //    session and the refresh token, mark it stale, retry later with the SAME token.
    // 2. Sent, answer lost (a timeout after send, a dropped connection, an unreadable 5xx or gateway
    //    answer): send the SAME token once more, at once, inside the server's 10-second
    //    lost-response window. If that is lost too the token is presumed consumed: it is never
    //    presented again, the current access token serves until it expires, then the session ends.
    // 3. The server answered a 503 (with `Retry-After`), 521-523, 429, 408 or any error other than
    //    `invalid_grant`: the token was not consumed; keep it and retry later with backoff.
    //    `invalid_grant` ends the session.
    // 4. A 2xx whose body cannot be read: the server rotated the token; it is never presented again.

    /// `errorMessage` of a transport failure whose request never left.
    static let requestNotSentMessage = "refresh_request_not_sent"
    /// `errorMessage` of a transport failure after which the request may have been received.
    static let answerLostMessage = "refresh_answer_lost"

    /// How long after sending the first refresh its failure may arrive for the SDK still to retry.
    /// The server keeps a lost rotation for 10 seconds; the margin covers the retry's own trip.
    static let retryOnceDeadline: TimeInterval = 8

    /// `true` for a 5xx after which the server may already have rotated the token: any 5xx except
    /// 503 and 521-523 (the request never reached an origin that could rotate it).
    static func isRetryOnceStatus(_ status: Int) -> Bool {
        (500...599).contains(status) && status != 503 && !(521...523).contains(status)
    }

    private static let neverSentURLErrors: Set<Int> = [
        URLError.notConnectedToInternet, .cannotFindHost, .cannotConnectToHost, .dnsLookupFailed,
        .dataNotAllowed, .secureConnectionFailed, .serverCertificateUntrusted,
        .serverCertificateHasBadDate, .serverCertificateNotYetValid, .serverCertificateHasUnknownRoot,
    ].reduce(into: Set<Int>()) { $0.insert($1.rawValue) }

    /// `true` when a transport failure proves the request never left (rule 1). A timeout or a
    /// dropped connection is not proof. Reads a `URLError` or the `SdkError` the HTTP client maps
    /// it to (`url_error_<code>`).
    static func isRequestNeverSent(_ error: Error) -> Bool {
        if let urlError = error as? URLError { return neverSentURLErrors.contains(urlError.code.rawValue) }
        if let sdk = error as? SdkError {
            if sdk.errorMessage == requestNotSentMessage { return true }
            let prefix = "url_error_"
            if let message = sdk.errorMessage, message.hasPrefix(prefix), let raw = Int(message.dropFirst(prefix.count))
            {
                return neverSentURLErrors.contains(raw)
            }
        }
        return false
    }

    /// `true` for an error code that rejects the publishable key a first-party
    /// refresh carries (`missing_api_key`, `invalid_api_key`,
    /// `api_key_disabled`, `api_key_expired`, …), not the refresh token.
    static func isApiKeyRejection(_ oauthError: String?) -> Bool {
        oauthError?.contains("api_key") ?? false
    }

    /// The error of a rejection that keeps the session: `invalidConfig` for a
    /// rejected publishable key (its message is the server's code, e.g.
    /// `api_key_over_plan_limit`), else `refreshFailed` with reason `unknown`.
    static func keptSessionRejection(status: Int, oauthError: String?) -> SdkError {
        if let oauthError, isApiKeyRejection(oauthError) {
            return SdkError(code: .invalidConfig, reason: .unknown, errorMessage: oauthError, httpStatus: status)
        }
        return SdkError(
            code: .refreshFailed,
            reason: .unknown,
            errorMessage: "refresh_rejected_\(status)",
            httpStatus: status
        )
    }

    /// `true` when a refresh rejection means the session is over.
    static func isDefinitiveRejection(status: Int, oauthError: String?) -> Bool {
        guard (400..<500).contains(status), !isTransientStatus(status) else { return false }
        if isApiKeyRejection(oauthError) { return false }
        if let oauthError, definitiveErrors.contains(oauthError) { return true }
        return status == 401
    }

    /// The error code a token-endpoint body names: the RFC 6749 §5.2 `error`
    /// string, else the API's problem+json `code`, else a nested `error.code`.
    /// A leading `auth/` namespace is dropped and the result lower-cased; `nil`
    /// when the body names none.
    static func oauthError(from body: Data) -> String? {
        guard let payload = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] else { return nil }
        let nested = (payload["error"] as? [String: Any])?["code"] as? String
        guard let raw = (payload["error"] as? String) ?? (payload["code"] as? String) ?? nested else {
            return nil
        }
        var code = raw.trimmingCharacters(in: .whitespaces).lowercased()
        if code.hasPrefix("auth/") { code.removeFirst("auth/".count) }
        return code.isEmpty ? nil : code
    }

    /// The longest wait a `Retry-After` header can ask for (one day); a larger value is read as this.
    static let maxRetryAfterHeader: TimeInterval = 86_400

    /// Parse a `Retry-After` header (RFC 9110 §10.2.3) into seconds from `now`: delay-seconds (digits only) or
    /// an HTTP-date in any of its three forms (IMF-fixdate, RFC 850, asctime — read as GMT). A past date is `0`;
    /// a wait above `maxRetryAfterHeader` is capped to it. An absent or unparseable value (`-5`, `1.5`, a zone
    /// other than GMT, a single-digit day) yields `nil` — a backoff is never invented.
    static func parseRetryAfter(_ header: String?, now: Date) -> TimeInterval? {
        guard let value = header?.trimmingCharacters(in: .whitespaces), !value.isEmpty else { return nil }
        if value.allSatisfy({ $0.isASCII && $0.isNumber }) {
            return min(TimeInterval(value) ?? maxRetryAfterHeader, maxRetryAfterHeader)
        }
        guard let date = HTTPDate.parse(value, now: now) else { return nil }
        return min(max(0, date.timeIntervalSince(now)), maxRetryAfterHeader)
    }

    /// The transient error both refresh paths surface: the session is kept.
    static func transientError(
        reason: SdkErrorReason,
        message: String,
        httpStatus: Int?,
        retryAfter: TimeInterval?
    ) -> SdkError {
        SdkError(
            code: .refreshFailed,
            reason: reason,
            errorMessage: message,
            httpStatus: httpStatus,
            retryAfter: retryAfter
        )
    }

    /// `true` for a refresh failure after which the stored credential is still
    /// in place and a later attempt may succeed.
    static func keepsSession(_ err: SdkError) -> Bool {
        // The signing keys could not be fetched (a JWKS outage, a blocked host): a network
        // failure, not a refusal of the session.
        if err.code == .networkError { return true }
        guard err.code == .refreshFailed else { return false }
        switch err.reason {
        case .refreshNetwork, .network: return true
        case .unknown: return err.httpStatus != nil
        default: return false
        }
    }
}

/// RFC 9110 §5.6.7 HTTP-date: the preferred IMF-fixdate and the two obsolete forms a recipient must still accept.
/// The day name is not checked against the date, as in the other Rakomi SDKs.
enum HTTPDate {
    private static let months = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"
    private static let monthIndex: [String: Int] = Dictionary(
        uniqueKeysWithValues: months.split(separator: "|").enumerated().map { (String($1), $0 + 1) }
    )
    // Captures, in order: day, month, year, hour, minute, second.
    private static let imfFixdate = regex(
        #"^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{2}) (\#(months)) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$"#
    )
    private static let rfc850 = regex(
        #"^(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), (\d{2})-(\#(months))-(\d{2}) (\d{2}):(\d{2}):(\d{2}) GMT$"#
    )
    // Captures, in order: month, day, hour, minute, second, year.
    private static let asctime = regex(
        #"^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (\#(months)) ( \d|\d{2}) (\d{2}):(\d{2}):(\d{2}) (\d{4})$"#
    )

    private static func regex(_ pattern: String) -> NSRegularExpression {
        // The patterns are constants; a typo fails every test that reads a date.
        try! NSRegularExpression(pattern: pattern)
    }

    private static func groups(_ re: NSRegularExpression, _ value: String) -> [String]? {
        let range = NSRange(value.startIndex..., in: value)
        guard let m = re.firstMatch(in: value, range: range) else { return nil }
        return (1..<m.numberOfRanges).map { i in
            Range(m.range(at: i), in: value).map { String(value[$0]) } ?? ""
        }
    }

    static func parse(_ value: String, now: Date) -> Date? {
        if let g = groups(imfFixdate, value) {
            return utc(year: Int(g[2]), month: g[1], day: g[0], time: Array(g[3...5]))
        }
        if let g = groups(rfc850, value), let yy = Int(g[2]) {
            // A two-digit year more than 50 years in the future is in the past century.
            let nowYear = gregorianGMT.component(.year, from: now)
            var year = nowYear - nowYear % 100 + yy
            if year > nowYear + 50 { year -= 100 }
            return utc(year: year, month: g[1], day: g[0], time: Array(g[3...5]))
        }
        if let g = groups(asctime, value) {
            return utc(year: Int(g[5]), month: g[0], day: g[1], time: Array(g[2...4]))
        }
        return nil
    }

    private static let gregorianGMT: Calendar = {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "GMT") ?? TimeZone(secondsFromGMT: 0)!
        return calendar
    }()

    private static func utc(year: Int?, month: String, day: String, time: [String]) -> Date? {
        let parts = DateComponents(
            calendar: gregorianGMT,
            timeZone: gregorianGMT.timeZone,
            year: year,
            month: monthIndex[month],
            day: Int(day.trimmingCharacters(in: .whitespaces)),
            hour: Int(time[0]),
            minute: Int(time[1]),
            second: Int(time[2])
        )
        guard parts.isValidDate else { return nil }
        return parts.date
    }
}
