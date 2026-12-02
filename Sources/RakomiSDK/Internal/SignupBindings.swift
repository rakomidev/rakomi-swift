// The registering-browser binding list of one sign-up flow.
//
// `/v1/auth/register` answers a `signup_binding` and every
// `/v1/auth/resend-verification` answers a new one. The device that registered
// sends them back with the verification token, so the password chosen at
// registration survives the first verification there (and only there).
//
// The client cannot tell a real binding from a decoy (a same-shape random value
// when no mail went out), so it keeps a LIST: a resend APPENDS and never
// replaces, otherwise a resend that mailed no link would drop the binding of the
// still-valid earlier link. The list is capped at the five newest values, which
// is the most the API accepts. It lives in memory only, per controller (one
// controller = one publishable key), and is never written to Keychain,
// UserDefaults or a file.

import Foundation

struct SignupBindings: Sendable, Equatable {
    static let maximum = 5

    private(set) var values: [String] = []

    /// 64 lowercase hex characters, the only shape the API issues or accepts.
    static func isWellFormed(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard bytes.count == 64 else { return false }
        return bytes.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
    }

    /// Appends `value` (newest last); a malformed or absent value is ignored, a
    /// repeat moves to the newest position, the oldest values beyond five drop.
    mutating func append(_ value: String?) {
        guard let value, Self.isWellFormed(value) else { return }
        values.removeAll { $0 == value }
        values.append(value)
        if values.count > Self.maximum {
            values.removeFirst(values.count - Self.maximum)
        }
    }

    mutating func clear() {
        values = []
    }

    /// The request field: the whole list, or `nil` (field omitted) when empty.
    var requestValue: [String]? {
        values.isEmpty ? nil : values
    }
}
