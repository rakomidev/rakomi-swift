// SPDX-License-Identifier: MIT

import Foundation
import RakomiSDK

/// Where the app gets its tenant settings from.
///
/// Values come from `Rakomi.plist`, and any of them can be overridden at launch
/// through the process environment — which is how you point the same build at a
/// different tenant without editing a file:
///
/// ```sh
/// xcrun simctl launch --console \
///   --setenv RAKOMI_PUBLISHABLE_KEY=pk_test_… \
///   --setenv RAKOMI_API_BASE_URL=http://localhost:3001 \
///   booted com.rakomi.quickstart
/// ```
///
/// The publishable key is not a secret: it identifies a tenant to the
/// authorization server and carries no authority on its own. Everything that
/// does carry authority — the access and refresh tokens — is minted by the
/// server and kept in the Keychain by the SDK.
enum QuickstartConfiguration {
    /// Reverse-DNS custom scheme, registered in `Info.plist` under
    /// `CFBundleURLTypes` and on the OAuth client as a redirect URI.
    static let redirectURI = URL(string: "com.rakomi.quickstart://callback")!

    static func load() throws -> RakomiAuthConfiguration {
        let plist = readPlist()

        let publishableKey = value(for: "RAKOMI_PUBLISHABLE_KEY", plistKey: "publishableKey", in: plist) ?? ""
        let apiBaseURLString = value(for: "RAKOMI_API_BASE_URL", plistKey: "apiBaseURL", in: plist)
            ?? "https://api.rakomi.com"
        // Optional: without it the app signs in with a password only, and the
        // SDK's form renders no provider buttons rather than offering a browser
        // sign-in it cannot complete.
        let clientId = value(for: "RAKOMI_CLIENT_ID", plistKey: "clientId", in: plist)
        // The issuer of your environment: the exact `iss` its tokens carry, e.g.
        // https://api.rakomi.com/t/tn_… (default environment) or …/t/tn_…/test. The SDK
        // verifies tokens only against the keys named in this issuer's discovery document.
        let issuerString = value(for: "RAKOMI_ISSUER", plistKey: "issuer", in: plist)

        guard let apiBaseURL = URL(string: apiBaseURLString) else {
            throw QuickstartConfigurationError.malformedAPIBaseURL(apiBaseURLString)
        }
        // There is no default issuer: without one the SDK cannot tell your tokens from
        // another environment's, so the app refuses to start.
        guard let issuerString, !issuerString.isEmpty else {
            throw QuickstartConfigurationError.missingIssuer
        }
        guard let issuer = URL(string: issuerString) else {
            throw QuickstartConfigurationError.malformedIssuer(issuerString)
        }

        return try RakomiAuthConfiguration(
            publishableKey: publishableKey,
            redirectURI: redirectURI,
            apiBaseURL: apiBaseURL,
            issuer: issuer,
            clientId: clientId
        )
    }

    /// Shown on the sign-in screen so it is obvious which tenant and which host
    /// the running build is talking to. The key is abbreviated: enough to tell
    /// two tenants apart, never the whole credential on a screen someone may
    /// screenshot.
    static func summary() -> String {
        let plist = readPlist()
        let host = value(for: "RAKOMI_API_BASE_URL", plistKey: "apiBaseURL", in: plist) ?? "https://api.rakomi.com"
        guard let key = value(for: "RAKOMI_PUBLISHABLE_KEY", plistKey: "publishableKey", in: plist) else {
            return "no key configured — \(host)"
        }
        return "\(key.prefix(12))… — \(host)"
    }

    private static func readPlist() -> [String: Any] {
        guard let url = Bundle.main.url(forResource: "Rakomi", withExtension: "plist"),
            let data = try? Data(contentsOf: url),
            let parsed = try? PropertyListSerialization.propertyList(from: data, format: nil)
                as? [String: Any]
        else { return [:] }
        return parsed
    }

    private static func value(for environmentKey: String, plistKey: String, in plist: [String: Any]) -> String? {
        if let fromEnvironment = ProcessInfo.processInfo.environment[environmentKey],
            !fromEnvironment.isEmpty
        {
            return fromEnvironment
        }
        if let fromPlist = plist[plistKey] as? String, !fromPlist.isEmpty { return fromPlist }
        return nil
    }
}

enum QuickstartConfigurationError: Error, LocalizedError {
    case malformedAPIBaseURL(String)
    case malformedIssuer(String)
    case missingIssuer

    var errorDescription: String? {
        switch self {
        case .malformedAPIBaseURL(let raw):
            return "The API base URL \"\(raw)\" is not a URL."
        case .malformedIssuer(let raw):
            return "The issuer \"\(raw)\" is not a URL."
        case .missingIssuer:
            return "No issuer is set. Put your environment's issuer in Rakomi.plist or RAKOMI_ISSUER."
        }
    }
}
