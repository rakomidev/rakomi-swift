// SPDX-License-Identifier: MIT

import RakomiSDK
import SwiftUI

/// The parts of the SDK that are pure functions or configuration rules, driven
/// deliberately at their boundaries: what a configuration refuses, what the
/// PKCE helpers produce, what the webhook verifier accepts, what the branding
/// contrast check does with a palette that fails WCAG.
struct DiagnosticsView: View {
    @State private var log = ProbeLog()

    /// A placeholder issuer: these probes check what a configuration refuses, not a sign-in.
    private let probeIssuer = URL(string: "https://api.rakomi.com/t/tn_example")!

    var body: some View {
        ProbeListView(title: "Diagnostics", log: log)
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button("Run") { Task { await runAll() } }
                        .accessibilityIdentifier("quickstart.diagnostics.run")
                        .disabled(log.running)
                }
            }
            .task { if log.results.isEmpty { await runAll() } }
    }

    private func runAll() async {
        log.reset()
        await configurationRules()
        await pkceHelpers()
        await webhookVerification()
        await branding()
    }

    // MARK: - What a configuration refuses

    private func configurationRules() async {
        await log.run("Empty publishable key is refused") {
            try expectRejected {
                _ = try RakomiAuthConfiguration(
                    publishableKey: "",
                    redirectURI: URL(string: "com.rakomi.quickstart://callback")!,
                    issuer: probeIssuer
                )
            }
        }

        await log.run("An https redirect scheme is refused") {
            try expectRejected {
                _ = try RakomiAuthConfiguration(
                    publishableKey: "pk_test_x",
                    redirectURI: URL(string: "https://example.test/callback")!,
                    issuer: probeIssuer
                )
            }
        }

        await log.run("A cleartext public API host is refused") {
            try expectRejected {
                _ = try RakomiAuthConfiguration(
                    publishableKey: "pk_test_x",
                    redirectURI: URL(string: "com.rakomi.quickstart://callback")!,
                    apiBaseURL: URL(string: "http://api.example.test")!,
                    issuer: probeIssuer
                )
            }
        }

        await log.run("A cleartext localhost API host is accepted") {
            let configuration = try RakomiAuthConfiguration(
                publishableKey: "pk_test_x",
                redirectURI: URL(string: "com.rakomi.quickstart://callback")!,
                apiBaseURL: URL(string: "http://localhost:3001")!,
                issuer: probeIssuer
            )
            return "accepted, issuer \(configuration.issuer.absoluteString)"
        }

        await log.run("A malformed certificate pin is refused") {
            try expectRejected {
                _ = try RakomiAuthConfiguration(
                    publishableKey: "pk_test_x",
                    redirectURI: URL(string: "com.rakomi.quickstart://callback")!,
                    issuer: probeIssuer,
                    certificateFingerprints: ["not-a-fingerprint"]
                )
            }
        }

        await log.run("Two keys namespace their storage apart") {
            let a = try RakomiAuthConfiguration(
                publishableKey: "pk_test_one",
                redirectURI: URL(string: "com.rakomi.quickstart://callback")!,
                issuer: probeIssuer
            )
            let b = try RakomiAuthConfiguration(
                publishableKey: "pk_test_two",
                redirectURI: URL(string: "com.rakomi.quickstart://callback")!,
                issuer: probeIssuer
            )
            guard a.tenantId != b.tenantId else {
                throw ProbeUnavailable(reason: "both resolved to the same namespace")
            }
            return "distinct namespaces"
        }
    }

    /// A constructor that is supposed to reject its input: succeeding is the
    /// failure. The rejection has to arrive as the SDK's own error type, so a
    /// caller can branch on it.
    private func expectRejected(_ body: () throws -> Void) throws -> String {
        do {
            try body()
        } catch let error as SdkError {
            return "refused: \(error.reason.wire) / \(error.redactedMessage)"
        }
        throw ProbeUnavailable(reason: "the configuration was accepted")
    }

    // MARK: - PKCE

    private func pkceHelpers() async {
        await log.run("PKCE challenge derives from its verifier") {
            let challenge = try PKCE.generate()
            guard PKCE.verify(verifier: challenge.verifier, challenge: challenge.challenge) else {
                throw ProbeUnavailable(reason: "the challenge did not verify against its own verifier")
            }
            guard !PKCE.verify(verifier: "a-different-verifier", challenge: challenge.challenge) else {
                throw ProbeUnavailable(reason: "a foreign verifier was accepted")
            }
            return "method \(challenge.method), verifier \(challenge.verifier.count) chars"
        }

        await log.run("Two challenges are distinct") {
            let a = try PKCE.generate()
            let b = try PKCE.generate()
            guard a.verifier != b.verifier else {
                throw ProbeUnavailable(reason: "two generated verifiers were identical")
            }
            return "distinct"
        }

        await log.run("Constant-time comparison agrees with equality") {
            guard constantTimeEquals("abc", "abc"), !constantTimeEquals("abc", "abd") else {
                throw ProbeUnavailable(reason: "comparison disagreed with equality")
            }
            return "equal matches, unequal does not"
        }
    }

    // MARK: - Webhook verification

    private func webhookVerification() async {
        await log.run("A webhook with no headers at all is rejected") {
            let result = WebhookVerifier.verifyWebhook(
                body: Data("{}".utf8),
                headers: [:],
                secret: "rksec_not_a_real_secret"
            )
            switch result {
            case .success: throw ProbeUnavailable(reason: "a header-less delivery verified")
            case .failure(let error): return "rejected: \(error.rawValue)"
            }
        }

        await log.run("A tampered webhook body is rejected") {
            let body = Data(#"{"event":"user.created"}"#.utf8)
            let result = WebhookVerifier.verifyWebhook(
                body: body,
                headers: [
                    "webhook-id": "msg_probe",
                    "webhook-timestamp": String(Int(Date().timeIntervalSince1970)),
                    "webhook-signature": "v1,bm90LWEtcmVhbC1zaWduYXR1cmU=",
                ],
                secret: "rksec_not_a_real_secret"
            )
            switch result {
            case .success:
                throw ProbeUnavailable(reason: "an unsigned body verified")
            case .failure(let error):
                return "rejected: \(error.rawValue)"
            }
        }
    }

    // MARK: - Branding

    private func branding() async {
        await log.run("Branding below the contrast floor falls back") {
            let unreadable = RakomiBranding(primaryHex: "#FFFF00", onPrimaryHex: "#FFFFFF")
            let applied = unreadable.wcagAACompliant()
            guard applied == RakomiBranding.default else {
                throw ProbeUnavailable(reason: "a palette below 4.5:1 was applied as given")
            }
            return "yellow on white replaced by the default palette"
        }

        await log.run("Branding above the contrast floor is kept") {
            let readable = RakomiBranding(primaryHex: "#0E5FFF", onPrimaryHex: "#FFFFFF")
            let applied = readable.wcagAACompliant()
            guard applied == readable else {
                throw ProbeUnavailable(reason: "a compliant palette was replaced")
            }
            return "kept as given"
        }
    }
}
