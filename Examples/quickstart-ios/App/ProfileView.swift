// SPDX-License-Identifier: MIT

import RakomiSDK
import SwiftUI

/// The signed-in branch of `RakomiAuthGate`.
///
/// Everything on this screen comes from the verified access token the SDK is
/// already holding: `user` is handed straight to the gate's `signedIn` builder,
/// and the claims below are the token's own payload. No extra request is made
/// to show a profile.
struct ProfileView: View {
    @Environment(RakomiAuthEnvironment.self) private var environment
    let user: User

    @State private var lastAction: String?
    @State private var working = false

    var body: some View {
        List {
            Section {
                HStack(spacing: 16) {
                    RakomiUserAvatar()
                        .frame(width: 56, height: 56)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(user.displayName ?? user.email ?? user.id)
                            .font(.headline)
                        if let email = user.email {
                            Text(email).font(.subheadline).foregroundStyle(.secondary)
                        }
                        // Three states, not two: the token may simply not say.
                        switch user.emailVerified {
                        case .some(true):
                            Label("Email verified", systemImage: "checkmark.seal")
                                .font(.caption).foregroundStyle(.green)
                        case .some(false):
                            Label("Email not verified", systemImage: "exclamationmark.triangle")
                                .font(.caption).foregroundStyle(.orange)
                        case .none:
                            Label("Verification not stated in the token", systemImage: "questionmark.circle")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                .accessibilityIdentifier("quickstart.profile.header")
            }

            if let session = environment.state.session {
                Section("Session") {
                    LabeledContent("Tenant", value: session.tenantId)
                    LabeledContent("Token type", value: session.tokenType)
                    LabeledContent(
                        "Access token expires",
                        value: session.expiresAt.formatted(date: .abbreviated, time: .standard)
                    )
                    LabeledContent("Refresh token", value: session.refreshToken == nil ? "none" : "stored")
                }
            }

            Section("Token claims") {
                ForEach(user.claims.keys.sorted(), id: \.self) { key in
                    LabeledContent(key, value: describe(user.claims[key]))
                        .font(.caption)
                        .monospaced()
                }
            }

            Section {
                Button("Refresh tokens") { run("Refreshed") { try await $0.refreshTokens() } }
                    .accessibilityIdentifier("quickstart.profile.refresh")
            } footer: {
                if let lastAction {
                    Text(lastAction).font(.caption)
                }
            }
            .disabled(working)
        }
        .accessibilityIdentifier("quickstart.profile")
        .toolbar {
            Button("Sign out", role: .destructive) {
                Task { await environment.auth?.signOut() }
            }
            .accessibilityIdentifier("quickstart.profile.signOut")
        }
    }

    /// Runs one SDK call and reports what happened. `refreshTokens()` is the one
    /// place in the API that throws rather than emitting through the auth state,
    /// because the caller asked for it explicitly.
    private func run(_ success: String, _ body: @escaping (RakomiAuth) async throws -> Void) {
        guard let auth = environment.auth else { return }
        working = true
        Task {
            defer { working = false }
            do {
                try await body(auth)
                lastAction = success
            } catch let error as SdkError {
                lastAction = "\(error.code.wire) / \(error.reason.wire)"
            } catch {
                lastAction = String(describing: error)
            }
        }
    }

    private func describe(_ claim: AnyClaim?) -> String {
        switch claim {
        case .none, .some(.null): return "null"
        case .some(.string(let value)): return value
        case .some(.int(let value)): return String(value)
        case .some(.double(let value)): return String(value)
        case .some(.bool(let value)): return String(value)
        case .some(.array(let values)): return "[\(values.count) items]"
        case .some(.object(let values)): return "{\(values.count) keys}"
        }
    }
}
