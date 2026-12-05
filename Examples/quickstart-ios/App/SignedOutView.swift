// SPDX-License-Identifier: MIT

import RakomiSDK
import SwiftUI

/// The signed-out branch of `RakomiAuthGate`.
///
/// `RakomiSignInForm` is the SDK's own form: email and password, the social
/// providers, and the second factor when the tenant asks for one. Dropping it in
/// is the whole of the sign-in code — this file adds only the surrounding page.
struct SignedOutView: View {
    @Environment(RakomiAuthEnvironment.self) private var environment
    @State private var showingDeviceCode = false

    var body: some View {
        RakomiSignInForm()
            .safeAreaInset(edge: .bottom) {
                footer
            }
            .sheet(isPresented: $showingDeviceCode) {
                NavigationStack {
                    RakomiDeviceCodeView()
                        .navigationTitle("Sign in on another device")
                        .navigationBarTitleDisplayMode(.inline)
                        .toolbar {
                            ToolbarItem(placement: .cancellationAction) {
                                Button("Close") { showingDeviceCode = false }
                            }
                        }
                }
            }
    }

    private var footer: some View {
        VStack(spacing: 8) {
            Button("Sign in on another device") { showingDeviceCode = true }
                .buttonStyle(.bordered)
            Text(QuickstartConfiguration.summary())
                .font(.caption2)
                .monospaced()
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .padding()
        .background(.bar)
    }
}

/// The error branch of `RakomiAuthGate`. Every failure the SDK can produce
/// arrives here as an `SdkError` carrying a stable `code` and `reason` — those
/// two are the contract worth branching on; the message is for humans and has
/// its tokens redacted before you ever see it.
struct SignInProblemView: View {
    @Environment(RakomiAuthEnvironment.self) private var environment
    let error: SdkError

    var body: some View {
        VStack(spacing: 16) {
            ContentUnavailableView {
                Label("Sign-in failed", systemImage: "person.badge.shield.exclamationmark")
            } description: {
                VStack(spacing: 4) {
                    Text(error.code.wire).monospaced()
                    Text(error.reason.wire).monospaced().foregroundStyle(.secondary)
                    if !error.redactedMessage.isEmpty {
                        Text(error.redactedMessage).font(.footnote)
                    }
                }
            }
            Button("Try again") {
                Task { await environment.auth?.signOut() }
            }
            .buttonStyle(.borderedProminent)
        }
        .accessibilityIdentifier("quickstart.signInProblem")
    }
}
