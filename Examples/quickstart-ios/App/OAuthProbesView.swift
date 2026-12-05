// SPDX-License-Identifier: MIT

import RakomiSDK
import SwiftUI

/// The browser-delegated flows. Device authorization is driven all the way to a
/// user code; the system-browser leg needs a tap, because it puts Apple's own
/// consent sheet on screen before anything else happens.
struct OAuthProbesView: View {
    @Environment(RakomiAuthEnvironment.self) private var environment
    @State private var log = ProbeLog()
    @State private var deviceStart: DeviceAuthorizationStart?
    @State private var showingDeviceSheet = false

    var body: some View {
        ProbeListView(title: "OAuth", log: log)
            .toolbar {
                ToolbarItemGroup {
                    Button("Device code") { Task { await deviceCode() } }
                        .accessibilityIdentifier("quickstart.oauth.deviceCode")
                    Menu("Browser") {
                        ForEach(SocialProvider.allCases, id: \.rawValue) { provider in
                            Button(provider.displayName) { Task { await browser(provider) } }
                        }
                    }
                    .accessibilityIdentifier("quickstart.oauth.browser")
                }
            }
            .sheet(isPresented: $showingDeviceSheet) {
                NavigationStack {
                    RakomiDeviceCodeView()
                        .navigationTitle("Device authorization")
                        .navigationBarTitleDisplayMode(.inline)
                        .toolbar {
                            Button("Close") { showingDeviceSheet = false }
                        }
                }
            }
    }

    private func deviceCode() async {
        await log.run("startDeviceAuthorization") {
            guard let auth = environment.auth else { throw ProbeUnavailable(reason: "no configuration") }
            let start = try await auth.startDeviceAuthorization()
            deviceStart = start
            return "code \(start.userCode) at \(start.verificationURI), expires in \(start.expiresIn)s, poll every \(start.interval)s"
        }
        showingDeviceSheet = true
    }

    private func browser(_ provider: SocialProvider) async {
        await log.run("signIn(withProvider: .\(provider.wire))") {
            guard let auth = environment.auth else { throw ProbeUnavailable(reason: "no configuration") }
            await auth.signIn(withProvider: provider)
            // The outcome arrives on the auth state, not as a return value.
            let user = await auth.currentUser()
            if let user { return "signed in as \(user.email ?? user.id)" }
            switch environment.state {
            case .error(let error): return "ended with \(error.code.wire) / \(error.reason.wire): \(error.redactedMessage)"
            default: return "ended without a session, state \(String(describing: environment.state))"
            }
        }
    }
}

/// Session mechanics: the token, its claims, refresh, and what happens when the
/// API is unreachable.
struct SessionProbesView: View {
    @Environment(RakomiAuthEnvironment.self) private var environment
    @State private var log = ProbeLog()

    var body: some View {
        ProbeListView(title: "Session", log: log)
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button("Run") { Task { await runAll() } }
                        .accessibilityIdentifier("quickstart.session.run")
                        .disabled(log.running)
                }
            }
            .task { if log.results.isEmpty { await runAll() } }
    }

    private func runAll() async {
        log.reset()
        guard let auth = environment.auth else {
            log.add("Session", .unavailable, "no configuration")
            return
        }

        await log.run("getToken") {
            let token = try await auth.getToken()
            let segments = token.split(separator: ".").count
            return "a \(segments)-segment token, \(token.count) characters"
        }

        await log.run("hasValidSession") {
            guard await auth.hasValidSession() else {
                throw ProbeUnavailable(reason: "no valid session — sign in first")
            }
            return "the stored token verifies against the tenant's key set"
        }

        await log.run("refreshTokens") {
            let before = try? await auth.getToken()
            try await auth.refreshTokens()
            let after = try await auth.getToken()
            guard before != after else {
                throw ProbeUnavailable(reason: "the token did not change")
            }
            return "a new access token was issued"
        }

        await log.run("invalidateJWKS then verify again") {
            await auth.invalidateJWKS()
            guard await auth.hasValidSession() else {
                throw ProbeUnavailable(reason: "no session to verify — sign in first")
            }
            return "re-fetched the key set and verified"
        }

        // Only meaningful with a session: without one the refresh path stops at
        // "no stored refresh token" before it ever reaches the network.
        await log.run("Refresh against an unreachable API") {
            // A second configuration pointed at a dead port: the live session is
            // untouched, and the failure the caller sees is what is under test.
            let configuration = try RakomiAuthConfiguration(
                publishableKey: auth.configuration.publishableKey,
                redirectURI: QuickstartConfiguration.redirectURI,
                apiBaseURL: URL(string: "https://127.0.0.1:1")!,
                issuer: auth.configuration.issuer
            )
            let offline = RakomiAuth(configuration: configuration, adapter: DefaultRakomiNativeAdapter())
            do {
                try await offline.refreshTokens()
                throw ProbeUnavailable(reason: "the call unexpectedly succeeded")
            } catch let error as SdkError {
                return "\(error.code.wire) / \(error.reason.wire): \(error.redactedMessage)"
            }
        }

        await log.run("Claims on the verified token") {
            guard let user = await auth.currentUser() else { throw ProbeUnavailable(reason: "not signed in") }
            return "\(user.claims.count) claims: \(user.claims.keys.sorted().prefix(8).joined(separator: ", "))"
        }
    }
}
