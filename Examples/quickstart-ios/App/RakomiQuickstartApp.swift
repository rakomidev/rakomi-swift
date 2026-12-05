// SPDX-License-Identifier: MIT

import RakomiSDK
import SwiftUI

/// A single-screen iOS app that signs a user in with Rakomi and shows the
/// resulting session.
///
/// The whole integration is the `.rakomi(configuration:)` modifier below. It
/// installs the auth environment, hydrates any session already in the Keychain,
/// and listens for the custom-scheme redirect that ends a browser sign-in.
@main
struct RakomiQuickstartApp: App {
    private let configuration: Result<RakomiAuthConfiguration, Error>

    init() {
        configuration = Result { try QuickstartConfiguration.load() }
    }

    var body: some Scene {
        WindowGroup {
            switch configuration {
            case .success(let configuration):
                RootView()
                    .rakomi(configuration: configuration)
            case .failure(let error):
                ConfigurationProblemView(error: error)
            }
        }
    }
}

/// Five tabs, one per area of the SDK. The first is the ordinary integration —
/// a gate and the SDK's own sign-in form. The rest drive the remaining public
/// surface deliberately, so that what works, what does not, and what cannot run
/// on this device are all visible rather than assumed.
struct RootView: View {
    /// Which screen the app opens on. Set `RAKOMI_QUICKSTART_TAB` at launch —
    /// `auth`, `session`, `oauth`, `native` or `checks` — to land straight on
    /// one of them, which is what makes the app drivable from a script:
    ///
    /// ```sh
    /// SIMCTL_CHILD_RAKOMI_QUICKSTART_TAB=native \
    ///   xcrun simctl launch booted com.rakomi.quickstart
    /// ```
    @State private var selection: String = ProcessInfo.processInfo
        .environment["RAKOMI_QUICKSTART_TAB"] ?? "auth"

    var body: some View {
        TabView(selection: $selection) {
            NavigationStack {
                RakomiAuthGate(
                    signedIn: { user in ProfileView(user: user) },
                    signedOut: { SignedOutView() },
                    loading: { ProgressView("Restoring your session…") },
                    error: { error in SignInProblemView(error: error) }
                )
                .navigationTitle("Rakomi quickstart")
            }
            .tabItem { Label("Auth", systemImage: "person.crop.circle") }
            .tag("auth")

            NavigationStack { SessionProbesView() }
                .tabItem { Label("Session", systemImage: "key") }
                .tag("session")

            NavigationStack { OAuthProbesView() }
                .tabItem { Label("OAuth", systemImage: "safari") }
                .tag("oauth")

            NavigationStack { NativeProbesView() }
                .tabItem { Label("Native", systemImage: "iphone") }
                .tag("native")

            NavigationStack { DiagnosticsView() }
                .tabItem { Label("Checks", systemImage: "checklist") }
                .tag("checks")
        }
    }
}

/// Shown when `RakomiAuthConfiguration` rejects the settings at launch —
/// an empty publishable key, a non-TLS API host, a forbidden redirect scheme.
struct ConfigurationProblemView: View {
    let error: Error

    var body: some View {
        ContentUnavailableView {
            Label("Configuration rejected", systemImage: "exclamationmark.triangle")
        } description: {
            Text(String(describing: error))
                .font(.footnote)
                .monospaced()
        }
    }
}
