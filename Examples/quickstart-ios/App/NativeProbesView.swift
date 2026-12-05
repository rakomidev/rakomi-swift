// SPDX-License-Identifier: MIT

import RakomiSDK
import SwiftUI

/// The parts of the SDK that only mean anything inside a real app bundle: the
/// Keychain, the biometric gate, the network path monitor, the app-lifecycle
/// bridge. A test bundle with no app host cannot exercise these — the Keychain
/// refuses it for want of an entitlement — so they are checked here instead.
struct NativeProbesView: View {
    @Environment(RakomiAuthEnvironment.self) private var environment
    @State private var log = ProbeLog()

    var body: some View {
        ProbeListView(title: "Native", log: log)
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button("Run") { Task { await runAll() } }
                        .accessibilityIdentifier("quickstart.native.run")
                        .disabled(log.running)
                }
            }
            .task { if log.results.isEmpty { await runAll() } }
    }

    private func runAll() async {
        log.reset()
        let adapter = DefaultRakomiNativeAdapter()

        await log.run("Keychain write and read back") {
            let key = "quickstart.probe.\(UUID().uuidString.prefix(8))"
            let written = await adapter.storageWrite(key: key, value: "probe-value")
            if case .failed(let error) = written {
                throw ProbeUnavailable(reason: error.redactedMessage)
            }
            guard await adapter.storageRead(key: key) == "probe-value" else {
                throw ProbeUnavailable(reason: "value did not round-trip")
            }
            await adapter.storageDelete(key: key)
            let gone = await adapter.storageHas(key: key) == false
            return gone ? "written, read, deleted" : "delete did not remove the entry"
        }

        await log.run("What the SDK is storing right now") {
            // Account NAMES only. Every value here is a credential and none of
            // them is read. `StorageKeys` exposes the service name but not the
            // per-tenant key builders, so the store is enumerated directly.
            let accounts = KeychainInspector.accounts(service: StorageKeys.keychainService)
            guard !accounts.isEmpty else { return "nothing stored under the SDK's keychain service" }
            return accounts.sorted().joined(separator: ", ")
        }

        await log.run("Biometric availability") {
            let available = await adapter.biometricAvailable()
            return available ? "the device can evaluate biometrics" : "no biometric enrolled on this device"
        }

        await log.run("Network path") {
            let monitor = ConnectivityMonitor()
            for await state in monitor.states {
                return String(describing: state)
            }
            throw ProbeUnavailable(reason: "the monitor produced no state")
        }

        await log.run("Clock the SDK reads") {
            adapter.now().formatted(date: .abbreviated, time: .standard)
        }

        await log.run("Native passkey support") {
            let supported = await adapter.supportsNativePasskey()
            return supported ? "reported as supported" : "reported as unsupported"
        }
    }
}

/// Biometric unlock is its own screen because it puts a system prompt on
/// screen: it needs a deliberate tap, not an automatic sweep.
struct BiometricView: View {
    @Environment(RakomiAuthEnvironment.self) private var environment
    @State private var log = ProbeLog()

    var body: some View {
        ProbeListView(title: "Biometric", log: log)
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button("Unlock") { Task { await unlock() } }
                        .accessibilityIdentifier("quickstart.biometric.unlock")
                        .disabled(log.running)
                }
            }
    }

    private func unlock() async {
        await log.run("Direct biometric prompt") {
            let result = await BiometricGate().request(reason: "Unlock your Rakomi session")
            switch result {
            case .success: return "the device accepted the presented biometric"
            case .cancelled: return "the prompt was dismissed"
            case .lockout: return "too many attempts — locked out"
            case .notEnrolled: return "nothing is enrolled on this device"
            case .unavailable(let reason): return "unavailable: \(reason ?? "no reason given")"
            }
        }

        await log.run("unlockWithBiometric via the SDK") {
            guard let auth = environment.auth else { throw ProbeUnavailable(reason: "no configuration") }
            await auth.unlockWithBiometric(reason: "Unlock your Rakomi session")
            let user = await auth.currentUser()
            return user == nil ? "no session was restored" : "restored the session for \(user?.email ?? user!.id)"
        }
    }
}
