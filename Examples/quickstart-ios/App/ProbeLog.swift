// SPDX-License-Identifier: MIT

import SwiftUI

/// One line of evidence: what was tried, and what came back.
struct ProbeResult: Identifiable, Equatable {
    enum Verdict: String {
        case ok = "ok"
        case failed = "failed"
        case unavailable = "not available here"
    }

    let id = UUID()
    let name: String
    let verdict: Verdict
    let detail: String

    var symbol: String {
        switch verdict {
        case .ok: return "checkmark.circle.fill"
        case .failed: return "xmark.octagon.fill"
        case .unavailable: return "minus.circle.fill"
        }
    }

    var tint: Color {
        switch verdict {
        case .ok: return .green
        case .failed: return .red
        case .unavailable: return .secondary
        }
    }
}

/// Collects probe results for one screen.
@Observable
final class ProbeLog {
    private(set) var results: [ProbeResult] = []
    private(set) var running = false

    func reset() { results = [] }

    func add(_ name: String, _ verdict: ProbeResult.Verdict, _ detail: String) {
        results.append(ProbeResult(name: name, verdict: verdict, detail: detail))
    }

    /// Run a block that returns one result line, marking the screen busy while
    /// it does. Any error the block throws becomes the failure detail rather
    /// than vanishing.
    func run(_ name: String, _ body: @escaping () async throws -> String) async {
        running = true
        defer { running = false }
        do {
            add(name, .ok, try await body())
        } catch let error as ProbeUnavailable {
            add(name, .unavailable, error.reason)
        } catch {
            add(name, .failed, String(describing: error))
        }
    }
}

/// Thrown by a probe that cannot run in this environment — a simulator without
/// enrolled biometrics, a platform without the framework. Distinct from a
/// failure, because "could not run" and "ran and was wrong" are different
/// answers.
struct ProbeUnavailable: Error {
    let reason: String
}

struct ProbeListView: View {
    let title: String
    let log: ProbeLog

    var body: some View {
        List(log.results) { result in
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: result.symbol).foregroundStyle(result.tint)
                VStack(alignment: .leading, spacing: 2) {
                    Text(result.name).font(.subheadline).bold()
                    Text(result.detail)
                        .font(.caption2)
                        .monospaced()
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
        }
        .navigationTitle(title)
        .accessibilityIdentifier("quickstart.probes.\(title)")
        .overlay {
            if log.results.isEmpty {
                if log.running {
                    ProgressView("Running…")
                } else {
                    ContentUnavailableView("No results yet", systemImage: "play.circle")
                }
            }
        }
    }
}
