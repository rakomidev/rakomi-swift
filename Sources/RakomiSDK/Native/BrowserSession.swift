// ASWebAuthenticationSession orchestration.
//
// System browser ONLY (RFC 8252). This SDK never uses WKWebView for the
// auth flow.

import Foundation

#if canImport(AuthenticationServices)
import AuthenticationServices
#endif

public final class BrowserSessionLauncher: NSObject, @unchecked Sendable {
    public override init() { super.init() }

    /// The session on screen and the way to finish its pending `launch` call.
    /// Each call is finished exactly once: by the session's completion, or by
    /// `cancelCurrent()`.
    private let lock = NSLock()
    private var currentSession: AnyObject?
    private var currentFinish: ((BrowserAuthSessionResult) -> Void)?

    /// Close the session `launch` opened, if one is still showing; its pending
    /// call returns `.cancelled`.
    public func cancelCurrent() {
        lock.lock()
        let session = currentSession
        let finish = currentFinish
        currentSession = nil
        currentFinish = nil
        lock.unlock()
        finish?(.cancelled)
        #if canImport(AuthenticationServices) && (os(iOS) || os(macOS) || os(visionOS))
        if let session = session as? ASWebAuthenticationSession {
            DispatchQueue.main.async { session.cancel() }
        }
        #endif
    }

    public func launch(url: URL, callbackScheme: String) async -> BrowserAuthSessionResult {
        #if canImport(AuthenticationServices) && (os(iOS) || os(macOS) || os(visionOS))
        return await withCheckedContinuation { (continuation: CheckedContinuation<BrowserAuthSessionResult, Never>) in
            let resumed = ResumeOnce(continuation)
            let session = ASWebAuthenticationSession(
                url: url,
                callbackURLScheme: callbackScheme
            ) { [weak self] callbackURL, error in
                self?.clearCurrent()
                if let callbackURL {
                    resumed.resume(.success(callbackURL: callbackURL))
                    return
                }
                if let asError = error as? ASWebAuthenticationSessionError {
                    resumed.resume(Self.mapASError(asError))
                    return
                }
                resumed.resume(
                    .failed(
                        SdkError(
                            code: .oauthCallbackError,
                            reason: .oauthProviderError,
                            errorMessage: "browser_session_unknown_error"
                        )
                    )
                )
            }
            session.presentationContextProvider = self.presentationContext
            session.prefersEphemeralWebBrowserSession = false
            lock.lock()
            currentSession = session
            currentFinish = { resumed.resume($0) }
            lock.unlock()
            if !session.start() {
                clearCurrent()
                resumed.resume(
                    .failed(
                        SdkError(
                            code: .oauthCallbackError,
                            reason: .oauthProviderError,
                            errorMessage: "browser_session_start_failed"
                        )
                    )
                )
            }
        }
        #else
        _ = (url, callbackScheme)
        return .failed(
            SdkError(
                code: .oauthCallbackError,
                reason: .oauthProviderError,
                errorMessage: "browser_session_unavailable_platform"
            )
        )
        #endif
    }

    private func clearCurrent() {
        lock.lock()
        currentSession = nil
        currentFinish = nil
        lock.unlock()
    }

    #if canImport(AuthenticationServices)
    static func mapASError(_ error: ASWebAuthenticationSessionError) -> BrowserAuthSessionResult {
        switch error.code {
        case .canceledLogin:
            return .cancelled
        case .presentationContextNotProvided, .presentationContextInvalid:
            return .failed(
                SdkError(
                    code: .oauthCallbackError,
                    reason: .oauthProviderError,
                    errorMessage: "presentation_context_missing"
                )
            )
        @unknown default:
            return .failed(
                SdkError(
                    code: .oauthCallbackError,
                    reason: .oauthProviderError,
                    errorMessage: "as_error_\(error.code.rawValue)"
                )
            )
        }
    }
    #endif

    // MARK: - Presentation context

    let presentationContext = PresentationContext()

    final class PresentationContext: NSObject, @unchecked Sendable {
        #if canImport(AuthenticationServices)
        // Conformance below in dedicated extension to avoid forcing
        // `import UIKit` on macOS.
        #endif
    }
}

#if canImport(AuthenticationServices) && os(iOS)
import UIKit

extension BrowserSessionLauncher.PresentationContext: ASWebAuthenticationPresentationContextProviding {
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        return UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap { $0.windows }
            .first { $0.isKeyWindow }
            ?? ASPresentationAnchor()
    }
}
#elseif canImport(AuthenticationServices) && os(macOS)
import AppKit

extension BrowserSessionLauncher.PresentationContext: ASWebAuthenticationPresentationContextProviding {
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        return NSApplication.shared.windows.first { $0.isKeyWindow } ?? ASPresentationAnchor()
    }
}
#elseif canImport(AuthenticationServices) && os(visionOS)
import UIKit

extension BrowserSessionLauncher.PresentationContext: ASWebAuthenticationPresentationContextProviding {
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        return UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap { $0.windows }
            .first { $0.isKeyWindow }
            ?? ASPresentationAnchor()
    }
}
#endif

/// Resumes a continuation once; later calls are ignored.
final class ResumeOnce<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Never>?

    init(_ continuation: CheckedContinuation<T, Never>) {
        self.continuation = continuation
    }

    /// Returns `true` when this call resumed it.
    @discardableResult
    func resume(_ value: T) -> Bool {
        lock.lock()
        let pending = continuation
        continuation = nil
        lock.unlock()
        guard let pending else { return false }
        pending.resume(returning: value)
        return true
    }
}
