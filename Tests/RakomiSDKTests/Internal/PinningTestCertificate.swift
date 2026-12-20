import Foundation
import XCTest

#if canImport(Security)
import Security

/// A self-signed TLS leaf certificate for `pinning-test.example` (P-256, CA:FALSE,
/// serverAuth, valid 2026-12-15 to 2028-01-16), public material only. Trusted by nothing
/// unless a test anchors it; evaluated at a fixed date inside its validity, so
/// the tests do not depend on today's date.
enum PinningTestCertificate {
    static let host = "pinning-test.example"

    static let derBase64 =
        "MIIBtTCCAVugAwIBAgIUGVe2YfrRwl3W3nUQ23Yb2HnQAxQwCgYIKoZIzj0EAwIwHzEdMBsGA1UEAwwUcGlubmluZy10ZXN0LmV4YW1wbGUwHhcNMjYxMjE1MDA1MjMwWhcNMjgwMTE2MDA1MjMwWjAfMR0wGwYDVQQDDBRwaW5uaW5nLXRlc3QuZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCCUgiHvAPaXOppqGZoGk3D3FVfAmu7xpom90rcpSt2rMiw5nWBaeTtG+vJYAmlUfIwW4WWGXIP/DqDAOYZ/WrOjdTBzMAwGA1UdEwEB/wQCMAAwHwYDVR0RBBgwFoIUcGlubmluZy10ZXN0LmV4YW1wbGUwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDgYDVR0PAQH/BAQDAgeAMB0GA1UdDgQWBBSbab3F1F5RmAnTPXjHw8+65goYhjAKBggqhkjOPQQDAgNIADBFAiAi1oYrSaWZfpV7sfrQBaZNhEk/joicPZ9d0pKvVY0m6wIhAJvs+hAfLpiNHPh/HuOHm3kLNHmgx0h3TMaTemjk1yUH"

    /// SHA-256 of the DER certificate, in the forms `certificateFingerprints` accepts.
    static let sha256Hex = "ec8ef411d318bfb2efa0a65ccf200bd9a9b821862875dbe86d2758a14cb18f1d"
    static let sha256Base64 = "7I70EdMYv7LvoKZczyAL2am4IYYoddvobSdYoUyxjx0="
    static var sha256ColonHex: String {
        stride(from: 0, to: sha256Hex.count, by: 2).map { offset -> String in
            let start = sha256Hex.index(sha256Hex.startIndex, offsetBy: offset)
            return String(sha256Hex[start..<sha256Hex.index(start, offsetBy: 2)]).uppercased()
        }.joined(separator: ":")
    }

    /// 2026-12-20T00:00:00Z, inside the certificate's validity.
    static let evaluationDate = Date(timeIntervalSince1970: 1_797_724_800)

    /// A server trust for `serverName` holding this certificate. With `anchored`
    /// the certificate is the only trusted anchor, so the chain verifies for its
    /// own host name; without it the chain is untrusted.
    static func serverTrust(anchored: Bool, serverName: String = host) throws -> SecTrust {
        let der = try XCTUnwrap(Data(base64Encoded: derBase64))
        let certificate = try XCTUnwrap(SecCertificateCreateWithData(nil, der as CFData))
        var trust: SecTrust?
        XCTAssertEqual(
            SecTrustCreateWithCertificates(certificate, SecPolicyCreateSSL(true, serverName as CFString), &trust),
            errSecSuccess
        )
        let serverTrust = try XCTUnwrap(trust)
        XCTAssertEqual(SecTrustSetVerifyDate(serverTrust, evaluationDate as CFDate), errSecSuccess)
        if anchored {
            XCTAssertEqual(SecTrustSetAnchorCertificates(serverTrust, [certificate] as CFArray), errSecSuccess)
            XCTAssertEqual(SecTrustSetAnchorCertificatesOnly(serverTrust, true), errSecSuccess)
        }
        return serverTrust
    }

    static func challenge(for trust: SecTrust) -> URLAuthenticationChallenge {
        URLAuthenticationChallenge(
            protectionSpace: ServerTrustProtectionSpace(trust: trust),
            proposedCredential: nil,
            previousFailureCount: 0,
            failureResponse: nil,
            error: nil,
            sender: NoChallengeSender()
        )
    }

    /// A challenge for HTTP Basic credentials on the same host (not a server trust one).
    static func basicAuthChallenge() -> URLAuthenticationChallenge {
        URLAuthenticationChallenge(
            protectionSpace: URLProtectionSpace(
                host: host,
                port: 443,
                protocol: NSURLProtectionSpaceHTTPS,
                realm: "api",
                authenticationMethod: NSURLAuthenticationMethodHTTPBasic
            ),
            proposedCredential: nil,
            previousFailureCount: 0,
            failureResponse: nil,
            error: nil,
            sender: NoChallengeSender()
        )
    }

    /// The disposition `delegate` answers for `challenge`.
    static func disposition(
        of delegate: URLSessionDelegate,
        for challenge: URLAuthenticationChallenge
    ) -> URLSession.AuthChallengeDisposition? {
        var answer: URLSession.AuthChallengeDisposition?
        delegate.urlSession?(URLSession(configuration: .ephemeral), didReceive: challenge) { disposition, _ in
            answer = disposition
        }
        return answer
    }
}

/// A protection space whose server trust is the one given (the system one is read-only).
private final class ServerTrustProtectionSpace: URLProtectionSpace, @unchecked Sendable {
    private let trust: SecTrust

    init(trust: SecTrust) {
        self.trust = trust
        super.init(
            host: PinningTestCertificate.host,
            port: 443,
            protocol: NSURLProtectionSpaceHTTPS,
            realm: nil,
            authenticationMethod: NSURLAuthenticationMethodServerTrust
        )
    }

    required init?(coder: NSCoder) { nil }

    override var serverTrust: SecTrust? { trust }
}

private final class NoChallengeSender: NSObject, URLAuthenticationChallengeSender {
    func use(_ credential: URLCredential, for challenge: URLAuthenticationChallenge) {}
    func continueWithoutCredential(for challenge: URLAuthenticationChallenge) {}
    func cancel(_ challenge: URLAuthenticationChallenge) {}
}
#endif
