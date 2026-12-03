// The registering-browser binding on the sign-up flow.
//
// register keeps the binding, verify-email and resend-verification send the
// whole list as a JSON array, a resend APPENDS what it is answered, a malformed
// binding is ignored, the list keeps the five newest, and any successful verify
// forgets it. Each case reads the request the stub actually received.

import XCTest

@testable import RakomiSDK

private final class BindingStubProtocol: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var answers: [String: [(Int, String)]] = [:]
    nonisolated(unsafe) private static var bodies: [String: [[String: Any]]] = [:]

    static func reset() {
        lock.lock()
        answers = [:]
        bodies = [:]
        lock.unlock()
    }

    static func queue(_ path: String, status: Int = 200, _ body: String) {
        lock.lock()
        answers[path, default: []].append((status, body))
        lock.unlock()
    }

    static func sent(_ path: String) -> [[String: Any]] {
        lock.lock()
        defer { lock.unlock() }
        return bodies[path] ?? []
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url else { return }
        var data = request.httpBody ?? Data()
        if data.isEmpty, let stream = request.httpBodyStream {
            stream.open()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let n = stream.read(&buffer, maxLength: buffer.count)
                if n <= 0 { break }
                data.append(buffer, count: n)
            }
            stream.close()
        }
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        Self.lock.lock()
        Self.bodies[url.path, default: []].append(json)
        var next: (Int, String) = (404, "{}")
        if var queued = Self.answers[url.path], !queued.isEmpty {
            next = queued.removeFirst()
            Self.answers[url.path] = queued
        }
        Self.lock.unlock()
        let response = HTTPURLResponse(url: url, statusCode: next.0, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(next.1.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

final class SignupBindingTests: XCTestCase {
    private let register = "/v1/auth/register"
    private let verify = "/v1/auth/verify-email"
    private let resend = "/v1/auth/resend-verification"

    private func binding(_ n: Int) -> String {
        String(repeating: String(n, radix: 16), count: 64)
    }

    private func makeController() throws -> RakomiAuthController {
        BindingStubProtocol.reset()
        let configuration = try RakomiAuthConfiguration(
            publishableKey: "pk_test_bind",
            redirectURI: URL(string: "com.rakomi.test://callback")!,
            apiBaseURL: URL(string: "https://api.binding.test")!,
            issuer: testTenantIssuer
        )
        let stub = URLSessionConfiguration.ephemeral
        stub.protocolClasses = [BindingStubProtocol.self]
        return RakomiAuthController(
            configuration: configuration,
            adapter: TestAdapter(),
            jwksSession: URLSession(configuration: stub),
            apiSession: URLSession(configuration: stub)
        )
    }

    private func registered(_ c: RakomiAuthController, answering value: String) async {
        BindingStubProtocol.queue(register, #"{"message":"ok","signup_binding":"\#(value)"}"#)
        await c.signUp(email: "a@example.test", password: "A-very-long-password-1", consent: true)
    }

    func testRegisterKeepsTheBindingAndVerifySendsItAsAnArray() async throws {
        let c = try makeController()
        await registered(c, answering: binding(1))
        BindingStubProtocol.queue(verify, #"{"email":"a@example.test"}"#)

        _ = try await c.verifyEmail(token: "tok")

        let body = try XCTUnwrap(BindingStubProtocol.sent(verify).last)
        XCTAssertEqual(body["signup_binding"] as? [String], [binding(1)])
        XCTAssertEqual(body["token"] as? String, "tok")
    }

    func testVerifyReportsCredentialsResetAlreadyVerifiedAndEmail() async throws {
        let c = try makeController()
        BindingStubProtocol.queue(
            verify,
            #"{"email":"a@example.test","already_verified":false,"credentials_reset":true}"#
        )
        let result = try await c.verifyEmail(token: "tok")
        XCTAssertTrue(result.credentialsReset)
        XCTAssertFalse(result.alreadyVerified)
        XCTAssertEqual(result.email, "a@example.test")

        BindingStubProtocol.queue(verify, #"{"already_verified":true}"#)
        let again = try await c.verifyEmail(token: "tok")
        XCTAssertTrue(again.alreadyVerified)
        XCTAssertFalse(again.credentialsReset)
    }

    func testVerifyOmitsTheFieldWhenNoBindingIsKept() async throws {
        let c = try makeController()
        BindingStubProtocol.queue(verify, "{}")
        _ = try await c.verifyEmail(token: "tok")
        let body = try XCTUnwrap(BindingStubProtocol.sent(verify).last)
        XCTAssertNil(body["signup_binding"])
    }

    func testResendAppendsTheNewBindingAndSendsTheListNeverReplacing() async throws {
        let c = try makeController()
        await registered(c, answering: binding(1))
        BindingStubProtocol.queue(resend, #"{"signup_binding":"\#(binding(2))"}"#)
        BindingStubProtocol.queue(resend, #"{"signup_binding":"\#(binding(3))"}"#)
        BindingStubProtocol.queue(verify, "{}")

        try await c.resendVerification(email: "a@example.test")
        try await c.resendVerification(email: "a@example.test")
        _ = try await c.verifyEmail(token: "tok")

        let sent = BindingStubProtocol.sent(resend)
        XCTAssertEqual(sent[0]["signup_binding"] as? [String], [binding(1)])
        XCTAssertEqual(sent[1]["signup_binding"] as? [String], [binding(1), binding(2)])
        let body = try XCTUnwrap(BindingStubProtocol.sent(verify).last)
        XCTAssertEqual(body["signup_binding"] as? [String], [binding(1), binding(2), binding(3)])
    }

    func testMalformedBindingsAreIgnored() async throws {
        let c = try makeController()
        await registered(c, answering: "NOT-A-BINDING")
        BindingStubProtocol.queue(resend, #"{"signup_binding":"\#(binding(10).uppercased())"}"#)
        try await c.resendVerification(email: "a@example.test")
        BindingStubProtocol.queue(verify, "{}")
        _ = try await c.verifyEmail(token: "tok")

        XCTAssertNil(BindingStubProtocol.sent(resend).first?["signup_binding"])
        XCTAssertNil(BindingStubProtocol.sent(verify).last?["signup_binding"])
    }

    func testTheListKeepsTheFiveNewest() async throws {
        let c = try makeController()
        await registered(c, answering: binding(1))
        for n in 2...7 {
            BindingStubProtocol.queue(resend, #"{"signup_binding":"\#(binding(n))"}"#)
            try await c.resendVerification(email: "a@example.test")
        }
        BindingStubProtocol.queue(verify, "{}")
        _ = try await c.verifyEmail(token: "tok")

        let body = try XCTUnwrap(BindingStubProtocol.sent(verify).last)
        XCTAssertEqual(body["signup_binding"] as? [String], (3...7).map(binding))
    }

    func testASuccessfulVerifyForgetsTheList() async throws {
        let c = try makeController()
        await registered(c, answering: binding(1))
        BindingStubProtocol.queue(verify, "{}")
        BindingStubProtocol.queue(verify, "{}")
        _ = try await c.verifyEmail(token: "tok")
        _ = try await c.verifyEmail(token: "tok")
        XCTAssertNil(BindingStubProtocol.sent(verify).last?["signup_binding"])
    }

    func testAFailedVerifyKeepsTheList() async throws {
        let c = try makeController()
        await registered(c, answering: binding(1))
        BindingStubProtocol.queue(verify, status: 400, #"{"code":"auth/invalid_token","detail":"x"}"#)
        BindingStubProtocol.queue(verify, "{}")
        do {
            _ = try await c.verifyEmail(token: "bad")
            XCTFail("a 400 must throw")
        } catch is SdkError {}
        _ = try await c.verifyEmail(token: "tok")
        XCTAssertEqual(BindingStubProtocol.sent(verify).last?["signup_binding"] as? [String], [binding(1)])
    }
}
