# RakomiSDK — Native Swift SDK for Apple Platforms

> Authentication for iOS, macOS, tvOS, and visionOS apps.
> RFC 8252-compliant OAuth/PKCE via system browser, RFC 8628 device-code
> flow on tvOS, native Sign in with Apple, biometric unlock, MFA TOTP,
> offline-tolerant token refresh, SwiftUI integration. Zero third-party
> runtime dependencies.
>
> **watchOS scope:** the package declares watchOS 9 as a deployment target and
> compiles for it, but ships **no interactive sign-in flow** on watchOS —
> `ASWebAuthenticationSession` is unavailable there, and biometric unlock
> reports unavailable on watchOS unconditionally. A watchOS app can link the
> SDK; authentication must be carried out on a paired device. The companion
> auth path is a follow-up, not a shipped feature.

## Quickstart (<15 lines)

```swift
import SwiftUI
import RakomiSDK

@main
struct DemoApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
                .rakomi(configuration: try! RakomiAuthConfiguration(
                    publishableKey: "pk_test_acme",
                    redirectURI: URL(string: "com.example.myapp://callback")!,
                    // The exact `iss` of your environment: https://api.rakomi.com/t/tn_…
                    issuer: URL(string: "https://api.rakomi.com/t/tn_…")!
                ))
        }
    }
}

struct ContentView: View {
    var body: some View {
        RakomiAuthGate(
            signedIn: { user in RakomiUserAvatar() },
            signedOut: { RakomiSignInForm() }
        )
    }
}
```

## What this SDK gives you

- **EU-based operator**: Rakomi is operated by CRE8EVE Sp. z o.o., incorporated
  in Poland; primary infrastructure and database hosting are in the EU. The
  sub-processor list, processing locations and transfer safeguards are set out
  in the Data Processing Agreement, which is the authoritative source — this
  README makes no transfer determination.
- **Multi-tenant by design**: tenant binding via JWT claims, NOT scope strings;
  cross-tenant lookup returns 404 (NEVER 403).
- **Open standards**: OAuth 2.0 / PKCE / RFC 8252 / RFC 8628 / OIDC-ready /
  OAuth 2.1-ready (PKCE-mandatory, no implicit, no password-grant for new clients).
- **Zero supply-chain bloat**: ZERO third-party runtime dependencies. Apple
  frameworks (`AuthenticationServices`, `LocalAuthentication`, `CryptoKit`,
  `Security`, `Network`, `BackgroundTasks`) cover the entire surface.
- **Privacy considerations (RFC 6973)**: SDK does NOT log tokens, does NOT
  collect device telemetry by default, does NOT phone home.
- **No cookies / no CSRF in SDK**: Bearer tokens only.

## OIDC vs OAuth 2.0 in Rakomi

We issue OAuth 2.0 access tokens signed with RS256, PS256 or ES256 and a `kid`
header; the SDK verifies them only against the keys at the issuer's own
`jwks_uri`, read from the issuer's discovery document. Token
lifetimes: access ~15 min, refresh ~7 days. The `id_token` of a browser
sign-in is verified (signature, issuer, `aud` = your `clientId`) and kept only
as the `id_token_hint` of sign-out's RP-initiated logout.

## Tenant scope vs OAuth scopes

Tenant binding lives in the JWT claims (`tenant_id`), not in OAuth `scope`
strings. Multi-tenant clients pass their tenant via `publishableKey` on the
SDK configuration, or via the tenant `issuer` with an OAuth client; the API
server enforces tenant isolation at the row-level security layer.

## The issuer

`issuer` is required and has no default. It is the exact `iss` of the environment
whose tokens the app accepts (`https://api.rakomi.com/t/tn_…`, or your tenant's
own issuer domain). It is never derived from `apiBaseURL`: a base URL on
`api.rakomi.com` names the platform, not your environment. Metadata and signing
keys come from discovery of that issuer, and a token issued for any other issuer
is rejected.

## Browser sign-in with an OAuth client (no publishable key)

An app that signs in only through the hosted login needs a public OAuth client
and the tenant's issuer, not a publishable key:

```swift
let configuration = try RakomiAuthConfiguration(
    redirectURI: URL(string: "com.example.app://callback")!,
    issuer: URL(string: "https://api.rakomi.com/t/<tenant-public-id>")!,
    clientId: "<client-id>",
    postLogoutRedirectURI: URL(string: "com.example.app://signed-out")!,
    resources: [URL(string: "https://api.example.com")!]
)
```

- Endpoints come from `<issuer>/.well-known/openid-configuration`; its `issuer`
  and the authorization response's `iss` must equal the configured issuer.
- `resources` (RFC 8707, at most one today) go on the authorization and token
  requests; access tokens are then verified against that resource as their
  audience.
- `additionalAuthorizationParameters` / `signInWithBrowser(additionalParameters:)`
  add parameters such as `login_hint` or `ui_locales`; the SDK's own parameters
  (and `acr_values`, `prompt`, `max_age`, which go through `AuthenticationRequest`)
  cannot be set or overridden.
- `signOut()` returns a `SignOutResult`: whether the server confirmed the end
  (revocation retried on a transport failure, 429 or 5xx) and, with
  `prefersEphemeralWebBrowserSession: false`, whether the browser login ended.
- With `prefersEphemeralWebBrowserSession: false`, `signOut()` also ends the
  hosted login session (RP-initiated logout); register
  `postLogoutRedirectURI` (or `redirectURI`) on the client as a post-logout
  redirect URI. Without it the logout page does not return to the app, and the
  sheet closes after `endSessionTimeout` (30 s by default).
- Password, sign-up, MFA, native Apple sign-in and device code need a
  publishable key and report `publishable_key_missing` without one.

## Why no third-party runtime deps

Per CRA Reg. 2024/2847 ("product with digital elements") and NIS2
supply-chain posture: every additional runtime dependency is a 10-year
disclosure liability. Apple's frameworks are sufficient for our entire
auth surface (`SecRandomCopyBytes` for CSPRNG, `CryptoKit` for SHA-256 and
P-256 signatures, `Security` framework for Keychain + RSA signature verification,
`AuthenticationServices` for system browser + Sign in with Apple).

## OAuth 2.1 readiness

- PKCE S256 mandatory (no `plain` fallback).
- Implicit grant: not used.
- Password grant: not used for new clients.
- Refresh-token rotation: server-side. A browser sign-in session refreshes at the
  published `token_endpoint` (`grant_type=refresh_token` with its `client_id`) and
  is revoked there on sign-out (`revocation_endpoint`); every other session
  refreshes at `/v1/auth/refresh`.

## Redirect URIs

Recommended: a claimed `https` redirect URI (RFC 8252 §7.2), such as
`https://app.example.com/oauth/callback`, on iOS 17.4, macOS 14.4 or visionOS 1.1
and later. Host `/.well-known/apple-app-site-association` with a `webcredentials`
entry for your app and add the `webcredentials:<domain>` Associated Domains
entitlement. The server then reuses the user's stored consent instead of showing
the consent screen at every sign-in.

Otherwise a custom URL scheme (`com.example.myapp://callback`). The scheme must be a reverse-DNS name (RFC 8252 §7.1), ideally your bundle
identifier, so no other app on the device can claim it. `RakomiAuthConfiguration`
throws `redirect_uri_not_registrable` for a `redirectURI` or
`postLogoutRedirectURI` the server would not register: a bare scheme such as
`myapp:`, a URI with neither a host nor a path, a fragment or a `*`.

## Provisioning & code-signing

- **iOS**: register your `CFBundleURLTypes` URL scheme in `Info.plist`.
- **Sign in with Apple**: enable the `com.apple.developer.applesignin`
  capability in your Apple Developer team.
- **macOS sandboxed apps**: declare `com.apple.security.network.client` in
  your `.entitlements`.

```xml
<!-- Info.plist (iOS) -->
<key>CFBundleURLTypes</key>
<array>
  <dict>
    <key>CFBundleURLSchemes</key>
    <array><string>com.example.myapp</string></array>
  </dict>
</array>
```

## Transport security

`RakomiAuthConfiguration(apiBaseURL:)` and `issuer` require `https://`. Exactly one
exception exists, for local development, and the initializer throws without it:
an `http://` URL is accepted only when the host is exactly `localhost`, or a
dotted-quad IPv4 address in `127.0.0.0/8` or `10.0.0.0/8`. Any other `http://`
URL is rejected before a configuration is constructed.

⚠ `10.0.0.0/8` is a **private LAN range, not loopback** — traffic to it leaves
the device. Treat that exception as a development convenience only, and never
point a production build at a plaintext `http://` address.

Optional certificate pinning (`certificateFingerprints`) applies to the
`https://` requests the SDK issues.

## Threat model — residual risks NOT mitigated by SDK alone

- **Jailbroken iOS device**: Keychain extraction tools bypass
  `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. Consumer apps SHOULD
  detect jailbreak.
- **Device PIN bypass**: out of SDK scope.
- **Screen-overlay / clickjacking**: out of SDK scope.
- **Keylogger**: out of SDK scope.
- **App-switcher screenshot leak**: consumer app's responsibility (apply
  privacy overlay on `applicationWillResignActive`).
- **MITM on managed networks**: corporate proxies intercepting TLS.
  Mitigation: optional `certificateFingerprints` SHA-256 pinning.

## Compliance posture

- **CRA (Reg. 2024/2847)**: coordinated vulnerability disclosure via
  `security@rakomi.com`. The disclosure process, the timelines we commit to and
  the record-keeping are described in `SECURITY.md`.
- **GDPR Art. 17 (right to erasure)**: `signOut()` clears local state;
  fresh-install purge clears post-uninstall residue.
- **GDPR Art. 25 (privacy by design)**: non-blocking mount, no telemetry,
  no token logging, Keychain namespacing, secure defaults.
- **GDPR Art. 32 (technical measures)**: Keychain encryption-at-rest with
  `AfterFirstUnlockThisDeviceOnly`, RS256/PS256/ES256 token signatures, CSPRNG via `SecRandomCopyBytes`,
  HTTPS required for the API base URL with a development-only `http://`
  exception (see "Transport security" below), redacted error strings.
- **NIS2 supply-chain**: ZERO third-party runtime dependencies; coordinated
  vulnerability disclosure — see `SECURITY.md`.
- **PSD2/PSD3**: the SDK can carry a TOTP factor (possession) and a biometric
  factor (inherence), when the API operator configures factor binding. Whether a
  given deployment satisfies strong customer authentication is a determination
  for the operator and their supervisor — the SDK does not make it and certifies
  nothing.
- **NIST SP 800-63B AAL2 candidate**: MAY meet AAL2 when API operator
  configures factor binding; SDK does not certify AAL2 unilaterally.

## Audit logging

The `events` AsyncStream emits fine-grained `AuthEvent` values. Consumer
apps SHOULD wire selected events into their audit log pipeline:

| Event | Audit significance |
|---|---|
| `signedIn(User)` | high |
| `signedOut(reason)` | high |
| `mfaChallengeVerified` | high |
| `sessionRevoked` | high |
| `mfaChallengeRequired` | medium |
| `userUpdated` | medium |
| `tokenRefreshed` | low |

The SDK does NOT auto-forward events to any analytics sink — consumer-pull
only.

## EUDI Wallet roadmap

`SocialProviderExtension.eudiWallet` exists as a forward-compat factory hook
for the EUDI Wallet provider mandate (Reg. 2024/1183 implementing acts,
end of 2026). Today this is a placeholder; the actual integration ships in a
follow-up release.

## tvOS authentication flow

tvOS does NOT support `ASWebAuthenticationSession` (Apple restriction —
TV is a shared-screen device). The tvOS flow uses **OAuth 2.0 Device
Authorization Grant (RFC 8628)**:

```swift
// On tvOS
let start = try await RakomiAuth.shared.startDeviceAuthorization()
// Display start.userCode + start.verificationURI to the user;
// they enter the code on their phone/computer at https://dashboard.rakomi.com/device.
// SDK polls in the background and transitions to `.authenticated` on approval.
```

`RakomiDeviceCodeView` (SwiftUI) does the display + polling automatically.

## Distribution

```
.package(url: "https://github.com/rakomidev/rakomi-swift", from: "0.8.0")
```

Add `RakomiSDK` to your target's dependencies. Releases on this repository are tagged with bare
SemVer (`X.Y.Z`, no prefix) — e.g. `0.8.0` — matching the `from:` version above.

## Development

This repository is a release snapshot of the Rakomi Swift SDK — tests and maintainer
tooling are not included here.

```sh
swift build -Xswiftc -warnings-as-errors
```

Found a bug or have a feature request? Please open an issue or pull request on this
repository's issue tracker.

## Publisher webhooks

`verifyPublisherWebhook` verifies Rakomi publisher-app webhook deliveries (Standard Webhooks
HMAC-SHA256, replay defence, key-rotation tolerance). See the canonical
[publisher-webhook receiver contract](https://docs.rakomi.dev/guides/publisher-webhooks/).

## License

MIT. See `LICENSE`.
