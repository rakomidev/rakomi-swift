# Migrating RakomiSDK

Every minor release on the `0.x` line that changes the public API has a section here.

## 0.7 → 0.8

Update the package requirement to `from: "0.8.0"`.

### `enableDpop` is `async` and restores the stored key

`RakomiAuthController.enableDpop(prover:onDowngrade:)` reads the stored key and bound state, so it is
`async`: `try await controller.enableDpop()`. Call it before `hydrate()` on every launch. Without a
`prover` it restores the key a bound session stored instead of creating a new one; a stored bound
session whose key is gone ends with `SdkErrorReason.dpopKeyLost`, and so does one found while DPoP is
not enabled, so enable it on every launch.

### `issuanceProof` throws and needs a `target`

`issuanceProof(htm:target:)` is `async throws` and has no default `target`. It throws
`dpopProverUnavailable` where it returned `nil` for a proof it could not build.

### `PersistableDpopProver` requires `rotated()`

A custom prover that adopts `PersistableDpopProver` implements `rotated()` and returns a prover with
a new key; it is called at the sign-in after a session ended. A prover that does not adopt the
protocol keeps its key, and the app decides when to replace it.

### `completeSignIn` observes `token_type`

`completeSignIn` takes `tokenType:` and `dpopProofSent:`. A sign-in whose token response says
`Bearer`, or names no type, leaves the session unbound, whatever `observeDpopTokenType` was told
before. Pass `tokenType: "DPoP"` when you complete a DPoP-bound sign-in yourself.

### A failed sign-in keeps the signed-in session; `AuthEvent.signInFailed`

A browser sign-in that fails while a session is signed in (a step-up cancelled, refused or answered with an error)
leaves the state `.authenticated`, with no `.loading` while the step-up runs, and reports the failure as the new
`AuthEvent.signInFailed(SdkError)` on `events`. Only a sign-in without a session reports `.error` as the state. A
`switch` over `AuthEvent` needs the new case.

### `acr_values`, `prompt` and `max_age` go through `AuthenticationRequest`

They are reserved authorization parameters (`RakomiAuthConfiguration.reservedAuthorizationParameters`): an
`additionalAuthorizationParameters` or `additionalParameters` entry naming one is refused with
`authorization_parameter_reserved`. Pass them as `AuthenticationRequest(acrValues:prompt:maxAge:)` in the
`authentication:` argument of `signInWithBrowser` or `signIn(withProvider:)`. A `prompt` that combines `none` with
another value reports `invalidConfig` (`prompt_invalid`) and no browser opens.

### A custom `DpopProver` puts `ath` into the proof

`DpopProver.createProof` takes `ath:` and `DpopProofInput` has `ath` (RFC 9449 §4.2). For a request that presents an
access token it is the base64url SHA-256 of that token, and a custom prover puts a non-nil `ath` into the proof
payload. `DpopSession.resolveProof` takes `accessToken:` and computes it.

### A browser sign-in needs an ID token with the `nonce` it sent

Every browser sign-in sends a `nonce`. With the `openid` scope the code exchange requires the ID token, and its
`nonce` claim must equal the one sent; otherwise `codeExchangeFailed` (`id_token_missing`,
`id_token_nonce_mismatch`) and the issued tokens are revoked. A sign-in flow stored by 0.7 (no `nonce`) is refused
like an unknown `state`, so a sign-in in progress across the update starts again. `completeSignIn` takes a `nonce:`
argument.

### Only an `at+jwt` token is an access token

Access-token verification accepts only a JWT whose `typ` header is `at+jwt` or `application/at+jwt` (RFC 9068 §4).
Every access token Rakomi issues carries it; a JWT of another type is refused (`jwt_typ_not_access_token`).

## 0.6 → 0.7

Update the package requirement to `from: "0.7.0"`.

### Token verification is strict on `aud`, `exp` and `iss`

A token without `aud`, or whose `aud` does not contain the expected audience, is refused
(`jwt_aud_mismatch`). A token without `exp` is refused (`jwt_exp_missing`); `exp` is still checked
with the clock-skew correction. `iss` must be byte-equal to the configured `issuer`, so a
trailing-slash difference is refused (`jwt_iss_mismatch`). Configure `issuer` exactly as the `iss`
your tokens carry, and make sure your tokens carry `aud` and `exp`. An ID token without `exp` now
reports `jwt_exp_missing` instead of `id_token_exp_missing`; update any code that matches on the old
code.

### The discovery `issuer` and the callback `iss` must match exactly

The discovery document's `issuer` and the authorization response's `iss` are compared with the
configured `issuer` exactly (RFC 8414 §3.3, OpenID Connect Discovery 1.0 §4.3, RFC 9207 §2.4); one
trailing slash is no longer tolerated. A document that names the issuer with a trailing slash is
refused (`authorization_server_issuer_mismatch`, `jwks_discovery_issuer_mismatch`), and so is a
callback whose `iss` differs by one (`iss_mismatch`). Set `issuer` to the exact value your Rakomi
tenant publishes.

## 0.5 → 0.6

Update the package requirement to `from: "0.6.1"`.

### A claimed `https` redirect URI is a domain name on the default port

`redirectURI` and `postLogoutRedirectURI` of scheme `https` with a port (`:8443`, `:443`), on an IP
address, on a single label (`https://intranet/…`) or on `localhost` now throw
`redirect_uri_scheme_forbidden`. Use the domain your `apple-app-site-association` file is served
from, without a port.

### `signOut()` returns a `SignOutResult`

It is `@discardableResult`, so `await auth.signOut()` compiles unchanged. Read
`serverSession` to tell the user when the server end could not be confirmed (offline, server
errors after the retries), and `browserSession` when the browser login was not ended.

## 0.4 → 0.5

Update the package requirement to `from: "0.5.0"`.

### Claimed `https` redirect URIs

`redirectURI` and `postLogoutRedirectURI` may be a claimed `https` URI (RFC 8252 §7.2) on iOS 17.4,
macOS 14.4 or visionOS 1.1 and later. Register the exact URI on the OAuth client, and serve
`https://<your domain>/.well-known/apple-app-site-association` with a `webcredentials` entry naming
your app (`<Team ID>.<bundle id>`), plus the matching Associated Domains entitlement
(`webcredentials:<your domain>`). A private-use scheme keeps working.

### Ephemeral browser session by default

`prefersEphemeralWebBrowserSession` defaults to `true`: no cookies shared with Safari, no system
"wants to use … to sign in" prompt, and `signOut()` opens no end-session sheet (it revokes the
refresh token, which ends the server session). To keep single sign-on with Safari, pass
`prefersEphemeralWebBrowserSession: false`.

Users who signed in with 0.4 or earlier still have the hosted login's cookie in Safari: the earlier
sheet shared it, and an ephemeral sign-out opens no sheet, so it is not cleared. It does not sign
anyone into the app (the ephemeral sheet never reads it), but the user stays signed in to the hosted
pages in Safari until that login expires. To clear it, ship one release that signs out with
`prefersEphemeralWebBrowserSession: false` before switching, or tell the user to sign out on the
hosted pages in Safari.

### Custom native adapters

`RakomiNativeAdapter.launchSystemBrowser(url:callbackScheme:)` is now
`launchSystemBrowser(url:callbackURL:prefersEphemeral:)`; it receives the whole redirect URI and
the session mode.

## 0.3 → 0.4

Update the package requirement to `from: "0.4.0"`.

### `issuer` is required

`RakomiAuthConfiguration(issuer:)` is a required `URL`: the exact `iss` of the environment whose
tokens the app accepts, for example `https://api.rakomi.com/t/tn_…` (or the tenant's own issuer
domain). It was optional and, left out, was derived from `apiBaseURL`; for `https://api.rakomi.com`
or a local host that was the platform issuer, which the tokens of your environment do not carry.

```swift
let configuration = try RakomiAuthConfiguration(
    publishableKey: "pk_live_acme",
    redirectURI: URL(string: "com.example.myapp://callback")!,
    issuer: URL(string: "https://api.rakomi.com/t/tn_…")!
)
```

Decode the `iss` claim of a token your environment issued to find the value. It must be `https`
(`http` only on a loopback host). Metadata, signing keys and every `iss` check use it; a token issued
for another issuer is rejected. `jwksURL` stays optional: leave it `nil` so keys come from the
issuer's own discovery document.

## 0.2 → 0.3

Update the package requirement:

```swift
.package(url: "https://github.com/rakomidev/rakomi-swift", from: "0.3.0")
```

### `publishableKey` is optional

`RakomiAuthConfiguration.publishableKey` is `String?`. Code that read it as a `String` unwraps it.
A configuration needs a publishable key or a `clientId`.

### The registry key is `instanceKey`

`RakomiAuth.instance(for:)` takes `configuration.instanceKey`: the publishable key when there is
one (unchanged for apps that have one), otherwise `<issuer>#<clientId>#<apiBaseURL>#<redirectURI>`.

### Browser sign-in reads the configured issuer's document

The endpoints come from `<issuer>/.well-known/openid-configuration`, and a document naming another
issuer is refused. An app whose `issuer` is not the issuer its tokens carry now fails at sign-in
instead of at token verification; set `issuer` to the issuer your OAuth client belongs to.

### `signOut()` ends the hosted login session

A browser sign-in session now also opens the issuer's logout page. Register `redirectURI` (or the
new `postLogoutRedirectURI`) on the OAuth client as a post-logout redirect URI, or call
`signOut(endBrowserSession: false)` to keep the 0.2 behaviour. Without the registration the logout
page does not return to the app: `signOut()` waits until the user closes the sheet or
`endSessionTimeout` (30 s by default) elapses, then closes it. A custom `RakomiNativeAdapter` should
implement the new `dismissSystemBrowser()` so that the timeout can close its browser.

## 0.1 → 0.2: sessions issued to an OAuth client

### `completeSignIn` takes a required `oauthClientId`

The API refreshes a session issued to an OAuth client only at the token endpoint, with that
client named, so the SDK has to know where tokens you hand it came from:

```swift
// 0.2
try await controller.completeSignIn(accessToken: at, refreshToken: rt, expiresIn: ttl)

// next: tokens from your own authorization-code exchange at /oauth/token
try await controller.completeSignIn(accessToken: at, refreshToken: rt, expiresIn: ttl, oauthClientId: clientId)
// next: tokens from a /v1/auth/* endpoint (password, MFA, magic link, OTP, device code)
try await controller.completeSignIn(accessToken: at, refreshToken: rt, expiresIn: ttl, oauthClientId: nil)
```

A browser sign-in session stored by 0.2 has no client recorded and is refused at its next
refresh; the person signs in again once.

### A custom `DpopRefreshTransport` posts to the endpoint it is given

`sendRefresh(refreshToken:dpopProof:)` is now `sendRefresh(refreshToken:endpoint:dpopProof:)`:
`.firstParty` is `POST /v1/auth/refresh` (JSON), `.tokenEndpoint(url, clientId:)` is a
form-encoded `grant_type=refresh_token` with that `client_id` at `url`. `DpopRefresh.refresh`
takes `endpoint:` in place of `tokenEndpoint:`.

## 0.1 → 0.2

Update the package requirement:

```swift
.package(url: "https://github.com/rakomidev/rakomi-swift", from: "0.2.0")
```

### `signUp` takes a required `consent` argument

`/v1/auth/register` requires the person's consent, and the SDK cannot give it on their behalf. Pass
what your sign-up screen collected:

```swift
// 0.1
await auth.signUp(email: email, password: password)

// 0.2
await auth.signUp(email: email, password: password, consent: termsAccepted)
```

`signUp` no longer reports an authenticated session: registration returns no tokens until the
address is verified, so it settles on `signedOut`.

### Signing keys come from the issuer's own `jwks_uri`

`RakomiAuthConfiguration.jwksURL` is now optional and `nil` by default. The SDK reads the issuer's
discovery document and verifies tokens only against the keys it names. If you set `jwksURL` to a key
set published by a different issuer, tokens from your issuer will no longer verify — remove the
override or point it at your issuer's key set. A token without an `iss` claim is rejected.

### `User.emailVerified` is `Bool?`

An absent `email_verified` claim is now `nil` instead of `false`. Treat `nil` as "unknown", not as
"not verified":

```swift
if user.emailVerified == false { showVerifyBanner() }
```

### Browser and provider sign-in need `clientId`

`RakomiAuthConfiguration` takes `clientId` (your public OAuth client) and `scope`. Without `clientId`,
`signIn(withProvider:)` reports `not_configured` without opening a browser and `RakomiSignInForm`
renders no provider buttons.

### Refresh failures

Only a definitive rejection (a bare `401`, or `invalid_grant`, `invalid_client`, `invalid_token`,
`unauthorized_client`, `access_denied`) signs the user out. A transient failure surfaces as a typed
`SdkError` with `httpStatus` and `retryAfter` while the session is kept; if your app treated every
refresh error as "signed out", check the error before clearing your own state.
