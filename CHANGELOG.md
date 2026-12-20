# RakomiSDK Changelog

## Stability policy

- `0.x` releases follow **additive-only** API evolution. Adapter / public-surface
  shape MAY change between `0.x` minors only when a clear `MIGRATION.md`
  entry accompanies the release.
- Breaking changes within `0.x` lead to a `0.(x+1).0` bump.
- `1.0` promises **full SemVer** including no breaking adapter changes within
  a major; breaking changes go to `2.0`.
- **Every entry below states the API version this release targets** (`API version: /v1`) — this SDK
  is versioned independently of the Rakomi API and of every other Rakomi SDK, pinned to the API
  surface it was built and tested against.

## [Unreleased]

## [0.8.0] - 2026-12-16

API version: /v1

This release contains breaking changes; see `MIGRATION.md` for the 0.7 → 0.8 upgrade steps.

### Added

- `RakomiAuth.organizations` (`RakomiOrganizations`): the signed-in user's organizations. `listMyOrganizations`,
  `createMyOrganization`, `setMyActiveOrganization`, `listMyPendingOrgInvitations`, `acceptMyOrgInvitation`,
  `declineMyOrgInvitation`, `listMyOrganizationMembers`, `listMyOrganizationInvitations`,
  `inviteMyOrganizationMember`, `updateMyOrganizationMemberRole`, `removeMyOrganizationMember` and
  `leaveMyOrganization` call `/v1/auth/me/organizations*` as the user, with the session's access token (refreshed
  when stale; sent as `DPoP` with a proof for a DPoP-bound session). `validateOrgInvitation(token:)` looks up an
  invitation by the token of its link without a sign-in, for an invitee who has no account yet. Calls throw
  `SdkError`; none is retried, since accepting an invitation is single-use. An empty, blank, `.` or `..` id or
  token, and a blank access token, fail locally before any request. The invitation lookup sends no `Authorization`,
  `X-API-Key` or `DPoP`, does not follow a redirect (its token is in the path; any request under
  `/v1/auth/org-invitations/` is held the same way) and runs on an ephemeral session: no URL cache, no cookies.
- `SdkError.apiCode`: the `code` of the API's error body (RFC 9457 top level, else the legacy `error.code`), and
  `httpStatus` on every error of an organizations call, so a caller can branch on the status and the API code
  rather than on the message (errors of sign-in, refresh and session restore keep their earlier shape); the
  `errorMessage` of an organizations error is always `organizations_http_<status>`, never the server's free-text
  `detail`. `retryAfter` carries a 429 or 503 answer's `Retry-After` (delay-seconds or any RFC 9110 HTTP-date form,
  asctime read as GMT; a past date is zero, a wait above one day is one day, `-5` or `1.5` is none; the refresh
  paths read it the same way); nothing is retried.
  `SdkError` equality compares every field, so an organizations error no longer equals a hand-built
  one with the same `code`, `reason` and `errorMessage`: compare `code`, `reason` or `apiCode` instead.
- `AuthenticationRequest` (`acrValues`, `prompt`, `maxAge`) and an `authentication:` argument on
  `RakomiAuth.signInWithBrowser` and `RakomiAuth.signIn(withProvider:)`: the authorization request carries
  `acr_values` (space-separated), `prompt` and `max_age`, for example to ask for `aal2`. Unset or empty values are
  not sent; a negative `maxAge` or one above 2^53 - 1 reports `invalidConfig` (`max_age_invalid`), and `maxAge` with
  a configured `scope` without `openid` reports `invalidConfig` (`max_age_requires_openid`); no browser opens.
  The values of `prompt` and of each `acrValues` entry are separated by the characters JavaScript's `\s` matches
  (tab, line feed, vertical tab, form feed, carriage return, space, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029,
  U+202F, U+205F, U+3000 and U+FEFF; not U+0085), as in every Rakomi SDK, and sent separated by one space.
- With `maxAge`, the browser sign-in keeps it with that flow's stored `state` (`StoredFlow.maxAge`) and the code
  exchange requires the ID token: its `auth_time` must be within `maxAge` (5 minutes for `0`, the window the server
  applies to it) plus one minute and not more than one minute in the future, otherwise `signInFailed`
  (`id_token_missing`, `id_token_auth_time_missing`, `id_token_auth_time_too_old`, `id_token_auth_time_future`) and
  the refresh and access tokens are revoked (RFC 7009, each with its `token_type_hint`; the access token alone when no refresh token or an empty one was issued; a token answer that cannot be read revokes every token it carries; an unreadable device-code answer logs its session out). The current time is read in whole seconds for this check, as in the other Rakomi
  SDKs. `RakomiAuthController.completeSignIn` takes the same `maxAge:` argument;
  `OAuthStateStore.mint(maxAge:)` stores it.

### Changed

- Errors are read from the legacy `{error:{code,message}}` envelope too, when the RFC 9457 top-level `code` and
  `detail` are absent, on every call (sign-in, refresh and session restore included). A `403` whose legacy code
  contains `mfa` is now `SdkErrorCode.mfaStepUpUnavailable` instead of `.signInFailed`, and a `4xx` error message
  carries the legacy code and message instead of the bare `http_<status>`.
- A deep-link callback that is refused while a session is signed in leaves that session as it was and reports the
  refusal as `AuthEvent.signInFailed`, as a browser sign-in does. Before, the state became `.error`.
- A refresh whose session ended while it ran revokes the access token it got, after the refresh token it rotated to
  (RFC 7009). Before, only the refresh token was revoked.
- Breaking: a browser sign-in that fails while a session is signed in (a step-up cancelled, refused, answered with an
  error, or refused after the code exchange) leaves that session as it was: the state stays `.authenticated` (no
  `.loading` while the step-up runs) and the failure is reported as the new `AuthEvent.signInFailed(SdkError)` on
  `events`. Only a sign-in without a session reports `.error` as the state. Before, the state became `.loading`, then
  `.error`, and the signed-in session was no longer published. A `switch` over `AuthEvent` needs the new case.
- A refresh whose answer was lost follows the one rule of every Rakomi SDK
  (https://docs.rakomi.dev/sdk/refresh-lost-answer/). A request that provably never left (`notConnectedToInternet`,
  `cannotFindHost`, `cannotConnectToHost`, `dnsLookupFailed`, a TLS failure before the request was written) keeps the
  session and the refresh token and is retried later with the same token. A request sent without a usable answer (a
  timeout or dropped connection after the send, a `5xx` other than `503` and `521`–`523`) is sent once more at once
  with the same token, and never again: if that settles nothing the refresh fails with `refresh_outcome_unknown`,
  the refresh token is dropped and the session ends when its access token expires. Before, the same token was sent
  again after a backoff of seconds, which after the server's lost-response window is a reuse that revokes every
  session of the user. A `503`, `521`–`523`, `429` and `408` still keep the token with backoff.
- A sign-in whose tokens cannot be verified because the signing keys cannot be fetched (`networkError`) revokes and
  logs out nothing: it is a network failure, not a refusal of the tokens. Before, the issued tokens were ended.
- A cold start (`hydrate`) whose refreshed token cannot be verified because the signing keys cannot be fetched
  (`networkError`, for example a blocked key-set host) keeps the stored session and reports the error, as a transient
  refresh failure does; before, it ended the session and revoked the refreshed tokens.
- Breaking: `acr_values`, `prompt` and `max_age` are reserved authorization parameters
  (`RakomiAuthConfiguration.reservedAuthorizationParameters`, the same list as in every Rakomi SDK): an
  `additionalAuthorizationParameters` or `additionalParameters` entry naming one is refused with
  `authorization_parameter_reserved`. Send them with `AuthenticationRequest`.
- Breaking: an `AuthenticationRequest` whose `prompt` combines `none` with another value (OpenID Connect Core
  §3.1.2.1) reports `invalidConfig` (`prompt_invalid`) and no browser opens, instead of sending a request the server
  refuses. Several `prompt` values are sent separated by one space.
- Breaking: `DpopProver.createProof` takes `ath:` (RFC 9449 §4.2), and `DpopProofInput` has `ath`. A proof for a
  request that presents an access token carries the base64url SHA-256 of that token; `DpopSession.resolveProof` takes
  `accessToken:` and computes it. A custom prover puts a non-nil `ath` into the proof payload.
- Sign-out of a DPoP-bound session sends a proof with `ath`. Without it the server refused the logout of a bound
  access token, so the server session was not ended.
- With DPoP enabled (`enableDpop`), `signInPassword`, `MFA.verifyTotp` (`/v1/auth/mfa/verify-login`) and the browser
  sign-in's authorization-code exchange at the token endpoint present a DPoP proof (RFC 9449 §4.2, `htm` `POST`, `htu`
  the request URL, no `ath`). The response's `token_type` decides whether the session is bound; a proof answered with
  `Bearer` is a downgrade, reported through `onDowngrade` as before. A proof that cannot be built fails the sign-in
  with `dpopProverUnavailable` and nothing is sent. Before, no sign-in carried a proof, so a session was never bound
  by the SDK itself. The code exchange retries once with a new proof that carries the server's `DPoP-Nonce` when the
  token endpoint answers `use_dpop_nonce` (RFC 9449 §8); a second challenge fails it with `invalidDpopProof`. The
  device-code poll and native Sign in with Apple send no proof.
- The key and the bound state survive an app restart. A bound session stores its key (`PersistableDpopProver.exportKey()`;
  `CryptoKitDpopProver` exports the Secure Enclave `dataRepresentation`, or the in-heap key's raw representation) and
  its `jkt` in the Keychain-backed adapter storage, before its refresh token. `enableDpop()` without a prover restores
  the key, and the session is bound again when its `jkt` equals the stored one. When it does not (the key is gone) the
  next refresh ends the session with `SdkErrorReason.dpopKeyLost` (`dpop_key_lost`, also the `signedOut` event's
  reason) and sends nothing: a bound session is never refreshed without a proof. A bound session found while DPoP is
  not enabled ends the same way (`dpopKeyLost`, message `dpop_not_configured`), clears its storage and sends nothing. Sign-out, a refresh that
  ends the session and a refresh answered `Bearer` delete the stored key and `jkt`. `DpopSession.bindingLost` reports a
  lost binding.
- A new sign-in after the session ended binds a new key: `PersistableDpopProver.rotated()` (`CryptoKitDpopProver`
  creates a new key of the same kind) is called at the next sign-in. A custom prover that is not a
  `PersistableDpopProver` is never rotated; the app owns its key. A 401 with a `DPoP` challenge to a sign-in that sent
  a proof reports `invalidDpopProof` (RFC 9449 §7.1), not `invalidCredentials`.
- Breaking: `PersistableDpopProver` requires `rotated()`.
- Breaking: `enableDpop` is `async` (it reads the stored key and bound state); call it before `hydrate()` on every
  launch. Without a prover it restores the stored key instead of always creating a new one.
- Breaking: `RakomiAuthController.issuanceProof(htm:target:)` is `async throws` and has no default `target`; it throws
  `dpopProverUnavailable` where it returned `nil` for a proof it could not build. `completeSignIn` takes `tokenType:`
  and `dpopProofSent:` and observes the server's `token_type` itself: a sign-in whose token response says `Bearer` (or
  names no type) leaves the session unbound, whatever `observeDpopTokenType` was told before.

### Fixed

- Requests to the token, revocation, discovery and JWKS endpoints now end after 10 seconds in total (connect,
  response and body); a refresh-token grant ends after 6 seconds, so a retry of the same token still falls inside
  the server's window for a lost rotation. A timeout surfaces as the existing `SdkError` with `code: .networkError`
  (`url_error_-1001`); cancelling the calling `Task` ends the call at once. A discovery document whose
  `token_endpoint` or `revocation_endpoint` is on another origin than the one that served it, or whose `jwks_uri`
  is, is refused (`authorization_server_endpoint_off_origin`, `jwks_discovery_jwks_uri_off_origin`). Origins are compared normalised: `https://host` and `https://host:443`
  (`http` and port 80) are the same origin, scheme and host are case-insensitive, and an endpoint URL that does
  not parse is refused. A `jwksURL`
  set in the configuration is unaffected.

  The origin check of the `jwks_uri` is now unconditional: a document whose own origin cannot be read refuses the
  key set (`jwks_discovery_jwks_uri_off_origin`) instead of skipping the check. Two endpoints whose origins cannot be read
  are never treated as the same origin (the publishable key is not sent to them). A refresh-token grant always ends
  after 6 seconds; there is no setting that raises it.

- A sign-in the SDK refuses after the server answered it as `Bearer` (an ID token, nonce, `max_age`,
  access-token or incomplete-answer refusal) no longer clears the DPoP binding of the session that is still
  signed in: that session's next refresh still carries a proof. The refused tokens of a first-party sign-in
  are now logged out before the refusal is reported.
- A browser sign-in that ends before the callback's `state` is checked (no authorization URL, a cancelled or failed
  browser, a callback at another redirect URI or refused for its `iss`) removes the stored flow (`state`, PKCE
  verifier, nonce) from the Keychain, as the other Rakomi SDKs do. Before, it stayed there.

### Security

- The SDK no longer follows a redirect of a request that carries credentials: a method other than `GET` or `HEAD`,
  a body, or an `Authorization`, `Proxy-Authorization`, `DPoP`, `Cookie` or `X-API-Key` header. URLSession
  would otherwise send the same headers, and on `307` or `308` the same body (a refresh token, an authorization
  code, a password), to the `Location` target. The `3xx` answer is returned and handled as a failed request. A
  `GET` without credentials, such as a key-set fetch, still follows redirects. This applies to every session the
  SDK builds, pinned or not. A session the SDK builds is ended (requests in flight finish) when its
  `RakomiAuthController` is released.
- **Breaking:** every browser sign-in sends a `nonce` (32 random bytes, base64url; OpenID Connect Core §3.1.2.1),
  stored with that flow's `state` (`OAuthFlowState.nonce`, `StoredFlow.nonce`). With the `openid` scope the code
  exchange requires the ID token, and its `nonce` claim must equal the one sent, compared in constant time
  (§3.1.3.7): otherwise `codeExchangeFailed` (`id_token_missing`, `id_token_nonce_mismatch`) and the issued refresh
  and access tokens are revoked. A flow stored by an earlier version (no `nonce`) is refused like an unknown `state`.
  `RakomiAuthController.completeSignIn` takes a `nonce:` argument.
- **Breaking:** access-token verification accepts only a JWT whose `typ` header is `at+jwt` or
  `application/at+jwt`, in any case (RFC 9068 §4). An ID token, a logout token or a JWT without `typ`
  signed by the issuer's own key is refused (`jwt_typ_not_access_token`), so it can no longer stand in for
  the session's access token. Every access token Rakomi issues carries `typ: at+jwt`; the ID-token check
  of a sign-in still takes `typ: JWT`.
- The browser sign-in checks the callback's `state`, and consumes the stored `state` and PKCE verifier, before it
  reads an `error`: an error response with another `state`, or none, fails as `state_mismatch`
  (`oauthStateMismatch`), not as the error it carries. A callback without `code` fails as `callback_missing_code`.

## [0.7.0] - 2026-12-07

API version: /v1

### Added

- `PrivacyInfo.xcprivacy`, a privacy manifest, now ships in the `RakomiSDK` resource bundle, so an
  app that links the package no longer has to declare the SDK's required-reason API use itself.
  It states no tracking and no tracking domains; one required-reason API, `UserDefaults`, reason
  `CA92.1` (the SDK's own fresh-install marker, read and written only by the app that links it); and
  two collected data types the SDK sends to your Rakomi tenant: email address and user ID, both
  linked to the user, for app functionality, not used for tracking. Versions up to and including
  0.6.1 carry no manifest.

### Fixed

- A refresh answer the SDK clears the session for because it cannot use it (a 2xx without an
  access token, Bearer or DPoP-bound) now also ends the refresh token that answer rotated to, after
  the local clear: an OAuth client session revokes it (RFC 7009) without waiting. Before, it stayed
  valid on the server until it expired. A body that names no refresh token sends nothing, and a
  first-party answer without an access token cannot be ended (the logout needs the access token).
  A first-party sign-in whose access token fails verification now logs that session out, and a
  client sign-in answer without an access token revokes the refresh token it carries.

### Security

- **Breaking:** token verification is strict on `aud`, `exp` and `iss`. A token without `aud`, or whose
  `aud` does not contain the expected audience, is refused (`jwt_aud_mismatch`); a token without `exp`
  is refused (`jwt_exp_missing`), and `exp` is still checked with the existing clock-skew correction;
  `iss` must be byte-equal to the configured `issuer` — a trailing-slash difference is refused
  (`jwt_iss_mismatch`). Configure `issuer` exactly as the `iss` your tokens carry. An ID token without
  `exp` now reports `jwt_exp_missing` instead of `id_token_exp_missing`.
- **Breaking:** the discovery document's `issuer` and the authorization response's `iss` are compared
  with the configured `issuer` exactly (RFC 8414 §3.3, OpenID Connect Discovery 1.0 §4.3, RFC 9207
  §2.4); one trailing slash is no longer tolerated. A document naming the issuer with a trailing slash
  is refused (`authorization_server_issuer_mismatch`, `jwks_discovery_issuer_mismatch`), and so is a
  callback whose `iss` differs by one (`iss_mismatch`).

## [0.6.1] - 2026-12-06

API version: /v1

Re-release of 0.6.0 with unchanged code: 0.6.0 was never tagged, so it was never available through
Swift Package Manager. Upgrade from 0.5 straight to 0.6.1; `MIGRATION.md` (0.5 → 0.6) applies.

## [0.6.0] - 2026-12-05

API version: /v1

This release contains breaking changes; see `MIGRATION.md` for the 0.5 → 0.6 upgrade steps.

### Added

- `signOut(endBrowserSession:)` returns a `SignOutResult` (`@discardableResult`):
  `serverSession` is `.ended` when the server confirmed the end, `.notConfirmed(SdkError)` when
  it could not, `.none` without a session; `browserSession` is `.ended`, `.notRequested`,
  `.notNeeded` (ephemeral sheet) or `.notEnded(reason:)`. A skipped end-session sheet (no
  published `end_session_endpoint`, discovery unavailable, cancelled, timed out, a returned
  `state` that does not match) is reported instead of passing silently.

### Changed

- **Breaking:** a claimed `https` `redirectURI` or `postLogoutRedirectURI` must name a dotted DNS
  name an app can claim, on the default port: `localhost` and names below it, IP literals,
  single-label hosts and any explicit port are refused with `redirect_uri_scheme_forbidden`, as
  user information already was. Universal Links are associated with such a domain only.
- The URL the browser returns must be the `redirectURI` the flow sent (scheme, host, port and
  path); another one fails the sign-in with `callback_redirect_mismatch` before the state is
  consumed. `ASWebAuthenticationSession` matches a private-use callback on its scheme alone.
- Sign-out retries the revocation (and the first-party logout) twice on a transport failure, a 429
  or a 5xx, honouring a `Retry-After` up to five seconds, and retries reading the discovery
  document the same way. A revocation it still cannot confirm is reported in `SignOutResult`
  instead of being ignored after the local token is deleted.
- An ID token whose `azp` names another client is refused when `aud` names a single party too (it
  already was with several audiences).
- **Breaking:** the host of a claimed `https` redirect URI is checked as the URI is sent: a
  percent-encoded host is refused with `redirect_uri_scheme_forbidden`. A Unicode host is accepted
  in its `xn--` form, which is how Foundation writes it.

### Fixed

- Sign-out ends the hosted login also when the stored session holds no ID token (a refresh that
  returned none, a session stored before 0.3.0 kept one): the end-session sheet opens with
  `client_id`, `post_logout_redirect_uri` and `state`, and adds `id_token_hint` only when an
  ID token is kept (OpenID Connect RP-Initiated Logout 1.0 §2). Before, 0.3.0 to 0.5.0 skipped the
  sheet silently, the browser kept the login, and the next sign-in completed without a prompt.
  Security record `SEC.SDK.CR-END-SESSION-NO-ID-TOKEN` (Low).

- A sign-in whose tokens fail verification no longer touches the live session: the session is
  replaced only once the new tokens verified. Before, a refresh of the live session in flight was
  treated as ended (its rotated tokens ended on the server, the consumed refresh token left in
  storage), and the next refresh was a reuse that revoked every session of the user.
  Only an explicit sign-out while the new tokens verify refuses the sign-in
  (`session_ended_during_sign_in`); the previous session ending on its own refresh meanwhile
  does not. The local end of the previous session (a refused refresh, or a hydration ending a
  session it cannot use, from its first read of the stored session) finishes before the new
  session is written, so it neither deletes nor revokes anything of the new one.

- A refresh that never answered (a sign-out stopped waiting for it) is no longer shared with the
  next session: that session's refresh sends its own request.

- `signOut()` no longer waits for a refresh that has sent nothing yet (one at the biometric prompt
  or in a Retry-After pause) because an earlier refresh of the session sent its token; it
  reported `refresh_outcome_unknown` after the wait although no token was in flight.

- A refresh refused for the publishable key (`missing_api_key`, `invalid_api_key`,
  `api_key_disabled`, `api_key_expired`, `api_key_over_plan_limit`, …) keeps the session and
  throws `invalidConfig`, with `httpStatus` and the server's code as `errorMessage`; it no longer
  ends the session as if the refresh token were revoked. At hydration the state is
  `.error(invalidConfig)` and the next `getToken()` hydrates again (it threw `no_session` until
  the app restarted).

- A `Retry-After` holds back only the session it was answered for: an answer about a session
  that a sign-in has replaced no longer holds the new session's refreshes, and a sign-in clears a
  hold left by the previous session (before, the new session's refreshes threw the old error until
  the pause ended).

- An authorization response with two `iss` values is refused (`iss_duplicate`). Hydration that
  finds no stored token reports one `signedOut`, not two.

- `signOut()` waits only for a refresh that sent its token, and at most 10 s; a refresh whose outcome
  is unknown after the session ended (transport failure, 5xx, retries spent) makes the end
  `.notConfirmed` (`refresh_outcome_unknown`), and no retry presents the token after a sign-out
  started. A sign-in that a sign-out overtakes while it verifies or stores its tokens publishes
  nothing and ends the tokens it got (`session_ended_during_sign_in`).

- `signOut()` waits for a refresh in flight: the tokens the server rotated to are ended, and
  `SignOutResult.serverSession` is `.ended` only when that end was confirmed too
  (`.notConfirmed` otherwise). No refresh starts while a sign-out runs.

## [0.5.0] - 2026-12-03

API version: /v1

This release contains breaking changes; see `MIGRATION.md` for the 0.4 → 0.5 upgrade steps.

### Added

- A claimed `https` URI (RFC 8252 §7.2, e.g. `https://app.example.com/oauth/callback`) is accepted
  as `redirectURI` and `postLogoutRedirectURI`. `ASWebAuthenticationSession` waits for it as an
  `https` callback (host and path) on iOS 17.4, macOS 14.4 and visionOS 1.1 or later; the app hosts
  an `apple-app-site-association` file with a `webcredentials` entry for the domain. It is the
  recommended choice: the server reuses the user's stored consent for a claimed `https` redirect,
  so the consent screen no longer shows at every sign-in, which it does for a private-use scheme
  (RFC 8252 §8.6).
- `RakomiAuthConfiguration(prefersEphemeralWebBrowserSession:)` (default `true`, like the React
  Native SDK's `browserPreferEphemeralSession`) sets the browser sheet of sign-in and social
  sign-in to an ephemeral `ASWebAuthenticationSession`; iOS then no longer asks "… wants to use …
  to sign in". It was always `false`.

### Changed

- **Breaking:** the browser sheet is ephemeral by default: it shares no cookies with Safari, so the
  hosted login does not remember the user between sign-ins. Pass
  `prefersEphemeralWebBrowserSession: false` for the shared session (single sign-on with Safari,
  with the system prompt).
- **Breaking:** with the ephemeral session, `signOut()` opens no end-session sheet: the sheet kept
  no login cookie, and the server ends the session when the SDK revokes the refresh token
  (RFC 7009), as before. With `prefersEphemeralWebBrowserSession: false` it opens the end-session
  endpoint as before.
- **Breaking:** `RakomiNativeAdapter.launchSystemBrowser` takes `prefersEphemeral: Bool`, and
  `BrowserSessionLauncher.launch` does too.

- **Breaking:** `RakomiNativeAdapter.launchSystemBrowser(url:callbackScheme:)` is
  `launchSystemBrowser(url:callbackURL:)`, and `BrowserSessionLauncher.launch(url:callbackScheme:)`
  is `launch(url:callbackURL:)`: the session needs the whole redirect URI to match an `https`
  callback. A custom adapter must adopt the new signature.
- **Breaking:** plain `http`, an `https` URI on a loopback or `localhost` host and an `https` URI
  with user information are refused as `redirectURI` or `postLogoutRedirectURI`
  (`redirect_uri_scheme_forbidden`); an `https` one before iOS 17.4 / macOS 14.4 / visionOS 1.1
  is refused with `redirect_uri_https_unsupported_os`.

## [0.4.0] - 2026-12-03

API version: /v1

This release contains breaking changes; see `MIGRATION.md` for the 0.3 → 0.4 upgrade steps.

### Security

- Token verification no longer has a default issuer. A configuration that left `issuer` out derived it
  from `apiBaseURL`, which for `https://api.rakomi.com` (the default) or a local host is the issuer of
  the Rakomi platform, not of your environment: the app trusted the platform's keys and metadata and
  rejected its own environment's tokens. `issuer` is now required, and signing keys,
  authorization-server metadata and the `iss` checks are anchored on it alone.

### Changed

- **Breaking:** `RakomiAuthConfiguration.init(issuer:)` takes a required `URL` (the exact `iss` of
  your environment, for example `https://api.rakomi.com/t/tn_…`); it was optional and derived from
  `apiBaseURL`. Every call site must pass it.
- **Breaking:** the issuer is no longer derived from `apiBaseURL`, and no platform issuer is assumed.
  A token issued for any other issuer is rejected. See `MIGRATION.md`.

### Fixed

- `signOut()` now ends the session in every controller state, not only after a successful sign-in or
  refresh: the refresh token, the client marker and the ID token are read from storage, so a sign-out
  from an error state, during session restore, or with a token left in storage still revokes the refresh
  token (a browser sign-in session) and still opens the hosted logout. A first-party session is ended on
  the server with its access token, as before; signed out from a state that holds no access token, it is
  cleared on the device only.
- `signOut()` clears the local session (Keychain and state) before any network call, then revokes with
  the values read beforehand. A revocation that fails or does not return no longer leaves the refresh
  token stored. (In 0.3.0 the session was revoked first and cleared after.)
- Session restore at launch: when the refresh succeeds but the new access token fails verification, the
  rotated refresh token is removed from the Keychain and revoked (best effort) before the state becomes
  `signedOut`. Before, it stayed stored and the next launch restored the session from it.
- A refresh still in flight when the user signs out (or signs in again) no longer stores its rotated
  refresh token or reports `authenticated`: it fails with `REFRESH_FAILED` /
  `session_ended_during_refresh`, and the tokens the server issued it are ended best effort (revoked for
  a browser sign-in session, `POST /v1/auth/logout` for a first-party session). A refresh failure that
  arrives after a new sign-in no longer clears the new session.
- `RakomiAuthConfiguration` refuses a `redirectURI` or `postLogoutRedirectURI` the server would not
  register, with `invalidConfig` / `redirect_uri_not_registrable: <reason>`: the scheme must be a
  reverse-DNS name (RFC 8252 §7.1, e.g. `com.example.app:/logout`), never a bare scheme such as `myapp:`,
  and the URI needs a host or a path and carries no fragment and no `*`; a scheme in an operating-system or
  browser vendor's namespace (`microsoft.windows.camera:`, `com.apple.…`, `ms-…`, `x-apple…`) is
  refused too, case-insensitively. Before, a bare scheme was
  accepted, and sign-out ended on the server's logout page instead of returning to the app. The server
  never registers such a URI, so no working configuration changes.

## [0.3.0] - 2026-12-02

API version: /v1

This release contains breaking changes; see `MIGRATION.md` for the 0.2 → 0.3 upgrade steps.

### Added

- `RakomiAuth.verifyEmail(token:)` and `resendVerification(email:)`, with the registering-device binding
  (PEER-01): `signUp` keeps the `signup_binding` it is answered, a resend appends the one it is answered
  (the five newest are kept, malformed values ignored, memory only), and `verifyEmail` sends the list as
  `signup_binding: [...]`, forgets it after a successful answer and returns `EmailVerificationResult`
  (`alreadyVerified`, `credentialsReset` - tell the user to set a new password - and `email`).
- RFC 8707 resource indicator: `RakomiAuthConfiguration(resources:)` sends `resource` on the browser flow's
  authorization and token requests. It must be an absolute `https` URI without a fragment, query or user
  information (`resource_invalid`). At most one is accepted (`resource_multiple_unsupported`): the server binds a token
  to a single resource. With a resource, the default `audience` of access-token verification is that
  resource in the server's canonical form.
- RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0): `signOut(endBrowserSession:)` (default
  `true`) of a browser sign-in session revokes the refresh token, clears the local session, then opens the
  issuer's `end_session_endpoint` in the system browser with `id_token_hint`, `client_id`,
  `post_logout_redirect_uri` and `state`. The return address is the new
  `RakomiAuthConfiguration.postLogoutRedirectURI`, else `redirectURI`; it must be registered on the OAuth
  client as a post-logout redirect URI; when it is not, the server shows its own page and the sheet stays
  open until the user closes it or `RakomiAuthConfiguration.endSessionTimeout` (default 30 s) elapses, when
  the SDK closes it and `signOut` returns. The local session is cleared whatever the browser step's outcome.
  `RakomiNativeAdapter` gains `dismissSystemBrowser()` (a default that does nothing, so custom adapters
  still compile; implement it to let the timeout close your browser).
- The ID token of the code exchange is verified (signature, `iss` = the configured issuer, `aud` containing
  the `clientId`, `exp` present, `azp` = the `clientId` when `aud` names several parties, `sub` = the access
  token's `sub`) and kept in the Keychain only as that logout hint; an ID token that fails verification
  fails the sign-in (`id_token_exp_missing`, `id_token_azp_mismatch`, `id_token_sub_mismatch` or a `jwt_*`
  error), and the refresh token the server issued with it is revoked. `completeSignIn` gains an `idToken:` parameter (default `nil`).
- Extra authorization-request parameters: `RakomiAuthConfiguration(additionalAuthorizationParameters:)` and
  `signInWithBrowser(additionalParameters:)` / `signIn(withProvider:additionalParameters:)` (the call's
  value wins over the configuration's). A parameter the SDK sets itself
  (`RakomiAuthConfiguration.reservedAuthorizationParameters`, compared case-insensitively) is refused with
  `authorization_parameter_reserved`, at construction or before any browser opens; `audience`, `nonce` and
  `id_token_hint` are reserved too. A name must be 1-64 letters, digits, `-`, `.`, `_` or `~`
  (`authorization_parameter_invalid`). Names that differ only in case count as one: the call's value is sent
  once. Every name and value the SDK appends to the authorization and end-session URLs is percent-encoded,
  so a value containing `&` or `=` cannot add a parameter.

- `RakomiAuthConfiguration.supportsPasswordSignIn` (`true` with a publishable key). `RakomiSignInForm`
  renders its email and password fields only then; without a key it offers the browser sign-in alone.

### Changed

- **Breaking: `publishableKey` is optional.** `RakomiAuthConfiguration.publishableKey` is now `String?`
  and the initializer's `publishableKey:` defaults to `nil`. An app that signs in only through the browser
  (an OAuth client: `clientId` with PKCE) needs no publishable key. A configuration needs at least one of
  the two (`invalidConfig` / `publishable_key_or_client_id_required`). Without a key, the first-party
  endpoints (password, sign-up, email verification, MFA, native Apple sign-in, device code) report
  `invalidConfig` / `publishable_key_missing` and send nothing. With a key, `X-API-Key` goes only to the
  `apiBaseURL` origin; a discovered endpoint on another origin and a discovery document do not get it.
- **Breaking: the browser flow follows the configured issuer.** The authorization-server metadata is read
  from `<issuer>/.well-known/openid-configuration` (OpenID Connect Discovery 1.0 §4) of the configured
  `issuer`, a tenant issuer such as `https://api.rakomi.com/t/<tenant>` included, instead of the API
  host's root document; a document whose `issuer` differs is refused (`authorization_server_issuer_mismatch`).
  The authorization response's `iss`, an error response's included (RFC 9207 §2), is compared with the
  configured issuer (`iss_mismatch`) and is required when the server announces
  `authorization_response_iss_parameter_supported` (`iss_missing`).
  `AuthorizationServerMetadata` gains `endSessionEndpoint` and `authorizationResponseIssParameterSupported`.
  A refresh whose discovery document is refused this way fails with that `invalidConfig` error (hydration
  settles on `AuthState.error`), not as a transient network failure; the stored credential is kept.
- **Breaking: the instance registry is keyed by `RakomiAuthConfiguration.instanceKey`**: the publishable
  key when there is one, otherwise `<issuer>#<clientId>#<apiBaseURL>#<redirectURI>` (one trailing slash of
  the issuer and of `apiBaseURL` dropped). `RakomiAuth.instance(for:)` takes that key. Without a publishable
  key, the storage namespace (`tenantId`) is derived from the same value, so one client configured against
  two deployments never shares stored credentials.
- **Breaking: the issuer and every discovered endpoint must be https.** An `issuer` (configured or derived
  from `apiBaseURL`) on plain http throws `issuer_must_be_https`; a discovery document naming an http
  authorization, token, revocation or end-session endpoint is refused (`authorization_server_endpoint_insecure`).
  The only exception is a loopback host (`localhost`, `127.x.x.x`, `::1`). An http LAN `apiBaseURL` needs an
  explicit https `issuer`.

## [0.2.0] - 2026-11-22

API version: /v1

This release contains breaking changes; see `MIGRATION.md` for the 0.1 → 0.2 upgrade steps.

### Changed

- **Breaking: a browser sign-in session refreshes at the token endpoint.** The API
  no longer refreshes a session issued to an OAuth client at `/v1/auth/refresh`, so
  the SDK records which client made the session (stored with the refresh token,
  kept across launches, cleared on sign-out) and refreshes it at the published
  `token_endpoint` with `grant_type=refresh_token` and that `client_id` (a DPoP
  proof, when bound, names the token endpoint). Password, MFA, magic link, native
  Sign in with Apple and device-code sessions keep `/v1/auth/refresh`.
- **Breaking: `completeSignIn(accessToken:refreshToken:expiresIn:oauthClientId:)`**
  takes a required `oauthClientId`: the `client_id` the tokens were issued to at
  the token endpoint, or `nil` for tokens from a `/v1/auth/*` endpoint. Existing
  calls no longer compile until they pass it.
- **Breaking: `DpopRefreshTransport.sendRefresh` takes `endpoint: RefreshEndpoint`**
  (`.firstParty` or `.tokenEndpoint(url, clientId:)`) and `DpopRefresh.refresh`
  takes `endpoint:` in place of `tokenEndpoint:`. A custom transport must post to
  the endpoint it is given.
- `AuthorizationServerMetadata` carries the published `revocationEndpoint`.

- **Breaking: signing keys are read from the expected issuer's own `jwks_uri`.**
  `RakomiAuthConfiguration.jwksURL` is now optional and `nil` by default: keys
  come from the issuer's discovery document (OAuth 2.0 Authorization Server
  Metadata first, then OpenID Connect Discovery, both path-aware), so a key
  published by any other issuer is never trusted. RS256, PS256 and ES256
  (P-256) are accepted, the token header must name the same `alg` as its key,
  and a token without an `iss` claim is rejected.
- **Breaking: `signUp` takes a required `consent` parameter.** The API requires the
  `consent` flag, and without it registration was rejected
  `400 validation/invalid_request` for every caller. It has no default: consent is an
  act the application witnesses, and the SDK cannot supply it on the person's behalf.
  Existing `signUp` calls no longer compile until they pass it.
- **Breaking: `User.emailVerified` is `Bool?`.** An absent `email_verified` claim used
  to arrive as `false`, so an app showed "not verified" for accounts that are verified —
  the platform's access token carries the claim on some paths and omits it on others.
  `nil` now means "not stated"; code that read it as a `Bool` must handle `nil`.

### Fixed

- `signOut()` ends the server session. It posted the refresh token to
  `/v1/auth/logout`, which authenticates with the access token instead. A first-party session now calls
  `/v1/auth/logout` with its access token (`DPoP` and a proof when bound); a browser
  sign-in session revokes its refresh token at the published RFC 7009
  `revocation_endpoint` with its `client_id`. Local sign-out never waits on either.
- **tvOS device-code sign-in no longer stops at the first pending poll.**
  `DeviceCode` read the polling state from an `error` member, but
  `/v1/auth/oauth/device/token` answers RFC 8628 §3.5 states as RFC 9457
  problem+json (HTTP 400) with the state in `code`
  (`oauth/authorization_pending`, `oauth/slow_down`, `oauth/access_denied`,
  `oauth/expired_token`). Every pending answer ended the flow with
  `device_token_status_400`; the SDK now reads `code`. A `slow_down` answer
  raises the polling interval by 5 seconds (RFC 8628 §3.5) instead of
  doubling it.

- **A temporary failure during refresh no longer signs the user out.** A server error, `429`,
  `408` or a dropped connection keeps the session, the stored refresh
  token and any DPoP key binding; the typed error now carries the HTTP status (`httpStatus`) and
  the server's `Retry-After` (`retryAfter`), and no further refresh is sent until that delay has
  passed (at most two minutes). A temporary failure at app launch keeps the stored credential and
  the next `getToken()` tries again. Only a definitive rejection — a bare `401`, a `4xx`
  naming the grant or the client as invalid (`invalid_grant`, `invalid_client`,
  `invalid_token`, `unauthorized_client`, `access_denied`), or a `403` whose `code` is
  `auth/user_blocked` or `auth/pending_parental_consent` — ends the session; a `403` without
  one of those codes no longer does, and a `400 invalid_grant` now does. A `2xx` the SDK cannot
  read also ends the session, and the refresh token is not sent again: the server has already
  consumed it, and presenting it again would count as reuse.
- **Offline JWT verification hardcoded `RakomiAuthConfiguration.issuer` to the frozen platform
  constant regardless of the SDK's own configured `apiBaseURL`.** Now that a tenant's issuer can be
  its own bound custom-domain host, the default `issuer` is derived FROM `apiBaseURL`
  (`RakomiAuthConfiguration.deriveDefaultIssuer(from:)`, RFC 8414 §3.3 style, trailing-slash
  normalized, tenant-path-suffix aware) instead of hardcoded — mirrors the same generalization
  `@rakomi/react-native` shipped for `expectedIssuer`. A PLATFORM host (`isPlatformHost(_:)` —
  `rakomi.com` or any subdomain of it, or a local-dev host) ALWAYS expects the frozen constant
  regardless of which platform host `apiBaseURL` names — the server's own issuer identity is frozen
  there in every environment, so deriving the expectation from the host itself would reject every
  real token a staging/dev deployment mints; only a genuinely different (custom-domain) host
  expects `apiBaseURL` itself. `audience` stays the frozen platform constant (confirmed
  server-side: user-flow token `aud` never varies with the resolved per-tenant `iss`). **Zero
  behaviour change for a platform-hosted tenant, on ANY platform host** (proven by a dedicated
  should-PASS/backward-compat test pair driven through the real `JWTVerifier.verify` with a real
  RS256 signature, plus should-FAIL plants for a confusable non-platform host such as
  `evilrakomi.com`). The persisted JWKS cache Keychain slot (`StorageKeys.jwks`/`jwksETag`) is now
  also scoped per-host (in addition to per-tenant), so a tenant's issuer-host change across app
  upgrades never silently reuses a stale cross-host JWKS document as "fresh".
- Sign-in could not succeed against the API at all, for four independent reasons, each
  now pinned by its own test.
  - The tenant publishable key was sent as `X-Rakomi-Publishable-Key`, a header the API
    does not read. Every first-party auth request was answered `401` before its body was
    considered. It now travels as `X-API-Key`, the header the other Rakomi SDKs send.
  - Token responses were decoded with camelCase property names against a snake_case wire,
    so a successful response decoded to nothing and surfaced as `response_decode_failed`.
    `/v1/auth/login`, `/v1/auth/refresh`, `/v1/auth/mfa/verify-login` and the device-code
    token endpoint now share one explicitly mapped envelope.
  - A key set containing any key this SDK does not verify with — an EC key alongside the
    RSA signing keys — failed to decode in full, so no signature could be verified.
    Unusable entries are now ignored, as RFC 7517 §5 requires.
  - Transport failures escaped as bare `URLError`s past every `SdkError` handler and were
    reported as an unexplained sign-in failure. They are mapped to
    `SdkError(code: .networkError)`.
- Browser sign-in reaches a login page. `signIn(withProvider:)` called
  `/v1/auth/oauth/start` and `/v1/auth/oauth/callback`, neither of which exists,
  so a provider button on the prebuilt form led to a 404 in the browser sheet. It
  is now the standard authorization-code exchange with PKCE: the endpoints come
  from the server's `/.well-known/oauth-authorization-server` document rather
  than being constructed — the host that serves the API is not the host that
  renders the login page — and the code is exchanged form-encoded at the
  published token endpoint.
- `RakomiAuthConfiguration` takes `clientId` and `scope`. Browser sign-in is an
  authorization-code exchange and needs a public OAuth client; the publishable
  key identifies the tenant and is not a substitute for one.
- A configuration that cannot start a browser sign-in no longer offers it.
  `signIn(withProvider:)` reports the new `not_configured` reason without opening
  a browser, and `RakomiSignInForm` renders no provider buttons.
- Every subscriber to `authStateChanges()` and `events()` now gets its own
  stream. Both used to hand out ONE `AsyncStream`, which has a single consumer by
  construction, so two listeners split the sequence between them instead of both
  seeing it — measured at 3 and 7 over ten emissions. The SDK subscribes three
  times itself (`RakomiProvider`, `RakomiSignInForm`,
  `RakomiAuthUIKitObserver.attach`), so an app that listened for its own purposes
  took transitions away from the SDK's own UI. A new state subscriber is handed
  the current state; events are not replayed.
- `getToken()` no longer re-enters itself while hydration is in flight. Its
  `loading` branch is "hydrate, then ask again", and `hydrate()` used to return
  the moment its "already done" flag was set — before the first pass had produced
  a state — so the second caller hydrated to a no-op, saw `loading` again and
  recursed. `hydrate()` now awaits the pass in progress, and `getToken()` reads
  the settled state once instead of asking again.
- Errors from the API carry the server's own code and detail. `mapErrorStatus`
  parsed both and then discarded them for every status but 403, so a rejected
  request reported `http_400` and nothing about which field was refused.
- `RakomiAppleSignInButton` reports failures. A cancelled sheet, an unexpected
  credential type and a missing identity token all returned silently, leaving the
  app on the signed-out screen with nothing to show; cancellation is now
  distinguishable from a provider error.
- The JWT verification tests read the wall clock while their fixture is signed once with a
  one-hour expiry, so a bare `swift test` failed two cases on any checkout older than the last
  regeneration. They now take their clock from the fixture's own `iat`.
- The MFA step of a password sign-in posted to a path that does not exist, with a field
  name the API does not accept. It now posts `mfa_challenge_token` to
  `/v1/auth/mfa/verify-login`, and reads the challenge out of the login response's
  `next_step`/`mfa_challenge_token` rather than a `nextAction`/`challengeId` pair that was
  never on the wire.
- `signUp` claimed to sign the new account in. Registration returns no tokens — the
  address has to be verified first — so it now settles on `signedOut` and says so.
- `RakomiAuthConfiguration.issuer`'s documentation said it defaults to `apiBaseURL`; it
  defaults to the platform issuer, which is what the code has always done.

### Security

- **Opt-in biometric lock in front of the stored credential.** New
  `RakomiAuthConfiguration(requireBiometricUnlock:biometricPromptReason:)`
  (default `false`, no change for existing apps). When on, the SDK prompts
  BEFORE it reads or uses the stored refresh credential — on `hydrate()`, on
  `getToken()` when it has to restore or refresh the session, and on every
  refresh — unless a prompt succeeded within `freshAuthWindow`. A cancelled,
  failed or unavailable prompt yields no token: a typed `SdkError` with code
  `.biometricError`, and the stored credential is kept for a retry.
  `freshAuthWindow` previously had no effect and is now the length of that
  window. Previously the only biometric path was `unlockWithBiometric(reason:)`,
  which the app had to call itself; it was not a gate, and `hydrate()` /
  `getToken()` used the stored credential without prompting. Apps that turn
  the lock on see a prompt on cold start and when a refresh needs the stored
  credential outside the window.

## [0.1.0] - 2026-08-26

API version: /v1

First public release.

### Added

- Public `RakomiAuth` actor with `signIn`, `signUp`, `signOut`,
  `signIn(withProvider:)`, `verifyMfa`, `getToken`, `refreshTokens`,
  `hasValidSession`, `unlockWithBiometric`, `handleCallbackURL`,
  `startDeviceAuthorization`.
- Sealed `AuthState` envelope (`loading` / `signedOut` / `authenticated` / `error`)
  surfaced via `authStateChanges` AsyncStream.
- Fine-grained `AuthEvent` AsyncStream for analytics consumers.
- Pre-built SwiftUI views: `RakomiProvider` (ViewModifier), `RakomiAuthGate`,
  `RakomiSignInForm`, `RakomiSignInButton`, `RakomiUserAvatar`,
  `RakomiDeviceCodeView`, `RakomiAppleSignInButton`.
- `RakomiNativeAdapter` protocol seam with `DefaultRakomiNativeAdapter` wiring
  Keychain, `ASWebAuthenticationSession`, `LAContext`, `NWPathMonitor`,
  `UIApplication`/`NSApplication`/`WKExtension` lifecycle.
- RFC 8252-compliant OAuth/PKCE state machine with system browser only.
- RFC 8628 device-code flow on tvOS via `RakomiDeviceCodeView`.
- Offline RS256 JWT verification with cached JWKS (24h TTL, ETag-aware,
  `kid`-miss-driven refresh, payload size cap 16KB).
- Constant-time state comparison, anchored loopback dev-bypass, fresh-install
  Keychain purge, JWT/Bearer redaction in error messages.
- iOS 16 / macOS 13 / watchOS 9 / tvOS 16 / visionOS 1.0 minimum deployment
  targets. SPM-only distribution.

### Security

- RS256 signature verification; all security-relevant random values come from
  the platform CSPRNG (`SecRandomCopyBytes`).
- `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` for refresh tokens
  (no iCloud Keychain sync).
- Zero production runtime dependencies (CRA Reg. 2024/2847 supply-chain
  posture).
- Public API surface reviewed and narrowed before this release; no public
  behaviour changed.

### Vulnerability disclosure

- `security@rakomi.com` is the coordinated-disclosure inbox. The disclosure
  process and the timelines we commit to are described in `SECURITY.md`.
