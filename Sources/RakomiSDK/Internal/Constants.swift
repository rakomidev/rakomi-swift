// Named constants. No magic numbers.

import Foundation

/// Default refresh leadtime: refresh tokens automatically when within 60s
/// of `expiresAt`. Matches RN/Flutter `kDefaultRefreshLeadtime`.
let defaultRefreshLeadtime: TimeInterval = 60

/// Default value carried by `RakomiAuthConfiguration.freshAuthWindow`.
/// Read only when `RakomiAuthConfiguration.requireBiometricUnlock` is on.
/// KEPT public: a public init's default-argument expression must be at
/// least as accessible as the init itself —
/// `RakomiAuthConfiguration.init(freshAuthWindow:)` defaults to this
/// symbol, so narrowing it to `internal` fails to compile for an external
/// caller ("referenced from a default argument value").
public let defaultFreshAuthWindow: TimeInterval = 30

/// Default reason shown in the system biometric dialog when
/// `RakomiAuthConfiguration.requireBiometricUnlock` is on. Public for the same
/// reason as `defaultFreshAuthWindow`: it is a public init's default argument.
public let defaultBiometricPromptReason: String = "Unlock to continue"

/// Maximum JWKS payload accepted from the issuer's `jwks_uri`.
/// Defensive cap — anomalous-large responses are rejected as
/// `SdkError(reason:.network, errorMessage: "jwks_oversize")`.
let maxJWKSResponseBytes: Int = 16 * 1024

/// JWKS cache TTL — fetched JWKS valid for 24h before refetch.
let jwksCacheTTL: TimeInterval = 24 * 60 * 60

/// Refresh retry backoff envelope: 2s, 8s, 30s. Matches RN/Flutter SDK.
let refreshBackoffSeconds: [TimeInterval] = [2, 8, 30]

/// Delays between attempts at ending the server session at sign-out after a
/// transient failure (offline, 429, 5xx): two retries, short enough that a
/// sign-out button does not hang. Matches RN/Flutter SDK.
let signOutBackoffSeconds: [TimeInterval] = [0.5, 2]

/// Upper bound on a server-supplied `Retry-After` honoured during sign-out.
let signOutMaxRetryAfter: TimeInterval = 5

/// Maximum absolute clock-skew (±5 min) accepted before falling back to
/// online verification. Defense against spoofed device clocks.
let maxAcceptableClockSkew: TimeInterval = 5 * 60

/// How recent a sign-in Rakomi accepts for `max_age=0` (and `prompt=login`),
/// in seconds: the ID token's `auth_time` is checked against this window for
/// `maxAge: 0`.
let maxAgeZeroWindowSeconds: Double = 300

/// Clock tolerance on the ID token's `auth_time`, in seconds, both ways (older
/// than `max_age` allows, and in the future); the time is already corrected by
/// the server's `Date` header. Every Rakomi SDK uses the same value.
let authTimeClockToleranceSeconds: Double = 60

/// The largest `maxAge` accepted: 2^53 - 1, the largest integer every Rakomi
/// SDK represents exactly.
let maxAgeLimit = 9_007_199_254_740_991

/// OFFLINE_STALE watchdog cycle limit (3 cycles → forced re-auth), so an
/// unverifiable session cannot be extended indefinitely while offline.
let offlineStaleMaxCycles: Int = 3

/// PKCE code verifier byte length (RFC 7636 §4.1: 43..128 base64url chars
/// → 32 random bytes encoded gives 43 chars).
let pkceVerifierBytes: Int = 32

/// OAuth `state` parameter byte length (32 bytes random, base64url-encoded).
let oauthStateBytes: Int = 32

/// SDK version exposed to USER-AGENT and SBOM components.
let rakomiSDKVersion: String = "0.8.0"

/// Storage namespace prefix. v1 is reserved for future migration.
let storageNamespace: String = "rakomi.v1"

/// User-Agent identifying the SDK on outbound API requests.
let rakomiUserAgent: String = "RakomiSwiftSDK/\(rakomiSDKVersion)"
