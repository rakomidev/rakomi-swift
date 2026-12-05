<!-- SPDX-License-Identifier: MIT -->

# Rakomi iOS quickstart

A SwiftUI app that signs a user in with Rakomi, shows the resulting session, refreshes it and
signs out. The integration is one view modifier and one view: everything else on the first
screen is the SDK's own UI.

Four more screens exercise the rest of the SDK — the session and its token, the
browser-delegated flows, what the SDK keeps on the device, and the rules a configuration
enforces — and report what each one actually did.

## Run it

```sh
xcodegen generate            # writes RakomiQuickstart.xcodeproj from project.yml
open RakomiQuickstart.xcodeproj
```

The app is code-signed against `App/RakomiQuickstart.entitlements`, which asks for a keychain
access group. Without one the system refuses every Keychain write with
`errSecMissingEntitlement` and the session lasts only as long as the process.

Put your tenant's publishable key in `App/Resources/Rakomi.plist`, or pass it at launch:

```sh
xcodebuild -project RakomiQuickstart.xcodeproj -scheme RakomiQuickstart \
  -destination 'platform=iOS Simulator,name=iPhone 17' build

SIMCTL_CHILD_RAKOMI_PUBLISHABLE_KEY=pk_... \
  xcrun simctl launch booted com.rakomi.quickstart
```

`RAKOMI_QUICKSTART_TAB` (`auth`, `session`, `oauth`, `native`, `checks`) opens the app on one
screen, which is what makes it drivable from a script.

## How it works

1. **One modifier installs auth.** `.rakomi(configuration:)` in `RakomiQuickstartApp.swift`
   creates the auth actor, restores any session already in the Keychain, and starts listening
   for the custom-scheme redirect that ends a browser sign-in.
2. **The gate replaces your own "am I signed in" flag.** `RakomiAuthGate` renders one of four
   branches — signed in, signed out, loading, error — from the SDK's auth state.
3. **The sign-in UI is the SDK's.** `RakomiSignInForm` is the whole of the signed-out branch:
   email and password, the social providers, and the second factor when the tenant asks for
   one.
4. **A profile with no extra request.** `ProfileView` reads the user and the token claims the
   SDK already verified against the tenant's key set. Nothing is fetched to draw that screen.
5. **Refresh and sign-out.** Two buttons, two SDK calls; `refreshTokens()` is one of the few
   that reports failure by throwing rather than through the auth state, because the caller
   asked for it explicitly.
6. **Sign-in on a second device.** `RakomiDeviceCodeView` shows the user code and the URL to
   visit, for the case where typing a password on the device is the wrong ask.
7. **The rest, reported rather than assumed.** The Session, OAuth, Native and Checks screens
   each run a set of small checks and show what came back: the token and its claims, a refresh
   against an unreachable host, what is in the Keychain, what a configuration refuses, and how
   the PKCE and webhook helpers behave at their boundaries. Each line says whether it worked,
   failed, or could not run on this device — the three are kept apart deliberately.

## Setup

`App/Resources/Rakomi.plist` holds the publishable key, the API base URL, the OAuth client id
and your environment's issuer (required: the app does not start without it). All four can be overridden at launch through the process
environment (`RAKOMI_PUBLISHABLE_KEY`, `RAKOMI_API_BASE_URL`, `RAKOMI_CLIENT_ID`,
`RAKOMI_ISSUER`), which is how the same build is pointed at a different tenant.

Every environment is its own issuer with its own signing keys: `https://api.rakomi.com/t/tn_…`
for your default environment, `https://api.rakomi.com/t/tn_…/<environment slug>` for any other.
Set `issuer` to the one whose tokens the app signs in to — the SDK requires the token's `iss` to
equal it exactly and reads the keys from the `jwks_uri` in that issuer's discovery document.

The client id is what browser sign-in needs. It must name a **public** client — a native app
cannot keep a secret — with this app's redirect URI registered on it. Leave it empty and the
app still signs in with a password; the SDK's form simply shows no provider buttons, rather
than offering a flow that cannot finish.

The publishable key identifies a tenant and carries no authority of its own; it is not a
secret and does not belong in a secrets store. The tokens that do carry authority are minted
by the server and kept in the Keychain by the SDK.

`Info.plist` registers `com.rakomi.quickstart` under `CFBundleURLTypes`, and
`QuickstartConfiguration.redirectURI` points at `com.rakomi.quickstart://callback`. Register
the same URI, byte for byte, on the OAuth client you sign in against. A reverse-DNS custom
scheme is the private-use redirect RFC 8252 §7.1 asks a native app to use.

## Caveats

- Cleartext HTTP is enabled for local development hosts only, through the narrowest App
  Transport Security exemption Apple offers. Delete that key from `Info.plist` once the app
  points at an `https://` API.
- The project file is generated, not committed: `xcodegen generate` is a prerequisite for
  every command above.
- Not a passkey, biometric-unlock or Sign in with Apple demo. The SDK supports all three; this
  app deliberately shows the shortest path to a session and nothing else.
- The social buttons the sign-in form renders are the providers the SDK knows about, not the
  ones your tenant has configured.
- The Native screen lists the names of what the SDK stores, never the values: each one is a
  credential.
- Biometric unlock is wired but needs a device with an enrolled biometric, and the system
  prompt has to be answered by hand.
