# Pontive for Swift

Sign users in to your iOS, macOS or visionOS app with [Pontive](https://pontive.com).

The SDK opens Pontive's hosted sign-in page in the system browser
(`ASWebAuthenticationSession`), so every sign-in method your instance has on — passwords, email codes,
passkeys, social providers, MFA — works without any UI code in your app. It then keeps the user's
tokens in the Keychain and hands you a valid access token whenever you call your API.

- OAuth 2.0 authorization code with PKCE, `state`, `nonce` and issuer (`iss`) checks, as a public client
  (no secret in the app).
- ID tokens verified against the issuer's keys.
- Refresh handled for you, one at a time across the whole process, so token rotation never logs a user out.
- Keychain storage that never leaves the device, with an optional Face ID / Touch ID check.
- No third-party dependencies.

## Requirements

iOS 15, macOS 12 or visionOS 1, and Swift 6.

## Set up your app in Pontive

1. In the dashboard, create an app of type **Native app**.
2. Add a **redirect URI** in your app's own custom scheme, for example `com.acme.app://auth`
   (use a host, as here: the form with no host, `com.acme.app:/auth`, is graded as a development URL).
3. Copy the instance's **issuer** and the app's **client ID**.

New native apps can keep users signed in across days (*offline access*): leave **Allow offline access**
on in the app's token settings. If it is off, sign-in still works, but the session ends after the
instance's idle timeout (30 minutes by default), and `Session.warnings` contains
`.offlineAccessUnavailable` to tell you why.

## Install

In Xcode, **File → Add Package Dependencies…** and enter `https://github.com/pontivehq/pontive-swift`.
Or in `Package.swift`:

```swift
.package(url: "https://github.com/pontivehq/pontive-swift", from: "0.1.0")
```

## Use it

```swift
import Pontive

let pontive = Pontive(
    issuer: URL(string: "https://acme.auth.us.pontive.com")!,
    clientID: "app_…",
    redirectURI: URL(string: "com.acme.app://auth")!
)

// Sign in. Pass the window to present the browser sheet over.
let session = try await pontive.signIn(from: window)
print(session.user.email ?? session.user.id)

// Call your API: a valid access token, refreshed first if needed.
let credentials = try await pontive.credentials()
request.setValue(credentials.authorizationHeader, forHTTPHeaderField: "Authorization")

// Sign out: revokes the refresh token, ends the browser session, clears the Keychain.
try await pontive.signOut(from: window)
```

The SDK catches the redirect itself inside `ASWebAuthenticationSession`, so there is nothing to handle in
`onOpenURL` or your app delegate.

### SwiftUI

```swift
@main
struct AcmeApp: App {
    let pontive = Pontive(issuer: …, clientID: …, redirectURI: …)

    var body: some Scene {
        WindowGroup { ContentView(pontive: pontive) }
    }
}

struct ContentView: View {
    let pontive: Pontive
    @State private var state: AuthState = .signedOut

    var body: some View {
        Group {
            switch state {
            case .signedIn(let user): Text("Hello, \(user.name ?? user.id)")
            case .signedOut: Button("Sign in") { Task { try? await signIn() } }
            }
        }
        .task { for await change in pontive.stateChanges { state = change } }
    }

    @MainActor func signIn() async throws {
        guard let window = UIApplication.shared.connectedScenes
            .compactMap({ ($0 as? UIWindowScene)?.keyWindow }).first else { return }
        _ = try await pontive.signIn(from: window)
    }
}
```

### Options

```swift
// One sign-in: pre-fill the email, force the page even with a browser session, or open sign-up.
try await pontive.signIn(from: window, options: SignInOptions(loginHint: "ada@example.com", prompt: "login"))
try await pontive.signIn(from: window, options: SignInOptions(prompt: "create"))

// An access token for one of your APIs (its identifier, as registered in Pontive).
try await pontive.signIn(from: window, options: SignInOptions(resource: "https://api.acme.com"))

// Everything else is on Configuration.
let pontive = Pontive(configuration: Configuration(
    issuer: …, clientID: …, redirectURI: …,
    prefersEphemeralWebBrowserSession: true,   // no SSO with Safari, no "wants to use" alert
    keychainAccessGroup: "TEAMID.com.acme.shared",  // share the session with your extensions
    biometricPolicy: .session(timeout: 300)    // Face ID before reading the tokens, at most every 5 min
))
```

You can also read the issuer, client ID and redirect URI from a `Pontive.plist` in your bundle
(keys `Issuer`, `ClientID`, `RedirectURI`, optional `Scopes`) with `Configuration(plist:)`.

### Errors

Every error conforms to `PontiveError`:

| Error | When |
|---|---|
| `WebAuthError.userCancelled` | The user closed the sheet. Usually ignored. |
| `WebAuthError.authorizationError` | The hosted page refused the sign-in (`access_denied`, …). |
| `WebAuthError.stateMismatch`, `.issuerMismatch` | The redirect is not this sign-in's. |
| `CredentialsError.sessionExpired` | The session ended or was revoked: sign in again. |
| `CredentialsError.noCredentials` | No one is signed in. |
| `TokenError.network` | The issuer could not be reached. |

## How signing out works

A mobile app is a public client, and the server cannot tell which browser session belongs to it. So
`signOut(from:)` revokes the stored refresh token, opens Pontive's sign-out page in the same browser
session to end it (skipped for ephemeral sessions, which share nothing), and clears the Keychain.
Without a window (`signOut()`), the browser session survives, so the next sign-in may complete
without showing the page; pass `SignInOptions(prompt: "login")` to show it anyway.

## Develop

```sh
swift build
./scripts/test.sh    # swift test, also on machines with only the Command Line Tools
```

## License

MIT. See [SECURITY.md](SECURITY.md) to report a vulnerability.
