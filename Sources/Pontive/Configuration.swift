import Foundation

/// How the SDK talks to a Pontive instance (pontive-spec 64 §3.2).
///
/// The values are what `pontive init` writes to a project's env, or what the
/// dashboard shows for a native app: the instance's issuer, the app's client id
/// and the redirect URI registered on the app.
public struct Configuration: Sendable {
    /// The instance's issuer, e.g. `https://acme.auth.us.pontive.com`.
    public var issuer: URL
    /// The native app's client id (`app_…`).
    public var clientID: String
    /// The redirect URI registered on the app, e.g. `com.acme.app://auth`
    /// (spec 64 §3.4, D2: a custom scheme now, universal links later).
    public var redirectURI: URL
    /// Where the browser returns after sign-out. Defaults to `redirectURI`.
    public var postLogoutRedirectURI: URL?
    /// The scopes to ask for. `offline_access` gives a refresh token that is
    /// not bound to the browser session (spec 64 §3.5, D3).
    public var scopes: [String]
    /// An ephemeral browser session shares no cookies with Safari: no SSO, no
    /// "wants to use … to sign in" alert (spec 64 D4: off by default).
    public var prefersEphemeralWebBrowserSession: Bool
    /// The Keychain service the credentials are stored under.
    public var keychainService: String
    /// A Keychain access group, to share the session with app extensions.
    public var keychainAccessGroup: String?
    /// Whether reading the stored credentials needs a biometric check first.
    public var biometricPolicy: BiometricPolicy
    /// Seconds of clock skew tolerated when checking token times.
    public var clockSkew: TimeInterval

    public static let defaultScopes = ["openid", "email", "profile", "offline_access"]

    public init(
        issuer: URL,
        clientID: String,
        redirectURI: URL,
        postLogoutRedirectURI: URL? = nil,
        scopes: [String] = Configuration.defaultScopes,
        prefersEphemeralWebBrowserSession: Bool = false,
        keychainService: String? = nil,
        keychainAccessGroup: String? = nil,
        biometricPolicy: BiometricPolicy = .none,
        clockSkew: TimeInterval = 60
    ) {
        // An issuer has no trailing slash: tokens' `iss` is compared to it byte for byte.
        var issuerString = issuer.absoluteString
        while issuerString.hasSuffix("/") { issuerString.removeLast() }
        self.issuer = URL(string: issuerString) ?? issuer
        self.clientID = clientID
        self.redirectURI = redirectURI
        self.postLogoutRedirectURI = postLogoutRedirectURI
        // `openid` is always asked for: without it there is no ID token to validate.
        self.scopes = scopes.contains("openid") ? scopes : ["openid"] + scopes
        self.prefersEphemeralWebBrowserSession = prefersEphemeralWebBrowserSession
        self.keychainService = keychainService ?? "com.pontive.credentials.\(clientID)"
        self.keychainAccessGroup = keychainAccessGroup
        self.biometricPolicy = biometricPolicy
        self.clockSkew = clockSkew
    }

    /// Reads `Pontive.plist` from the main bundle (or `bundle`): the keys
    /// `Issuer`, `ClientID` and `RedirectURI`, and optionally `Scopes`.
    public init(plist name: String = "Pontive", bundle: Bundle = .main) throws {
        guard let url = bundle.url(forResource: name, withExtension: "plist"),
              let data = try? Data(contentsOf: url),
              let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else { throw ConfigurationError.missingPlist(name) }

        func urlValue(_ key: String) throws -> URL {
            guard let s = dict[key] as? String, let u = URL(string: s) else {
                throw ConfigurationError.missingKey(key)
            }
            return u
        }
        guard let clientID = dict["ClientID"] as? String, !clientID.isEmpty else {
            throw ConfigurationError.missingKey("ClientID")
        }
        self.init(
            issuer: try urlValue("Issuer"),
            clientID: clientID,
            redirectURI: try urlValue("RedirectURI"),
            scopes: (dict["Scopes"] as? [String]) ?? Configuration.defaultScopes
        )
    }
}

public enum ConfigurationError: PontiveError, Equatable {
    case missingPlist(String)
    case missingKey(String)

    public var description: String {
        switch self {
        case .missingPlist(let name): "\(name).plist was not found in the bundle."
        case .missingKey(let key): "\(key) is missing from the configuration."
        }
    }
}

/// When the stored credentials need a biometric check before they are read
/// (spec 64 §3.6). Off by default.
public enum BiometricPolicy: Sendable, Equatable {
    /// No check.
    case none
    /// A check on every read.
    case always
    /// One check, then none for `timeout` seconds.
    case session(timeout: TimeInterval)
    /// One check per app launch, valid for at most `timeout` seconds.
    case appLifecycle(timeout: TimeInterval = 3600)
}
