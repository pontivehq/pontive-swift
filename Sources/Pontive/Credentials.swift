import Foundation

/// The tokens of one signed-in user, as stored in the Keychain.
public struct Credentials: Codable, Sendable, Equatable {
    public let accessToken: String
    public let tokenType: String
    /// The ID token the credentials were issued with, or the last refresh's.
    public let idToken: String?
    /// Present when the app has refresh tokens on. With `offline_access` it
    /// outlives the browser session (pontive-spec 64 §3.5).
    public let refreshToken: String?
    /// When the access token expires.
    public let expiresAt: Date
    /// The scopes granted, which may be fewer than asked for.
    public let scope: [String]

    public init(
        accessToken: String,
        tokenType: String = "Bearer",
        idToken: String?,
        refreshToken: String?,
        expiresAt: Date,
        scope: [String]
    ) {
        self.accessToken = accessToken
        self.tokenType = tokenType
        self.idToken = idToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
        self.scope = scope
    }

    /// Whether the access token has at least `minTTL` seconds left.
    public func isValid(minTTL: TimeInterval = 0, now: Date = Date()) -> Bool {
        expiresAt.timeIntervalSince(now) > minTTL
    }

    /// Whether the grant includes offline access (a refresh token that is not
    /// bound to the browser session).
    public var hasOfflineAccess: Bool { scope.contains("offline_access") }

    /// The `Authorization` header value for a call to your API.
    public var authorizationHeader: String { "\(tokenType) \(accessToken)" }
}

/// Who is signed in, read from the validated ID token.
public struct User: Codable, Sendable, Equatable {
    /// The user's id (`user_…`).
    public let id: String
    public let email: String?
    public let emailVerified: Bool?
    public let name: String?
    public let givenName: String?
    public let familyName: String?
    public let picture: URL?
    /// The session the ID token was issued in, when it is session-bound.
    public let sessionID: String?

    init(claims: JWT.Claims) {
        id = claims.sub
        email = claims.string("email")
        emailVerified = claims.bool("email_verified")
        name = claims.string("name")
        givenName = claims.string("given_name")
        familyName = claims.string("family_name")
        picture = claims.string("picture").flatMap(URL.init(string:))
        sessionID = claims.string("sid")
    }
}

/// The result of a sign-in: who signed in, and their credentials.
public struct Session: Sendable, Equatable {
    public let user: User
    public let credentials: Credentials
    /// Non-fatal conditions met while signing in, such as
    /// `.offlineAccessUnavailable` (pontive-spec 64 §3.5, A7).
    public internal(set) var warnings: [CredentialsError] = []
}

/// Whether someone is signed in, as `Pontive.stateChanges` reports it.
public enum AuthState: Sendable, Equatable {
    case signedIn(User)
    case signedOut
}
