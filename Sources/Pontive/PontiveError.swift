import Foundation

/// Every error the SDK throws conforms to `PontiveError` (pontive-spec 64 §3.9).
/// Its `localizedDescription` is its `description`, so an app can show it.
public protocol PontiveError: LocalizedError, Sendable, CustomStringConvertible {}

extension PontiveError {
    public var errorDescription: String? { description }
}

/// The browser leg of sign-in or sign-out.
public enum WebAuthError: PontiveError, Equatable {
    /// The user closed the browser sheet. Apps usually ignore this one.
    case userCancelled
    /// The sign-in sheet could not be shown (no presentation anchor, or the
    /// system refused to start the session).
    case presentationFailed(String)
    /// The redirect came back without the `state` this sign-in sent, or with
    /// another sign-in's: it is not ours to finish.
    case stateMismatch
    /// The redirect named an issuer other than the configured one (RFC 9207).
    case issuerMismatch(expected: String, received: String?)
    /// The authorization server answered with an OAuth error on the redirect.
    case authorizationError(code: String, description: String?)
    /// The redirect carried no authorization code.
    case missingCode

    public var description: String {
        switch self {
        case .userCancelled: "The user cancelled sign-in."
        case .presentationFailed(let why): "The sign-in sheet could not be shown: \(why)"
        case .stateMismatch: "The sign-in response does not belong to this sign-in."
        case .issuerMismatch(let expected, let received):
            "The sign-in response came from \(received ?? "no issuer"), not \(expected)."
        case .authorizationError(let code, let description):
            description.map { "\(code): \($0)" } ?? code
        case .missingCode: "The sign-in response carried no authorization code."
        }
    }
}

/// The token endpoint and the tokens it returned.
public enum TokenError: PontiveError, Equatable {
    /// The token endpoint answered with an OAuth error (RFC 6749 §5.2).
    case oauth(code: String, description: String?)
    /// The token endpoint answered with something that is not a token response.
    case invalidResponse(String)
    /// The ID token failed validation (pontive-spec 64 §3.7).
    case invalidIDToken(String)
    /// A transport failure talking to the issuer.
    case network(String)

    public var description: String {
        switch self {
        case .oauth(let code, let description): description.map { "\(code): \($0)" } ?? code
        case .invalidResponse(let why): "Unexpected token response: \(why)"
        case .invalidIDToken(let why): "The ID token is not valid: \(why)"
        case .network(let why): "Could not reach the issuer: \(why)"
        }
    }

    /// Whether retrying the same request may succeed (transport failures and
    /// server errors), as opposed to a definitive refusal.
    var isTransient: Bool {
        switch self {
        case .network: true
        case .oauth(let code, _): code == "temporarily_unavailable" || code == "server_error"
        default: false
        }
    }
}

/// The stored credentials.
public enum CredentialsError: PontiveError, Equatable {
    /// Nobody is signed in.
    case noCredentials
    /// The access token expired and there is no refresh token to renew it.
    case noRefreshToken
    /// The refresh token was refused: the session ended, was revoked, or the
    /// token was already rotated. The user must sign in again.
    case sessionExpired
    /// The app is not offline-capable yet, so sign-in fell back to a
    /// session-bound refresh token, which ends after the session's idle
    /// timeout (pontive-spec 64 §3.5, D3). Not fatal: a warning.
    case offlineAccessUnavailable
    /// Reading or writing the Keychain failed.
    case storage(Int32)
    /// The biometric check before reading the credentials failed or was cancelled.
    case biometricFailed(String)

    public var description: String {
        switch self {
        case .noCredentials: "No one is signed in."
        case .noRefreshToken: "The session expired and cannot be renewed."
        case .sessionExpired: "The session ended. Sign in again."
        case .offlineAccessUnavailable:
            "Offline access is not enabled for this app, so the session ends when idle."
        case .storage(let status): "Keychain error \(status)."
        case .biometricFailed(let why): "Biometric check failed: \(why)"
        }
    }
}
