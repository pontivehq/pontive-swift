import Foundation
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif

#if canImport(AuthenticationServices)
/// The window the browser sheet is presented over.
public typealias PresentationAnchor = ASPresentationAnchor
#else
public typealias PresentationAnchor = AnyObject
#endif

/// Opens a URL in the system browser and returns the URL it is redirected to
/// (pontive-spec 64 §3.3). The default is `ASWebAuthenticationSession`; tests
/// substitute their own.
public protocol WebAuthenticationProvider: Sendable {
    @MainActor
    func authenticate(
        url: URL,
        redirectURI: URL,
        prefersEphemeralSession: Bool,
        anchor: PresentationAnchor
    ) async throws -> URL
}

#if canImport(AuthenticationServices)
/// `ASWebAuthenticationSession`: the system browser, sharing Safari's cookies
/// unless ephemeral, never a web view (RFC 8252 §6; Google refuses web views).
public struct SystemBrowser: WebAuthenticationProvider {
    public init() {}

    @MainActor
    public func authenticate(
        url: URL,
        redirectURI: URL,
        prefersEphemeralSession: Bool,
        anchor: PresentationAnchor
    ) async throws -> URL {
        let presenter = AnchorProvider(anchor: anchor)
        return try await withCheckedThrowingContinuation { continuation in
            let completion: ASWebAuthenticationSession.CompletionHandler = { callback, error in
                if let callback { return continuation.resume(returning: callback) }
                continuation.resume(throwing: SystemBrowser.map(error))
            }

            let session: ASWebAuthenticationSession
            if #available(iOS 17.4, macOS 14.4, visionOS 1.1, *) {
                // A universal-link redirect is matched by host and path; a custom
                // scheme by scheme (spec 64 §3.4: custom scheme now, https later).
                let callback: ASWebAuthenticationSession.Callback =
                    if redirectURI.scheme == "https", let host = redirectURI.host {
                        .https(host: host, path: redirectURI.path.isEmpty ? "/" : redirectURI.path)
                    } else {
                        .customScheme(redirectURI.scheme ?? "")
                    }
                session = ASWebAuthenticationSession(url: url, callback: callback, completionHandler: completion)
            } else {
                session = ASWebAuthenticationSession(
                    url: url, callbackURLScheme: redirectURI.scheme, completionHandler: completion
                )
            }
            session.presentationContextProvider = presenter
            session.prefersEphemeralWebBrowserSession = prefersEphemeralSession
            // The session must outlive this call until its completion runs.
            presenter.session = session
            if !session.start() {
                presenter.session = nil
                continuation.resume(throwing: WebAuthError.presentationFailed("the session did not start"))
            }
        }
    }

    static func map(_ error: Error?) -> WebAuthError {
        guard let error = error as? ASWebAuthenticationSessionError else {
            return .presentationFailed(error?.localizedDescription ?? "no callback")
        }
        switch error.code {
        case .canceledLogin: return .userCancelled
        case .presentationContextNotProvided, .presentationContextInvalid:
            return .presentationFailed("no window to present over")
        @unknown default: return .presentationFailed(error.localizedDescription)
        }
    }
}

/// Supplies the window, and keeps the session alive while it runs.
@MainActor
private final class AnchorProvider: NSObject, ASWebAuthenticationPresentationContextProviding {
    let anchor: PresentationAnchor
    var session: ASWebAuthenticationSession?

    init(anchor: PresentationAnchor) { self.anchor = anchor }

    nonisolated func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        MainActor.assumeIsolated { anchor }
    }
}
#endif
