import Foundation

/// Options for one sign-in, forwarded to the hosted page (platform inventory Q2).
public struct SignInOptions: Sendable {
    /// Pre-fills the login ID on the hosted page.
    public var loginHint: String?
    /// The languages to show the hosted page in, most preferred first.
    public var uiLocales: [String]
    /// `login` forces a fresh sign-in; `create` opens sign-up; `consent` asks again.
    public var prompt: String?
    /// Signs in into this organization.
    public var organizationID: String?
    /// The API to issue the access token for (RFC 8707): its identifier.
    public var resource: String?
    /// Extra scopes for this sign-in only, added to the configured ones.
    public var additionalScopes: [String]
    /// Overrides `Configuration.prefersEphemeralWebBrowserSession` for this sign-in.
    public var prefersEphemeralWebBrowserSession: Bool?

    public init(
        loginHint: String? = nil,
        uiLocales: [String] = [],
        prompt: String? = nil,
        organizationID: String? = nil,
        resource: String? = nil,
        additionalScopes: [String] = [],
        prefersEphemeralWebBrowserSession: Bool? = nil
    ) {
        self.loginHint = loginHint
        self.uiLocales = uiLocales
        self.prompt = prompt
        self.organizationID = organizationID
        self.resource = resource
        self.additionalScopes = additionalScopes
        self.prefersEphemeralWebBrowserSession = prefersEphemeralWebBrowserSession
    }
}

/// One sign-in in flight: what was sent, kept to check what comes back.
struct AuthorizationRequest: Sendable {
    let url: URL
    let state: String
    let nonce: String
    let pkce: PKCE
    let redirectURI: URL
    let scopes: [String]

    init(
        endpoint: URL,
        configuration: Configuration,
        options: SignInOptions,
        scopes overrideScopes: [String]? = nil,
        state: String = Random.token(),
        nonce: String = Random.token(),
        pkce: PKCE = PKCE()
    ) {
        var scopes = overrideScopes ?? configuration.scopes
        for scope in options.additionalScopes where !scopes.contains(scope) { scopes.append(scope) }

        var items: [URLQueryItem] = [
            .init(name: "response_type", value: "code"),
            .init(name: "client_id", value: configuration.clientID),
            .init(name: "redirect_uri", value: configuration.redirectURI.absoluteString),
            .init(name: "scope", value: scopes.joined(separator: " ")),
            .init(name: "state", value: state),
            .init(name: "nonce", value: nonce),
            .init(name: "code_challenge", value: pkce.challenge),
            .init(name: "code_challenge_method", value: pkce.method),
        ]
        if let v = options.loginHint { items.append(.init(name: "login_hint", value: v)) }
        if !options.uiLocales.isEmpty {
            items.append(.init(name: "ui_locales", value: options.uiLocales.joined(separator: " ")))
        }
        if let v = options.prompt { items.append(.init(name: "prompt", value: v)) }
        if let v = options.organizationID { items.append(.init(name: "organization_id", value: v)) }
        if let v = options.resource { items.append(.init(name: "resource", value: v)) }

        var components = URLComponents(url: endpoint, resolvingAgainstBaseURL: false)!
        components.queryItems = (components.queryItems ?? []) + items
        // URLComponents leaves `+` alone, which a form decoder reads as a space.
        components.percentEncodedQuery = components.percentEncodedQuery?
            .replacingOccurrences(of: "+", with: "%2B")

        self.url = components.url!
        self.state = state
        self.nonce = nonce
        self.pkce = pkce
        self.redirectURI = configuration.redirectURI
        self.scopes = scopes
    }

    /// Reads the redirect the browser came back with: the code, after checking
    /// it is this sign-in's (`state`) and from this issuer (`iss`, RFC 9207,
    /// which Pontive always sends — platform inventory Q2).
    func code(from callback: URL, issuer: String) throws -> String {
        guard let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems
        else { throw WebAuthError.missingCode }
        func value(_ name: String) -> String? { items.first { $0.name == name }?.value }

        guard value("state") == state else { throw WebAuthError.stateMismatch }
        let iss = value("iss")
        guard iss == issuer else { throw WebAuthError.issuerMismatch(expected: issuer, received: iss) }
        if let error = value("error") {
            throw WebAuthError.authorizationError(code: error, description: value("error_description"))
        }
        guard let code = value("code"), !code.isEmpty else { throw WebAuthError.missingCode }
        return code
    }
}
