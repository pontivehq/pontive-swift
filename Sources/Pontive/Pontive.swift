import Foundation

/// The Pontive SDK for Apple platforms (pontive-spec 64).
///
/// ```swift
/// let pontive = Pontive(
///     issuer: URL(string: "https://acme.auth.us.pontive.com")!,
///     clientID: "app_…",
///     redirectURI: URL(string: "com.acme.app://auth")!
/// )
/// let session = try await pontive.signIn(from: window)
/// let token = try await pontive.credentials().accessToken
/// ```
public final class Pontive: Sendable {
    public let configuration: Configuration

    let client: OIDCClient
    let manager: CredentialsManager
    private let provider: WebAuthenticationProvider
    private let broadcaster: StateBroadcaster
    private let offline: OfflineScopeMemory

    /// - Parameters:
    ///   - store: where credentials are kept; the Keychain by default.
    ///   - provider: how the browser is opened; `ASWebAuthenticationSession` by default.
    ///   - urlSession: for calls to the issuer.
    public init(
        configuration: Configuration,
        store: CredentialsStore? = nil,
        provider: WebAuthenticationProvider? = nil,
        urlSession: URLSession = .shared
    ) {
        self.configuration = configuration
        let client = OIDCClient(configuration: configuration, session: urlSession)
        let broadcaster = StateBroadcaster()
        self.client = client
        self.broadcaster = broadcaster
        self.offline = OfflineScopeMemory()
        self.manager = CredentialsManager(
            client: client,
            store: store ?? KeychainStore(
                service: configuration.keychainService, accessGroup: configuration.keychainAccessGroup
            ),
            storeKey: configuration.keychainService,
            gate: BiometricGate(policy: configuration.biometricPolicy),
            onSignedOut: { broadcaster.send(.signedOut) }
        )
        #if canImport(AuthenticationServices)
        self.provider = provider ?? SystemBrowser()
        #else
        guard let provider else { preconditionFailure("No WebAuthenticationProvider on this platform") }
        self.provider = provider
        #endif
    }

    public convenience init(
        issuer: URL,
        clientID: String,
        redirectURI: URL,
        scopes: [String] = Configuration.defaultScopes
    ) {
        self.init(configuration: Configuration(
            issuer: issuer, clientID: clientID, redirectURI: redirectURI, scopes: scopes
        ))
    }

    // MARK: Sign-in

    /// Signs in through the hosted page in the system browser (spec 64 §3.3):
    /// authorization code + PKCE, `state` and `iss` checked, the ID token
    /// validated, the credentials stored.
    @MainActor
    public func signIn(from anchor: PresentationAnchor, options: SignInOptions = .init()) async throws -> Session {
        let scopes = await offline.scopes(for: configuration.scopes)
        do {
            return try await authorize(from: anchor, options: options, scopes: scopes)
        } catch WebAuthError.authorizationError(let code, _)
            where code == "invalid_scope" && scopes.contains("offline_access") {
            // The app is not offline-capable (spec 64 §3.5, D3, A7): sign in
            // session-bound instead, and stop asking for this process.
            await offline.markUnavailable()
            var session = try await authorize(
                from: anchor, options: options, scopes: scopes.filter { $0 != "offline_access" }
            )
            session.warnings.append(.offlineAccessUnavailable)
            return session
        }
    }

    @MainActor
    private func authorize(from anchor: PresentationAnchor, options: SignInOptions, scopes: [String]) async throws -> Session {
        let metadata = try await client.metadata()
        let request = AuthorizationRequest(
            endpoint: metadata.authorizationEndpoint,
            configuration: configuration,
            options: options,
            scopes: scopes
        )
        let callback = try await provider.authenticate(
            url: request.url,
            redirectURI: request.redirectURI,
            prefersEphemeralSession: options.prefersEphemeralWebBrowserSession
                ?? configuration.prefersEphemeralWebBrowserSession,
            anchor: anchor
        )
        let code = try request.code(from: callback, issuer: configuration.issuer.absoluteString)
        let response = try await client.exchange(code: code, verifier: request.pkce.verifier, redirectURI: request.redirectURI)

        guard let idToken = response.idToken else {
            throw TokenError.invalidResponse("no ID token: was openid granted?")
        }
        let jwt = try await client.validateIDToken(idToken, nonce: request.nonce)
        let credentials = await manager.makeCredentials(from: response, previous: nil)
        try await manager.save(credentials)

        let user = User(claims: jwt.claims)
        broadcaster.send(.signedIn(user))
        return Session(user: user, credentials: credentials)
    }

    // MARK: Credentials

    /// A valid access token with at least `minTTL` seconds left, refreshed
    /// first if needed. Safe to call from many places at once: concurrent
    /// callers share one refresh (spec 64 §3.6, A2).
    public func credentials(minTTL: TimeInterval = 60) async throws -> Credentials {
        try await manager.credentials(minTTL: minTTL)
    }

    /// Refreshes the access token now.
    @discardableResult
    public func renew() async throws -> Credentials {
        try await manager.renew()
    }

    /// Whether someone is signed in with credentials that are valid or renewable.
    public func hasValidCredentials() async -> Bool {
        await manager.hasValidCredentials()
    }

    /// The signed-in user, from the stored ID token, without a network call.
    public func user() async -> User? {
        guard let idToken = try? await manager.stored()?.idToken, let jwt = try? JWT(idToken)
        else { return nil }
        return User(claims: jwt.claims)
    }

    // MARK: Sign-out

    /// Signs out (spec 64 §3.8): revokes the refresh token, ends the browser
    /// session when there is a shared one and an `anchor` to present over, and
    /// clears the stored credentials.
    ///
    /// A public client cannot end its server session any other way. Without an
    /// `anchor` the browser session stays, so the next sign-in may be silent
    /// (pass `SignInOptions(prompt: "login")` to force the hosted page).
    @MainActor
    public func signOut(from anchor: PresentationAnchor? = nil) async throws {
        let stored = try? await manager.stored()

        if let refreshToken = stored?.refreshToken {
            // Best effort: a token the server no longer knows is already dead.
            try? await client.revoke(token: refreshToken, hint: "refresh_token")
        }

        if let anchor, !configuration.prefersEphemeralWebBrowserSession,
           let endpoint = try? await client.metadata().endSessionEndpoint {
            let redirect = configuration.postLogoutRedirectURI ?? configuration.redirectURI
            var components = URLComponents(url: endpoint, resolvingAgainstBaseURL: false)!
            var items = [
                URLQueryItem(name: "client_id", value: configuration.clientID),
                URLQueryItem(name: "post_logout_redirect_uri", value: redirect.absoluteString),
                URLQueryItem(name: "state", value: Random.token(bytes: 16)),
            ]
            if let idToken = stored?.idToken { items.append(.init(name: "id_token_hint", value: idToken)) }
            components.queryItems = items
            if let url = components.url {
                // The user closing the sheet still signs them out locally.
                _ = try? await provider.authenticate(
                    url: url, redirectURI: redirect, prefersEphemeralSession: false, anchor: anchor
                )
            }
        }

        try await manager.clear()
        broadcaster.send(.signedOut)
    }

    /// Forgets the stored credentials without contacting the issuer.
    public func clear() async throws {
        try await manager.clear()
        broadcaster.send(.signedOut)
    }

    // MARK: State

    /// Signed-in and signed-out changes, starting with the current state.
    public var stateChanges: AsyncStream<AuthState> {
        let (stream, continuation) = AsyncStream<AuthState>.makeStream()
        let id = broadcaster.add(continuation)
        continuation.onTermination = { [broadcaster] _ in broadcaster.remove(id) }
        Task { [weak self] in
            guard let self else { return }
            let user = await self.hasValidCredentials() ? await self.user() : nil
            continuation.yield(user.map(AuthState.signedIn) ?? .signedOut)
        }
        return stream
    }
}

/// Fans state changes out to every `stateChanges` stream.
final class StateBroadcaster: @unchecked Sendable {
    private let lock = NSLock()
    private var continuations: [UUID: AsyncStream<AuthState>.Continuation] = [:]

    func add(_ continuation: AsyncStream<AuthState>.Continuation) -> UUID {
        let id = UUID()
        lock.withLock { continuations[id] = continuation }
        return id
    }

    func remove(_ id: UUID) { _ = lock.withLock { continuations.removeValue(forKey: id) } }

    func send(_ state: AuthState) {
        for continuation in lock.withLock({ Array(continuations.values) }) { continuation.yield(state) }
    }
}

/// Remembers, for the process, that the app refused `offline_access`, so a
/// later sign-in does not open the browser twice (spec 64 §3.5, A7).
actor OfflineScopeMemory {
    private var unavailable = false

    func scopes(for configured: [String]) -> [String] {
        unavailable ? configured.filter { $0 != "offline_access" } : configured
    }

    func markUnavailable() { unavailable = true }
}
