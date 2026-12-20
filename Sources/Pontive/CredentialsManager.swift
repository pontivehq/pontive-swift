import Foundation

/// One refresh per stored session, process-wide.
///
/// Pontive always rotates refresh tokens and detects reuse: spending a retired
/// token outside a 30-second grace revokes the whole family (platform inventory
/// Q3). Two refreshes racing with the same token — from two callers, or from
/// two `Pontive` instances over the same Keychain item — would end the session.
/// So every refresh for a store key goes through this barrier, and concurrent
/// callers share the one in flight (pontive-spec 64 §3.6, A2).
actor RefreshBarrier {
    static let shared = RefreshBarrier()
    private var inFlight: [String: Task<Credentials, Error>] = [:]

    func run(key: String, _ operation: @escaping @Sendable () async throws -> Credentials) async throws -> Credentials {
        if let task = inFlight[key] { return try await task.value }
        let task = Task { try await operation() }
        inFlight[key] = task
        defer { inFlight[key] = nil }
        return try await task.value
    }
}

/// Keeps the signed-in user's credentials and hands out a valid access token,
/// refreshing it when needed (pontive-spec 64 §3.6).
actor CredentialsManager {
    typealias Sleep = @Sendable (_ seconds: Double) async throws -> Void

    private let client: OIDCClient
    private let store: CredentialsStore
    private let storeKey: String
    private let gate: BiometricGate
    private let now: @Sendable () -> Date
    private let sleep: Sleep
    private let onSignedOut: @Sendable () async -> Void
    /// Back-off between attempts at a refresh that failed transiently.
    private let retryDelays: [Double] = [0.5, 1, 2]

    init(
        client: OIDCClient,
        store: CredentialsStore,
        storeKey: String,
        gate: BiometricGate,
        now: @escaping @Sendable () -> Date = Date.init,
        sleep: @escaping Sleep = { try await Task.sleep(nanoseconds: UInt64($0 * 1_000_000_000)) },
        onSignedOut: @escaping @Sendable () async -> Void = {}
    ) {
        self.client = client
        self.store = store
        self.storeKey = storeKey
        self.gate = gate
        self.now = now
        self.sleep = sleep
        self.onSignedOut = onSignedOut
    }

    /// The stored credentials, without a biometric check or a refresh.
    func stored() throws -> Credentials? { try store.load() }

    func save(_ credentials: Credentials) throws { try store.save(credentials) }

    func clear() throws { try store.delete() }

    /// Whether there are credentials that are valid now or can be renewed.
    func hasValidCredentials(minTTL: TimeInterval = 0) -> Bool {
        guard let credentials = try? store.load() else { return false }
        return credentials.isValid(minTTL: minTTL, now: now()) || credentials.refreshToken != nil
    }

    /// A valid access token with at least `minTTL` seconds left, refreshed if not.
    func credentials(minTTL: TimeInterval) async throws -> Credentials {
        try await gate.check(now: now())
        guard let current = try store.load() else { throw CredentialsError.noCredentials }
        if current.isValid(minTTL: minTTL, now: now()) { return current }
        guard current.refreshToken != nil else { throw CredentialsError.noRefreshToken }
        return try await renew(minTTL: minTTL)
    }

    /// Refreshes now, whatever the access token's age.
    func renew(minTTL: TimeInterval = 0) async throws -> Credentials {
        try await RefreshBarrier.shared.run(key: storeKey) { [self] in
            // Another caller may have refreshed while this one waited its turn:
            // read again, and spend the token only if it is still needed.
            guard let current = try await self.stored() else { throw CredentialsError.noCredentials }
            if minTTL > 0, current.isValid(minTTL: minTTL, now: self.now()) { return current }
            guard let refreshToken = current.refreshToken else { throw CredentialsError.noRefreshToken }
            let response = try await self.refreshWithRetry(refreshToken)
            if let idToken = response.idToken {
                // On refresh there is no nonce to compare (OIDC Core §12.2).
                _ = try await self.client.validateIDToken(idToken, nonce: nil)
            }
            let renewed = await self.makeCredentials(from: response, previous: current)
            try await self.save(renewed)
            return renewed
        }
    }

    private func refreshWithRetry(_ refreshToken: String) async throws -> TokenResponse {
        var attempt = 0
        while true {
            do {
                return try await client.refresh(refreshToken: refreshToken)
            } catch let error as TokenError where error.isTransient && attempt < retryDelays.count {
                try await sleep(retryDelays[attempt])
                attempt += 1
            } catch TokenError.oauth(let code, _) where code == "invalid_grant" {
                // The session ended, was revoked, or the token was already
                // rotated: nothing to renew. Forget it and report signed-out.
                try? store.delete()
                await onSignedOut()
                throw CredentialsError.sessionExpired
            }
        }
    }

    /// Credentials from a token response, whose ID token the caller has
    /// validated. A refresh may omit the ID token or (if rotation were off)
    /// the refresh token: keep the previous ones then.
    func makeCredentials(from response: TokenResponse, previous: Credentials?) -> Credentials {
        let scope = response.scope?.split(separator: " ").map(String.init) ?? previous?.scope ?? []
        return Credentials(
            accessToken: response.accessToken,
            tokenType: response.tokenType,
            idToken: response.idToken ?? previous?.idToken,
            refreshToken: response.refreshToken ?? previous?.refreshToken,
            expiresAt: now().addingTimeInterval(response.expiresIn ?? 900),
            scope: scope
        )
    }
}
