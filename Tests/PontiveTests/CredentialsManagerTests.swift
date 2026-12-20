import Foundation
import Testing
@testable import Pontive

/// Records how many times it was told the user signed out.
final class SignOutCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var _count = 0
    var count: Int { lock.withLock { _count } }
    func increment() { lock.withLock { _count += 1 } }
}

@Suite("Credentials manager (spec 64 §3.6)")
struct CredentialsManagerTests {
    let issuer = MockIssuer()

    func manager(
        store: CredentialsStore,
        gate: BiometricGate = BiometricGate(policy: .none),
        signedOut: SignOutCounter = SignOutCounter()
    ) -> CredentialsManager {
        let configuration = issuer.configuration()
        return CredentialsManager(
            client: OIDCClient(configuration: configuration, session: issuer.urlSession),
            store: store,
            storeKey: configuration.keychainService,
            gate: gate,
            sleep: { _ in },                      // no real back-off in tests
            onSignedOut: { signedOut.increment() }
        )
    }

    func expired(refreshToken: String? = "rt_1") -> Credentials {
        Credentials(accessToken: "at_old", idToken: nil, refreshToken: refreshToken,
                    expiresAt: Date().addingTimeInterval(-10), scope: ["openid", "offline_access"])
    }

    @Test("A valid access token is returned as is, with no call to the issuer")
    func validNoRefresh() async throws {
        let fresh = Credentials(accessToken: "at_ok", idToken: nil, refreshToken: "rt_1",
                                expiresAt: Date().addingTimeInterval(600), scope: [])
        let manager = manager(store: InMemoryStore(fresh))
        let credentials = try await manager.credentials(minTTL: 60)
        #expect(credentials.accessToken == "at_ok")
        #expect(issuer.requests(to: "/oauth2/token").isEmpty)
    }

    @Test("An access token inside minTTL is refreshed, and the rotated refresh token stored")
    func refreshesAndRotates() async throws {
        issuer.on("/oauth2/token") { [issuer] _, form in
            #expect(form["grant_type"] == "refresh_token")
            #expect(form["refresh_token"] == "rt_1")
            #expect(form["client_id"] == "app_test")
            #expect(form["client_secret"] == nil)   // a public client sends no secret
            return (200, issuer.tokenJSON(accessToken: "at_2", refreshToken: "rt_2"))
        }
        let store = InMemoryStore(Credentials(accessToken: "at_1", idToken: nil, refreshToken: "rt_1",
                                              expiresAt: Date().addingTimeInterval(30), scope: []))
        let credentials = try await manager(store: store).credentials(minTTL: 60)
        #expect(credentials.accessToken == "at_2")
        #expect(try store.load()?.refreshToken == "rt_2")
    }

    @Test("Concurrent callers share one refresh, so rotation never trips reuse detection (A2)")
    func oneRefreshForManyCallers() async throws {
        issuer.on("/oauth2/token") { [issuer] _, form in
            // Slow enough that every caller arrives while the refresh is in flight.
            Thread.sleep(forTimeInterval: 0.2)
            // Spending a retired token would be reuse: fail loudly if it happens.
            guard form["refresh_token"] == "rt_1" else { return (400, #"{"error":"invalid_grant"}"#) }
            return (200, issuer.tokenJSON(accessToken: "at_2", refreshToken: "rt_2"))
        }
        let manager = manager(store: InMemoryStore(expired()))
        let tokens = try await withThrowingTaskGroup(of: String.self) { group in
            for _ in 0..<10 { group.addTask { try await manager.credentials(minTTL: 60).accessToken } }
            return try await group.reduce(into: [String]()) { $0.append($1) }
        }
        #expect(tokens.count == 10)
        #expect(Set(tokens) == ["at_2"])
        #expect(issuer.requests(to: "/oauth2/token").count == 1)
    }

    @Test("Two managers over the same store also share one refresh (process-wide barrier)")
    func oneRefreshAcrossInstances() async throws {
        issuer.on("/oauth2/token") { [issuer] _, form in
            Thread.sleep(forTimeInterval: 0.2)
            guard form["refresh_token"] == "rt_1" else { return (400, #"{"error":"invalid_grant"}"#) }
            return (200, issuer.tokenJSON(accessToken: "at_2", refreshToken: "rt_2"))
        }
        let store = InMemoryStore(expired())
        let a = manager(store: store), b = manager(store: store)
        async let x = a.credentials(minTTL: 60)
        async let y = b.credentials(minTTL: 60)
        let (cx, cy) = try await (x, y)
        #expect(cx.accessToken == "at_2" && cy.accessToken == "at_2")
        #expect(issuer.requests(to: "/oauth2/token").count == 1)
    }

    @Test("A transient failure is retried with back-off")
    func retriesTransient() async throws {
        let attempts = SignOutCounter()
        issuer.on("/oauth2/token") { [issuer] _, _ in
            attempts.increment()
            if attempts.count < 3 { return (503, "") }
            return (200, issuer.tokenJSON(accessToken: "at_2", refreshToken: "rt_2"))
        }
        let credentials = try await manager(store: InMemoryStore(expired())).credentials(minTTL: 60)
        #expect(credentials.accessToken == "at_2")
        #expect(attempts.count == 3)
    }

    @Test("A refused refresh token means the session ended: store cleared, signed-out reported")
    func invalidGrant() async throws {
        issuer.on("/oauth2/token") { _, _ in (400, #"{"error":"invalid_grant","error_description":"session ended"}"#) }
        let store = InMemoryStore(expired())
        let signedOut = SignOutCounter()
        await #expect(throws: CredentialsError.sessionExpired) {
            try await manager(store: store, signedOut: signedOut).credentials(minTTL: 60)
        }
        #expect(try store.load() == nil)
        #expect(signedOut.count == 1)
    }

    @Test("An expired token with no refresh token, or no credentials, is reported")
    func nothingToRenew() async {
        await #expect(throws: CredentialsError.noRefreshToken) {
            try await manager(store: InMemoryStore(expired(refreshToken: nil))).credentials(minTTL: 60)
        }
        await #expect(throws: CredentialsError.noCredentials) {
            try await manager(store: InMemoryStore()).credentials(minTTL: 60)
        }
    }

    @Test("A refreshed ID token is validated; a bad one is refused and nothing stored")
    func refreshedIDTokenValidated() async throws {
        issuer.on("/oauth2/token") { [issuer] _, _ in
            (200, issuer.tokenJSON(accessToken: "at_2", refreshToken: "rt_2",
                                   idToken: issuer.idToken(iss: "https://evil.test")))
        }
        let store = InMemoryStore(expired())
        await #expect(throws: TokenError.self) { try await manager(store: store).credentials(minTTL: 60) }
        #expect(try store.load()?.accessToken == "at_old")
    }

    @Suite("Biometric gate")
    struct Gate {
        final class Calls: @unchecked Sendable {
            let lock = NSLock(); var n = 0
            func bump() { lock.withLock { n += 1 } }
            var count: Int { lock.withLock { n } }
        }

        @Test("None never asks; always asks every time")
        func noneAndAlways() async throws {
            let calls = Calls()
            let none = BiometricGate(policy: .none) { _ in calls.bump() }
            try await none.check(); try await none.check()
            #expect(calls.count == 0)
            let always = BiometricGate(policy: .always) { _ in calls.bump() }
            try await always.check(); try await always.check()
            #expect(calls.count == 2)
        }

        @Test("Session asks once per timeout")
        func session() async throws {
            let calls = Calls()
            let gate = BiometricGate(policy: .session(timeout: 300)) { _ in calls.bump() }
            let t0 = Date()
            try await gate.check(now: t0)
            try await gate.check(now: t0.addingTimeInterval(299))
            #expect(calls.count == 1)
            try await gate.check(now: t0.addingTimeInterval(301))
            #expect(calls.count == 2)
        }

        @Test("A failed check is reported and does not count as passed")
        func failure() async {
            struct Denied: Error {}
            let gate = BiometricGate(policy: .always) { _ in throw Denied() }
            await #expect(throws: CredentialsError.self) { try await gate.check() }
        }
    }
}
