import Foundation
import Testing
@testable import Pontive

@Suite("Sign-in and sign-out (spec 64 §3.3, §3.8)")
@MainActor
struct SignInTests {
    let issuer = MockIssuer()

    /// Answers the code exchange with tokens whose ID token carries the nonce
    /// the browser saw on the authorization request.
    func answerCodeExchange(browser: FakeBrowser, scope: String = "openid email profile offline_access") {
        issuer.on("/oauth2/token") { [issuer] _, form in
            guard form["grant_type"] == "authorization_code" else { return (400, #"{"error":"unsupported_grant_type"}"#) }
            let nonce = browser.opened.last.flatMap {
                URLComponents(url: $0, resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == "nonce" }?.value
            }
            return (200, issuer.tokenJSON(idToken: issuer.idToken(nonce: nonce), scope: scope))
        }
    }

    func pontive(_ browser: FakeBrowser, store: CredentialsStore = InMemoryStore(),
                 scopes: [String] = Configuration.defaultScopes) -> Pontive {
        Pontive(configuration: issuer.configuration(scopes: scopes), store: store,
                provider: browser, urlSession: issuer.urlSession)
    }

    @Test("Signs in through the hosted page: code + PKCE, ID token validated, credentials stored (A1)")
    func signIn() async throws {
        let browser = FakeBrowser(.code("code_1"))
        answerCodeExchange(browser: browser)
        let store = InMemoryStore()
        let session = try await pontive(browser, store: store).signIn(from: testAnchor())

        #expect(session.user.id == "user_1")
        #expect(session.user.email == "ada@example.com")
        #expect(session.user.name == "Ada Lovelace")
        #expect(session.credentials.refreshToken == "rt_1")
        #expect(session.credentials.hasOfflineAccess)
        #expect(session.warnings.isEmpty)
        #expect(try store.load() == session.credentials)

        // The code was redeemed with the verifier whose challenge the browser carried.
        let authorize = URLComponents(url: browser.opened[0], resolvingAgainstBaseURL: false)!.queryItems!
        let exchange = try #require(issuer.requests(to: "/oauth2/token").first).form
        #expect(exchange["code"] == "code_1")
        #expect(exchange["redirect_uri"] == "com.example.app://auth")
        #expect(PKCE.challenge(for: exchange["code_verifier"]!) == authorize.first { $0.name == "code_challenge" }?.value)
    }

    @Test("The user closing the sheet is userCancelled, and nothing is stored (A6)")
    func cancel() async throws {
        let store = InMemoryStore()
        await #expect(throws: WebAuthError.userCancelled) {
            try await pontive(FakeBrowser(.cancel), store: store).signIn(from: testAnchor())
        }
        #expect(try store.load() == nil)
        #expect(issuer.requests(to: "/oauth2/token").isEmpty)
    }

    @Test("A redirect carrying another sign-in's state is not redeemed")
    func stateMismatch() async throws {
        let browser = FakeBrowser(.custom { _ in URL(string: "com.example.app://auth?code=stolen&state=other&iss=x")! })
        await #expect(throws: WebAuthError.stateMismatch) { try await pontive(browser).signIn(from: testAnchor()) }
        #expect(issuer.requests(to: "/oauth2/token").isEmpty)
    }

    @Test("An ID token with another sign-in's nonce is refused (A5)")
    func replayedNonce() async throws {
        let browser = FakeBrowser(.code("code_1"))
        issuer.on("/oauth2/token") { [issuer] _, _ in (200, issuer.tokenJSON(idToken: issuer.idToken(nonce: "replayed"))) }
        let store = InMemoryStore()
        await #expect(throws: TokenError.invalidIDToken("nonce does not match this sign-in")) {
            try await pontive(browser, store: store).signIn(from: testAnchor())
        }
        #expect(try store.load() == nil)
    }

    @Test("An app that is not offline-capable signs in session-bound, with a warning, once (A7)")
    func offlineFallback() async throws {
        // The first attempt asks for offline_access and is refused on the redirect;
        // the retry asks without it and succeeds.
        let browser = FakeBrowser(.error("invalid_scope"), .code("code_1"), .code("code_2"))
        answerCodeExchange(browser: browser, scope: "openid email profile")
        let pontive = pontive(browser)

        let session = try await pontive.signIn(from: testAnchor())
        #expect(session.warnings == [.offlineAccessUnavailable])
        #expect(!session.credentials.hasOfflineAccess)

        func scope(_ i: Int) -> String? {
            URLComponents(url: browser.opened[i], resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == "scope" }?.value
        }
        #expect(scope(0) == "openid email profile offline_access")
        #expect(scope(1) == "openid email profile")

        // A later sign-in in this process does not ask (and open the browser) twice.
        _ = try await pontive.signIn(from: testAnchor())
        #expect(browser.opened.count == 3)
        #expect(scope(2) == "openid email profile")
    }

    @Test("An invalid_scope for an app that did not ask for offline_access is reported as is")
    func invalidScopeWithoutOffline() async {
        let browser = FakeBrowser(.error("invalid_scope"))
        await #expect(throws: WebAuthError.authorizationError(code: "invalid_scope", description: nil)) {
            try await pontive(browser, scopes: ["openid", "email"]).signIn(from: testAnchor())
        }
        #expect(browser.opened.count == 1)
    }

    @Test("Sign-out revokes the refresh token, ends the browser session and clears the store (A4)")
    func signOut() async throws {
        let browser = FakeBrowser(.code("code_1"), .custom { _ in URL(string: "com.example.app://auth")! })
        answerCodeExchange(browser: browser)
        let store = InMemoryStore()
        let pontive = pontive(browser, store: store)
        _ = try await pontive.signIn(from: testAnchor())

        try await pontive.signOut(from: testAnchor())

        let revoke = try #require(issuer.requests(to: "/oauth2/revoke").first).form
        #expect(revoke["token"] == "rt_1")
        #expect(revoke["token_type_hint"] == "refresh_token")
        #expect(revoke["client_id"] == "app_test")

        let logout = try #require(browser.opened.last)
        #expect(logout.path == "/oauth2/logout")
        let items = URLComponents(url: logout, resolvingAgainstBaseURL: false)!.queryItems!
        #expect(items.first { $0.name == "id_token_hint" }?.value != nil)
        #expect(items.first { $0.name == "post_logout_redirect_uri" }?.value == "com.example.app://auth")

        #expect(try store.load() == nil)
        #expect(await pontive.hasValidCredentials() == false)
        await #expect(throws: CredentialsError.noCredentials) { try await pontive.credentials() }
    }

    @Test("Sign-out without a window still revokes and clears; it does not open the browser")
    func signOutWithoutAnchor() async throws {
        let browser = FakeBrowser(.code("code_1"))
        answerCodeExchange(browser: browser)
        let store = InMemoryStore()
        let pontive = pontive(browser, store: store)
        _ = try await pontive.signIn(from: testAnchor())

        try await pontive.signOut()
        #expect(browser.opened.count == 1)
        #expect(issuer.requests(to: "/oauth2/revoke").count == 1)
        #expect(try store.load() == nil)
    }

    @Test("stateChanges reports the current state, then each sign-in and sign-out")
    func stateChanges() async throws {
        let browser = FakeBrowser(.code("code_1"))
        answerCodeExchange(browser: browser)
        let pontive = pontive(browser)

        var iterator = pontive.stateChanges.makeAsyncIterator()
        #expect(await iterator.next() == .signedOut)

        let session = try await pontive.signIn(from: testAnchor())
        #expect(await iterator.next() == .signedIn(session.user))

        try await pontive.signOut()
        #expect(await iterator.next() == .signedOut)
    }

    @Test("user() reads the stored ID token without a network call")
    func storedUser() async throws {
        let browser = FakeBrowser(.code("code_1"))
        answerCodeExchange(browser: browser)
        let pontive = pontive(browser)
        _ = try await pontive.signIn(from: testAnchor())
        let before = issuer.requests.count
        #expect(await pontive.user()?.id == "user_1")
        #expect(issuer.requests.count == before)
    }
}
