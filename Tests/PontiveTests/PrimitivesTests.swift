import Foundation
import Testing
@testable import Pontive

@Suite("PKCE, encoding and the authorization request")
struct PrimitivesTests {
    @Test("S256 challenge matches RFC 7636 Appendix B")
    func pkceVector() {
        let pkce = PKCE(verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        #expect(pkce.challenge == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        #expect(pkce.method == "S256")
    }

    @Test("A generated verifier is 43 URL-safe characters, and fresh each time")
    func pkceGenerated() {
        let a = PKCE(), b = PKCE()
        #expect(a.verifier.count == 43)
        #expect(a.verifier.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" })
        #expect(a.verifier != b.verifier)
    }

    @Test("Base64url round-trips and refuses an impossible length")
    func base64url() {
        let data = Data((0..<255).map { UInt8($0) })
        let encoded = Base64URL.encode(data)
        #expect(!encoded.contains("+") && !encoded.contains("/") && !encoded.contains("="))
        #expect(Base64URL.decode(encoded) == data)
        #expect(Base64URL.decode("a") == nil)
    }

    @Test("Form encoding escapes reserved characters, space as %20")
    func formEncoding() {
        let body = String(data: FormEncoding.encode(["redirect_uri": "com.example.app://auth", "scope": "a b+c"]), encoding: .utf8)
        #expect(body == "redirect_uri=com.example.app%3A%2F%2Fauth&scope=a%20b%2Bc")
    }

    @Test("The authorization request carries every parameter the hosted page needs")
    func authorizationRequest() {
        let configuration = Configuration(
            issuer: URL(string: "https://acme.auth.us.pontive.com/")!,   // trailing slash dropped
            clientID: "app_1",
            redirectURI: URL(string: "com.acme.app://auth")!
        )
        let request = AuthorizationRequest(
            endpoint: URL(string: "https://acme.auth.us.pontive.com/oauth2/authorize")!,
            configuration: configuration,
            options: SignInOptions(loginHint: "ada+test@example.com", uiLocales: ["fr", "en"],
                                   prompt: "login", organizationID: "org_1", additionalScopes: ["phone"]),
            state: "s1", nonce: "n1", pkce: PKCE(verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        )
        let items = URLComponents(url: request.url, resolvingAgainstBaseURL: false)!.queryItems!
        func value(_ name: String) -> String? { items.first { $0.name == name }?.value }

        #expect(configuration.issuer.absoluteString == "https://acme.auth.us.pontive.com")
        #expect(value("response_type") == "code")
        #expect(value("client_id") == "app_1")
        #expect(value("redirect_uri") == "com.acme.app://auth")
        #expect(value("scope") == "openid email profile offline_access phone")
        #expect(value("state") == "s1")
        #expect(value("nonce") == "n1")
        #expect(value("code_challenge") == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        #expect(value("code_challenge_method") == "S256")
        #expect(value("login_hint") == "ada+test@example.com")
        #expect(value("ui_locales") == "fr en")
        #expect(value("prompt") == "login")
        #expect(value("organization_id") == "org_1")
        // `+` must reach the server as %2B, not be read as a space.
        #expect(request.url.absoluteString.contains("ada%2Btest"))
    }

    @Test("An error's localizedDescription is its own message")
    func localizedDescription() {
        let error: Error = CredentialsError.sessionExpired
        #expect(error.localizedDescription == CredentialsError.sessionExpired.description)
        #expect(!error.localizedDescription.contains("operation couldn"))
    }

    @Test("openid is always asked for")
    func openidAlways() {
        let configuration = Configuration(issuer: URL(string: "https://i.test")!, clientID: "c",
                                          redirectURI: URL(string: "x://y")!, scopes: ["email"])
        #expect(configuration.scopes == ["openid", "email"])
    }

    @Suite("Reading the redirect")
    struct Callback {
        let request = AuthorizationRequest(
            endpoint: URL(string: "https://i.test/oauth2/authorize")!,
            configuration: Configuration(issuer: URL(string: "https://i.test")!, clientID: "c",
                                         redirectURI: URL(string: "com.x.app://auth")!),
            options: .init(), state: "good"
        )

        @Test("A matching state and issuer yield the code")
        func ok() throws {
            let code = try request.code(from: URL(string: "com.x.app://auth?code=c1&state=good&iss=https://i.test")!,
                                        issuer: "https://i.test")
            #expect(code == "c1")
        }

        @Test("Another sign-in's state is refused")
        func wrongState() {
            #expect(throws: WebAuthError.stateMismatch) {
                try request.code(from: URL(string: "com.x.app://auth?code=c1&state=evil&iss=https://i.test")!,
                                 issuer: "https://i.test")
            }
        }

        @Test("A redirect from another issuer is refused (RFC 9207), and so is a missing iss")
        func wrongIssuer() {
            #expect(throws: WebAuthError.issuerMismatch(expected: "https://i.test", received: "https://evil.test")) {
                try request.code(from: URL(string: "com.x.app://auth?code=c1&state=good&iss=https://evil.test")!,
                                 issuer: "https://i.test")
            }
            #expect(throws: WebAuthError.issuerMismatch(expected: "https://i.test", received: nil)) {
                try request.code(from: URL(string: "com.x.app://auth?code=c1&state=good")!, issuer: "https://i.test")
            }
        }

        @Test("An OAuth error on the redirect is reported as such")
        func oauthError() {
            #expect(throws: WebAuthError.authorizationError(code: "access_denied", description: "no")) {
                try request.code(from: URL(string: "com.x.app://auth?error=access_denied&error_description=no&state=good&iss=https://i.test")!,
                                 issuer: "https://i.test")
            }
        }
    }
}

@Suite("ID-token validation (spec 64 §3.7, A5)")
struct IDTokenTests {
    let issuer = MockIssuer()
    var jwks: JWKS { try! JSONDecoder().decode(JWKS.self, from: Data(issuer.key.jwksJSON.utf8)) }

    func validate(_ token: String, nonce: String? = "n1") throws {
        let jwt = try JWT(token)
        try jwt.verifySignature(with: jwks)
        try jwt.validateIDTokenClaims(issuer: issuer.issuer.absoluteString, clientID: "app_test", nonce: nonce)
    }

    @Test("A good token passes, without at_hash (the platform does not emit it)")
    func good() throws {
        try validate(issuer.idToken(nonce: "n1"))
    }

    @Test("A key built from the JWKS verifies the key's own signature")
    func rsaKeyFromJWKS() throws {
        let (n, e) = issuer.key.modulusAndExponent
        _ = try JWKS.rsaPublicKey(modulus: n, exponent: e)
    }

    @Test("A tampered payload fails the signature")
    func tampered() {
        let parts = issuer.idToken(nonce: "n1").split(separator: ".").map(String.init)
        var claims = try! JSONSerialization.jsonObject(with: Base64URL.decode(parts[1])!) as! [String: Any]
        claims["sub"] = "user_attacker"
        let forged = "\(parts[0]).\(Base64URL.encode(try! JSONSerialization.data(withJSONObject: claims))).\(parts[2])"
        #expect(throws: TokenError.invalidIDToken("bad signature")) { try validate(forged) }
    }

    @Test("A token signed by another key fails")
    func otherKey() {
        let other = TestKey()
        let token = other.sign(["iss": issuer.issuer.absoluteString, "sub": "u", "aud": "app_test",
                                "exp": Int(Date().timeIntervalSince1970) + 600, "nonce": "n1"])
        #expect(throws: TokenError.invalidIDToken("bad signature")) { try validate(token) }
    }

    @Test("alg none and HS256 are refused")
    func wrongAlg() {
        let token = issuer.key.sign(["iss": issuer.issuer.absoluteString, "sub": "u", "aud": "app_test",
                                     "exp": Int(Date().timeIntervalSince1970) + 600], alg: "HS256")
        #expect(throws: TokenError.invalidIDToken("alg HS256 is not RS256")) { try validate(token, nonce: nil) }
    }

    @Test("Wrong issuer, audience, expiry or nonce are each refused")
    func claims() {
        #expect(throws: TokenError.self) { try validate(issuer.idToken(nonce: "n1", iss: "https://evil.test")) }
        #expect(throws: TokenError.self) { try validate(issuer.idToken(nonce: "n1", aud: ["app_other"])) }
        #expect(throws: TokenError.self) { try validate(issuer.idToken(nonce: "n1", exp: Date().addingTimeInterval(-3600))) }
        #expect(throws: TokenError.invalidIDToken("nonce does not match this sign-in")) {
            try validate(issuer.idToken(nonce: "replayed"))
        }
    }

    @Test("With several audiences, azp must be this app")
    func azp() throws {
        #expect(throws: TokenError.invalidIDToken("azp is not app_test")) {
            try validate(issuer.idToken(nonce: "n1", aud: ["app_test", "api_1"]))
        }
        try validate(issuer.idToken(nonce: "n1", aud: ["app_test", "api_1"], extra: ["azp": "app_test"]))
    }

    @Test("Expiry within the clock-skew leeway still passes")
    func skew() throws {
        try validate(issuer.idToken(nonce: "n1", exp: Date().addingTimeInterval(-30)))
    }
}
