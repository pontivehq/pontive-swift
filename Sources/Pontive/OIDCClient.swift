import Foundation

/// The issuer's discovery document, the fields the SDK uses (platform inventory Q9).
struct ProviderMetadata: Decodable, Sendable, Equatable {
    let issuer: String
    let authorizationEndpoint: URL
    let tokenEndpoint: URL
    let jwksURI: URL
    let revocationEndpoint: URL?
    let endSessionEndpoint: URL?

    enum CodingKeys: String, CodingKey {
        case issuer
        case authorizationEndpoint = "authorization_endpoint"
        case tokenEndpoint = "token_endpoint"
        case jwksURI = "jwks_uri"
        case revocationEndpoint = "revocation_endpoint"
        case endSessionEndpoint = "end_session_endpoint"
    }
}

/// A token endpoint answer (RFC 6749 §5.1).
struct TokenResponse: Decodable, Sendable {
    let accessToken: String
    let tokenType: String
    let expiresIn: Double?
    let refreshToken: String?
    let idToken: String?
    let scope: String?

    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token"
        case tokenType = "token_type"
        case expiresIn = "expires_in"
        case refreshToken = "refresh_token"
        case idToken = "id_token"
        case scope
    }
}

/// An OAuth error body (RFC 6749 §5.2).
private struct OAuthErrorBody: Decodable {
    let error: String
    let errorDescription: String?

    enum CodingKeys: String, CodingKey {
        case error
        case errorDescription = "error_description"
    }
}

/// Talks to one Pontive issuer: discovery, JWKS, the token and revocation
/// endpoints. Public client: no secret is ever sent (platform inventory Q3).
actor OIDCClient {
    let configuration: Configuration
    private let session: URLSession
    private var metadataCache: ProviderMetadata?
    private var jwksCache: (keys: JWKS, fetchedAt: Date)?
    /// JWKS responses carry `max-age=600` (platform inventory Q4).
    private let jwksTTL: TimeInterval = 600

    init(configuration: Configuration, session: URLSession = .shared) {
        self.configuration = configuration
        self.session = session
    }

    // MARK: Discovery and keys

    func metadata() async throws -> ProviderMetadata {
        if let metadataCache { return metadataCache }
        let url = configuration.issuer.appendingPathComponent(".well-known/openid-configuration")
        let metadata: ProviderMetadata = try await getJSON(url)
        // The document must describe this issuer (OIDC Discovery §4.3).
        guard metadata.issuer == configuration.issuer.absoluteString else {
            throw TokenError.invalidResponse("discovery is for \(metadata.issuer), not \(configuration.issuer)")
        }
        metadataCache = metadata
        return metadata
    }

    /// The JWKS, refetched after its TTL or when `forceRefresh` (a token named a
    /// `kid` the cached set does not have: the keys rotated, every 24 h by default).
    func jwks(forceRefresh: Bool = false, now: Date = Date()) async throws -> JWKS {
        if !forceRefresh, let jwksCache, now.timeIntervalSince(jwksCache.fetchedAt) < jwksTTL {
            return jwksCache.keys
        }
        let keys: JWKS = try await getJSON(try await metadata().jwksURI)
        jwksCache = (keys, now)
        return keys
    }

    /// Validates an ID token's signature and claims, refetching the JWKS once
    /// when its `kid` is unknown.
    func validateIDToken(_ idToken: String, nonce: String?) async throws -> JWT {
        let jwt = try JWT(idToken)
        do {
            try jwt.verifySignature(with: try await jwks())
        } catch TokenError.invalidIDToken(let why) where why.hasPrefix("no key for kid") {
            try jwt.verifySignature(with: try await jwks(forceRefresh: true))
        }
        try jwt.validateIDTokenClaims(
            issuer: configuration.issuer.absoluteString,
            clientID: configuration.clientID,
            nonce: nonce,
            clockSkew: configuration.clockSkew
        )
        return jwt
    }

    // MARK: Token endpoint

    /// Redeems an authorization code (RFC 6749 §4.1.3 with RFC 7636).
    func exchange(code: String, verifier: String, redirectURI: URL) async throws -> TokenResponse {
        try await postForm(try await metadata().tokenEndpoint, [
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": redirectURI.absoluteString,
            "client_id": configuration.clientID,
        ])
    }

    /// Spends a refresh token (RFC 6749 §6). Pontive always rotates it, so the
    /// response carries the next one (platform inventory Q3).
    func refresh(refreshToken: String) async throws -> TokenResponse {
        try await postForm(try await metadata().tokenEndpoint, [
            "grant_type": "refresh_token",
            "refresh_token": refreshToken,
            "client_id": configuration.clientID,
        ])
    }

    /// Revokes a token (RFC 7009). Always 200 unless client authentication
    /// fails, so a token already dead is not an error.
    func revoke(token: String, hint: String) async throws {
        guard let endpoint = try await metadata().revocationEndpoint else { return }
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = FormEncoding.encode([
            "token": token, "token_type_hint": hint, "client_id": configuration.clientID,
        ])
        let (data, response) = try await send(request)
        guard (200..<300).contains(response.statusCode) else { throw oauthError(data, response) }
    }

    // MARK: HTTP

    private func getJSON<T: Decodable>(_ url: URL) async throws -> T {
        var request = URLRequest(url: url)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let (data, response) = try await send(request)
        guard (200..<300).contains(response.statusCode) else {
            throw TokenError.invalidResponse("\(url.path) answered \(response.statusCode)")
        }
        do { return try JSONDecoder().decode(T.self, from: data) }
        catch { throw TokenError.invalidResponse("\(url.path): \(error.localizedDescription)") }
    }

    private func postForm(_ url: URL, _ form: [String: String]) async throws -> TokenResponse {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = FormEncoding.encode(form)
        let (data, response) = try await send(request)
        guard (200..<300).contains(response.statusCode) else { throw oauthError(data, response) }
        do { return try JSONDecoder().decode(TokenResponse.self, from: data) }
        catch { throw TokenError.invalidResponse("token endpoint: \(error.localizedDescription)") }
    }

    private func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let data: Data, response: URLResponse
        do { (data, response) = try await session.data(for: request) }
        catch { throw TokenError.network(error.localizedDescription) }
        guard let http = response as? HTTPURLResponse else {
            throw TokenError.network("not an HTTP response")
        }
        return (data, http)
    }

    private func oauthError(_ data: Data, _ response: HTTPURLResponse) -> TokenError {
        if let body = try? JSONDecoder().decode(OAuthErrorBody.self, from: data) {
            return .oauth(code: body.error, description: body.errorDescription)
        }
        // A 5xx with no OAuth body is the server's trouble, worth a retry.
        if response.statusCode >= 500 { return .oauth(code: "server_error", description: "HTTP \(response.statusCode)") }
        return .invalidResponse("HTTP \(response.statusCode)")
    }
}

/// `application/x-www-form-urlencoded` (RFC 6749 Appendix B).
enum FormEncoding {
    /// Unreserved characters only; everything else percent-encoded, space as %20.
    private static let allowed: CharacterSet = {
        var set = CharacterSet.alphanumerics
        set.insert(charactersIn: "-._~")
        return set
    }()

    static func escape(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
    }

    static func encode(_ form: [String: String]) -> Data {
        Data(form.sorted { $0.key < $1.key }
            .map { "\(escape($0.key))=\(escape($0.value))" }
            .joined(separator: "&").utf8)
    }
}
