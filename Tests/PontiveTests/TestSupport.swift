import Foundation
import Security
@testable import Pontive

// MARK: - A mock issuer, one per test (so tests can run in parallel)

/// Answers requests for one test's issuer host, and records them.
final class MockIssuer: @unchecked Sendable {
    struct Request: Sendable {
        let method: String
        let path: String
        let form: [String: String]
    }

    typealias Handler = @Sendable (_ path: String, _ form: [String: String]) -> (status: Int, json: String)

    let host = "issuer-\(UUID().uuidString.lowercased().prefix(8)).test"
    var issuer: URL { URL(string: "https://\(host)")! }
    let key = TestKey()

    private let lock = NSLock()
    private var _requests: [Request] = []
    private var handlers: [String: Handler] = [:]

    var requests: [Request] { lock.withLock { _requests } }
    func requests(to path: String) -> [Request] { requests.filter { $0.path == path } }

    init() {
        // Discovery and keys answer by default; tests set the token endpoint.
        let issuer = self.issuer.absoluteString
        on("/.well-known/openid-configuration") { _, _ in
            (200, """
            {"issuer":"\(issuer)","authorization_endpoint":"\(issuer)/oauth2/authorize",
             "token_endpoint":"\(issuer)/oauth2/token","jwks_uri":"\(issuer)/oauth2/jwks.json",
             "revocation_endpoint":"\(issuer)/oauth2/revoke","end_session_endpoint":"\(issuer)/oauth2/logout"}
            """)
        }
        let jwks = key.jwksJSON
        on("/oauth2/jwks.json") { _, _ in (200, jwks) }
        on("/oauth2/revoke") { _, _ in (200, "{}") }
        MockURLProtocol.register(self)
    }

    deinit { MockURLProtocol.unregister(host) }

    func on(_ path: String, _ handler: @escaping Handler) {
        lock.withLock { handlers[path] = handler }
    }

    func handle(method: String, path: String, form: [String: String]) -> (Int, String) {
        let handler = lock.withLock { () -> Handler? in
            _requests.append(Request(method: method, path: path, form: form))
            return handlers[path]
        }
        return handler?(path, form) ?? (404, #"{"error":"not_found"}"#)
    }

    /// A `URLSession` whose requests to this issuer are answered here.
    var urlSession: URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [MockURLProtocol.self]
        return URLSession(configuration: configuration)
    }

    func configuration(scopes: [String] = Configuration.defaultScopes, ephemeral: Bool = false) -> Configuration {
        Configuration(
            issuer: issuer,
            clientID: "app_test",
            redirectURI: URL(string: "com.example.app://auth")!,
            scopes: scopes,
            prefersEphemeralWebBrowserSession: ephemeral,
            keychainService: "test.\(host)"
        )
    }

    // MARK: Tokens

    func idToken(
        sub: String = "user_1",
        nonce: String? = nil,
        aud: [String] = ["app_test"],
        iss: String? = nil,
        exp: Date = Date().addingTimeInterval(3600),
        extra: [String: Any] = [:]
    ) -> String {
        var claims: [String: Any] = [
            "iss": iss ?? issuer.absoluteString, "sub": sub, "aud": aud.count == 1 ? aud[0] : aud,
            "exp": Int(exp.timeIntervalSince1970), "iat": Int(Date().timeIntervalSince1970),
            "email": "ada@example.com", "email_verified": true, "name": "Ada Lovelace",
        ]
        if let nonce { claims["nonce"] = nonce }
        for (k, v) in extra { claims[k] = v }
        return key.sign(claims)
    }

    func tokenJSON(
        accessToken: String = "at_1", refreshToken: String? = "rt_1", idToken: String? = nil,
        expiresIn: Int = 900, scope: String = "openid email profile offline_access"
    ) -> String {
        var body: [String: Any] = [
            "access_token": accessToken, "token_type": "Bearer", "expires_in": expiresIn, "scope": scope,
        ]
        if let refreshToken { body["refresh_token"] = refreshToken }
        if let idToken { body["id_token"] = idToken }
        return String(data: try! JSONSerialization.data(withJSONObject: body), encoding: .utf8)!
    }
}

/// Routes requests to the `MockIssuer` registered for their host.
final class MockURLProtocol: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var issuers: [String: MockIssuer] = [:]

    static func register(_ issuer: MockIssuer) { lock.withLock { issuers[issuer.host] = issuer } }
    static func unregister(_ host: String) { _ = lock.withLock { issuers.removeValue(forKey: host) } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let url = request.url!
        guard let issuer = MockURLProtocol.lock.withLock({ MockURLProtocol.issuers[url.host ?? ""] }) else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotFindHost))
            return
        }
        let (status, json) = issuer.handle(
            method: request.httpMethod ?? "GET", path: url.path, form: MockURLProtocol.form(of: request)
        )
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(json.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    /// URLSession hands a protocol the body as a stream, not `httpBody`.
    static func form(of request: URLRequest) -> [String: String] {
        var data = request.httpBody ?? Data()
        if data.isEmpty, let stream = request.httpBodyStream {
            stream.open()
            defer { stream.close() }
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let n = stream.read(&buffer, maxLength: buffer.count)
                if n <= 0 { break }
                data.append(buffer, count: n)
            }
        }
        let body = String(data: data, encoding: .utf8) ?? ""
        var form: [String: String] = [:]
        for pair in body.split(separator: "&") {
            let kv = pair.split(separator: "=", maxSplits: 1).map {
                String($0).removingPercentEncoding ?? String($0)
            }
            if kv.count == 2 { form[kv[0]] = kv[1] }
        }
        return form
    }
}

// MARK: - An RSA key that signs ID tokens and publishes its JWKS

struct TestKey: @unchecked Sendable {
    let privateKey: SecKey
    let kid = "test-key-1"

    init() {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits: 2048,
        ]
        var error: Unmanaged<CFError>?
        privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error)!
    }

    /// Signs claims as an RS256 JWT with this key's `kid`.
    func sign(_ claims: [String: Any], kid: String? = nil, alg: String = "RS256") -> String {
        let header = ["alg": alg, "kid": kid ?? self.kid, "typ": "JWT"]
        let h = Base64URL.encode(try! JSONSerialization.data(withJSONObject: header))
        let p = Base64URL.encode(try! JSONSerialization.data(withJSONObject: claims))
        let input = Data("\(h).\(p)".utf8)
        var error: Unmanaged<CFError>?
        let signature = SecKeyCreateSignature(privateKey, .rsaSignatureMessagePKCS1v15SHA256,
                                              input as CFData, &error)! as Data
        return "\(h).\(p).\(Base64URL.encode(signature))"
    }

    /// The public key as a JWKS document.
    var jwksJSON: String {
        let (n, e) = modulusAndExponent
        return #"{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"\#(kid)","n":"\#(Base64URL.encode(n))","e":"\#(Base64URL.encode(e))"}]}"#
    }

    /// Reads n and e back out of the public key's PKCS #1 DER.
    var modulusAndExponent: (Data, Data) {
        let publicKey = SecKeyCopyPublicKey(privateKey)!
        var error: Unmanaged<CFError>?
        let der = [UInt8](SecKeyCopyExternalRepresentation(publicKey, &error)! as Data)
        var i = 0
        func readLength() -> Int {
            let first = Int(der[i]); i += 1
            if first < 0x80 { return first }
            var length = 0
            for _ in 0..<(first & 0x7f) { length = (length << 8) | Int(der[i]); i += 1 }
            return length
        }
        func readInteger() -> Data {
            precondition(der[i] == 0x02); i += 1
            let length = readLength()
            defer { i += length }
            return Data(der[i..<(i + length)])
        }
        precondition(der[i] == 0x30); i += 1
        _ = readLength()
        return (readInteger(), readInteger())
    }
}

// MARK: - A scripted browser

/// Plays the hosted page: answers the authorization request with a redirect.
final class FakeBrowser: WebAuthenticationProvider, @unchecked Sendable {
    enum Outcome: Sendable {
        /// Redirect back with a code (and this sign-in's state and the issuer).
        case code(String)
        /// Redirect back with an OAuth error.
        case error(String)
        /// The user closed the sheet.
        case cancel
        /// Redirect back with whatever URL this builds from the request.
        case custom(@Sendable (URLComponents) -> URL)
    }

    private let lock = NSLock()
    private var outcomes: [Outcome]
    private(set) var openedURLs: [URL] = []

    init(_ outcomes: Outcome...) { self.outcomes = outcomes }

    var opened: [URL] { lock.withLock { openedURLs } }

    @MainActor
    func authenticate(url: URL, redirectURI: URL, prefersEphemeralSession: Bool, anchor: PresentationAnchor) async throws -> URL {
        let outcome = lock.withLock { () -> Outcome in
            openedURLs.append(url)
            return outcomes.isEmpty ? .cancel : outcomes.removeFirst()
        }
        let request = URLComponents(url: url, resolvingAgainstBaseURL: false)!
        func param(_ name: String) -> String? { request.queryItems?.first { $0.name == name }?.value }
        let issuer = "\(request.scheme!)://\(request.host!)"

        var callback = URLComponents(url: redirectURI, resolvingAgainstBaseURL: false)!
        switch outcome {
        case .cancel:
            throw WebAuthError.userCancelled
        case .code(let code):
            callback.queryItems = [.init(name: "code", value: code), .init(name: "state", value: param("state")),
                                   .init(name: "iss", value: issuer)]
        case .error(let error):
            callback.queryItems = [.init(name: "error", value: error), .init(name: "state", value: param("state")),
                                   .init(name: "iss", value: issuer)]
        case .custom(let build):
            return build(request)
        }
        return callback.url!
    }
}

#if canImport(AppKit)
import AppKit
@MainActor func testAnchor() -> PresentationAnchor { NSWindow() }
#elseif canImport(UIKit)
import UIKit
@MainActor func testAnchor() -> PresentationAnchor { UIWindow() }
#endif
