import Foundation
import Security

/// A JSON value, Sendable, for token claims and server responses.
enum JSONValue: Codable, Sendable, Equatable {
    case string(String)
    case number(Double)
    case bool(Bool)
    case array([JSONValue])
    case object([String: JSONValue])
    case null

    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let b = try? c.decode(Bool.self) { self = .bool(b) }
        else if let n = try? c.decode(Double.self) { self = .number(n) }
        else if let s = try? c.decode(String.self) { self = .string(s) }
        else if let a = try? c.decode([JSONValue].self) { self = .array(a) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .string(let s): try c.encode(s)
        case .number(let n): try c.encode(n)
        case .bool(let b): try c.encode(b)
        case .array(let a): try c.encode(a)
        case .object(let o): try c.encode(o)
        case .null: try c.encodeNil()
        }
    }

    var stringValue: String? { if case .string(let s) = self { s } else { nil } }
    var doubleValue: Double? { if case .number(let n) = self { n } else { nil } }
    var boolValue: Bool? { if case .bool(let b) = self { b } else { nil } }
}

/// A compact-serialized JWS (RFC 7515) holding a JWT (RFC 7519).
struct JWT: Sendable {
    struct Header: Decodable, Sendable {
        let alg: String
        let kid: String?
        let typ: String?
    }

    struct Claims: Sendable {
        let raw: [String: JSONValue]

        var sub: String { raw["sub"]?.stringValue ?? "" }
        var iss: String? { raw["iss"]?.stringValue }
        var nonce: String? { raw["nonce"]?.stringValue }
        var exp: Date? { raw["exp"]?.doubleValue.map(Date.init(timeIntervalSince1970:)) }
        var iat: Date? { raw["iat"]?.doubleValue.map(Date.init(timeIntervalSince1970:)) }
        var azp: String? { raw["azp"]?.stringValue }

        /// `aud` is a string or an array of strings (RFC 7519 §4.1.3).
        var aud: [String] {
            switch raw["aud"] {
            case .string(let s): [s]
            case .array(let a): a.compactMap(\.stringValue)
            default: []
            }
        }

        func string(_ name: String) -> String? { raw[name]?.stringValue }
        func bool(_ name: String) -> Bool? { raw[name]?.boolValue }
    }

    let header: Header
    let claims: Claims
    /// `base64url(header).base64url(payload)`: the bytes the signature covers.
    let signingInput: Data
    let signature: Data

    init(_ token: String) throws {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { throw TokenError.invalidIDToken("not a compact JWS") }
        guard let headerData = Base64URL.decode(String(parts[0])),
              let payloadData = Base64URL.decode(String(parts[1])),
              let signature = Base64URL.decode(String(parts[2]))
        else { throw TokenError.invalidIDToken("malformed base64url") }
        do {
            header = try JSONDecoder().decode(Header.self, from: headerData)
            claims = Claims(raw: try JSONDecoder().decode([String: JSONValue].self, from: payloadData))
        } catch {
            throw TokenError.invalidIDToken("malformed JSON")
        }
        signingInput = Data("\(parts[0]).\(parts[1])".utf8)
        self.signature = signature
    }

    /// Checks the ID token's claims (pontive-spec 64 §3.7): `iss`, `aud`, `azp`,
    /// `exp`, `iat` and, on sign-in, `nonce`. `at_hash` is not checked: the
    /// platform does not emit it (platform inventory G8).
    func validateIDTokenClaims(
        issuer: String,
        clientID: String,
        nonce: String?,
        now: Date = Date(),
        clockSkew: TimeInterval = 60
    ) throws {
        guard claims.iss == issuer else {
            throw TokenError.invalidIDToken("iss is \(claims.iss ?? "missing"), expected \(issuer)")
        }
        guard claims.aud.contains(clientID) else {
            throw TokenError.invalidIDToken("aud does not include \(clientID)")
        }
        // With several audiences the authorized party must be this app (OIDC Core §3.1.3.7).
        if claims.aud.count > 1, claims.azp != clientID {
            throw TokenError.invalidIDToken("azp is not \(clientID)")
        }
        guard let exp = claims.exp else { throw TokenError.invalidIDToken("exp is missing") }
        guard exp.addingTimeInterval(clockSkew) > now else {
            throw TokenError.invalidIDToken("expired")
        }
        if let iat = claims.iat, iat.addingTimeInterval(-clockSkew) > now {
            throw TokenError.invalidIDToken("issued in the future")
        }
        guard !claims.sub.isEmpty else { throw TokenError.invalidIDToken("sub is missing") }
        if let nonce, claims.nonce != nonce {
            throw TokenError.invalidIDToken("nonce does not match this sign-in")
        }
    }

    /// Verifies the signature with the issuer's JWKS. Pontive signs RS256 with
    /// a `kid` (platform inventory Q4); anything else is refused.
    func verifySignature(with jwks: JWKS) throws {
        guard header.alg == "RS256" else {
            throw TokenError.invalidIDToken("alg \(header.alg) is not RS256")
        }
        guard let key = try jwks.publicKey(kid: header.kid) else {
            throw TokenError.invalidIDToken("no key for kid \(header.kid ?? "nil")")
        }
        var error: Unmanaged<CFError>?
        let ok = SecKeyVerifySignature(
            key, .rsaSignatureMessagePKCS1v15SHA256,
            signingInput as CFData, signature as CFData, &error
        )
        guard ok else { throw TokenError.invalidIDToken("bad signature") }
    }
}

/// The issuer's JSON Web Key Set (RFC 7517).
struct JWKS: Decodable, Sendable {
    struct Key: Decodable, Sendable {
        let kty: String
        let kid: String?
        let use: String?
        let alg: String?
        let n: String?
        let e: String?
    }

    let keys: [Key]

    /// The RSA signing key with this `kid`, or the only RSA key when there is no
    /// `kid` and exactly one key.
    func publicKey(kid: String?) throws -> SecKey? {
        let candidates = keys.filter { $0.kty == "RSA" && ($0.use == nil || $0.use == "sig") }
        let key: Key?
        if let kid { key = candidates.first { $0.kid == kid } }
        else { key = candidates.count == 1 ? candidates.first : nil }
        guard let key, let n = key.n.flatMap(Base64URL.decode), let e = key.e.flatMap(Base64URL.decode)
        else { return nil }
        return try JWKS.rsaPublicKey(modulus: n, exponent: e)
    }

    /// Builds a `SecKey` from a modulus and exponent: Security wants a PKCS #1
    /// `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }` in DER.
    static func rsaPublicKey(modulus: Data, exponent: Data) throws -> SecKey {
        let der = DER.sequence([DER.unsignedInteger(modulus), DER.unsignedInteger(exponent)])
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits: modulus.drop { $0 == 0 }.count * 8,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(der as CFData, attributes as CFDictionary, &error) else {
            throw TokenError.invalidIDToken("unusable RSA key")
        }
        return key
    }
}

/// The few DER encodings an RSA public key needs.
enum DER {
    static func length(_ count: Int) -> Data {
        if count < 0x80 { return Data([UInt8(count)]) }
        var n = count
        var bytes: [UInt8] = []
        while n > 0 { bytes.insert(UInt8(n & 0xff), at: 0); n >>= 8 }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }

    /// An INTEGER from big-endian unsigned bytes: leading zeros dropped, and a
    /// zero byte added when the high bit is set so it stays positive.
    static func unsignedInteger(_ bytes: Data) -> Data {
        var value = Data(bytes.drop { $0 == 0 })
        if value.isEmpty { value = Data([0]) }
        if value.first! & 0x80 != 0 { value.insert(0, at: 0) }
        return Data([0x02]) + length(value.count) + value
    }

    static func sequence(_ items: [Data]) -> Data {
        let body = items.reduce(Data(), +)
        return Data([0x30]) + length(body.count) + body
    }
}
