import CryptoKit
import Foundation

/// Base64url without padding (RFC 4648 §5), as OAuth and JOSE use it.
enum Base64URL {
    static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func decode(_ string: String) -> Data? {
        var s = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = s.count % 4
        if remainder == 1 { return nil }
        if remainder > 0 { s += String(repeating: "=", count: 4 - remainder) }
        return Data(base64Encoded: s)
    }
}

/// Random values for one sign-in: `state`, `nonce` and the PKCE verifier.
enum Random {
    /// `count` bytes from the system CSPRNG, base64url-encoded.
    static func token(bytes count: Int = 32) -> String {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed: \(status)")
        return Base64URL.encode(Data(bytes))
    }
}

/// A PKCE pair (RFC 7636). Pontive requires S256 for every client
/// (pontive-spec 64 §3.3), so `plain` is not offered.
struct PKCE: Sendable, Equatable {
    /// 43 characters from 32 random bytes: within RFC 7636's 43–128 range.
    let verifier: String
    let challenge: String
    let method = "S256"

    init(verifier: String = Random.token(bytes: 32)) {
        self.verifier = verifier
        self.challenge = PKCE.challenge(for: verifier)
    }

    static func challenge(for verifier: String) -> String {
        Base64URL.encode(Data(SHA256.hash(data: Data(verifier.utf8))))
    }
}
