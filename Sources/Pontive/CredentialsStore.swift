import Foundation
import Security
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif

/// Where the credentials live between launches.
public protocol CredentialsStore: Sendable {
    func load() throws -> Credentials?
    func save(_ credentials: Credentials) throws
    func delete() throws
}

/// The Keychain, as a generic-password item (pontive-spec 64 §3.6).
///
/// Accessible after first unlock, **this device only**: the credentials are
/// readable by background refreshes but never synced to iCloud or restored to
/// another device (Clerk, Supabase and Okta's default; Auth0's syncable
/// `afterFirstUnlock` is the outlier — sdk landscape §12).
public struct KeychainStore: CredentialsStore {
    public let service: String
    public let account: String
    public let accessGroup: String?

    public init(service: String, account: String = "credentials", accessGroup: String? = nil) {
        self.service = service
        self.account = account
        self.accessGroup = accessGroup
    }

    private var baseQuery: [CFString: Any] {
        var query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
        ]
        if let accessGroup { query[kSecAttrAccessGroup] = accessGroup }
        #if os(macOS)
        // The data-protection keychain, as on iOS (honours the accessibility below).
        query[kSecUseDataProtectionKeychain] = true
        #endif
        return query
    }

    public func load() throws -> Credentials? {
        var query = baseQuery
        query[kSecReturnData] = true
        query[kSecMatchLimit] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw CredentialsError.storage(status)
        }
        // Undecodable data (an older format, or corruption) is treated as signed out.
        return try? JSONDecoder().decode(Credentials.self, from: data)
    }

    public func save(_ credentials: Credentials) throws {
        let data = try JSONEncoder().encode(credentials)
        let attributes: [CFString: Any] = [
            kSecValueData: data,
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        var status = SecItemUpdate(baseQuery as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var add = baseQuery
            for (k, v) in attributes { add[k] = v }
            status = SecItemAdd(add as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw CredentialsError.storage(status) }
    }

    public func delete() throws {
        let status = SecItemDelete(baseQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw CredentialsError.storage(status)
        }
    }
}

/// Memory only, gone with the process: for tests and previews.
public final class InMemoryStore: CredentialsStore, @unchecked Sendable {
    private let lock = NSLock()
    private var credentials: Credentials?

    public init(_ credentials: Credentials? = nil) { self.credentials = credentials }

    public func load() throws -> Credentials? { lock.withLock { credentials } }
    public func save(_ credentials: Credentials) throws { lock.withLock { self.credentials = credentials } }
    public func delete() throws { lock.withLock { credentials = nil } }
}

/// Asks for Face ID / Touch ID / the passcode before the credentials are read,
/// as `BiometricPolicy` says (spec 64 §3.6). An app-level check before the
/// Keychain read, as Auth0 does — not a `SecAccessControl` on the item, so a
/// background refresh that does not read through the gate is not blocked.
actor BiometricGate {
    typealias Evaluator = @Sendable (_ reason: String) async throws -> Void

    private let policy: BiometricPolicy
    private let reason: String
    private let evaluate: Evaluator
    private var lastPassed: Date?

    init(policy: BiometricPolicy, reason: String = "Sign in", evaluate: Evaluator? = nil) {
        self.policy = policy
        self.reason = reason
        self.evaluate = evaluate ?? BiometricGate.deviceOwnerAuthentication
    }

    /// Passes, or throws `CredentialsError.biometricFailed`.
    func check(now: Date = Date()) async throws {
        switch policy {
        case .none:
            return
        case .always:
            break
        case .session(let timeout), .appLifecycle(let timeout):
            if let lastPassed, now.timeIntervalSince(lastPassed) < timeout { return }
        }
        do { try await evaluate(reason) }
        catch let error as CredentialsError { throw error }
        catch { throw CredentialsError.biometricFailed(error.localizedDescription) }
        lastPassed = now
    }

    /// Forgets the last check, so the next read asks again (`.appLifecycle`
    /// calls this when the app leaves the foreground).
    func reset() { lastPassed = nil }

    private static let deviceOwnerAuthentication: Evaluator = { reason in
        #if canImport(LocalAuthentication)
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            throw CredentialsError.biometricFailed(error?.localizedDescription ?? "unavailable")
        }
        _ = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        #endif
    }
}
