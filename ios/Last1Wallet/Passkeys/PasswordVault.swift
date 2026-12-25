@preconcurrency import AuthenticationServices
import Foundation
import LocalAuthentication
import Security

/// A saved login for another site or app. The password itself is not here:
/// it lives in the keychain under `PasswordVault.keychainAccount(id)`.
struct LoginRecord: Codable, Equatable, Identifiable, Sendable {
    var id: String
    /// Lowercased host without "www.", such as "amazon.com".
    var site: String
    var username: String
    var createdAt: Date
    var updatedAt: Date
    var lastUsedAt: Date?

    var title: String { site }
}

/// Saved passwords for other sites: metadata in the app group (so the
/// AutoFill extension can list it) and passwords in the shared keychain,
/// this device only, behind the device passcode. Erase this wallet removes
/// both, because `PasskeyStore.reset()` deletes every item under the same
/// keychain service and the whole app-group folder.
///
/// Last1 Wallet saves passwords for other sites but never makes classical
/// (ES256) passkeys for them: passkeys stay ML-DSA-65 only.
final class PasswordVault: @unchecked Sendable {
    private let lock = NSLock()
    let environment: PasskeyEnvironment

    static let fileName = "logins.json"
    static let keychainPrefix = "login:"

    init(environment: PasskeyEnvironment = .live) {
        self.environment = environment
    }

    var url: URL { environment.directory.appendingPathComponent(Self.fileName) }

    static func keychainAccount(_ id: String) -> String { keychainPrefix + id }

    // MARK: Reading

    func list() -> [LoginRecord] {
        lock.lock()
        defer { lock.unlock() }
        return loadLocked().sorted { $0.site == $1.site ? $0.username < $1.username : $0.site < $1.site }
    }

    func record(id: String) -> LoginRecord? {
        list().first { $0.id == id }
    }

    /// Logins for the sites AutoFill asks about, most recently used first.
    func logins(matching serviceIdentifiers: [ASCredentialServiceIdentifier]) -> [LoginRecord] {
        let hosts = serviceIdentifiers.compactMap { Self.host(from: $0.identifier) }
        guard !hosts.isEmpty else { return [] }
        return list()
            .filter { record in hosts.contains { Self.matches(site: record.site, host: $0) } }
            .sorted { ($0.lastUsedAt ?? $0.updatedAt) > ($1.lastUsedAt ?? $1.updatedAt) }
    }

    func password(id: String) throws -> String {
        var query = baseQuery(account: Self.keychainAccount(id))
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data, let text = String(data: data, encoding: .utf8) else {
            throw PasskeyError(code: "not_found", message: "That password is not on this iPhone.")
        }
        return text
    }

    // MARK: Writing

    /// Adds a login, or replaces the password of the one with the same site
    /// and username. Returns the saved record.
    @discardableResult
    func save(
        site rawSite: String,
        username rawUser: String,
        password: String,
        now: Date = Date(),
        createdAt: Date? = nil
    ) throws -> LoginRecord {
        guard let site = Self.host(from: rawSite) else {
            throw PasskeyError(code: "site", message: "Enter the site, such as amazon.com.")
        }
        let username = rawUser.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !password.isEmpty else {
            throw PasskeyError(code: "password", message: "Enter a password.")
        }
        lock.lock()
        defer { lock.unlock() }
        var records = loadLocked()
        let record: LoginRecord
        if let index = records.firstIndex(where: { $0.site == site && $0.username == username }) {
            records[index].updatedAt = now
            record = records[index]
        } else {
            record = LoginRecord(id: UUID().uuidString, site: site, username: username, createdAt: createdAt ?? now, updatedAt: now, lastUsedAt: nil)
            records.append(record)
        }
        try writePassword(password, account: Self.keychainAccount(record.id))
        try saveLocked(records)
        return record
    }

    /// Edits a login. A nil password keeps the current one.
    @discardableResult
    func update(id: String, site rawSite: String, username rawUser: String, password: String?, now: Date = Date()) throws -> LoginRecord {
        guard let site = Self.host(from: rawSite) else {
            throw PasskeyError(code: "site", message: "Enter the site, such as amazon.com.")
        }
        lock.lock()
        defer { lock.unlock() }
        var records = loadLocked()
        guard let index = records.firstIndex(where: { $0.id == id }) else {
            throw PasskeyError(code: "not_found", message: "That login is not on this iPhone.")
        }
        records[index].site = site
        records[index].username = rawUser.trimmingCharacters(in: .whitespacesAndNewlines)
        records[index].updatedAt = now
        if let password {
            guard !password.isEmpty else {
                throw PasskeyError(code: "password", message: "Enter a password.")
            }
            try writePassword(password, account: Self.keychainAccount(id))
        }
        try saveLocked(records)
        return records[index]
    }

    /// Every login with its password, for a backup. Throws when the list or a
    /// password can't be read right now, such as while the iPhone is locked, so
    /// a backup never goes out quietly missing passwords. A login whose password
    /// is gone from the keychain is left out.
    func allWithPasswords() throws -> [(record: LoginRecord, password: String)] {
        lock.lock()
        defer { lock.unlock() }
        guard FileManager.default.fileExists(atPath: url.path) else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        let records: [LoginRecord]
        do {
            records = try decoder.decode([LoginRecord].self, from: Data(contentsOf: url))
        } catch {
            throw PasskeyError(code: "store", message: "The login list could not be read.")
        }
        return try records
            .sorted { $0.site == $1.site ? $0.username < $1.username : $0.site < $1.site }
            .compactMap { record -> (record: LoginRecord, password: String)? in
                var query = baseQuery(account: Self.keychainAccount(record.id))
                query[kSecReturnData as String] = true
                query[kSecMatchLimit as String] = kSecMatchLimitOne
                var item: CFTypeRef?
                let status = SecItemCopyMatching(query as CFDictionary, &item)
                if status == errSecItemNotFound { return nil }
                guard status == errSecSuccess, let data = item as? Data, let secret = String(data: data, encoding: .utf8) else {
                    throw PasskeyError(code: "keychain", message: "A saved password could not be read (\(status)).")
                }
                return (record, secret)
            }
    }

    func markUsed(id: String, now: Date = Date()) {
        lock.lock()
        defer { lock.unlock() }
        var records = loadLocked()
        guard let index = records.firstIndex(where: { $0.id == id }) else { return }
        records[index].lastUsedAt = now
        try? saveLocked(records)
    }

    func delete(id: String) throws {
        lock.lock()
        defer { lock.unlock() }
        let records = loadLocked()
        let remaining = records.filter { $0.id != id }
        guard remaining.count < records.count else {
            throw PasskeyError(code: "not_found", message: "That login is not on this iPhone.")
        }
        let status = SecItemDelete(baseQuery(account: Self.keychainAccount(id)) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw PasskeyError(code: "keychain", message: "The password could not be deleted (\(status)).")
        }
        try saveLocked(remaining)
    }

    // MARK: Sites

    /// "https://www.Amazon.com/ap/signin" -> "amazon.com". Also takes a bare
    /// host. Returns nil for text that is not a host.
    static func host(from raw: String) -> String? {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !text.isEmpty else { return nil }
        if !text.contains("://") { text = "https://" + text }
        guard let host = URLComponents(string: text)?.host, !host.isEmpty, !host.contains(" ") else { return nil }
        var trimmed = host
        if trimmed.hasPrefix("www.") { trimmed.removeFirst(4) }
        if trimmed.hasSuffix(".") { trimmed.removeLast() }
        return trimmed.isEmpty ? nil : trimmed
    }

    /// A login for amazon.com fills on amazon.com and its subdomains, such as
    /// smile.amazon.com. It never fills on a different site that merely ends
    /// with the same letters (notamazon.com), and a login saved for a
    /// subdomain doesn't fill on the parent site.
    static func matches(site: String, host: String) -> Bool {
        site == host || host.hasSuffix("." + site)
    }

    // MARK: Storage

    private func loadLocked() -> [LoginRecord] {
        guard let data = try? Data(contentsOf: url) else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return (try? decoder.decode([LoginRecord].self, from: data)) ?? []
    }

    private func saveLocked(_ records: [LoginRecord]) throws {
        try FileManager.default.createDirectory(at: environment.directory, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        encoder.outputFormatting = [.sortedKeys]
        do {
            try encoder.encode(records).write(to: url, options: [.atomic, .completeFileProtection])
        } catch {
            throw PasskeyError(code: "store", message: "The login list could not be saved.")
        }
    }

    private func writePassword(_ password: String, account: String) throws {
        let data = Data(password.utf8)
        let query = baseQuery(account: account)
        let update: [String: Any] = [kSecValueData as String: data]
        var status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if status == errSecItemNotFound {
            var add = query
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
            add[kSecAttrSynchronizable as String] = false
            status = SecItemAdd(add as CFDictionary, nil)
        }
        guard status == errSecSuccess else {
            throw PasskeyError(code: "keychain", message: "The password could not be stored (\(status)).")
        }
    }

    private func baseQuery(account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: environment.secItemService,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let group = environment.keychainAccessGroup, !group.isEmpty {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }
}

/// Puts saved logins in the QuickType bar above the keyboard.
enum LoginIdentitySync {
    static func identity(from record: LoginRecord) -> ASPasswordCredentialIdentity {
        ASPasswordCredentialIdentity(
            serviceIdentifier: ASCredentialServiceIdentifier(identifier: record.site, type: .domain),
            user: record.username,
            recordIdentifier: record.id
        )
    }

    static func save(_ record: LoginRecord) {
        let identity = identity(from: record)
        ASCredentialIdentityStore.shared.getState { state in
            guard state.isEnabled else { return }
            Task { try? await ASCredentialIdentityStore.shared.saveCredentialIdentities([identity]) }
        }
    }

    /// Many at once, such as after an import.
    static func saveAll(_ records: [LoginRecord]) {
        guard !records.isEmpty else { return }
        let identities = records.map(identity(from:))
        ASCredentialIdentityStore.shared.getState { state in
            guard state.isEnabled else { return }
            Task { try? await ASCredentialIdentityStore.shared.saveCredentialIdentities(identities) }
        }
    }

    static func remove(_ record: LoginRecord) {
        let identity = identity(from: record)
        ASCredentialIdentityStore.shared.getState { state in
            guard state.isEnabled else { return }
            Task { try? await ASCredentialIdentityStore.shared.removeCredentialIdentities([identity]) }
        }
    }

    /// The identity of a renamed login has to go before its new one is saved.
    static func replace(_ old: LoginRecord, with new: LoginRecord) {
        let removing = identity(from: old)
        let adding = identity(from: new)
        ASCredentialIdentityStore.shared.getState { state in
            guard state.isEnabled else { return }
            Task {
                try? await ASCredentialIdentityStore.shared.removeCredentialIdentities([removing])
                try? await ASCredentialIdentityStore.shared.saveCredentialIdentities([adding])
            }
        }
    }
}

/// Strong random passwords: 20 characters from letters, digits and a few
/// symbols most sites accept, with at least one of each kind.
enum PasswordGenerator {
    static let lower = Array("abcdefghijkmnopqrstuvwxyz")
    static let upper = Array("ABCDEFGHJKLMNPQRSTUVWXYZ")
    static let digits = Array("23456789")
    static let symbols = Array("-_.!@#")

    static func make(length: Int = 20) -> String {
        let all = lower + upper + digits + symbols
        var chars: [Character] = [pick(lower), pick(upper), pick(digits), pick(symbols)]
        while chars.count < max(length, 8) { chars.append(pick(all)) }
        // Fisher-Yates with secure randomness so the required kinds aren't always first.
        for i in stride(from: chars.count - 1, to: 0, by: -1) {
            chars.swapAt(i, Int(random(below: UInt32(i + 1))))
        }
        return String(chars)
    }

    private static func pick(_ set: [Character]) -> Character {
        set[Int(random(below: UInt32(set.count)))]
    }

    /// Uniform in 0..<bound from SecRandomCopyBytes, without modulo bias.
    private static func random(below bound: UInt32) -> UInt32 {
        precondition(bound > 0)
        let limit = UInt32.max - (UInt32.max % bound)
        while true {
            var value: UInt32 = 0
            let status = withUnsafeMutableBytes(of: &value) { SecRandomCopyBytes(kSecRandomDefault, 4, $0.baseAddress!) }
            precondition(status == errSecSuccess, "SecRandomCopyBytes failed")
            if value < limit { return value % bound }
        }
    }
}

enum LoginUserVerification {
    static func evaluate(site: String) async throws {
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        let policy = LAPolicy.deviceOwnerAuthentication
        var error: NSError?
        guard context.canEvaluatePolicy(policy, error: &error) else {
            throw PasskeyError(code: "uv", message: "Face ID or the device passcode is required to use a saved password.")
        }
        do {
            let ok = try await context.evaluatePolicy(policy, localizedReason: "Confirm it is you to use your password for \(site).")
            guard ok else { throw PasskeyError(code: "uv", message: "Cancelled.") }
        } catch let error as PasskeyError {
            throw error
        } catch {
            throw PasskeyError(code: "uv", message: "Face ID or the device passcode is required to use a saved password.")
        }
    }
}
