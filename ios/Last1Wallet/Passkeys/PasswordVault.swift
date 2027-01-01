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
    /// True when a two-factor setup is stored for it. Nil in older lists.
    var hasCode: Bool?

    var title: String { site }
}

/// What a backup can take from the vault.
struct VaultPasswords {
    var saved: [(record: LoginRecord, password: String, code: OneTimeCode?)] = []
    /// Listed logins whose password or two-factor setup is gone from the
    /// keychain. One that lost only its two-factor setup is in `saved` too.
    var missing: [LoginRecord] = []
}

/// Saved passwords for other sites: metadata in the app group (so the
/// AutoFill extension can list it) and passwords in the shared keychain,
/// this device only, behind the device passcode. Erase this wallet removes
/// both, because `PasskeyStore.reset()` deletes every item under the same
/// keychain service and the whole app-group folder.
final class PasswordVault: @unchecked Sendable {
    private let lock = NSLock()
    let environment: PasskeyEnvironment

    static let fileName = "logins.json"
    static let keychainPrefix = "login:"
    static let codeKeychainPrefix = "otp:"

    init(environment: PasskeyEnvironment = .live) {
        self.environment = environment
    }

    var url: URL { environment.directory.appendingPathComponent(Self.fileName) }

    static func keychainAccount(_ id: String) -> String { keychainPrefix + id }
    static func codeKeychainAccount(_ id: String) -> String { codeKeychainPrefix + id }

    // MARK: Reading

    func list() -> [LoginRecord] {
        lock.lock()
        defer { lock.unlock() }
        return ((try? loadForChange()) ?? []).sorted(by: Self.listOrder)
    }

    /// Like `list()`, but throws when a saved list can't be read, such as
    /// while the iPhone is locked, instead of looking empty.
    func readableList() throws -> [LoginRecord] {
        lock.lock()
        defer { lock.unlock() }
        return try loadForChange().sorted(by: Self.listOrder)
    }

    private static func listOrder(_ a: LoginRecord, _ b: LoginRecord) -> Bool {
        a.site == b.site ? a.username < b.username : a.site < b.site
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
        guard let text = try? read(account: Self.keychainAccount(id)) else {
            throw PasskeyError(code: "not_found", message: "That password is not on this iPhone.")
        }
        return text
    }

    func code(id: String) throws -> OneTimeCode {
        guard let text = try? read(account: Self.codeKeychainAccount(id)) else {
            throw PasskeyError(code: "not_found", message: "That two-factor code is not on this iPhone. Remove it, then add it again.")
        }
        return try OneTimeCode(text)
    }

    // MARK: Writing

    /// Adds a login, or replaces the password of the one with the same site
    /// and username. A nil code keeps the one it has. Returns the saved record.
    @discardableResult
    func save(
        site rawSite: String,
        username rawUser: String,
        password: String,
        code: OneTimeCode? = nil,
        now: Date = Date(),
        createdAt: Date? = nil
    ) throws -> LoginRecord {
        switch try write(site: rawSite, username: rawUser, password: password, code: code, now: now, createdAt: createdAt, replacing: true) {
        case .added(let record), .exists(let record): return record
        }
    }

    enum AddResult: Equatable {
        case added(LoginRecord)
        /// The site and username already have a login. Nothing was changed.
        case exists(LoginRecord)
    }

    /// Adds a login and never changes one that is already saved, for logins
    /// the person hasn't approved one by one. The check uses the same site and
    /// username the login would be saved under, under the same lock.
    func add(site: String, username: String, password: String, now: Date = Date()) throws -> AddResult {
        try write(site: site, username: username, password: password, code: nil, now: now, createdAt: nil, replacing: false)
    }

    private func write(
        site rawSite: String,
        username rawUser: String,
        password: String,
        code: OneTimeCode?,
        now: Date,
        createdAt: Date?,
        replacing: Bool
    ) throws -> AddResult {
        guard let site = Self.host(from: rawSite) else {
            throw PasskeyError(code: "site", message: "Enter the site, such as amazon.com.")
        }
        let username = rawUser.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !password.isEmpty else {
            throw PasskeyError(code: "password", message: "Enter a password.")
        }
        lock.lock()
        defer { lock.unlock() }
        var records = try loadForChange()
        let index: Int
        if let found = records.firstIndex(where: { $0.site == site && $0.username == username }) {
            guard replacing else { return .exists(records[found]) }
            index = found
            records[index].updatedAt = now
        } else {
            index = records.count
            records.append(LoginRecord(id: UUID().uuidString, site: site, username: username, createdAt: createdAt ?? now, updatedAt: now, lastUsedAt: nil))
        }
        if code != nil { records[index].hasCode = true }
        let record = records[index]
        try write(password, account: Self.keychainAccount(record.id))
        if let code { try write(code.uri, account: Self.codeKeychainAccount(record.id)) }
        try saveLocked(records)
        return .added(record)
    }

    /// Edits a login. A nil password keeps the current one.
    @discardableResult
    func update(id: String, site rawSite: String, username rawUser: String, password: String?, now: Date = Date()) throws -> LoginRecord {
        guard let site = Self.host(from: rawSite) else {
            throw PasskeyError(code: "site", message: "Enter the site, such as amazon.com.")
        }
        lock.lock()
        defer { lock.unlock() }
        var records = try loadForChange()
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
            try write(password, account: Self.keychainAccount(id))
        }
        try saveLocked(records)
        return records[index]
    }

    /// Adds, replaces or (nil) removes a login's two-factor setup.
    @discardableResult
    func setCode(_ code: OneTimeCode?, id: String, now: Date = Date()) throws -> LoginRecord {
        lock.lock()
        defer { lock.unlock() }
        var records = try loadForChange()
        guard let index = records.firstIndex(where: { $0.id == id }) else {
            throw PasskeyError(code: "not_found", message: "That login is not on this iPhone.")
        }
        if let code {
            try write(code.uri, account: Self.codeKeychainAccount(id))
        } else {
            try remove(account: Self.codeKeychainAccount(id))
        }
        records[index].hasCode = code == nil ? nil : true
        records[index].updatedAt = now
        try saveLocked(records)
        return records[index]
    }

    /// Every login with its password, for a backup. Throws when the list or a
    /// password can't be read right now, such as while the iPhone is locked, so
    /// a backup never goes out quietly missing passwords. A login whose password
    /// is gone from the keychain for good is listed in `missing`.
    func allWithPasswords() throws -> VaultPasswords {
        lock.lock()
        defer { lock.unlock() }
        var result = VaultPasswords()
        for record in try loadForChange().sorted(by: Self.listOrder) {
            let password = try read(account: Self.keychainAccount(record.id))
            let code = try record.hasCode == true ? read(account: Self.codeKeychainAccount(record.id)) : nil
            if password == nil || (record.hasCode == true && code == nil) {
                result.missing.append(record)
            }
            if let password {
                let setup = try code.map { try OneTimeCode($0) }
                result.saved.append((record, password, setup))
            }
        }
        return result
    }

    /// Logins in the list whose password or two-factor setup is no longer in the
    /// keychain. iOS deletes these when the iPhone's passcode is turned off.
    func missingPasswords() -> [LoginRecord] {
        func isGone(_ account: String) -> Bool {
            SecItemCopyMatching(baseQuery(account: account) as CFDictionary, nil) == errSecItemNotFound
        }
        return list().filter { record in
            isGone(Self.keychainAccount(record.id))
                || (record.hasCode == true && isGone(Self.codeKeychainAccount(record.id)))
        }
    }

    func markUsed(id: String, now: Date = Date()) {
        lock.lock()
        defer { lock.unlock() }
        guard var records = try? loadForChange(),
              let index = records.firstIndex(where: { $0.id == id }) else { return }
        records[index].lastUsedAt = now
        try? saveLocked(records)
    }

    func delete(id: String) throws {
        lock.lock()
        defer { lock.unlock() }
        let records = try loadForChange()
        let remaining = records.filter { $0.id != id }
        guard remaining.count < records.count else {
            throw PasskeyError(code: "not_found", message: "That login is not on this iPhone.")
        }
        try remove(account: Self.keychainAccount(id))
        try remove(account: Self.codeKeychainAccount(id))
        try saveLocked(remaining)
    }

    // MARK: Sites

    /// "https://www.Amazon.com/ap/signin" -> "amazon.com". Also takes a bare
    /// host. Returns nil for text that is not a host. Passing a result back in
    /// gives the same result, so a site checked once is the site saved later.
    static func host(from raw: String) -> String? {
        // Text that would read as another site the second time is refused, such
        // as an escaped tab at the end, which the second pass would trim off.
        guard let site = readHost(raw), readHost(site) == site else { return nil }
        return site
    }

    private static func readHost(_ raw: String) -> String? {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !text.isEmpty else { return nil }
        if !text.contains("://") { text = "https://" + text }
        guard let host = URLComponents(string: text)?.host, !host.isEmpty,
              !host.unicodeScalars.contains(where: { $0.properties.isWhitespace || $0.properties.generalCategory == .control })
        else { return nil }
        // An escaped "%2F" or "%40" comes back decoded and would read as another
        // site the next time. Only an IPv6 address may hold a colon.
        guard !host.contains(where: { "%/\\@?#".contains($0) }), host.hasPrefix("[") || !host.contains(":") else { return nil }
        // Lowercased again: an escaped "%41" comes back as a capital A.
        var trimmed = host.lowercased()
        while trimmed.hasSuffix(".") { trimmed.removeLast() }
        // Never down to "com", which would match every .com site.
        while trimmed.hasPrefix("www."), trimmed.dropFirst(4).contains(".") { trimmed.removeFirst(4) }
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

    /// Throws when a list exists and can't be read. A change made on top of an
    /// unread list would replace every saved login with just the new one.
    private func loadForChange() throws -> [LoginRecord] {
        guard FileManager.default.fileExists(atPath: url.path) else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        do {
            return try decoder.decode([LoginRecord].self, from: Data(contentsOf: url))
        } catch {
            throw PasskeyError(code: "store", message: "The login list could not be read.")
        }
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

    /// Nil when the item is gone. Throws when it can't be read right now.
    private func read(account: String) throws -> String? {
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data, let text = String(data: data, encoding: .utf8) else {
            throw PasskeyError(code: "keychain", message: "A saved password could not be read (\(status)).")
        }
        return text
    }

    private func remove(account: String) throws {
        let status = SecItemDelete(baseQuery(account: account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw PasskeyError(code: "keychain", message: "The password could not be deleted (\(status)).")
        }
    }

    private func write(_ text: String, account: String) throws {
        let data = Data(text.utf8)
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

/// Puts saved logins and their two-factor codes in the QuickType bar above the
/// keyboard.
enum LoginIdentitySync {
    static func identities(from records: [LoginRecord]) -> [any ASCredentialIdentity] {
        records.flatMap { record -> [any ASCredentialIdentity] in
            let service = ASCredentialServiceIdentifier(identifier: record.site, type: .domain)
            var all: [any ASCredentialIdentity] = [
                ASPasswordCredentialIdentity(serviceIdentifier: service, user: record.username, recordIdentifier: record.id),
            ]
            if record.hasCode == true {
                all.append(ASOneTimeCodeCredentialIdentity(
                    serviceIdentifier: service,
                    label: record.username.isEmpty ? record.site : record.username,
                    recordIdentifier: record.id
                ))
            }
            return all
        }
    }

    static func save(_ record: LoginRecord) {
        change(removing: [], adding: [record])
    }

    /// Many at once, such as after an import.
    static func saveAll(_ records: [LoginRecord]) {
        change(removing: [], adding: records)
    }

    static func remove(_ record: LoginRecord) {
        change(removing: [record], adding: [])
    }

    /// The identity of a renamed login has to go before its new one is saved.
    static func replace(_ old: LoginRecord, with new: LoginRecord) {
        change(removing: [old], adding: [new])
    }

    private static func change(removing: [LoginRecord], adding: [LoginRecord]) {
        guard !removing.isEmpty || !adding.isEmpty else { return }
        ASCredentialIdentityStore.shared.getState { state in
            guard state.isEnabled else { return }
            Task {
                if !removing.isEmpty {
                    try? await ASCredentialIdentityStore.shared.removeCredentialIdentities(identities(from: removing))
                }
                if !adding.isEmpty {
                    try? await ASCredentialIdentityStore.shared.saveCredentialIdentities(identities(from: adding))
                }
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
        try await evaluate(reason: "Confirm it is you to use your password for \(site).")
    }

    static func evaluate(reason: String) async throws {
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        let policy = LAPolicy.deviceOwnerAuthentication
        var error: NSError?
        guard context.canEvaluatePolicy(policy, error: &error) else {
            throw PasskeyError(code: "uv", message: "Face ID or the device passcode is required to use a saved password.")
        }
        do {
            let ok = try await context.evaluatePolicy(policy, localizedReason: reason)
            guard ok else { throw PasskeyError(code: "uv", message: "Cancelled.") }
        } catch let error as PasskeyError {
            throw error
        } catch {
            throw PasskeyError(code: "uv", message: "Face ID or the device passcode is required to use a saved password.")
        }
    }
}
