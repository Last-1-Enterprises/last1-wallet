import Foundation
import Security

struct PasskeyEnvironment: Equatable, Sendable {
    var directory: URL
    var secItemService: String
    var keychainAccessGroup: String?

    static var live: PasskeyEnvironment {
        let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: PasskeySharing.appGroup
        )
        let base = container
            ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("Last1Wallet", isDirectory: true)
        return PasskeyEnvironment(
            directory: base.appendingPathComponent("Passkeys", isDirectory: true),
            secItemService: PasskeySharing.secItemService,
            keychainAccessGroup: PasskeySharing.keychainAccessGroup
        )
    }

    var recordsURL: URL {
        directory.appendingPathComponent(PasskeySharing.metadataFileName)
    }
}

/// Shared passkey metadata (app group file) and private-key blobs (shared keychain).
final class PasskeyStore: @unchecked Sendable {
    private let lock = NSLock()
    let environment: PasskeyEnvironment

    init(environment: PasskeyEnvironment = .live) {
        self.environment = environment
    }

    func list() throws -> [PasskeyRecord] {
        lock.lock()
        defer { lock.unlock() }
        return try loadLocked()
    }

    func record(credentialID: Data) throws -> PasskeyRecord? {
        try list().first { $0.credentialID == credentialID }
    }

    func records(relyingPartyID: String, allowedCredentialIDs: [Data]) throws -> [PasskeyRecord] {
        try list().filter { record in
            record.relyingPartyID == relyingPartyID
                && (allowedCredentialIDs.isEmpty || allowedCredentialIDs.contains(record.credentialID))
        }
    }

    func insert(_ record: PasskeyRecord, keyBlob: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        var records = try loadLocked()
        if records.contains(where: { $0.credentialID == record.credentialID }) {
            throw PasskeyError(code: "exists", message: "A passkey with this credential id already exists.")
        }
        try writeKeychain(account: record.id, data: keyBlob)
        records.append(record)
        do {
            try saveLocked(records)
        } catch {
            try? deleteKeychain(account: record.id)
            throw error
        }
    }

    func updateDisplayName(credentialID: Data, displayName: String) throws {
        lock.lock()
        defer { lock.unlock() }
        var records = try loadLocked()
        guard let index = records.firstIndex(where: { $0.credentialID == credentialID }) else {
            throw PasskeyError(code: "not_found", message: "That passkey is not on this device.")
        }
        records[index].displayName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        try saveLocked(records)
    }

    func incrementSignCount(credentialID: Data) throws -> UInt32 {
        lock.lock()
        defer { lock.unlock() }
        var records = try loadLocked()
        guard let index = records.firstIndex(where: { $0.credentialID == credentialID }) else {
            throw PasskeyError(code: "not_found", message: "That passkey is not on this device.")
        }
        let next = records[index].signCount &+ 1
        records[index].signCount = next
        try saveLocked(records)
        return next
    }

    func delete(credentialID: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        var records = try loadLocked()
        let remaining = records.filter { $0.credentialID != credentialID }
        guard remaining.count < records.count else {
            throw PasskeyError(code: "not_found", message: "That passkey is not on this device.")
        }
        try deleteKeychain(account: PasskeyRecord.identifier(credentialID))
        records = remaining
        try saveLocked(records)
    }

    func keyBlob(credentialID: Data) throws -> Data {
        try readKeychain(account: PasskeyRecord.identifier(credentialID))
    }

    /// Passkeys for the backup, each with its key. Secure Enclave ones are left
    /// out because their keys can't leave this iPhone. Throws when the list or a
    /// key can't be read right now, such as while the iPhone is locked, so a
    /// backup never goes out quietly without them. A passkey whose key is gone
    /// from the keychain for good is in `missing`.
    func allForBackup() throws -> (saved: [(record: PasskeyRecord, key: Data)], missing: [PasskeyRecord]) {
        var saved: [(record: PasskeyRecord, key: Data)] = []
        var missing: [PasskeyRecord] = []
        for record in try list() where record.isBackedUp {
            if let key = try readKeychainIfPresent(account: record.id) {
                saved.append((record, key))
            } else {
                missing.append(record)
            }
        }
        return (saved, missing)
    }

    /// Puts a passkey from a backup back. False when it is already here.
    func restore(_ record: PasskeyRecord, key: Data) throws -> Bool {
        guard try self.record(credentialID: record.credentialID) == nil else { return false }
        // Deleting the app removes the list but iOS keeps keychain items, so a
        // reinstall can find this passkey's old key still there.
        try deleteKeychain(account: record.id)
        try insert(record, keyBlob: key)
        return true
    }

    func reset() {
        lock.lock()
        defer { lock.unlock() }
        let query = baseQuery(account: nil)
        SecItemDelete(query as CFDictionary)
        try? FileManager.default.removeItem(at: environment.directory)
    }

    private func loadLocked() throws -> [PasskeyRecord] {
        let url = environment.recordsURL
        guard FileManager.default.fileExists(atPath: url.path) else { return [] }
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw PasskeyError(code: "store", message: "The passkey list could not be read.")
        }
        do {
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .secondsSince1970
            return try decoder.decode([PasskeyRecord].self, from: data)
        } catch {
            throw PasskeyError(code: "store", message: "The passkey list could not be read.")
        }
    }

    private func saveLocked(_ records: [PasskeyRecord]) throws {
        try FileManager.default.createDirectory(at: environment.directory, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var directory = environment.directory
        try? directory.setResourceValues(values)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        encoder.outputFormatting = [.sortedKeys]
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        let data: Data
        do {
            data = try encoder.encode(records)
            _ = try decoder.decode([PasskeyRecord].self, from: data)
        } catch {
            throw PasskeyError(code: "store", message: "The passkey list could not be saved.")
        }
        try data.write(to: environment.recordsURL, options: .atomic)
    }

    private func writeKeychain(account: String, data: Data) throws {
        var query = baseQuery(account: account)
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        query[kSecAttrSynchronizable as String] = false
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw PasskeyError(code: "keychain", message: "The passkey could not be stored (\(status)).")
        }
    }

    private func readKeychain(account: String) throws -> Data {
        guard let data = try? readKeychainIfPresent(account: account) else {
            throw PasskeyError(code: "not_found", message: "The passkey key is not in the keychain.")
        }
        return data
    }

    /// Nil when the item is gone. Throws when it exists but can't be read now.
    private func readKeychainIfPresent(account: String) throws -> Data? {
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw PasskeyError(code: "keychain", message: "A passkey can't be read right now (\(status)).")
        }
        return data
    }

    private func deleteKeychain(account: String) throws {
        let query = baseQuery(account: account)
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw PasskeyError(code: "keychain", message: "The passkey could not be deleted (\(status)).")
        }
    }

    private func baseQuery(account: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: environment.secItemService,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let account {
            query[kSecAttrAccount as String] = account
        }
        if let group = environment.keychainAccessGroup, !group.isEmpty {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }
}
