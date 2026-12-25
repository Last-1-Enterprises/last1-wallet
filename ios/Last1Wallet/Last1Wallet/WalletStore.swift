import Foundation
import Last1WalletCore
import Security

struct WalletEnvironment: Equatable {
    var root: URL
    var holderService: String
    var storeService: String
    var backupService: String

    static var live: WalletEnvironment {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return WalletEnvironment(
            root: base.appendingPathComponent("Last1Wallet", isDirectory: true),
            holderService: "last1.wallet.holder",
            storeService: "last1.wallet.store",
            backupService: "last1.wallet.backup"
        )
    }

    var storeDirectory: URL { root.appendingPathComponent("store", isDirectory: true) }
    var exportDirectory: URL { root.appendingPathComponent("export", isDirectory: true) }
    var setupURL: URL { storeDirectory.appendingPathComponent("setup.json") }
    var databaseURL: URL { storeDirectory.appendingPathComponent("credentials.sqlite") }
    var backupURL: URL { exportDirectory.appendingPathComponent("backup-bundle.json") }
    var verifierAudienceURL: URL { storeDirectory.appendingPathComponent("verifier-aud.txt") }
    var statusCacheURL: URL { storeDirectory.appendingPathComponent("status-cache.json") }
    var backupHealthURL: URL { storeDirectory.appendingPathComponent("backup-health.json") }
}

enum SetupRead: Equatable {
    case missing
    case unreadable
    case ready(SetupRecord)
}

struct SetupRecord: Codable, Equatable {
    var id: String
    var recovery: String
    var deviceKeyId: String
    var keyBackend: String
}

/// Older setup files have no id. Decode that field as optional so those wallets still open.
private struct SetupRecordFile: Decodable {
    var id: String?
    var recovery: String
    var deviceKeyId: String
    var keyBackend: String
}

enum WalletFiles {
    static func reset(_ environment: WalletEnvironment) {
        for service in [environment.holderService, environment.storeService, environment.backupService] {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecUseDataProtectionKeychain as String: true,
            ]
            SecItemDelete(query as CFDictionary)
        }
        try? FileManager.default.removeItem(at: environment.root)
    }

    static func readSetup(_ environment: WalletEnvironment) -> SetupRead {
        let url = environment.setupURL
        guard FileManager.default.fileExists(atPath: url.path) else { return .missing }
        guard let data = try? Data(contentsOf: url),
              let file = try? JSONDecoder().decode(SetupRecordFile.self, from: data),
              file.recovery == "bip39",
              !file.deviceKeyId.isEmpty else {
            return .unreadable
        }
        var record = SetupRecord(
            id: file.id?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "",
            recovery: file.recovery,
            deviceKeyId: file.deviceKeyId,
            keyBackend: file.keyBackend
        )
        if record.id.isEmpty {
            record.id = UUID().uuidString
            do {
                try writeSetup(record, environment: environment)
            } catch {
                return .unreadable
            }
        }
        return .ready(record)
    }

    static func writeSetup(_ record: SetupRecord, environment: WalletEnvironment) throws {
        try FileManager.default.createDirectory(at: environment.storeDirectory, withIntermediateDirectories: true)
        let data = try JSONEncoder().encode(record)
        try data.write(to: environment.setupURL, options: .atomic)
    }

    enum BackupWrite {
        /// Fail if a bundle is already on disk. Used by a new setup.
        case createNew
        /// Replace the bundle this wallet already owns. Used when credentials change.
        case replaceOwned
    }

    static func writeBackup(_ bundle: BackupBundle, environment: WalletEnvironment, mode: BackupWrite) throws {
        if mode == .createNew, backupExists(environment) {
            throw WalletError(code: "wallet_exists", message: "A backup is already on this device. Setup will not replace it.")
        }
        try FileManager.default.createDirectory(at: environment.root, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: environment.storeDirectory, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: environment.exportDirectory, withIntermediateDirectories: true)
        try markExcludedFromBackup(environment.root, excluded: false)
        try markExcludedFromBackup(environment.storeDirectory, excluded: true)
        try markExcludedFromBackup(environment.exportDirectory, excluded: false)
        let data = try JSONSerialization.data(withJSONObject: backupBundleObject(bundle), options: [.sortedKeys])
        let temporary = try makeProtectedTemp(in: environment.storeDirectory)
        do {
            let handle = try FileHandle(forWritingTo: temporary)
            try handle.write(contentsOf: data)
            try handle.close()
            if backupExists(environment), mode == .replaceOwned {
                _ = try FileManager.default.replaceItemAt(environment.backupURL, withItemAt: temporary)
            } else if backupExists(environment) {
                try? FileManager.default.removeItem(at: temporary)
                throw WalletError(code: "wallet_exists", message: "A backup is already on this device. Setup will not replace it.")
            } else {
                try FileManager.default.moveItem(at: temporary, to: environment.backupURL)
            }
        } catch {
            try? FileManager.default.removeItem(at: temporary)
            throw error
        }
        do {
            try markExcludedFromBackup(environment.backupURL, excluded: false)
            try FileManager.default.setAttributes(
                [.protectionKey: FileProtectionType.complete],
                ofItemAtPath: environment.backupURL.path
            )
        } catch {
            if mode == .createNew {
                try? FileManager.default.removeItem(at: environment.backupURL)
            }
            throw error
        }
    }

    static func removeCreatedStore(_ environment: WalletEnvironment) {
        try? FileManager.default.removeItem(at: environment.setupURL)
        try? FileManager.default.removeItem(at: environment.databaseURL)
        try? FileManager.default.removeItem(at: environment.storeDirectory.appendingPathComponent("credentials.sqlite-wal"))
        try? FileManager.default.removeItem(at: environment.storeDirectory.appendingPathComponent("credentials.sqlite-shm"))
        if let contents = try? FileManager.default.contentsOfDirectory(at: environment.storeDirectory, includingPropertiesForKeys: nil), contents.isEmpty {
            try? FileManager.default.removeItem(at: environment.storeDirectory)
        }
    }

    /// Deletes `.backup-bundle.*.json` left by an interrupted write. The finished `backup-bundle.json` stays.
    static func removeStaleBackupTemps(_ environment: WalletEnvironment) {
        for directory in [environment.storeDirectory, environment.exportDirectory] {
            guard let names = try? FileManager.default.contentsOfDirectory(atPath: directory.path) else { continue }
            for name in names where isStaleBackupTemp(name) {
                try? FileManager.default.removeItem(at: directory.appendingPathComponent(name))
            }
        }
    }

    static func isStaleBackupTemp(_ name: String) -> Bool {
        name.hasPrefix(".backup-bundle.") && name.hasSuffix(".json")
    }

    static func makeProtectedTemp(in directory: URL) throws -> URL {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try markExcludedFromBackup(directory, excluded: true)
        let url = directory.appendingPathComponent(".backup-bundle.\(UUID().uuidString).json")
        guard FileManager.default.createFile(
            atPath: url.path,
            contents: nil,
            attributes: [.protectionKey: FileProtectionType.complete]
        ) else {
            throw WalletError(code: "malformed", message: "The backup file could not be prepared.")
        }
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var copy = url
        try copy.setResourceValues(values)
        return url
    }

    static func removeCreatedBackup(_ environment: WalletEnvironment) {
        try? FileManager.default.removeItem(at: environment.backupURL)
    }

    static func databaseExists(_ environment: WalletEnvironment) -> Bool {
        FileManager.default.fileExists(atPath: environment.databaseURL.path)
    }

    static func backupExists(_ environment: WalletEnvironment) -> Bool {
        FileManager.default.fileExists(atPath: environment.backupURL.path)
    }

    /// A database, a setup file, or a backup bundle is on disk. Keychain items next to those files are not orphans.
    static func protectsStoredWallet(_ environment: WalletEnvironment) -> Bool {
        databaseExists(environment) || backupExists(environment) || readSetup(environment) != .missing
    }

    static func clearOrphanKeychainItems(_ environment: WalletEnvironment) throws {
        guard !protectsStoredWallet(environment) else {
            throw WalletError(code: "wallet_exists", message: "A wallet is already on this device. Setup will not replace it.")
        }
        deleteRecordKey(environment)
        discardLegacyPasskeyState(environment)
        deleteDeviceUnlock(environment)
        deleteServiceItems(environment.holderService)
        BackupKeyStore.delete(service: environment.backupService)
    }

    static func deleteServiceItems(_ service: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecUseDataProtectionKeychain as String: true,
        ]
        SecItemDelete(query as CFDictionary)
    }

    static func recordKeyExists(_ environment: WalletEnvironment) -> Bool {
        var query = recordKeyQuery(environment)
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }

    static func hasExistingStoreOrRecordKey(_ environment: WalletEnvironment) -> Bool {
        databaseExists(environment) || recordKeyExists(environment)
    }

    static func deleteRecordKey(_ environment: WalletEnvironment) {
        SecItemDelete(recordKeyQuery(environment) as CFDictionary)
    }

    static func copyRecordKey(_ environment: WalletEnvironment) throws -> Data {
        var query = recordKeyQuery(environment)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data, data.count == 32 else {
            throw WalletError(code: "decrypt_failed", message: "The store key could not be read.")
        }
        return data
    }

    static func matchOrRestoreRecordKey(_ key: Data, _ environment: WalletEnvironment) throws {
        guard key.count == 32 else {
            throw WalletError(code: "decrypt_failed", message: "The unlock key did not unwrap the store key.")
        }
        if recordKeyExists(environment) {
            let current = try copyRecordKey(environment)
            guard current == key else {
                throw WalletError(code: "decrypt_failed", message: "The unlock key did not match the store key.")
            }
            return
        }
        var add = recordKeyQuery(environment)
        add[kSecValueData as String] = key
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        add[kSecAttrSynchronizable as String] = false
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw WalletError(code: "keychain", message: "could not restore the store key (\(status))")
        }
    }

    /// Drops the old platform-passkey PRF wraps. Credentials, the backup file,
    /// the store key, and the 24-word seed stay. The passkey in a password
    /// manager is not deleted.
    static func discardLegacyPasskeyState(_ environment: WalletEnvironment) {
        deletePasskeyWrap(environment)
        deleteBackupKeyWrap(environment)
    }

    static func deletePasskeyWrap(_ environment: WalletEnvironment) {
        SecItemDelete(passkeyWrapQuery(environment) as CFDictionary)
    }

    static func deleteDeviceUnlock(_ environment: WalletEnvironment) {
        SecItemDelete(deviceUnlockWrapQuery(environment) as CFDictionary)
        DeviceUnlockKeyStore(service: environment.storeService).delete()
    }

    static func deviceUnlockWrapExists(_ environment: WalletEnvironment) -> Bool {
        var query = deviceUnlockWrapQuery(environment)
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }

    static func loadDeviceUnlockWrap(_ environment: WalletEnvironment) throws -> DeviceUnlockWrappedRecordKey? {
        var query = deviceUnlockWrapQuery(environment)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw WalletError(code: "keychain", message: "could not read the Face ID unlock wrap (\(status))")
        }
        do {
            return try JSONDecoder().decode(DeviceUnlockWrappedRecordKey.self, from: data)
        } catch {
            throw WalletError(code: "device_unlock", message: "The stored Face ID unlock wrap could not be read.")
        }
    }

    static func saveDeviceUnlockWrap(_ wrapped: DeviceUnlockWrappedRecordKey, _ environment: WalletEnvironment) throws {
        let data = try JSONEncoder().encode(wrapped)
        let query = deviceUnlockWrapQuery(environment)
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        add[kSecAttrSynchronizable as String] = false
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw WalletError(code: "keychain", message: "could not store the Face ID unlock wrap (\(status))")
        }
    }

    private static func deviceUnlockWrapQuery(_ environment: WalletEnvironment) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: environment.storeService,
            kSecAttrAccount as String: DeviceUnlock.wrapAccount,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    static func saveBackupKeyWrap(_ wrapped: PasskeyWrappedBackupKey, _ environment: WalletEnvironment) throws {
        let data = try JSONEncoder().encode(wrapped)
        let query = backupKeyWrapQuery(environment)
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        add[kSecAttrSynchronizable as String] = false
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw WalletError(code: "keychain", message: "could not store the backup key wrap (\(status))")
        }
    }

    static func loadBackupKeyWrap(_ environment: WalletEnvironment) throws -> PasskeyWrappedBackupKey? {
        var query = backupKeyWrapQuery(environment)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw WalletError(code: "keychain", message: "could not read the backup key wrap (\(status))")
        }
        do {
            return try JSONDecoder().decode(PasskeyWrappedBackupKey.self, from: data)
        } catch {
            throw WalletError(code: "passkey_wrap", message: "The stored backup key wrap could not be read.")
        }
    }

    static func deleteBackupKeyWrap(_ environment: WalletEnvironment) {
        SecItemDelete(backupKeyWrapQuery(environment) as CFDictionary)
    }

    static func loadBackupHealth(_ environment: WalletEnvironment) -> BackupHealthRecord? {
        guard let data = try? Data(contentsOf: environment.backupHealthURL) else { return nil }
        return try? JSONDecoder().decode(BackupHealthRecord.self, from: data)
    }

    static func saveBackupHealth(_ record: BackupHealthRecord, environment: WalletEnvironment) throws {
        try FileManager.default.createDirectory(at: environment.storeDirectory, withIntermediateDirectories: true)
        try markExcludedFromBackup(environment.storeDirectory, excluded: true)
        try JSONEncoder().encode(record).write(to: environment.backupHealthURL, options: .atomic)
    }

    private static func backupKeyWrapQuery(_ environment: WalletEnvironment) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: environment.backupService,
            kSecAttrAccount as String: PasskeyBackupKeyWrap.account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    static func passkeyWrapExists(_ environment: WalletEnvironment) -> Bool {
        var query = passkeyWrapQuery(environment)
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }

    static func loadPasskeyWrap(_ environment: WalletEnvironment) throws -> PasskeyWrappedRecordKey? {
        var query = passkeyWrapQuery(environment)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw WalletError(code: "keychain", message: "could not read the passkey wrap (\(status))")
        }
        do {
            return try JSONDecoder().decode(PasskeyWrappedRecordKey.self, from: data)
        } catch {
            throw WalletError(code: "passkey_wrap", message: "The stored passkey wrap could not be read.")
        }
    }

    static func savePasskeyWrap(_ wrapped: PasskeyWrappedRecordKey, _ environment: WalletEnvironment) throws {
        let data = try JSONEncoder().encode(wrapped)
        let query = passkeyWrapQuery(environment)
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        add[kSecAttrSynchronizable as String] = false
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw WalletError(code: "keychain", message: "could not store the passkey wrap (\(status))")
        }
    }

    private static func passkeyWrapQuery(_ environment: WalletEnvironment) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: environment.storeService,
            kSecAttrAccount as String: PasskeyRecordKeyWrap.account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    private static func recordKeyQuery(_ environment: WalletEnvironment) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: environment.storeService,
            kSecAttrAccount as String: EncryptedCredentialStore.recordKeyAccount,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    static func verifierAudience(_ environment: WalletEnvironment) throws -> String {
        if let text = try? String(contentsOf: environment.verifierAudienceURL, encoding: .utf8) {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }
        let created = VerifierRequestBook.randomIdentifier()
        try FileManager.default.createDirectory(at: environment.storeDirectory, withIntermediateDirectories: true)
        try markExcludedFromBackup(environment.storeDirectory, excluded: true)
        try created.write(to: environment.verifierAudienceURL, atomically: true, encoding: .utf8)
        return created
    }

    static func loadStatusCache(_ environment: WalletEnvironment) -> StoredStatusCache {
        guard let data = try? Data(contentsOf: environment.statusCacheURL),
              let rows = try? JSONDecoder().decode([String: StatusCacheRecord].self, from: data) else {
            return StoredStatusCache(entries: [:], checkedAt: [:])
        }
        var entries: [String: StatusCacheEntry] = [:]
        var checkedAt: [String: Int] = [:]
        for (uri, row) in rows {
            entries[uri] = StatusCacheEntry(token: row.token, fetchedAt: row.fetchedAt, maxAge: row.maxAge)
            if let lastCheckedAt = row.lastCheckedAt {
                checkedAt[uri] = lastCheckedAt
            }
        }
        return StoredStatusCache(entries: entries, checkedAt: checkedAt)
    }

    static func saveStatusCache(_ entries: [String: StatusCacheEntry], checkedAt: [String: Int] = [:], environment: WalletEnvironment) throws {
        var rows: [String: StatusCacheRecord] = [:]
        for (uri, entry) in entries {
            rows[uri] = StatusCacheRecord(token: entry.token, fetchedAt: entry.fetchedAt, maxAge: entry.maxAge, lastCheckedAt: checkedAt[uri])
        }
        try FileManager.default.createDirectory(at: environment.storeDirectory, withIntermediateDirectories: true)
        try markExcludedFromBackup(environment.storeDirectory, excluded: true)
        let data = try JSONEncoder().encode(rows)
        try data.write(to: environment.statusCacheURL, options: .atomic)
    }

    private static func markExcludedFromBackup(_ url: URL, excluded: Bool) throws {
        var values = URLResourceValues()
        values.isExcludedFromBackup = excluded
        var copy = url
        try copy.setResourceValues(values)
    }
}

struct StoredStatusCache: Equatable {
    var entries: [String: StatusCacheEntry]
    var checkedAt: [String: Int]
}

struct StatusCacheRecord: Codable {
    var token: String
    var fetchedAt: Int
    var maxAge: Int
    var lastCheckedAt: Int?
}

struct BackupHealthRecord: Codable, Equatable {
    var savedAt: Int
    var credentialIDs: [String]
    /// Missing in records written before backups carried AutoFill profiles.
    var includesProfiles: Bool?
}

enum BackupKeyStore {
    static let account = "bip39-seed"

    static func save(seed: Data, service: String) throws {
        guard seed.count == 64 else {
            throw WalletError(code: "malformed", message: "backup seed must be 64 bytes")
        }
        var add = baseQuery(service: service)
        add[kSecValueData as String] = seed
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        add[kSecAttrSynchronizable as String] = false
        let status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecDuplicateItem {
            throw WalletError(code: "wallet_exists", message: "A backup key is already on this device. Setup will not replace it.")
        }
        guard status == errSecSuccess else {
            throw WalletError(code: "keychain", message: "could not store the backup key (\(status))")
        }
    }

    static func load(service: String) throws -> Data {
        var query = baseQuery(service: service)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data, data.count == 64 else {
            throw WalletError(code: "not_found", message: "The backup key is not on this device.")
        }
        return data
    }

    static func exists(service: String) -> Bool {
        var query = baseQuery(service: service)
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }

    static func delete(service: String) {
        SecItemDelete(baseQuery(service: service) as CFDictionary)
    }

    static func attributes(service: String) throws -> [String: Any] {
        var query = baseQuery(service: service)
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let attributes = item as? [String: Any] else {
            throw WalletError(code: "not_found", message: "The backup key is not on this device.")
        }
        return attributes
    }

    private static func baseQuery(service: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }
}

@MainActor
final class CredentialRecordStore {
    static let recordID = "credentials"
    private let encrypted: EncryptedCredentialStore

    init(environment: WalletEnvironment) throws {
        encrypted = try EncryptedCredentialStore(directory: environment.storeDirectory, service: environment.storeService)
    }

    func load() throws -> [StoredCredential] {
        guard let data = try encrypted.get(id: Self.recordID) else { return [] }
        do {
            return try JSONDecoder().decode([StoredCredential].self, from: data)
        } catch let error as WalletError {
            throw error
        } catch {
            throw WalletError(code: "store_unreadable", message: "The credential store could not be read.")
        }
    }

    func save(_ records: [StoredCredential]) throws {
        let data = try JSONEncoder().encode(records)
        try encrypted.put(id: Self.recordID, plaintext: data)
    }

    func loadBatches() throws -> [CredentialBatch] {
        guard let data = try encrypted.get(id: Self.batchRecordID) else { return [] }
        do {
            return try decodeCredentialBatches(data)
        } catch let error as WalletError {
            throw error
        } catch {
            throw WalletError(code: "store_unreadable", message: "The credential store could not be read.")
        }
    }

    func saveBatches(_ batches: [CredentialBatch]) throws {
        try encrypted.put(id: Self.batchRecordID, plaintext: try encodeCredentialBatches(batches))
    }

    static let batchRecordID = "batches"
    static let batchOwnersRecordID = "batch-owners"

    /// Which Last1 ID account each identity batch was issued to, by batch id.
    /// Batches saved before accounts were tracked have no entry.
    func loadBatchOwners() -> [String: IdentityBatchOwner] {
        guard let data = try? encrypted.get(id: Self.batchOwnersRecordID),
              let owners = try? JSONDecoder().decode([String: IdentityBatchOwner].self, from: data) else {
            return [:]
        }
        return owners
    }

    func saveBatchOwners(_ owners: [String: IdentityBatchOwner]) throws {
        try encrypted.put(id: Self.batchOwnersRecordID, plaintext: try JSONEncoder().encode(owners))
    }

    static let recoveryRecordID = "recovery"

    /// Unlike received events, this has no other copy on the iPhone. An
    /// unreadable record is an error, never an empty one.
    func loadRecovery() throws -> RecoveryState {
        guard let data = try encrypted.get(id: Self.recoveryRecordID) else { return RecoveryState() }
        guard let state = try? JSONDecoder().decode(RecoveryState.self, from: data) else {
            throw WalletError(code: "store_unreadable", message: "The credential store could not be read.")
        }
        return state
    }

    func saveRecovery(_ state: RecoveryState) throws {
        try encrypted.put(id: Self.recoveryRecordID, plaintext: try JSONEncoder().encode(state))
    }

    static let receivedEventsRecordID = "received-events"

    /// Received trust events by Last1 ID identity id. A copy of what Last1 ID
    /// holds, so an unreadable one is treated as not fetched yet.
    func loadReceivedEvents() -> [String: SavedReceivedEvents] {
        guard let data = try? encrypted.get(id: Self.receivedEventsRecordID),
              let saved = try? JSONDecoder().decode([String: SavedReceivedEvents].self, from: data) else {
            return [:]
        }
        return saved
    }

    func saveReceivedEvents(_ saved: [String: SavedReceivedEvents]) throws {
        try encrypted.put(id: Self.receivedEventsRecordID, plaintext: try JSONEncoder().encode(saved))
    }
}

/// The Last1 ID account an identity credential belongs to. The label is kept
/// so the credential still shows whose it is after signing out of the account.
struct IdentityBatchOwner: Codable, Equatable, Sendable {
    var identityId: String
    var label: String
}

func holderKeyCount(service: String) -> Int {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecUseDataProtectionKeychain as String: true,
        kSecMatchLimit as String: kSecMatchLimitAll,
        kSecReturnAttributes as String: true,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return 0 }
    guard status == errSecSuccess, let rows = item as? [[String: Any]] else { return -1 }
    return rows.count
}
