import CryptoKit
import Foundation
import GRDB
import Security

/// Credential records sealed with AES-GCM. The 32-byte key lives in the Keychain
/// (`kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`, this device only) under the
/// fixed account `record-key`. Each record's additional data is its id.
/// The database file uses `NSFileProtectionComplete` and is excluded from backup.
public final class EncryptedCredentialStore {
    public let directory: URL
    private let database: DatabaseQueue
    private let key: SymmetricKey
    private let service: String

    public init(directory: URL, service: String = "last1.wallet.store") throws {
        self.directory = directory
        self.service = service
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let databaseURL = directory.appendingPathComponent("credentials.sqlite")
        self.key = try Self.loadOrCreateKey(service: service, account: Self.recordKeyAccount, databaseURL: databaseURL)
        do {
            self.database = try DatabaseQueue(path: databaseURL.path)
        } catch let error as WalletError {
            throw error
        } catch {
            throw WalletError(code: "store_unreadable", message: "The credential database could not be opened.")
        }
        try Self.protect(databaseURL)
        try Self.protect(directory)
        var excluded = URLResourceValues()
        excluded.isExcludedFromBackup = true
        var mutableDirectory = directory
        try mutableDirectory.setResourceValues(excluded)
        var mutableDatabase = databaseURL
        try mutableDatabase.setResourceValues(excluded)
        do {
            try database.write { db in
                try db.create(table: "sealed", ifNotExists: true) { table in
                    table.primaryKey("id", .text)
                    table.column("combined", .blob).notNull()
                }
            }
        } catch let error as WalletError {
            throw error
        } catch {
            throw WalletError(code: "store_unreadable", message: "The credential database could not be opened.")
        }
    }

    public func put(id: String, plaintext: Data) throws {
        let sealed: AES.GCM.SealedBox
        do {
            sealed = try AES.GCM.seal(plaintext, using: key, authenticating: Data(id.utf8))
        } catch {
            throw WalletError(code: "malformed", message: "could not seal the record")
        }
        guard let combined = sealed.combined else {
            throw WalletError(code: "malformed", message: "could not seal the record")
        }
        do {
            try database.write { db in
                try db.execute(
                    sql: "INSERT INTO sealed (id, combined) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET combined = excluded.combined",
                    arguments: [id, combined]
                )
            }
        } catch let error as WalletError {
            throw error
        } catch {
            throw WalletError(code: "store_unreadable", message: "The credential database could not be written.")
        }
    }

    public func get(id: String) throws -> Data? {
        let combined: Data?
        do {
            combined = try database.read { db -> Data? in
                try Data.fetchOne(db, sql: "SELECT combined FROM sealed WHERE id = ?", arguments: [id])
            }
        } catch let error as WalletError {
            throw error
        } catch {
            throw WalletError(code: "store_unreadable", message: "The credential database could not be read.")
        }
        guard let combined else { return nil }
        do {
            let box = try AES.GCM.SealedBox(combined: combined)
            return try AES.GCM.open(box, using: key, authenticating: Data(id.utf8))
        } catch {
            throw WalletError(code: "decrypt_failed", message: "record could not be opened")
        }
    }

    @_spi(Testing)
    public func recordKeyForTesting() -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    @_spi(Testing)
    public func rewriteRecordIDForTesting(from old: String, to new: String) throws {
        try database.write { db in
            try db.execute(sql: "UPDATE sealed SET id = ? WHERE id = ?", arguments: [new, old])
        }
    }

    #if DEBUG
    @_spi(Testing)
    public func corruptRecordForTesting(id: String) throws {
        try database.write { db in
            guard var combined = try Data.fetchOne(db, sql: "SELECT combined FROM sealed WHERE id = ?", arguments: [id]) else {
                throw WalletError(code: "not_found", message: "record is missing")
            }
            guard !combined.isEmpty else {
                throw WalletError(code: "malformed", message: "record is empty")
            }
            combined[combined.count / 2] ^= 0xFF
            try db.execute(sql: "UPDATE sealed SET combined = ? WHERE id = ?", arguments: [combined, id])
        }
    }
    #endif

    public static let recordKeyAccount = "record-key"

    public var databaseURL: URL {
        directory.appendingPathComponent("credentials.sqlite")
    }

    private static func loadOrCreateKey(service: String, account: String, databaseURL: URL) throws -> SymmetricKey {
        let query = keyQuery(service: service, account: account)
        var copy = query
        copy[kSecReturnData as String] = true
        copy[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(copy as CFDictionary, &item)
        if status == errSecSuccess {
            guard let data = item as? Data, data.count == 32 else {
                throw WalletError(code: "decrypt_failed", message: "record key could not be read")
            }
            return SymmetricKey(data: data)
        }
        if status != errSecItemNotFound {
            throw WalletError(code: "keychain", message: "could not read the record key (\(status))")
        }
        if FileManager.default.fileExists(atPath: databaseURL.path) {
            throw WalletError(code: "decrypt_failed", message: "record key is missing for an existing store")
        }
        let created = randomBytes(32)
        var add = query
        add[kSecValueData as String] = created
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        add[kSecAttrSynchronizable as String] = false
        let added = SecItemAdd(add as CFDictionary, nil)
        guard added == errSecSuccess else {
            throw WalletError(code: "keychain", message: "could not store the record key (\(added))")
        }
        return SymmetricKey(data: created)
    }

    private static func keyQuery(service: String, account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    private static func protect(_ url: URL) throws {
        try FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: url.path)
    }
}

/// On-disk cache for fetched status-list JWTs.
/// Files use complete-until-first-user-authentication so a verifier can read them after the
/// first unlock. Credential records stay on `NSFileProtectionComplete`.
public final class StatusListCacheStore {
    public static let fileProtection = FileProtectionType.completeUntilFirstUserAuthentication
    public let directory: URL

    public init(directory: URL) throws {
        self.directory = directory
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try Self.protect(directory)
        var excluded = URLResourceValues()
        excluded.isExcludedFromBackup = true
        var mutable = directory
        try mutable.setResourceValues(excluded)
    }

    public func write(uri: String, token: String) throws {
        let file = directory.appendingPathComponent(sha256Base64URL(Data(uri.utf8)))
        try Data(token.utf8).write(to: file, options: .atomic)
        try Self.protect(file)
    }

    private static func protect(_ url: URL) throws {
        try FileManager.default.setAttributes([.protectionKey: fileProtection], ofItemAtPath: url.path)
    }
}
