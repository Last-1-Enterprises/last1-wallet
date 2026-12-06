import CryptoKit
import Foundation

public let pbkdf2SHA256Iterations = 600_000
private let vaultInfo = "last1-wallet-vault-v2"

public protocol VaultBlobStore: AnyObject {
    func read() throws -> String?
    func write(_ blob: String) throws
    func wipe() throws
}

public final class MemoryVaultStore: VaultBlobStore {
    private var blob: String?

    public init() {}

    public func read() throws -> String? { blob }

    public func write(_ blob: String) throws { self.blob = blob }

    public func wipe() throws { blob = nil }
}

public func vaultAdditionalData(version: Int, kdf: String, salt: String, iterations: Int?) -> Data {
    let json: String
    if let iterations {
        json = #"{"v":\#(version),"kdf":"\#(kdf)","salt":"\#(salt)","iterations":\#(iterations)}"#
    } else {
        json = #"{"v":\#(version),"kdf":"\#(kdf)","salt":"\#(salt)"}"#
    }
    return Data(json.utf8)
}

public final class EncryptedVault {
    private enum Source {
        case passphrase(String)
        case prf(Data)
    }

    private let source: Source
    private let store: VaultBlobStore
    private var cachedSalt: Data?
    private var cachedKey: SymmetricKey?

    private init(source: Source, store: VaultBlobStore) {
        self.source = source
        self.store = store
    }

    public static func createWithPassphrase(_ store: VaultBlobStore, passphrase: String) throws -> EncryptedVault {
        try refuseExisting(store, replacement: "replaceWithPassphrase")
        guard passphrase.count >= 8 else { throw WalletError(code: "malformed", message: "passphrase is too short") }
        let vault = EncryptedVault(source: .passphrase(passphrase), store: store)
        try vault.save(records: [])
        return vault
    }

    public static func openWithPassphrase(_ store: VaultBlobStore, passphrase: String) throws -> EncryptedVault {
        let vault = EncryptedVault(source: .passphrase(passphrase), store: store)
        _ = try vault.load()
        return vault
    }

    public static func replaceWithPassphrase(_ store: VaultBlobStore, passphrase: String) throws -> EncryptedVault {
        try store.wipe()
        return try createWithPassphrase(store, passphrase: passphrase)
    }

    public static func createWithPrf(_ store: VaultBlobStore, prf: Data) throws -> EncryptedVault {
        try refuseExisting(store, replacement: "replaceWithPrf")
        let vault = EncryptedVault(source: .prf(prf), store: store)
        try vault.save(records: [])
        return vault
    }

    public static func openWithPrf(_ store: VaultBlobStore, prf: Data) throws -> EncryptedVault {
        let vault = EncryptedVault(source: .prf(prf), store: store)
        _ = try vault.load()
        return vault
    }

    public static func replaceWithPrf(_ store: VaultBlobStore, prf: Data) throws -> EncryptedVault {
        try store.wipe()
        return try createWithPrf(store, prf: prf)
    }

    public func save(records: [Any]) throws {
        let existing = try readBlob()
        let salt = try existingSalt(existing) ?? randomBytes(16)
        let kdf = self.kdf
        let iterations = headerIterations
        let saltText = salt.base64URLEncodedString()
        let aad = vaultAdditionalData(version: 2, kdf: kdf, salt: saltText, iterations: iterations)
        let key = try derive(salt: salt, existing: existing)
        let iv = randomBytes(12)
        let plaintext = try jsonData(["v": 2, "records": records])
        let ciphertext = try sealAESGCM(plaintext: plaintext, key: key, iv: iv, aad: aad)
        var blob: [String: Any] = [
            "ciphertext": ciphertext.base64URLEncodedString(),
            "iv": iv.base64URLEncodedString(),
            "kdf": kdf,
            "salt": saltText,
            "v": 2,
        ]
        if let iterations { blob["iterations"] = iterations }
        let encoded = try jsonData(blob)
        guard let text = String(data: encoded, encoding: .utf8) else {
            throw WalletError(code: "malformed", message: "vault payload is invalid")
        }
        try store.write(text)
    }

    public func load() throws -> [Any] {
        guard let blob = try readBlob() else { throw WalletError(code: "not_found", message: "vault is empty") }
        guard let saltText = blob["salt"] as? String, let salt = Data(base64URLEncoded: saltText),
              let ivText = blob["iv"] as? String, let iv = Data(base64URLEncoded: ivText),
              let ciphertextText = blob["ciphertext"] as? String, let ciphertext = Data(base64URLEncoded: ciphertextText) else {
            throw WalletError(code: "malformed", message: "unknown vault version")
        }
        let key = try derive(salt: salt, existing: blob)
        let iterations = intValue(blob["iterations"])
        let aad = vaultAdditionalData(version: 2, kdf: string(blob["kdf"]) ?? "", salt: saltText, iterations: iterations)
        let plain: Data
        do {
            plain = try openAESGCM(ciphertext: ciphertext, key: key, iv: iv, aad: aad)
        } catch {
            throw WalletError(code: "decrypt_failed", message: "vault could not be opened")
        }
        let parsed = try parseJSONObject(plain)
        guard let records = parsed["records"] as? [Any] else {
            throw WalletError(code: "malformed", message: "vault payload is invalid")
        }
        return records
    }

    public func wipe() throws {
        cachedKey = nil
        cachedSalt = nil
        try store.wipe()
    }

    private var kdf: String {
        switch source {
        case .passphrase: return "pbkdf2-sha256"
        case .prf: return "hkdf-sha256-prf"
        }
    }

    private var headerIterations: Int? {
        switch source {
        case .passphrase: return pbkdf2SHA256Iterations
        case .prf: return nil
        }
    }

    private func existingSalt(_ blob: [String: Any]?) throws -> Data? {
        guard let blob, let salt = blob["salt"] as? String else { return nil }
        guard let data = Data(base64URLEncoded: salt) else {
            throw WalletError(code: "malformed", message: "unknown vault version")
        }
        return data
    }

    private func readBlob() throws -> [String: Any]? {
        guard let raw = try store.read() else { return nil }
        guard let data = raw.data(using: .utf8) else { throw WalletError(code: "malformed", message: "unknown vault version") }
        let parsed = try parseJSONObject(data)
        guard intValue(parsed["v"]) == 2 else { throw WalletError(code: "malformed", message: "unknown vault version") }
        return parsed
    }

    private func derive(salt: Data, existing: [String: Any]?) throws -> SymmetricKey {
        if let cachedKey, cachedSalt == salt { return cachedKey }
        let key: SymmetricKey
        switch source {
        case .passphrase(let passphrase):
            if let existing, string(existing["kdf"]) != "pbkdf2-sha256" {
                throw WalletError(code: "malformed", message: "vault is not passphrase-keyed")
            }
            if let existing, intValue(existing["iterations"]) != pbkdf2SHA256Iterations {
                throw WalletError(code: "malformed", message: "vault iterations do not match the required PBKDF2 cost")
            }
            let password = Data(passphrase.decomposedStringWithCompatibilityMapping.utf8)
            let derived = try pbkdf2SHA256(password: password, salt: salt, iterations: pbkdf2SHA256Iterations, outputLength: 32)
            key = SymmetricKey(data: derived)
        case .prf(let prf):
            if let existing, string(existing["kdf"]) != "hkdf-sha256-prf" {
                throw WalletError(code: "malformed", message: "vault is not PRF-keyed")
            }
            guard prf.count >= 32 else { throw WalletError(code: "malformed", message: "PRF output must be at least 32 bytes") }
            key = hkdfSHA256(ikm: prf, salt: salt, info: Data(vaultInfo.utf8), outputLength: 32)
        }
        cachedSalt = salt
        cachedKey = key
        return key
    }
}

private func refuseExisting(_ store: VaultBlobStore, replacement: String) throws {
    if try store.read() != nil {
        throw WalletError(code: "vault_exists", message: "vault already exists; \(replacement) replaces it and discards the current records")
    }
}

private func string(_ value: Any?) -> String? {
    value as? String
}
