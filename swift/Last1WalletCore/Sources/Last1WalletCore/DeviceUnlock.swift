import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Device-only Face ID unlock. The private key never leaves the Secure Enclave
/// on a device build. It wraps the 32-byte credential-store record key. It is
/// not a holder key, not synced, and not in the 24-word backup.
public enum DeviceUnlock {
    public static let info = "last1-wallet-device-unlock-v1"
    public static let wrapAccount = "record-key-mlkem-wrap"
    public static let keyAccount = "record-key-mlkem-key"
    public static let algorithm = "mlkem768"
    public static let aadPrefix = "record-key-v1"
}

public enum DeviceUnlockKeyBackend: String, Sendable, Codable, Equatable {
    /// Secure Enclave ML-KEM-768. Used on a device build.
    case secureEnclave
    /// CryptoKit software ML-KEM-768. Used only when the process is the iOS simulator.
    case simulatorSoftware
}

public struct DeviceUnlockWrappedRecordKey: Equatable, Sendable, Codable {
    public var walletID: String
    public var algorithm: String
    public var backend: DeviceUnlockKeyBackend
    public var encapsulated: Data
    public var salt: Data
    public var nonce: Data
    public var ciphertext: Data

    public init(
        walletID: String,
        algorithm: String,
        backend: DeviceUnlockKeyBackend,
        encapsulated: Data,
        salt: Data,
        nonce: Data,
        ciphertext: Data
    ) {
        self.walletID = walletID
        self.algorithm = algorithm
        self.backend = backend
        self.encapsulated = encapsulated
        self.salt = salt
        self.nonce = nonce
        self.ciphertext = ciphertext
    }
}

/// ML-KEM-768 key that wraps the store key. Device builds use the Secure Enclave
/// with `.privateKeyUsage` and `.biometryCurrentSet` (or `.userPresence` if
/// current-set biometry cannot be created), plus
/// `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`.
///
/// SIMULATOR ONLY: iOS Simulator and macOS package tests use software
/// `MLKEM768` because those targets have no Secure Enclave ML-KEM. An iOS
/// device build never takes that branch. ML-DSA is a signature scheme and is
/// not used here.
public struct DeviceUnlockKeyStore: Sendable {
    public let service: String

    public init(service: String) {
        self.service = service
    }

    public static var backend: DeviceUnlockKeyBackend {
        #if os(iOS) && !targetEnvironment(simulator)
        return .secureEnclave
        #else
        return .simulatorSoftware
        #endif
    }

    public static func unlockAccessControl() throws -> SecAccessControl {
        if let access = makeAccessControl([.privateKeyUsage, .biometryCurrentSet]) {
            return access
        }
        if let access = makeAccessControl([.privateKeyUsage, .userPresence]) {
            return access
        }
        throw WalletError(code: "keychain", message: "could not create Face ID unlock access control")
    }

    public func wrapRecordKey(
        recordKey: Data,
        walletID: String,
        authenticationContext: LAContext? = nil
    ) throws -> DeviceUnlockWrappedRecordKey {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw WalletError(code: "os", message: "Face ID unlock needs iOS 26.")
        }
        guard recordKey.count == 32 else {
            throw WalletError(code: "malformed", message: "The store key must be 32 bytes.")
        }
        guard !walletID.isEmpty else {
            throw WalletError(code: "malformed", message: "The wallet id is missing.")
        }
        delete()
        let generated = try generate(authenticationContext: authenticationContext)
        let salt = randomBytes(32)
        let nonce = randomBytes(12)
        let ciphertext = try sealRecordKey(
            recordKey: recordKey,
            sharedSecret: generated.sharedSecret,
            walletID: walletID,
            salt: salt,
            nonce: nonce
        )
        try writeKeyBlob(generated.blob)
        return DeviceUnlockWrappedRecordKey(
            walletID: walletID,
            algorithm: DeviceUnlock.algorithm,
            backend: generated.backend,
            encapsulated: generated.encapsulated,
            salt: salt,
            nonce: nonce,
            ciphertext: ciphertext
        )
    }

    public func unwrapRecordKey(
        _ wrapped: DeviceUnlockWrappedRecordKey,
        walletID: String,
        authenticationContext: LAContext? = nil
    ) throws -> Data {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw WalletError(code: "os", message: "Face ID unlock needs iOS 26.")
        }
        guard wrapped.walletID == walletID else {
            throw WalletError(code: "decrypt_failed", message: "The unlock wrap is for a different wallet.")
        }
        guard wrapped.algorithm == DeviceUnlock.algorithm else {
            throw WalletError(code: "decrypt_failed", message: "The unlock wrap is not ML-KEM-768.")
        }
        guard wrapped.backend == Self.backend else {
            throw WalletError(code: "decrypt_failed", message: "The unlock wrap is not for this device.")
        }
        let blob = try readKeyBlob()
        let shared = try decapsulate(
            blob: blob,
            encapsulated: wrapped.encapsulated,
            authenticationContext: authenticationContext
        )
        let opened = try openRecordKey(
            ciphertext: wrapped.ciphertext,
            sharedSecret: shared,
            walletID: walletID,
            salt: wrapped.salt,
            nonce: wrapped.nonce
        )
        guard opened.count == 32 else {
            throw WalletError(code: "decrypt_failed", message: "The unlock key did not unwrap the store key.")
        }
        return opened
    }

    public func delete() {
        SecItemDelete(keyQuery() as CFDictionary)
    }

    public func keyExists() -> Bool {
        var query = keyQuery()
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }

    private struct Generated {
        var blob: Data
        var encapsulated: Data
        var sharedSecret: Data
        var backend: DeviceUnlockKeyBackend
    }

    @available(iOS 26.0, macOS 26.0, *)
    private func generate(authenticationContext: LAContext?) throws -> Generated {
        #if os(iOS) && !targetEnvironment(simulator)
        return try generateEnclave(authenticationContext: authenticationContext)
        #else
        return try generateSoftware()
        #endif
    }

    @available(iOS 26.0, macOS 26.0, *)
    private func decapsulate(blob: Data, encapsulated: Data, authenticationContext: LAContext?) throws -> Data {
        #if os(iOS) && !targetEnvironment(simulator)
        return try decapsulateEnclave(
            blob: blob,
            encapsulated: encapsulated,
            authenticationContext: authenticationContext
        )
        #else
        return try decapsulateSoftware(blob: blob, encapsulated: encapsulated)
        #endif
    }

    #if os(iOS) && !targetEnvironment(simulator)
    @available(iOS 26.0, macOS 26.0, *)
    private func generateEnclave(authenticationContext: LAContext?) throws -> Generated {
        let access = try Self.unlockAccessControl()
        let enclave: SecureEnclave.MLKEM768.PrivateKey
        do {
            if let authenticationContext {
                enclave = try SecureEnclave.MLKEM768.PrivateKey(
                    accessControl: access,
                    authenticationContext: authenticationContext
                )
            } else {
                enclave = try SecureEnclave.MLKEM768.PrivateKey(accessControl: access)
            }
        } catch {
            throw WalletError(code: "keychain", message: "This iPhone could not create a Secure Enclave ML-KEM-768 key.")
        }
        let pair: KEM.EncapsulationResult = try enclave.publicKey.encapsulate()
        return Generated(
            blob: Data(enclave.dataRepresentation),
            encapsulated: try kemBytes(pair.encapsulated),
            sharedSecret: try kemBytes(pair.sharedSecret),
            backend: .secureEnclave
        )
    }

    @available(iOS 26.0, macOS 26.0, *)
    private func decapsulateEnclave(
        blob: Data,
        encapsulated: Data,
        authenticationContext: LAContext?
    ) throws -> Data {
        let enclave: SecureEnclave.MLKEM768.PrivateKey
        do {
            if let authenticationContext {
                enclave = try SecureEnclave.MLKEM768.PrivateKey(
                    dataRepresentation: blob,
                    authenticationContext: authenticationContext
                )
            } else {
                enclave = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: blob)
            }
        } catch {
            throw WalletError(code: "keychain", message: "The Secure Enclave ML-KEM-768 unlock key could not be loaded.")
        }
        do {
            let shared = try enclave.decapsulate(encapsulated)
            return try kemBytes(shared)
        } catch let error as WalletError {
            throw error
        } catch {
            throw WalletError(code: "decrypt_failed", message: "The unlock key did not unwrap the store key.")
        }
    }
    #else
    @available(iOS 26.0, macOS 26.0, *)
    private func generateSoftware() throws -> Generated {
        let kem = try MLKEM768.PrivateKey()
        let pair: KEM.EncapsulationResult = try kem.publicKey.encapsulate()
        return Generated(
            blob: Data(kem.seedRepresentation),
            encapsulated: try kemBytes(pair.encapsulated),
            sharedSecret: try kemBytes(pair.sharedSecret),
            backend: .simulatorSoftware
        )
    }

    @available(iOS 26.0, macOS 26.0, *)
    private func decapsulateSoftware(blob: Data, encapsulated: Data) throws -> Data {
        let kem: MLKEM768.PrivateKey
        do {
            kem = try MLKEM768.PrivateKey(seedRepresentation: blob, publicKey: nil)
        } catch {
            throw WalletError(code: "keychain", message: "The software ML-KEM-768 unlock key could not be loaded.")
        }
        do {
            let shared = try kem.decapsulate(encapsulated)
            return try kemBytes(shared)
        } catch let error as WalletError {
            throw error
        } catch {
            throw WalletError(code: "decrypt_failed", message: "The unlock key did not unwrap the store key.")
        }
    }
    #endif

    private func writeKeyBlob(_ data: Data) throws {
        var query = keyQuery()
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        query[kSecAttrSynchronizable as String] = false
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw WalletError(code: "keychain", message: "could not store the Face ID unlock key (\(status))")
        }
    }

    private func readKeyBlob() throws -> Data {
        var query = keyQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            throw WalletError(code: "not_found", message: "The Face ID unlock key is not on this iPhone.")
        }
        return data
    }

    private func keyQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: DeviceUnlock.keyAccount,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    private static func makeAccessControl(_ flags: SecAccessControlCreateFlags) -> SecAccessControl? {
        var error: Unmanaged<CFError>?
        return SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            flags,
            &error
        )
    }
}

public func wrapRecordKeyWithSharedSecret(
    recordKey: Data,
    sharedSecret: Data,
    walletID: String,
    salt: Data,
    nonce: Data
) throws -> Data {
    try sealRecordKey(
        recordKey: recordKey,
        sharedSecret: sharedSecret,
        walletID: walletID,
        salt: salt,
        nonce: nonce
    )
}

public func unwrapRecordKeyWithSharedSecret(
    ciphertext: Data,
    sharedSecret: Data,
    walletID: String,
    salt: Data,
    nonce: Data
) throws -> Data {
    try openRecordKey(
        ciphertext: ciphertext,
        sharedSecret: sharedSecret,
        walletID: walletID,
        salt: salt,
        nonce: nonce
    )
}

private func sealRecordKey(
    recordKey: Data,
    sharedSecret: Data,
    walletID: String,
    salt: Data,
    nonce: Data
) throws -> Data {
    guard recordKey.count == 32 else {
        throw WalletError(code: "malformed", message: "The store key must be 32 bytes.")
    }
    guard !walletID.isEmpty else {
        throw WalletError(code: "malformed", message: "The wallet id is missing.")
    }
    let wrapping = try deviceUnlockWrappingKey(sharedSecret: sharedSecret, salt: salt)
    return try sealAESGCM(
        plaintext: recordKey,
        key: wrapping,
        iv: nonce,
        aad: deviceUnlockAAD(walletID: walletID)
    )
}

private func openRecordKey(
    ciphertext: Data,
    sharedSecret: Data,
    walletID: String,
    salt: Data,
    nonce: Data
) throws -> Data {
    let wrapping = try deviceUnlockWrappingKey(sharedSecret: sharedSecret, salt: salt)
    let opened: Data
    do {
        opened = try openAESGCM(
            ciphertext: ciphertext,
            key: wrapping,
            iv: nonce,
            aad: deviceUnlockAAD(walletID: walletID)
        )
    } catch {
        throw WalletError(code: "decrypt_failed", message: "The unlock key did not unwrap the store key.")
    }
    guard opened.count == 32 else {
        throw WalletError(code: "decrypt_failed", message: "The unlock key did not unwrap the store key.")
    }
    return opened
}

private func deviceUnlockWrappingKey(sharedSecret: Data, salt: Data) throws -> SymmetricKey {
    guard sharedSecret.count >= 32 else {
        throw WalletError(code: "malformed", message: "The ML-KEM shared secret must be at least 32 bytes.")
    }
    guard salt.count >= 16 else {
        throw WalletError(code: "malformed", message: "The unlock salt must be at least 16 bytes.")
    }
    return hkdfSHA256(
        ikm: sharedSecret,
        salt: salt,
        info: Data(DeviceUnlock.info.utf8),
        outputLength: 32
    )
}

private func deviceUnlockAAD(walletID: String) -> Data {
    var aad = Data(DeviceUnlock.aadPrefix.utf8)
    aad.append(deviceUnlockLengthPrefixed(Data(DeviceUnlock.algorithm.utf8)))
    aad.append(deviceUnlockLengthPrefixed(Data(walletID.utf8)))
    return aad
}

private func deviceUnlockLengthPrefixed(_ data: Data) -> Data {
    var length = UInt32(data.count).bigEndian
    var prefixed = Data()
    withUnsafeBytes(of: &length) { prefixed.append(contentsOf: $0) }
    prefixed.append(data)
    return prefixed
}

private func kemBytes(_ value: Any) throws -> Data {
    if let data = value as? Data, !data.isEmpty {
        return data
    }
    if let secret = value as? SymmetricKey {
        let data = secret.withUnsafeBytes { Data($0) }
        if !data.isEmpty { return data }
    }
    if let bytes = value as? any ContiguousBytes {
        let data = bytes.withUnsafeBytes { Data($0) }
        if !data.isEmpty { return data }
    }
    let mirror = Mirror(reflecting: value)
    for child in mirror.children {
        if child.label == "rawRepresentation" || child.label == "encapsulated" {
            if let data = child.value as? Data, !data.isEmpty {
                return data
            }
        }
    }
    throw WalletError(code: "malformed", message: "The ML-KEM value could not be read.")
}
