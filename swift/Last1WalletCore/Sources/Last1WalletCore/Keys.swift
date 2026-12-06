import CryptoKit
import Foundation
import LocalAuthentication
import Security

public enum KeyBackend: String, Sendable {
    /// Secure Enclave ML-DSA-65. Used on a device build.
    case secureEnclave
    /// CryptoKit `MLDSA65` software key. Used only when the process is the iOS simulator.
    case simulatorSoftwareFallback
}

/// One ML-DSA-65 key per credential.
///
/// Device builds create the key in the Secure Enclave with user presence and `.privateKeyUsage`,
/// and `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`. The keychain item holds the enclave
/// key reference (`dataRepresentation`), which is not the 32-byte seed.
///
/// SIMULATOR ONLY: `targetEnvironment(simulator)` uses CryptoKit `MLDSA65` because the
/// simulator has no Secure Enclave. A device or macOS build never takes that branch.
/// Simulator keys are software keys. Credentials issued from them must set
/// `holder_binding` to `software`.
public struct SecureEnclaveKeyStore: Sendable {
    public let service: String

    public init(service: String = "last1.wallet.holder") {
        self.service = service
    }

    public static var backend: KeyBackend {
        #if targetEnvironment(simulator)
        return .simulatorSoftwareFallback
        #else
        return .secureEnclave
        #endif
    }

    public static func holderAccessControl() throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            [.privateKeyUsage, .userPresence],
            &error
        ) else {
            throw WalletError(code: "keychain", message: "could not create holder access control")
        }
        return access
    }

    /// A presentation signs with this context. The reuse window stays at zero, so each signature prompts.
    public static func presentationAuthenticationContext() -> LAContext {
        LAContext()
    }

    /// Batch issuance passes this context to every proof signature. Presentations do not.
    public static func batchAuthenticationContext() -> LAContext {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 60
        return context
    }

    public func generateSigningKey(requireUserPresence: Bool, authenticationContext: LAContext? = nil) throws -> HolderPublicKey {
        if requireUserPresence == false {
            throw WalletError(code: "malformed", message: "holder keys require user presence")
        }
        let id = UUID().uuidString.lowercased()
        let jwk: PublicJWK
        let stored: Data
        #if targetEnvironment(simulator)
        let key = SoftwareMLDSA65Key()
        jwk = key.publicJWK
        stored = key.seedRepresentation
        #else
        let access = try Self.holderAccessControl()
        let key: SecureEnclave.MLDSA65.PrivateKey
        do {
            key = try SecureEnclave.MLDSA65.PrivateKey(
                accessControl: access,
                authenticationContext: authenticationContext ?? Self.presentationAuthenticationContext()
            )
        } catch {
            throw WalletError(code: "keychain", message: "Secure Enclave ML-DSA-65 key creation failed")
        }
        jwk = Last1WalletCore.publicJWK(raw: Data(key.publicKey.rawRepresentation))
        stored = Data(key.dataRepresentation)
        #endif
        try writeKeychain(account: id, data: stored)
        return HolderPublicKey(id: id, jwk: jwk, backend: Self.backend)
    }

    public func sign(keyId: String, data: Data, authenticationContext: LAContext? = nil) throws -> Data {
        let stored = try readKeychain(account: keyId)
        #if targetEnvironment(simulator)
        let key = try SoftwareMLDSA65Key(seedRepresentation: stored)
        return try key.sign(data)
        #else
        let key: SecureEnclave.MLDSA65.PrivateKey
        do {
            let context = authenticationContext ?? Self.presentationAuthenticationContext()
            key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: stored, authenticationContext: context)
            let signature = try key.signature(for: data)
            let bytes = mldsaSignatureBytes(signature)
            guard bytes.count == Last1OAuthJOSE.mlDSA65SignatureByteCount else {
                throw WalletError(code: "signature_invalid", message: "ML-DSA-65 signatures are \(Last1OAuthJOSE.mlDSA65SignatureByteCount) bytes")
            }
            return bytes
        } catch let error as WalletError {
            throw error
        } catch {
            throw WalletError(code: "keychain", message: "Secure Enclave ML-DSA-65 signing failed")
        }
        #endif
    }

    public func publicJWK(keyId: String) throws -> PublicJWK {
        let stored = try readKeychain(account: keyId)
        #if targetEnvironment(simulator)
        return try SoftwareMLDSA65Key(seedRepresentation: stored).publicJWK
        #else
        let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: stored, authenticationContext: nil)
        return Last1WalletCore.publicJWK(raw: Data(key.publicKey.rawRepresentation))
        #endif
    }

    /// Seed bytes exist only for the simulator software key. A device key reference is not returned.
    public func simulatorFallbackKeyBytes(keyId: String) throws -> Data {
        guard Self.backend == .simulatorSoftwareFallback else {
            throw WalletError(code: "export_forbidden", message: "Secure Enclave key bytes are not available")
        }
        return try readKeychain(account: keyId)
    }

    public func delete(keyId: String) throws {
        let query = baseQuery(account: keyId)
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw WalletError(code: "keychain", message: "could not delete the holder key (\(status))")
        }
    }

    public func holderKeyIds() throws -> [String] {
        var query = baseQuery(account: nil)
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        query[kSecReturnAttributes as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let rows = item as? [[String: Any]] else {
            throw WalletError(code: "keychain", message: "could not list holder keys (\(status))")
        }
        return rows.compactMap { $0[kSecAttrAccount as String] as? String }
    }

    private func writeKeychain(account: String, data: Data) throws {
        var query = baseQuery(account: account)
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        query[kSecAttrSynchronizable as String] = false
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw WalletError(code: "keychain", message: "could not store the holder key (\(status))")
        }
    }

    private func readKeychain(account: String) throws -> Data {
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            throw WalletError(code: "not_found", message: "holder key is not in the keychain")
        }
        return data
    }

    private func baseQuery(account: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let account {
            query[kSecAttrAccount as String] = account
        }
        return query
    }
}

public struct HolderPublicKey: Sendable, Equatable {
    public var id: String
    public var jwk: PublicJWK
    public var backend: KeyBackend

    public init(id: String, jwk: PublicJWK, backend: KeyBackend) {
        self.id = id
        self.jwk = jwk
        self.backend = backend
    }
}

func publicJWK(raw: Data) -> PublicJWK {
    PublicJWK(pub: raw.base64URLEncodedString())
}

func mldsaSignatureBytes<S>(_ signature: S) -> Data {
    if let data = signature as? Data {
        return data
    }
    if let bytes = signature as? any ContiguousBytes {
        return bytes.withUnsafeBytes { Data($0) }
    }
    let mirror = Mirror(reflecting: signature)
    for child in mirror.children where child.label == "rawRepresentation" {
        if let data = child.value as? Data {
            return data
        }
    }
    return Data()
}
