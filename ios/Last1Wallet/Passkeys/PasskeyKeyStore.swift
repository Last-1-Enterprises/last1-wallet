import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Generates passkey keys and signs with them.
///
/// The Last1 ID passkey is ML-DSA-65 in the Secure Enclave. The simulator has
/// no enclave, so it uses CryptoKit `MLDSA65` and labels the backend. Passkeys
/// for other sites are software keys in the keychain, because they go in the
/// encrypted backup and an enclave key can't leave the iPhone.
enum PasskeyKeyStore {
    static var backend: PasskeyKeyBackend {
        #if targetEnvironment(simulator)
        return .simulatorSoftware
        #else
        return .secureEnclave
        #endif
    }

    static func generate(authenticationContext: LAContext?) throws -> (publicKey: Data, blob: Data, backend: PasskeyKeyBackend) {
        guard #available(iOS 26.0, *) else {
            throw PasskeyError(code: "os", message: "ML-DSA-65 passkeys need iOS 26.")
        }
        #if targetEnvironment(simulator)
        return try generateSoftware()
        #else
        return try generateEnclave(authenticationContext: authenticationContext)
        #endif
    }

    /// A key for another site. It can be backed up.
    static func generateForSite(algorithm: Int) throws -> (publicKey: Data, blob: Data, backend: PasskeyKeyBackend) {
        switch algorithm {
        case PasskeyAlgorithm.es256:
            let key = P256.Signing.PrivateKey()
            return (key.publicKey.rawRepresentation, key.rawRepresentation, .keychain)
        case PasskeyAlgorithm.mlDSA65:
            guard #available(iOS 26.0, *) else {
                throw PasskeyError(code: "os", message: "ML-DSA-65 passkeys need iOS 26.")
            }
            let key = try generateSoftware()
            return (key.publicKey, key.blob, .keychain)
        default:
            throw PasskeyError(code: "alg_unsupported", message: "Last1 Wallet can't make this kind of passkey.")
        }
    }

    /// The public half of a backed-up key, for putting it back on a new iPhone.
    static func publicKey(blob: Data, algorithm: Int) throws -> Data {
        switch algorithm {
        case PasskeyAlgorithm.es256:
            return try P256.Signing.PrivateKey(rawRepresentation: blob).publicKey.rawRepresentation
        case PasskeyAlgorithm.mlDSA65:
            guard #available(iOS 26.0, *) else {
                throw PasskeyError(code: "os", message: "ML-DSA-65 passkeys need iOS 26.")
            }
            return Data(try MLDSA65.PrivateKey(seedRepresentation: blob, publicKey: nil).publicKey.rawRepresentation)
        default:
            throw PasskeyError(code: "alg_unsupported", message: "Last1 Wallet can't use this kind of passkey.")
        }
    }

    static func sign(
        blob: Data,
        backend: PasskeyKeyBackend,
        algorithm: Int = PasskeyAlgorithm.mlDSA65,
        message: Data,
        authenticationContext: LAContext?
    ) throws -> Data {
        if algorithm == PasskeyAlgorithm.es256 {
            guard backend == .keychain, let key = try? P256.Signing.PrivateKey(rawRepresentation: blob) else {
                throw PasskeyError(code: "keychain", message: "The passkey's key could not be loaded.")
            }
            // WebAuthn wants the DER form of an ES256 signature.
            return try key.signature(for: message).derRepresentation
        }
        guard #available(iOS 26.0, *) else {
            throw PasskeyError(code: "os", message: "ML-DSA-65 passkeys need iOS 26.")
        }
        switch backend {
        case .simulatorSoftware, .keychain:
            return try signSoftware(blob: blob, message: message)
        case .secureEnclave:
            #if targetEnvironment(simulator)
            throw PasskeyError(
                code: "keychain",
                message: "This passkey was created in the Secure Enclave and cannot be used in the simulator."
            )
            #else
            return try signEnclave(blob: blob, message: message, authenticationContext: authenticationContext)
            #endif
        }
    }

    static func verify(publicKey: Data, signature: Data, message: Data) throws -> Bool {
        guard #available(iOS 26.0, *) else {
            throw PasskeyError(code: "os", message: "ML-DSA-65 passkeys need iOS 26.")
        }
        return try verifySoftware(publicKey: publicKey, signature: signature, message: message)
    }

    @available(iOS 26.0, *)
    private static func generateSoftware() throws -> (publicKey: Data, blob: Data, backend: PasskeyKeyBackend) {
        let mldsa = try MLDSA65.PrivateKey()
        let publicKey = Data(mldsa.publicKey.rawRepresentation)
        guard publicKey.count == PasskeyAlgorithm.publicKeyByteCount else {
            throw PasskeyError(code: "cose", message: "ML-DSA-65 public keys are \(PasskeyAlgorithm.publicKeyByteCount) bytes.")
        }
        return (publicKey, Data(mldsa.seedRepresentation), .simulatorSoftware)
    }

    @available(iOS 26.0, *)
    private static func signSoftware(blob: Data, message: Data) throws -> Data {
        let mldsa: MLDSA65.PrivateKey
        do {
            mldsa = try MLDSA65.PrivateKey(seedRepresentation: blob, publicKey: nil)
        } catch {
            throw PasskeyError(code: "keychain", message: "The software ML-DSA-65 key could not be loaded.")
        }
        let signature = try mldsa.signature(for: message)
        let bytes = signatureBytes(signature)
        guard bytes.count == PasskeyAlgorithm.signatureByteCount else {
            throw PasskeyError(
                code: "cose",
                message: "ML-DSA-65 signatures are \(PasskeyAlgorithm.signatureByteCount) bytes."
            )
        }
        return bytes
    }

    @available(iOS 26.0, *)
    private static func verifySoftware(publicKey: Data, signature: Data, message: Data) throws -> Bool {
        let publicMaterial = try MLDSA65.PublicKey(rawRepresentation: publicKey)
        if publicMaterial.isValidSignature(signature, for: message) {
            return true
        }
        return false
    }

    #if !targetEnvironment(simulator)
    @available(iOS 26.0, *)
    private static func generateEnclave(authenticationContext: LAContext?) throws -> (publicKey: Data, blob: Data, backend: PasskeyKeyBackend) {
        let access = try accessControl()
        let enclave: SecureEnclave.MLDSA65.PrivateKey
        do {
            if let authenticationContext {
                enclave = try SecureEnclave.MLDSA65.PrivateKey(
                    accessControl: access,
                    authenticationContext: authenticationContext
                )
            } else {
                enclave = try SecureEnclave.MLDSA65.PrivateKey(accessControl: access)
            }
        } catch {
            throw PasskeyError(
                code: "keychain",
                message: "This device could not create a Secure Enclave ML-DSA-65 key."
            )
        }
        let publicKey = Data(enclave.publicKey.rawRepresentation)
        guard publicKey.count == PasskeyAlgorithm.publicKeyByteCount else {
            throw PasskeyError(code: "cose", message: "ML-DSA-65 public keys are \(PasskeyAlgorithm.publicKeyByteCount) bytes.")
        }
        return (publicKey, Data(enclave.dataRepresentation), .secureEnclave)
    }

    @available(iOS 26.0, *)
    private static func signEnclave(blob: Data, message: Data, authenticationContext: LAContext?) throws -> Data {
        let enclave: SecureEnclave.MLDSA65.PrivateKey
        do {
            if let authenticationContext {
                enclave = try SecureEnclave.MLDSA65.PrivateKey(
                    dataRepresentation: blob,
                    authenticationContext: authenticationContext
                )
            } else {
                enclave = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: blob)
            }
        } catch {
            throw PasskeyError(code: "keychain", message: "The Secure Enclave ML-DSA-65 key could not be loaded.")
        }
        do {
            let signature = try enclave.signature(for: message)
            let bytes = signatureBytes(signature)
            guard bytes.count == PasskeyAlgorithm.signatureByteCount else {
                throw PasskeyError(
                    code: "cose",
                    message: "ML-DSA-65 signatures are \(PasskeyAlgorithm.signatureByteCount) bytes."
                )
            }
            return bytes
        } catch let error as PasskeyError {
            throw error
        } catch {
            throw PasskeyError(code: "keychain", message: "Secure Enclave ML-DSA-65 signing failed.")
        }
    }

    private static func accessControl() throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            [.privateKeyUsage, .userPresence],
            &error
        ) else {
            throw PasskeyError(code: "keychain", message: "Could not create passkey access control.")
        }
        return access
    }
    #endif

    private static func signatureBytes<S>(_ signature: S) -> Data {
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
}
