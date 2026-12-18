import CryptoKit
import Foundation
import Last1WalletCore

/// Desktop approval crypto, version 1. Must match the Chrome extension
/// (browser/chrome/src/desktopCrypto.js) and docs/DESKTOP_APPROVAL.md in
/// last1.id. Fixed vectors: browser/chrome/test/vectors.json.
enum DesktopCrypto {
    static let version = "last1-desktop-v1"
    /// ML-KEM-768 encapsulation keys are 1184 bytes.
    static let encapsulationKeyBytes = 1184

    /// The QR's handle: base64url(SHA-256(encapsulation key)).
    static func handle(for encapsulationKey: Data) -> String {
        Data(SHA256.hash(data: encapsulationKey)).base64URL
    }

    /// The phone's half of pairing: checks the key against the handle the QR
    /// showed (so Last1 can't swap in its own key), then encapsulates.
    static func encapsulate(encapsulationKey: Data, handle: String) throws -> (kemCiphertext: Data, key: SymmetricKey) {
        guard encapsulationKey.count == encapsulationKeyBytes, self.handle(for: encapsulationKey) == handle else {
            throw WalletError(code: "pair_mismatch", message: "That pairing code doesn't match the computer's key. Show a new QR on the computer.")
        }
        let publicKey = try MLKEM768.PublicKey(rawRepresentation: encapsulationKey)
        let result = try publicKey.encapsulate()
        return (result.encapsulated, deriveKey(sharedSecret: result.sharedSecret, encapsulationKey: encapsulationKey))
    }

    /// HKDF-SHA256(ikm = shared secret, salt = SHA-256(ek), info = version) -> 32 bytes.
    static func deriveKey(sharedSecret: SymmetricKey, encapsulationKey: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: sharedSecret,
            salt: Data(SHA256.hash(data: encapsulationKey)),
            info: Data(version.utf8),
            outputByteCount: 32
        )
    }

    private static func aad(_ purpose: String) -> Data {
        Data("\(version)|\(purpose)".utf8)
    }

    /// AES-256-GCM, returned as base64url(nonce || ciphertext || tag).
    static func seal(_ object: [String: Any], key: SymmetricKey, purpose: String, nonce: AES.GCM.Nonce = AES.GCM.Nonce()) throws -> String {
        let plain = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        return try seal(data: plain, key: key, purpose: purpose, nonce: nonce)
    }

    static func seal(data plain: Data, key: SymmetricKey, purpose: String, nonce: AES.GCM.Nonce = AES.GCM.Nonce()) throws -> String {
        let box = try AES.GCM.seal(plain, using: key, nonce: nonce, authenticating: aad(purpose))
        guard let combined = box.combined else {
            throw WalletError(code: "seal", message: "The answer could not be sealed.")
        }
        return combined.base64URL
    }

    static func open(_ sealed: String, key: SymmetricKey, purpose: String) throws -> [String: Any] {
        guard let bytes = Data(base64URL: sealed), bytes.count >= 12 + 16 else {
            throw WalletError(code: "sealed", message: "A request from your computer couldn't be read.")
        }
        do {
            let box = try AES.GCM.SealedBox(combined: bytes)
            let plain = try AES.GCM.open(box, using: key, authenticating: aad(purpose))
            guard let object = try JSONSerialization.jsonObject(with: plain) as? [String: Any] else {
                throw WalletError(code: "sealed", message: "A request from your computer couldn't be read.")
            }
            return object
        } catch let error as WalletError {
            throw error
        } catch {
            throw WalletError(code: "sealed", message: "A request from your computer couldn't be read.")
        }
    }
}
