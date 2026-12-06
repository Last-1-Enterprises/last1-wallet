import CommonCrypto
import CryptoKit
import Foundation

func pbkdf2SHA256(password: Data, salt: Data, iterations: Int, outputLength: Int) throws -> Data {
    try derivePBKDF2(password: password, salt: salt, iterations: iterations, outputLength: outputLength, prf: CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256))
}

func pbkdf2SHA512(password: Data, salt: Data, iterations: Int, outputLength: Int) throws -> Data {
    try derivePBKDF2(password: password, salt: salt, iterations: iterations, outputLength: outputLength, prf: CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512))
}

func hkdfSHA256(ikm: Data, salt: Data, info: Data, outputLength: Int) -> SymmetricKey {
    HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: salt, info: info, outputByteCount: outputLength)
}

func sealAESGCM(plaintext: Data, key: SymmetricKey, iv: Data, aad: Data) throws -> Data {
    do {
        guard iv.count == 12 else { throw WalletError(code: "malformed", message: "AES-GCM nonce must be 12 bytes") }
        let nonce = try AES.GCM.Nonce(data: iv)
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
        return sealed.ciphertext + sealed.tag
    } catch let error as WalletError {
        throw error
    } catch {
        throw WalletError(code: "malformed", message: "could not seal")
    }
}

func openAESGCM(ciphertext: Data, key: SymmetricKey, iv: Data, aad: Data) throws -> Data {
    do {
        guard iv.count == 12, ciphertext.count >= 16 else {
            throw WalletError(code: "decrypt_failed", message: "ciphertext could not be opened")
        }
        let nonce = try AES.GCM.Nonce(data: iv)
        let tag = ciphertext.suffix(16)
        let body = ciphertext.prefix(ciphertext.count - 16)
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: body, tag: tag)
        return try AES.GCM.open(box, using: key, authenticating: aad)
    } catch let error as WalletError {
        throw error
    } catch {
        throw WalletError(code: "decrypt_failed", message: "ciphertext could not be opened")
    }
}

private func derivePBKDF2(password: Data, salt: Data, iterations: Int, outputLength: Int, prf: CCPseudoRandomAlgorithm) throws -> Data {
    guard iterations > 0, outputLength > 0, iterations <= Int(UInt32.max) else {
        throw WalletError(code: "malformed", message: "KDF parameters are invalid")
    }
    var derived = Data(count: outputLength)
    let status = derived.withUnsafeMutableBytes { derivedBytes in
        password.withUnsafeBytes { passwordBytes in
            salt.withUnsafeBytes { saltBytes in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    passwordBytes.bindMemory(to: Int8.self).baseAddress,
                    password.count,
                    saltBytes.bindMemory(to: UInt8.self).baseAddress,
                    salt.count,
                    prf,
                    UInt32(iterations),
                    derivedBytes.bindMemory(to: UInt8.self).baseAddress,
                    outputLength
                )
            }
        }
    }
    guard status == kCCSuccess else {
        throw WalletError(code: "malformed", message: "KDF parameters are invalid")
    }
    return derived
}
