import CryptoKit
import Foundation

/// HKDF wrapping key for the 64-byte BIP-39 backup seed. This is not the store-key wrap.
public enum PasskeyBackupKeyWrap {
    public static let info = "last1-wallet-backup-key-wrap-v1"
    public static let account = "backup-key-passkey-wrap"
    public static let aadPrefix = "backup-key-v1"
    public static let minimumPrfLength = 32
}

public struct PasskeyWrappedBackupKey: Equatable, Sendable, Codable {
    public var credentialID: Data
    public var walletID: String
    public var salt: Data
    public var nonce: Data
    public var ciphertext: Data

    public init(credentialID: Data, walletID: String, salt: Data, nonce: Data, ciphertext: Data) {
        self.credentialID = credentialID
        self.walletID = walletID
        self.salt = salt
        self.nonce = nonce
        self.ciphertext = ciphertext
    }
}

/// `salt` is both the WebAuthn PRF saltInput1 and the HKDF salt. The info string is the backup wrap, not the store-key wrap.
public func wrapBackupKey(seed: Data, prf: Data, credentialID: Data, walletID: String, salt: Data, nonce: Data) throws -> PasskeyWrappedBackupKey {
    guard seed.count == 64 else {
        throw WalletError(code: "malformed", message: "The backup seed must be 64 bytes.")
    }
    guard !credentialID.isEmpty else {
        throw WalletError(code: "malformed", message: "The passkey credential id is missing.")
    }
    guard !walletID.isEmpty else {
        throw WalletError(code: "malformed", message: "The wallet id is missing.")
    }
    let key = try backupWrappingKey(prf: prf, salt: salt)
    let ciphertext = try sealAESGCM(
        plaintext: seed,
        key: key,
        iv: nonce,
        aad: backupWrapAAD(credentialID: credentialID, walletID: walletID)
    )
    return PasskeyWrappedBackupKey(
        credentialID: credentialID,
        walletID: walletID,
        salt: salt,
        nonce: nonce,
        ciphertext: ciphertext
    )
}

public func unwrapBackupKey(_ wrapped: PasskeyWrappedBackupKey, prf: Data, walletID: String) throws -> Data {
    guard wrapped.walletID == walletID else {
        throw WalletError(code: "decrypt_failed", message: "The passkey wrap is for a different wallet.")
    }
    let key = try backupWrappingKey(prf: prf, salt: wrapped.salt)
    let opened: Data
    do {
        opened = try openAESGCM(
            ciphertext: wrapped.ciphertext,
            key: key,
            iv: wrapped.nonce,
            aad: backupWrapAAD(credentialID: wrapped.credentialID, walletID: walletID)
        )
    } catch {
        throw WalletError(code: "decrypt_failed", message: "The passkey did not unwrap the backup key.")
    }
    guard opened.count == 64 else {
        throw WalletError(code: "decrypt_failed", message: "The passkey did not unwrap the backup key.")
    }
    return opened
}

private func backupWrappingKey(prf: Data, salt: Data) throws -> SymmetricKey {
    guard prf.count >= PasskeyBackupKeyWrap.minimumPrfLength else {
        throw WalletError(code: "malformed", message: "PRF output must be at least 32 bytes.")
    }
    guard salt.count >= 16 else {
        throw WalletError(code: "malformed", message: "The passkey salt must be at least 16 bytes.")
    }
    return hkdfSHA256(
        ikm: prf,
        salt: salt,
        info: Data(PasskeyBackupKeyWrap.info.utf8),
        outputLength: 32
    )
}

private func backupWrapAAD(credentialID: Data, walletID: String) -> Data {
    var aad = Data(PasskeyBackupKeyWrap.aadPrefix.utf8)
    aad.append(backupLengthPrefixed(credentialID))
    aad.append(backupLengthPrefixed(Data(walletID.utf8)))
    return aad
}

private func backupLengthPrefixed(_ data: Data) -> Data {
    var length = UInt32(data.count).bigEndian
    var prefixed = Data()
    withUnsafeBytes(of: &length) { prefixed.append(contentsOf: $0) }
    prefixed.append(data)
    return prefixed
}
