import CryptoKit
import Foundation

/// Wallet relying party id. The AutoFill provider refuses this RP. The wallet
/// itself does not register a platform passkey. last1.id web sign-in stays on
/// `last1.id`.
public enum PasskeyRelyingParty {
    public static let id = "wallet.last1.id"
    public static let name = "Last1 Wallet"
}

/// Legacy HKDF wrapping key for the credential-store record key from platform
/// passkey PRF. The iOS wallet no longer creates these wraps. Launch deletes them.
public enum PasskeyRecordKeyWrap {
    public static let info = "last1-wallet-record-key-wrap-v1"
    public static let account = "record-key-passkey-wrap"
    public static let aadPrefix = "record-key-v1"
    public static let minimumPrfLength = 32
    public static let unsupportedMessage = "This passkey did not return a PRF output. Roaming keys and older systems cannot use quick unlock. The 24-word phrase is still required. Quick unlock does not survive a lost device."
}

public struct PasskeyWrappedRecordKey: Equatable, Sendable, Codable {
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

public enum PasskeyUnlockResult: Equatable, Sendable {
    case wrapped(PasskeyWrappedRecordKey)
    case unsupported
}

public struct PasskeyCeremonyMaterial: Equatable, Sendable {
    public var challenge: Data
    public var userID: Data
    public var salt: Data
    public var nonce: Data

    public init(challenge: Data, userID: Data, salt: Data, nonce: Data) {
        self.challenge = challenge
        self.userID = userID
        self.salt = salt
        self.nonce = nonce
    }
}

public func preparePasskeyRegistration() -> PasskeyCeremonyMaterial {
    PasskeyCeremonyMaterial(
        challenge: passkeyChallenge(),
        userID: randomBytes(32),
        salt: randomBytes(32),
        nonce: randomBytes(12)
    )
}

public func passkeyChallenge() -> Data {
    randomBytes(32)
}

func recordKeyWrappingKey(prf: Data, salt: Data) throws -> Data {
    let key = try wrappingKey(prf: prf, salt: salt)
    return key.withUnsafeBytes { Data($0) }
}

/// `salt` is stored with the wrap and reused as both the WebAuthn PRF saltInput1 and the HKDF salt.
public func wrapRecordKey(
    recordKey: Data,
    prf: Data,
    credentialID: Data,
    walletID: String,
    salt: Data,
    nonce: Data
) throws -> PasskeyWrappedRecordKey {
    guard recordKey.count == 32 else {
        throw WalletError(code: "malformed", message: "The store key must be 32 bytes.")
    }
    guard !credentialID.isEmpty else {
        throw WalletError(code: "malformed", message: "The passkey credential id is missing.")
    }
    guard !walletID.isEmpty else {
        throw WalletError(code: "malformed", message: "The wallet id is missing.")
    }
    let key = try wrappingKey(prf: prf, salt: salt)
    let ciphertext = try sealAESGCM(
        plaintext: recordKey,
        key: key,
        iv: nonce,
        aad: wrapAAD(credentialID: credentialID, walletID: walletID)
    )
    return PasskeyWrappedRecordKey(
        credentialID: credentialID,
        walletID: walletID,
        salt: salt,
        nonce: nonce,
        ciphertext: ciphertext
    )
}

public func unwrapRecordKey(_ wrapped: PasskeyWrappedRecordKey, prf: Data, walletID: String) throws -> Data {
    guard wrapped.walletID == walletID else {
        throw WalletError(code: "decrypt_failed", message: "The passkey wrap is for a different wallet.")
    }
    let key = try wrappingKey(prf: prf, salt: wrapped.salt)
    let opened = try openAESGCM(
        ciphertext: wrapped.ciphertext,
        key: key,
        iv: wrapped.nonce,
        aad: wrapAAD(credentialID: wrapped.credentialID, walletID: walletID)
    )
    guard opened.count == 32 else {
        throw WalletError(code: "decrypt_failed", message: "The passkey did not unwrap the store key.")
    }
    return opened
}

public func passkeyUnlockFromCeremony(
    recordKey: Data,
    credentialID: Data,
    prf: Data?,
    prfSupported: Bool,
    walletID: String,
    salt: Data,
    nonce: Data
) throws -> PasskeyUnlockResult {
    guard prfSupported, let prf else { return .unsupported }
    return .wrapped(try wrapRecordKey(
        recordKey: recordKey,
        prf: prf,
        credentialID: credentialID,
        walletID: walletID,
        salt: salt,
        nonce: nonce
    ))
}

private func wrappingKey(prf: Data, salt: Data) throws -> SymmetricKey {
    guard prf.count >= PasskeyRecordKeyWrap.minimumPrfLength else {
        throw WalletError(code: "malformed", message: "PRF output must be at least 32 bytes.")
    }
    guard salt.count >= 16 else {
        throw WalletError(code: "malformed", message: "The passkey salt must be at least 16 bytes.")
    }
    return hkdfSHA256(
        ikm: prf,
        salt: salt,
        info: Data(PasskeyRecordKeyWrap.info.utf8),
        outputLength: 32
    )
}

private func wrapAAD(credentialID: Data, walletID: String) -> Data {
    var aad = Data(PasskeyRecordKeyWrap.aadPrefix.utf8)
    aad.append(lengthPrefixed(credentialID))
    aad.append(lengthPrefixed(Data(walletID.utf8)))
    return aad
}

private func lengthPrefixed(_ data: Data) -> Data {
    var length = UInt32(data.count).bigEndian
    var prefixed = Data()
    withUnsafeBytes(of: &length) { prefixed.append(contentsOf: $0) }
    prefixed.append(data)
    return prefixed
}
