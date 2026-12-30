import CryptoKit
import Foundation

public struct BackupDisclosure: Equatable, Sendable {
    public var name: String
    public var salt: String
    public var disclosure: String
    public var digest: String

    public init(name: String, salt: String, disclosure: String, digest: String) {
        self.name = name
        self.salt = salt
        self.disclosure = disclosure
        self.digest = digest
    }
}

public struct BackupCredential: Equatable, Sendable {
    public var credentialId: String
    public var sdJwt: String
    public var disclosures: [BackupDisclosure]
    public var boundPublicJwk: PublicJWK
    public var holderDid: String
    public var holderBinding: String
    public var statusIndex: Int
    public var statusURI: String
    public var vct: String
    public var iss: String
    public var used: Bool

    public init(
        credentialId: String,
        sdJwt: String,
        disclosures: [BackupDisclosure],
        boundPublicJwk: PublicJWK,
        holderDid: String,
        holderBinding: String,
        statusIndex: Int,
        statusURI: String,
        vct: String,
        iss: String,
        used: Bool
    ) {
        self.credentialId = credentialId
        self.sdJwt = sdJwt
        self.disclosures = disclosures
        self.boundPublicJwk = boundPublicJwk
        self.holderDid = holderDid
        self.holderBinding = holderBinding
        self.statusIndex = statusIndex
        self.statusURI = statusURI
        self.vct = vct
        self.iss = iss
        self.used = used
    }
}

public struct BackupBundle: Equatable, Sendable {
    public var v: Int
    public var format: String
    public var kdf: String
    public var ikm: String
    public var salt: String
    public var iv: String
    public var ciphertext: String

    public init(v: Int, format: String, kdf: String, ikm: String, salt: String, iv: String, ciphertext: String) {
        self.v = v
        self.format = format
        self.kdf = kdf
        self.ikm = ikm
        self.salt = salt
        self.iv = iv
        self.ciphertext = ciphertext
    }
}

public enum BackupKey: Sendable {
    case bip39(phrase: String)
    /// 64-byte BIP-39 seed. Same HKDF input as `bip39(phrase:)`, without keeping the phrase.
    case bip39Seed(Data)
    case prf(Data)
}

public struct RestoredCredential: Equatable, Sendable {
    public var credential: BackupCredential
    public var devicePublicJwk: PublicJWK
    public var needsReissue: Bool
}

private let backupInfo = "last1-wallet-backup-v1"

public func exportBackup(credentials: [BackupCredential], exportedAt: Int, key: BackupKey) throws -> BackupBundle {
    let plaintext = try backupPlaintext(credentials: credentials, exportedAt: exportedAt)
    if containsPrivateKey(plaintext) {
        throw WalletError(code: "export_forbidden", message: "backup plaintext contained a private key")
    }
    let encoded = try jsonData(plaintext)
    return try sealBackup(encoded, key: key)
}

public func decryptBackup(bundle: BackupBundle, key: BackupKey) throws -> (exportedAt: Int, credentials: [BackupCredential]) {
    guard bundle.v == 1, bundle.format == "last1-wallet-backup", bundle.kdf == "hkdf-sha256" else {
        throw WalletError(code: "malformed", message: "unknown backup format")
    }
    let kind = backupKind(key)
    guard bundle.ikm == kind else {
        throw WalletError(code: "decrypt_failed", message: "backup key type does not match")
    }
    guard let salt = Data(base64URLEncoded: bundle.salt), let iv = Data(base64URLEncoded: bundle.iv), let ciphertext = Data(base64URLEncoded: bundle.ciphertext) else {
        throw WalletError(code: "decrypt_failed", message: "backup could not be opened")
    }
    let derived = try deriveBackupKey(key, salt: salt)
    let plain: Data
    do {
        plain = try openAESGCM(ciphertext: ciphertext, key: derived, iv: iv, aad: Data(backupInfo.utf8))
    } catch {
        throw WalletError(code: "decrypt_failed", message: "backup could not be opened")
    }
    let parsed = try parseJSONObject(plain)
    guard intValue(parsed["v"]) == 1, let rows = parsed["credentials"] as? [Any] else {
        throw WalletError(code: "malformed", message: "backup payload is invalid")
    }
    if containsPrivateKey(parsed) {
        throw WalletError(code: "export_forbidden", message: "backup contained a private key")
    }
    guard let exportedAt = intValue(parsed["exportedAt"]) else {
        throw WalletError(code: "malformed", message: "backup payload is invalid")
    }
    return (exportedAt, try rows.map(parseBackupCredential))
}

public func restoreBackup(bundle: BackupBundle, key: BackupKey, newDeviceKey: () throws -> PublicJWK) throws -> [RestoredCredential] {
    let plaintext = try decryptBackup(bundle: bundle, key: key)
    var restored: [RestoredCredential] = []
    for credential in plaintext.credentials {
        let device = try newDeviceKey()
        if didJWK(device) == credential.holderDid {
            throw WalletError(code: "holder_key_reused", message: "restore reused the credential's original holder key")
        }
        restored.append(RestoredCredential(credential: credential, devicePublicJwk: device, needsReissue: true))
    }
    return restored
}

public func backupBundleObject(_ bundle: BackupBundle) -> [String: Any] {
    [
        "v": bundle.v,
        "format": bundle.format,
        "kdf": bundle.kdf,
        "ikm": bundle.ikm,
        "salt": bundle.salt,
        "iv": bundle.iv,
        "ciphertext": bundle.ciphertext,
    ]
}

/// Version 2 file the user saves in Files or iCloud Drive. The phrase seed seals the records.
/// Additional data is the format version and the wallet id. An older passkey wrap, when present, is ignored by restore. New files omit it.
public struct PortableBackup: Equatable, Sendable {
    public var v: Int
    public var format: String
    public var kdf: String
    public var ikm: String
    public var walletID: String
    public var salt: String
    public var iv: String
    public var ciphertext: String
    public var passkeyWrap: PasskeyWrappedBackupKey?
    /// The seed sealed under the recovery key that two pieces rebuild.
    public var recoveryWrap: RecoveryWrap?

    public init(
        v: Int,
        format: String,
        kdf: String,
        ikm: String,
        walletID: String,
        salt: String,
        iv: String,
        ciphertext: String,
        passkeyWrap: PasskeyWrappedBackupKey? = nil,
        recoveryWrap: RecoveryWrap? = nil
    ) {
        self.v = v
        self.format = format
        self.kdf = kdf
        self.ikm = ikm
        self.walletID = walletID
        self.salt = salt
        self.iv = iv
        self.ciphertext = ciphertext
        self.passkeyWrap = passkeyWrap
        self.recoveryWrap = recoveryWrap
    }
}

/// A password the person saved for another site or app. Only the version 2
/// file the person saves carries these; the on-device version 1 bundle does not.
/// Older apps that open a file with logins ignore them.
public struct BackupLogin: Equatable, Sendable {
    public var site: String
    public var username: String
    public var password: String
    public var createdAt: Int
    public var updatedAt: Int
    /// Two-factor setup as an otpauth:// address, when the login has one.
    public var otpauth: String?

    public init(site: String, username: String, password: String, createdAt: Int, updatedAt: Int, otpauth: String? = nil) {
        self.otpauth = otpauth
        self.site = site
        self.username = username
        self.password = password
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }
}

/// A passkey the person saved for another site, with its private key. Only the
/// version 2 file carries these, inside the sealed part. Credential holder keys
/// and Last1 ID passkeys never go in. Older apps ignore them.
public struct BackupPasskey: Equatable, Sendable {
    public var credentialId: Data
    public var site: String
    public var userName: String
    public var userHandle: Data
    public var name: String
    /// COSE number: -7 (ES256) or -49 (ML-DSA-65).
    public var algorithm: Int
    public var createdAt: Int
    /// P-256 scalar or ML-DSA-65 seed, 32 bytes either way.
    public var key: Data

    public init(credentialId: Data, site: String, userName: String, userHandle: Data, name: String, algorithm: Int, createdAt: Int, key: Data) {
        self.credentialId = credentialId
        self.site = site
        self.userName = userName
        self.userHandle = userHandle
        self.name = name
        self.algorithm = algorithm
        self.createdAt = createdAt
        self.key = key
    }
}

/// A Last1 ID account the wallet was signed in to. Only who it was is kept:
/// passkeys stay on the old iPhone, so a restore asks to sign in again.
/// Older apps that open a file with accounts ignore them.
public struct BackupAccount: Equatable, Sendable {
    public var identityId: String
    public var email: String?
    public var name: String?

    public init(identityId: String, email: String? = nil, name: String? = nil) {
        self.identityId = identityId
        self.email = email
        self.name = name
    }
}

/// One named AutoFill profile (name, contact and address details).
/// Older apps that open a file with profiles ignore them.
public struct BackupAutofillProfile: Equatable, Sendable {
    public var id: String
    public var name: String
    /// Keyed by the app's field name, so new fields need no format change.
    public var values: [String: String]
    /// Field names whose value came from the Last1 ID sign-in.
    public var fromLast1: [String]
    public var updatedAt: Int?

    public init(id: String, name: String, values: [String: String], fromLast1: [String] = [], updatedAt: Int? = nil) {
        self.id = id
        self.name = name
        self.values = values
        self.fromLast1 = fromLast1
        self.updatedAt = updatedAt
    }
}

/// An account deletion request the person sent to a site.
/// Older apps that open a file with requests ignore them.
public struct BackupDeletionRequest: Equatable, Sendable {
    public var id: String
    public var site: String
    public var law: String
    public var sentFrom: String
    public var to: String
    public var sentAt: Int
    public var dueAt: Int

    public init(id: String, site: String, law: String, sentFrom: String, to: String, sentAt: Int, dueAt: Int) {
        self.id = id
        self.site = site
        self.law = law
        self.sentFrom = sentFrom
        self.to = to
        self.sentAt = sentAt
        self.dueAt = dueAt
    }
}

/// Everything a version 2 file holds once it is opened.
public struct PortableBackupContents: Equatable, Sendable {
    public var exportedAt: Int
    public var credentials: [BackupCredential]
    public var logins: [BackupLogin]
    public var passkeys: [BackupPasskey] = []
    public var accounts: [BackupAccount] = []
    public var autofillProfiles: [BackupAutofillProfile] = []
    public var deletionRequests: [BackupDeletionRequest] = []
    /// Nil in files saved before recovery pieces.
    public var recovery: RecoveryState?
}

public let portableBackupVersion = 2
public let portableBackupFormat = "last1-wallet-backup"
/// HKDF info for the version 2 file. Version 1 keeps `last1-wallet-backup-v1`.
public let portableBackupHKDFInfo = "last1-wallet-backup-v2"

public func portableBackupAAD(version: Int, walletID: String) -> Data {
    var aad = Data(portableBackupFormat.utf8)
    var versionBytes = UInt32(version).bigEndian
    withUnsafeBytes(of: &versionBytes) { aad.append(contentsOf: $0) }
    var length = UInt32(walletID.utf8.count).bigEndian
    withUnsafeBytes(of: &length) { aad.append(contentsOf: $0) }
    aad.append(Data(walletID.utf8))
    return aad
}

public func exportPortableBackup(
    credentials: [BackupCredential],
    logins: [BackupLogin] = [],
    passkeys: [BackupPasskey] = [],
    accounts: [BackupAccount] = [],
    autofillProfiles: [BackupAutofillProfile] = [],
    deletionRequests: [BackupDeletionRequest] = [],
    recovery: RecoveryState? = nil,
    exportedAt: Int,
    walletID: String,
    key: BackupKey,
    passkeyWrap: PasskeyWrappedBackupKey? = nil
) throws -> PortableBackup {
    guard !walletID.isEmpty else {
        throw WalletError(code: "malformed", message: "The wallet id is missing.")
    }
    let seed: Data
    switch key {
    case .bip39(let phrase):
        seed = try bip39BackupSeed(phrase: phrase)
    case .bip39Seed(let bytes):
        seed = bytes
    case .prf:
        throw WalletError(code: "malformed", message: "A portable backup is sealed with the recovery phrase.")
    }
    if let passkeyWrap, passkeyWrap.walletID != walletID {
        throw WalletError(code: "malformed", message: "The passkey wrap is for a different wallet.")
    }
    let plaintext = try portablePlaintext(
        credentials: credentials,
        logins: logins,
        passkeys: passkeys,
        accounts: accounts,
        autofillProfiles: autofillProfiles,
        deletionRequests: deletionRequests,
        recovery: recovery,
        exportedAt: exportedAt,
        walletID: walletID
    )
    if containsPrivateKey(plaintext) {
        throw WalletError(code: "export_forbidden", message: "backup plaintext contained a private key")
    }
    let encoded = try jsonData(plaintext)
    let salt = randomBytes(16)
    let iv = randomBytes(12)
    let derived = try deriveBackupKey(key, salt: salt, info: portableBackupHKDFInfo)
    let ciphertext = try sealAESGCM(plaintext: encoded, key: derived, iv: iv, aad: portableBackupAAD(version: portableBackupVersion, walletID: walletID))
    return PortableBackup(
        v: portableBackupVersion,
        format: portableBackupFormat,
        kdf: "hkdf-sha256",
        ikm: "bip39",
        walletID: walletID,
        salt: salt.base64URLEncodedString(),
        iv: iv.base64URLEncodedString(),
        ciphertext: ciphertext.base64URLEncodedString(),
        passkeyWrap: passkeyWrap,
        recoveryWrap: try recovery?.own.map { try RecoveryWrap(seed: seed, secret: $0.secret(), walletID: walletID) }
    )
}

public func decryptPortableBackup(bundle: PortableBackup, key: BackupKey, walletID: String) throws -> (exportedAt: Int, credentials: [BackupCredential]) {
    let contents = try openPortableBackup(bundle: bundle, key: key, walletID: walletID)
    return (contents.exportedAt, contents.credentials)
}

/// Opens a version 2 file, including any saved logins.
public func openPortableBackup(bundle: PortableBackup, key: BackupKey, walletID: String) throws -> PortableBackupContents {
    guard bundle.v == portableBackupVersion, bundle.format == portableBackupFormat, bundle.kdf == "hkdf-sha256", bundle.ikm == "bip39" else {
        throw WalletError(code: "malformed", message: "unknown backup format")
    }
    guard let salt = Data(base64URLEncoded: bundle.salt), let iv = Data(base64URLEncoded: bundle.iv), let ciphertext = Data(base64URLEncoded: bundle.ciphertext) else {
        throw WalletError(code: "decrypt_failed", message: "backup could not be opened")
    }
    let derived = try deriveBackupKey(key, salt: salt, info: portableBackupHKDFInfo)
    let plain: Data
    do {
        plain = try openAESGCM(ciphertext: ciphertext, key: derived, iv: iv, aad: portableBackupAAD(version: bundle.v, walletID: walletID))
    } catch {
        throw WalletError(code: "decrypt_failed", message: "backup could not be opened")
    }
    let parsed = try parseJSONObject(plain)
    guard intValue(parsed["v"]) == portableBackupVersion,
          parsed["walletId"] as? String == walletID,
          let rows = parsed["credentials"] as? [Any] else {
        throw WalletError(code: "malformed", message: "backup payload is invalid")
    }
    if containsPrivateKey(parsed) {
        throw WalletError(code: "export_forbidden", message: "backup contained a private key")
    }
    guard let exportedAt = intValue(parsed["exportedAt"]) else {
        throw WalletError(code: "malformed", message: "backup payload is invalid")
    }
    var logins: [BackupLogin] = []
    if let raw = parsed["logins"] {
        guard let rows = raw as? [Any] else {
            throw WalletError(code: "malformed", message: "backup payload is invalid")
        }
        logins = try rows.map(parseBackupLogin)
    }
    var passkeys: [BackupPasskey] = []
    if let raw = parsed["passkeys"] {
        guard let rows = raw as? [Any] else {
            throw WalletError(code: "malformed", message: "backup payload is invalid")
        }
        passkeys = try rows.map(parseBackupPasskey)
    }
    var accounts: [BackupAccount] = []
    if let raw = parsed["accounts"] {
        guard let rows = raw as? [Any] else {
            throw WalletError(code: "malformed", message: "backup payload is invalid")
        }
        accounts = try rows.map(parseBackupAccount)
    }
    var autofillProfiles: [BackupAutofillProfile] = []
    if let raw = parsed["autofillProfiles"] {
        guard let rows = raw as? [Any] else {
            throw WalletError(code: "malformed", message: "backup payload is invalid")
        }
        autofillProfiles = try rows.map(parseBackupAutofillProfile)
    }
    var deletionRequests: [BackupDeletionRequest] = []
    if let raw = parsed["deletionRequests"] {
        guard let rows = raw as? [Any] else {
            throw WalletError(code: "malformed", message: "backup payload is invalid")
        }
        deletionRequests = try rows.map(parseBackupDeletionRequest)
    }
    return PortableBackupContents(
        exportedAt: exportedAt,
        credentials: try rows.map(parseBackupCredential),
        logins: logins,
        passkeys: passkeys,
        accounts: accounts,
        autofillProfiles: autofillProfiles,
        deletionRequests: deletionRequests,
        // A damaged entry must not stop the rest from being restored.
        recovery: (parsed["recovery"] as? String)
            .flatMap { Data(base64URLEncoded: $0) }
            .flatMap { try? JSONDecoder().decode(RecoveryState.self, from: $0) }
    )
}

public func portableBackupObject(_ bundle: PortableBackup) -> [String: Any] {
    var object: [String: Any] = [
        "v": bundle.v,
        "format": bundle.format,
        "kdf": bundle.kdf,
        "ikm": bundle.ikm,
        "walletId": bundle.walletID,
        "salt": bundle.salt,
        "iv": bundle.iv,
        "ciphertext": bundle.ciphertext,
    ]
    if let wrap = bundle.passkeyWrap {
        object["passkeyWrap"] = [
            "credentialID": wrap.credentialID.base64URLEncodedString(),
            "walletID": wrap.walletID,
            "salt": wrap.salt.base64URLEncodedString(),
            "nonce": wrap.nonce.base64URLEncodedString(),
            "ciphertext": wrap.ciphertext.base64URLEncodedString(),
        ]
    }
    if let recovery = bundle.recoveryWrap {
        object["recoveryWrap"] = recovery.object
    }
    return object
}

public func parsePortableBackup(_ object: [String: Any]) throws -> PortableBackup {
    guard let format = object["format"] as? String,
          let kdf = object["kdf"] as? String,
          let ikm = object["ikm"] as? String,
          let walletID = object["walletId"] as? String,
          let salt = object["salt"] as? String,
          let iv = object["iv"] as? String,
          let ciphertext = object["ciphertext"] as? String,
          let version = intValue(object["v"]) else {
        throw WalletError(code: "malformed", message: "unknown backup format")
    }
    var wrap: PasskeyWrappedBackupKey?
    if let row = object["passkeyWrap"] as? [String: Any] {
        wrap = try? parsePasskeyWrappedBackupKey(row)
    }
    return PortableBackup(
        v: version,
        format: format,
        kdf: kdf,
        ikm: ikm,
        walletID: walletID,
        salt: salt,
        iv: iv,
        ciphertext: ciphertext,
        passkeyWrap: wrap,
        recoveryWrap: (object["recoveryWrap"] as? [String: Any]).flatMap { RecoveryWrap(object: $0) }
    )
}

public func parseBackupBundle(_ object: [String: Any]) throws -> BackupBundle {
    guard let format = object["format"] as? String,
          let kdf = object["kdf"] as? String,
          let ikm = object["ikm"] as? String,
          let salt = object["salt"] as? String,
          let iv = object["iv"] as? String,
          let ciphertext = object["ciphertext"] as? String,
          let version = intValue(object["v"]) else {
        throw WalletError(code: "malformed", message: "unknown backup format")
    }
    return BackupBundle(v: version, format: format, kdf: kdf, ikm: ikm, salt: salt, iv: iv, ciphertext: ciphertext)
}

private func sealBackup(_ plaintext: Data, key: BackupKey) throws -> BackupBundle {
    let salt = randomBytes(16)
    let iv = randomBytes(12)
    let derived = try deriveBackupKey(key, salt: salt)
    let ciphertext = try sealAESGCM(plaintext: plaintext, key: derived, iv: iv, aad: Data(backupInfo.utf8))
    return BackupBundle(
        v: 1,
        format: "last1-wallet-backup",
        kdf: "hkdf-sha256",
        ikm: backupKind(key),
        salt: salt.base64URLEncodedString(),
        iv: iv.base64URLEncodedString(),
        ciphertext: ciphertext.base64URLEncodedString()
    )
}

private func deriveBackupKey(_ key: BackupKey, salt: Data, info: String = backupInfo) throws -> SymmetricKey {
    let input: Data
    switch key {
    case .bip39(let phrase):
        input = try bip39BackupSeed(phrase: phrase)
    case .bip39Seed(let seed):
        guard seed.count == 64 else {
            throw WalletError(code: "malformed", message: "backup seed must be 64 bytes")
        }
        input = seed
    case .prf(let prf):
        guard prf.count >= 32 else { throw WalletError(code: "malformed", message: "PRF output must be at least 32 bytes") }
        input = prf
    }
    return hkdfSHA256(ikm: input, salt: salt, info: Data(info.utf8), outputLength: 32)
}

private func backupKind(_ key: BackupKey) -> String {
    switch key {
    case .bip39, .bip39Seed: return "bip39"
    case .prf: return "prf"
    }
}

private func backupPlaintext(credentials: [BackupCredential], exportedAt: Int) throws -> [String: Any] {
    [
        "v": 1,
        "exportedAt": exportedAt,
        "credentials": try credentials.map(credentialObject),
    ]
}

private func portablePlaintext(
    credentials: [BackupCredential],
    logins: [BackupLogin],
    passkeys: [BackupPasskey],
    accounts: [BackupAccount],
    autofillProfiles: [BackupAutofillProfile],
    deletionRequests: [BackupDeletionRequest],
    recovery: RecoveryState?,
    exportedAt: Int,
    walletID: String
) throws -> [String: Any] {
    var object: [String: Any] = [
        "v": portableBackupVersion,
        "exportedAt": exportedAt,
        "walletId": walletID,
        "credentials": try credentials.map(credentialObject),
    ]
    // Left out when empty, so a file with no logins has exactly the old fields.
    if !logins.isEmpty {
        object["logins"] = logins.map(loginObject)
    }
    if !passkeys.isEmpty {
        object["passkeys"] = passkeys.map(passkeyObject)
    }
    if !accounts.isEmpty {
        object["accounts"] = accounts.map(accountObject)
    }
    if !autofillProfiles.isEmpty {
        object["autofillProfiles"] = autofillProfiles.map(autofillProfileObject)
    }
    if !deletionRequests.isEmpty {
        object["deletionRequests"] = deletionRequests.map(deletionRequestObject)
    }
    if let recovery {
        object["recovery"] = try JSONEncoder().encode(recovery).base64URLEncodedString()
    }
    return object
}

private func autofillProfileObject(_ profile: BackupAutofillProfile) -> [String: Any] {
    var object: [String: Any] = [
        "id": profile.id,
        "name": profile.name,
        "values": profile.values,
        "fromLast1": profile.fromLast1,
    ]
    if let updatedAt = profile.updatedAt { object["updatedAt"] = updatedAt }
    return object
}

private func parseBackupAutofillProfile(_ value: Any) throws -> BackupAutofillProfile {
    guard let object = value as? [String: Any],
          let id = object["id"] as? String, !id.isEmpty,
          let name = object["name"] as? String,
          let values = object["values"] as? [String: String] else {
        throw WalletError(code: "malformed", message: "backup payload is invalid")
    }
    return BackupAutofillProfile(
        id: id,
        name: name,
        values: values,
        fromLast1: object["fromLast1"] as? [String] ?? [],
        updatedAt: intValue(object["updatedAt"])
    )
}

private func deletionRequestObject(_ request: BackupDeletionRequest) -> [String: Any] {
    [
        "id": request.id,
        "site": request.site,
        "law": request.law,
        "sentFrom": request.sentFrom,
        "to": request.to,
        "sentAt": request.sentAt,
        "dueAt": request.dueAt,
    ]
}

private func parseBackupDeletionRequest(_ value: Any) throws -> BackupDeletionRequest {
    guard let object = value as? [String: Any],
          let id = object["id"] as? String, !id.isEmpty,
          let site = object["site"] as? String, !site.isEmpty,
          let law = object["law"] as? String,
          let sentFrom = object["sentFrom"] as? String,
          let to = object["to"] as? String,
          let sentAt = intValue(object["sentAt"]),
          let dueAt = intValue(object["dueAt"]) else {
        throw WalletError(code: "malformed", message: "backup payload is invalid")
    }
    return BackupDeletionRequest(id: id, site: site, law: law, sentFrom: sentFrom, to: to, sentAt: sentAt, dueAt: dueAt)
}

private func accountObject(_ account: BackupAccount) -> [String: Any] {
    var object: [String: Any] = ["identityId": account.identityId]
    if let email = account.email { object["email"] = email }
    if let name = account.name { object["name"] = name }
    return object
}

private func parseBackupAccount(_ value: Any) throws -> BackupAccount {
    guard let object = value as? [String: Any],
          let identityId = object["identityId"] as? String, !identityId.isEmpty else {
        throw WalletError(code: "malformed", message: "backup payload is invalid")
    }
    return BackupAccount(identityId: identityId, email: object["email"] as? String, name: object["name"] as? String)
}

private func loginObject(_ login: BackupLogin) -> [String: Any] {
    var object: [String: Any] = [
        "site": login.site,
        "username": login.username,
        "password": login.password,
        "createdAt": login.createdAt,
        "updatedAt": login.updatedAt,
    ]
    if let otpauth = login.otpauth { object["otpauth"] = otpauth }
    return object
}

private func parseBackupLogin(_ value: Any) throws -> BackupLogin {
    guard let object = value as? [String: Any],
          let site = object["site"] as? String, !site.isEmpty,
          let username = object["username"] as? String,
          let password = object["password"] as? String, !password.isEmpty,
          let createdAt = intValue(object["createdAt"]),
          let updatedAt = intValue(object["updatedAt"]) else {
        throw WalletError(code: "malformed", message: "backup payload is invalid")
    }
    return BackupLogin(site: site, username: username, password: password, createdAt: createdAt, updatedAt: updatedAt, otpauth: object["otpauth"] as? String)
}

private func passkeyObject(_ passkey: BackupPasskey) -> [String: Any] {
    [
        "credentialId": passkey.credentialId.base64URLEncodedString(),
        "site": passkey.site,
        "userName": passkey.userName,
        "userHandle": passkey.userHandle.base64URLEncodedString(),
        "name": passkey.name,
        "alg": passkey.algorithm,
        "createdAt": passkey.createdAt,
        // Not `d` or `priv`: `containsPrivateKey` keeps guarding against a
        // credential's holder key slipping in. This key is here on purpose.
        "passkeySecret": passkey.key.base64URLEncodedString(),
    ]
}

private func parseBackupPasskey(_ value: Any) throws -> BackupPasskey {
    guard let object = value as? [String: Any],
          let credentialId = (object["credentialId"] as? String).flatMap({ Data(base64URLEncoded: $0) }), !credentialId.isEmpty,
          let site = object["site"] as? String, !site.isEmpty,
          let userName = object["userName"] as? String,
          let userHandle = (object["userHandle"] as? String).flatMap({ Data(base64URLEncoded: $0) }),
          let name = object["name"] as? String,
          let algorithm = intValue(object["alg"]),
          let createdAt = intValue(object["createdAt"]),
          let key = (object["passkeySecret"] as? String).flatMap({ Data(base64URLEncoded: $0) }), key.count == 32 else {
        throw WalletError(code: "malformed", message: "backup payload is invalid")
    }
    return BackupPasskey(
        credentialId: credentialId,
        site: site,
        userName: userName,
        userHandle: userHandle,
        name: name,
        algorithm: algorithm,
        createdAt: createdAt,
        key: key
    )
}

private func parsePasskeyWrappedBackupKey(_ object: [String: Any]) throws -> PasskeyWrappedBackupKey {
    guard let credentialID = object["credentialID"] as? String,
          let walletID = object["walletID"] as? String,
          let salt = object["salt"] as? String,
          let nonce = object["nonce"] as? String,
          let ciphertext = object["ciphertext"] as? String,
          let credentialBytes = Data(base64URLEncoded: credentialID),
          let saltBytes = Data(base64URLEncoded: salt),
          let nonceBytes = Data(base64URLEncoded: nonce),
          let cipherBytes = Data(base64URLEncoded: ciphertext) else {
        throw WalletError(code: "malformed", message: "unknown backup format")
    }
    return PasskeyWrappedBackupKey(
        credentialID: credentialBytes,
        walletID: walletID,
        salt: saltBytes,
        nonce: nonceBytes,
        ciphertext: cipherBytes
    )
}

private func credentialObject(_ credential: BackupCredential) throws -> [String: Any] {
    [
        "credentialId": credential.credentialId,
        "sdJwt": credential.sdJwt,
        "disclosures": credential.disclosures.map { disclosure in
            [
                "name": disclosure.name,
                "salt": disclosure.salt,
                "disclosure": disclosure.disclosure,
                "digest": disclosure.digest,
            ]
        },
        "boundPublicJwk": [
            "kty": "AKP",
            "alg": "ML-DSA-65",
            "pub": credential.boundPublicJwk.pub,
        ],
        "holderDid": credential.holderDid,
        "holderBinding": credential.holderBinding,
        "status": [
            "idx": credential.statusIndex,
            "uri": credential.statusURI,
        ],
        "vct": credential.vct,
        "iss": credential.iss,
        "used": credential.used,
    ]
}

private func parseBackupCredential(_ value: Any) throws -> BackupCredential {
    guard let object = value as? [String: Any],
          let credentialId = object["credentialId"] as? String,
          let sdJwt = object["sdJwt"] as? String,
          let rows = object["disclosures"] as? [Any],
          let bound = object["boundPublicJwk"] as? [String: Any],
          let pub = bound["pub"] as? String,
          let holderDid = object["holderDid"] as? String,
          let holderBinding = object["holderBinding"] as? String,
          let status = object["status"] as? [String: Any],
          let statusIndex = intValue(status["idx"]),
          let statusURI = status["uri"] as? String,
          let vct = object["vct"] as? String,
          let iss = object["iss"] as? String,
          let used = boolValue(object["used"]) else {
        throw WalletError(code: "malformed", message: "backup payload is invalid")
    }
    let disclosures = try rows.map { row -> BackupDisclosure in
        guard let item = row as? [String: Any],
              let name = item["name"] as? String,
              let salt = item["salt"] as? String,
              let disclosure = item["disclosure"] as? String,
              let digest = item["digest"] as? String else {
            throw WalletError(code: "malformed", message: "backup payload is invalid")
        }
        return BackupDisclosure(name: name, salt: salt, disclosure: disclosure, digest: digest)
    }
    return BackupCredential(
        credentialId: credentialId,
        sdJwt: sdJwt,
        disclosures: disclosures,
        boundPublicJwk: PublicJWK(pub: pub),
        holderDid: holderDid,
        holderBinding: holderBinding,
        statusIndex: statusIndex,
        statusURI: statusURI,
        vct: vct,
        iss: iss,
        used: used
    )
}

func containsPrivateKey(_ value: Any) -> Bool {
    if let array = value as? [Any] { return array.contains(where: containsPrivateKey) }
    guard let object = value as? [String: Any] else { return false }
    if object["d"] is String || object["priv"] is String { return true }
    return object.values.contains(where: containsPrivateKey)
}

func jsonData(_ object: Any) throws -> Data {
    guard JSONSerialization.isValidJSONObject(object) else {
        throw WalletError(code: "malformed", message: "backup payload is invalid")
    }
    return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
}

func parseJSONObject(_ data: Data) throws -> [String: Any] {
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        throw WalletError(code: "malformed", message: "backup payload is invalid")
    }
    return object
}

func boolValue(_ value: Any?) -> Bool? {
    if let value = value as? Bool { return value }
    if let number = value as? NSNumber { return number.boolValue }
    return nil
}

func intValue(_ value: Any?) -> Int? {
    if let value = value as? Int { return value }
    if let value = value as? NSNumber { return value.intValue }
    return nil
}
