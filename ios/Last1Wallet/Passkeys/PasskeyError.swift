import Foundation

struct PasskeyError: Error, Equatable, Sendable {
    var code: String
    var message: String
}

enum PasskeySharing {
    static let appGroup = "group.app.last1.wallet"
    static let secItemService = "last1.wallet.passkeys"
    static let metadataFileName = "records.json"
    static let aaguidLabel = "last1.wallet.passkey.mldsa65.aaguid"

    static var keychainAccessGroup: String? {
        let value = Bundle.main.object(forInfoDictionaryKey: "Last1PasskeyKeychainAccessGroup") as? String
        let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return trimmed.isEmpty ? nil : trimmed
    }
}

enum PasskeyKeyBackend: String, Codable, Sendable {
    case secureEnclave
    case simulatorSoftware
    /// A software key in this iPhone's keychain. It goes in the encrypted
    /// backup, so a new iPhone can use it.
    case keychain
}
