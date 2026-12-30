import Foundation

struct PasskeyRecord: Codable, Equatable, Identifiable, Sendable {
    var credentialID: Data
    var relyingPartyID: String
    var userName: String
    var userHandle: Data
    var displayName: String
    var coseAlgorithm: Int
    var signCount: UInt32
    var createdAt: Date
    var backend: PasskeyKeyBackend
    var publicKey: Data

    var id: String { Self.identifier(credentialID) }

    var title: String {
        let name = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        if !name.isEmpty { return name }
        if !userName.isEmpty { return userName }
        return relyingPartyID
    }

    /// In the encrypted backup, rather than tied to this iPhone's Secure Enclave.
    var isBackedUp: Bool { backend == .keychain }

    static func identifier(_ credentialID: Data) -> String {
        credentialID.base64URL
    }
}

extension Data {
    var base64URL: String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    init?(base64URL: String) {
        let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".unicodeScalars)
        guard base64URL.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { return nil }
        var padded = base64URL
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = padded.count % 4
        if remainder > 0 {
            padded += String(repeating: "=", count: 4 - remainder)
        }
        self.init(base64Encoded: padded)
    }
}
