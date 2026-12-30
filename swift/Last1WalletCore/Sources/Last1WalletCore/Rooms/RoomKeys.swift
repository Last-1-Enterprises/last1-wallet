import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// The two keys this iPhone uses for rooms. Both are separate from the key that
/// signs in to Last1 ID, so no site or sign-in screen can ask for a room
/// signature, and both stay in the Secure Enclave. They are not in backups: a
/// new iPhone makes new keys, and the room service has to be told about them.
public enum RoomKeyRole: String, CaseIterable, Sendable {
    /// Face ID or the passcode, every time. Approves messages, opens, extends
    /// and continues rooms, and confirms the connection checks.
    case approval
    /// Only needs the iPhone to be unlocked. Loads messages, refuses, passes a
    /// message on, and closes a room.
    case reading
}

public struct RoomKeyStore: Sendable {
    let service: String

    public init(service: String = "last1.wallet.rooms") {
        self.service = service
    }

    /// The public key for a role, or nil when it hasn't been made yet.
    public func publicKey(_ role: RoomKeyRole) throws -> Data? {
        guard let stored = try read(role) else { return nil }
        #if targetEnvironment(simulator)
        return Data(try Self.simulatorKey(stored).publicKey.rawRepresentation)
        #else
        do {
            return Data(try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: stored).publicKey.rawRepresentation)
        } catch {
            throw WalletError(code: "keychain", message: "This iPhone's room keys could not be read.")
        }
        #endif
    }

    /// The public key for a role, making the key the first time.
    public func ensureKey(_ role: RoomKeyRole) throws -> Data {
        if let existing = try publicKey(role) { return existing }
        let stored: Data
        let publicKey: Data
        do {
            #if targetEnvironment(simulator)
            // The simulator has no Secure Enclave. A device build never does this.
            let key = try MLDSA65.PrivateKey()
            stored = Data(key.seedRepresentation)
            #else
            let key = try SecureEnclave.MLDSA65.PrivateKey(accessControl: try Self.accessControl(role))
            stored = Data(key.dataRepresentation)
            #endif
            publicKey = Data(key.publicKey.rawRepresentation)
        } catch {
            throw WalletError(code: "keychain", message: "This iPhone could not make its room keys. Check that it has a passcode.")
        }
        var query = baseQuery(role)
        query[kSecValueData as String] = stored
        query[kSecAttrAccessible as String] = Self.accessibility(role)
        query[kSecAttrSynchronizable as String] = false
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw WalletError(code: "keychain", message: "This iPhone could not save its room keys (\(status)).")
        }
        return publicKey
    }

    /// Signs a record with the key its kind needs. The approval key asks for
    /// Face ID here, each time, showing `reason`.
    public func sign(_ record: RoomRecord, reason: String) throws -> Data {
        let role = Self.role(for: record.kind)
        guard let stored = try read(role) else {
            throw WalletError(code: "not_found", message: "This iPhone has no room keys yet.")
        }
        #if targetEnvironment(simulator)
        return mldsaSignatureBytes(try Self.simulatorKey(stored).signature(for: record.bytes))
        #else
        let context = LAContext()
        context.localizedReason = reason
        do {
            let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: stored, authenticationContext: context)
            return mldsaSignatureBytes(try key.signature(for: record.bytes))
        } catch {
            throw WalletError(code: "signature", message: role == .approval
                ? "Nothing was signed. Face ID or your passcode is needed."
                : "This iPhone's reading key could not be used.")
        }
        #endif
    }

    public func deleteAll() {
        for role in RoomKeyRole.allCases {
            SecItemDelete(baseQuery(role) as CFDictionary)
        }
    }

    static func role(for kind: RoomRecord.Kind) -> RoomKeyRole {
        kind == .request ? .reading : .approval
    }

    /// SHA-256 of the role and the public key: a key can't be passed off as the
    /// other one.
    public static func digest(_ role: RoomKeyRole, publicKey: Data) -> Data {
        Data(SHA256.hash(data: Data("last1-room-key-v1:\(role.rawValue):".utf8) + publicKey))
    }

    /// Half of the digest as eight groups of four, to compare by eye.
    public static func fingerprint(_ role: RoomKeyRole, publicKey: Data) -> String {
        let hex = digest(role, publicKey: publicKey).prefix(16).map { String(format: "%02x", $0) }.joined()
        return stride(from: 0, to: 32, by: 4).map { start in
            let from = hex.index(hex.startIndex, offsetBy: start)
            return String(hex[from..<hex.index(from, offsetBy: 4)])
        }.joined(separator: " ")
    }

    private static func accessibility(_ role: RoomKeyRole) -> CFString {
        #if targetEnvironment(simulator)
        // A simulator has no passcode, so the stricter class can't be saved there.
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        #else
        role == .approval ? kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        #endif
    }

    private static func accessControl(_ role: RoomKeyRole) throws -> SecAccessControl {
        let flags: SecAccessControlCreateFlags = role == .approval ? [.privateKeyUsage, .userPresence] : [.privateKeyUsage]
        guard let access = SecAccessControlCreateWithFlags(nil, accessibility(role), flags, nil) else {
            throw WalletError(code: "keychain", message: "could not create the room key's access control")
        }
        return access
    }

    #if targetEnvironment(simulator)
    private static func simulatorKey(_ seed: Data) throws -> MLDSA65.PrivateKey {
        try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil)
    }
    #endif

    private func read(_ role: RoomKeyRole) throws -> Data? {
        var query = baseQuery(role)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw WalletError(code: "keychain", message: "This iPhone's room keys could not be read (\(status)).")
        }
        return data
    }

    private func baseQuery(_ role: RoomKeyRole) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: role.rawValue,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }
}
