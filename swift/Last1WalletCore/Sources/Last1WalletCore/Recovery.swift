import CryptoKit
import Foundation

/// Opening a backup without the 24 words. A random recovery key seals the
/// backup seed inside every backup file. The key is split into three pieces
/// (Shamir, any 2 of 3): Last1 ID, a trusted person, a printed card. One piece
/// says nothing about the key. See docs/RECOVERY_PIECES.md.
public struct RecoverySecret: Equatable, Sendable {
    public static let setIDLength = 16
    public static let keyLength = 32

    /// Random name for this key, so a piece of an older key is recognized.
    public let setID: Data
    let key: Data

    public init() {
        setID = randomBytes(Self.setIDLength)
        key = randomBytes(Self.keyLength)
    }

    init(setID: Data, key: Data) throws {
        guard setID.count == Self.setIDLength, key.count == Self.keyLength else { throw malformedRecoveryCode() }
        self.setID = Data(setID)
        self.key = Data(key)
    }

    /// Short text form used in URLs and in the backup file.
    public var setName: String { setID.base64URLEncodedString() }
}

public enum RecoveryHolder: UInt8, CaseIterable, Codable, Sendable {
    case last1ID = 1
    case person = 2
    case card = 3
}

public struct RecoveryPiece: Equatable, Sendable {
    public let setID: Data
    public let holder: RecoveryHolder
    let share: Data

    public var setName: String { setID.base64URLEncodedString() }
}

/// What a recovery QR or typed code turned out to be.
public enum RecoveryCode: Equatable, Sendable {
    /// One of the three pieces.
    case piece(RecoveryPiece)
    /// The whole key, shown by the old iPhone to the new one after Face ID.
    case move(RecoverySecret)

    static let piecePrefix = "L1RP1"
    static let movePrefix = "L1RM1"
    private static let checkLength = 4

    /// Capitals, digits and dashes, in groups a person can type.
    public var text: String {
        let prefix: String
        var body: Data
        switch self {
        case .piece(let piece):
            prefix = Self.piecePrefix
            body = piece.setID
            body.append(piece.holder.rawValue)
            body.append(piece.share)
        case .move(let secret):
            prefix = Self.movePrefix
            body = secret.setID
            body.append(secret.key)
        }
        body.append(Self.check(prefix, body))
        let letters = Array(RecoveryBase32.encode(body))
        let groups = stride(from: 0, to: letters.count, by: 5).map { String(letters[$0..<min($0 + 5, letters.count)]) }
        return ([prefix] + groups).joined(separator: "-")
    }

    /// True for text that claims to be a recovery code, even a damaged one.
    public static func looksLike(_ text: String) -> Bool {
        let clean = normalized(text)
        return clean.hasPrefix(piecePrefix) || clean.hasPrefix(movePrefix)
    }

    public init(text: String) throws {
        let clean = Self.normalized(text)
        guard Self.looksLike(clean) else { throw malformedRecoveryCode() }
        let prefix = String(clean.prefix(Self.piecePrefix.count))
        guard let bytes = RecoveryBase32.decode(clean.dropFirst(prefix.count)), bytes.count > Self.checkLength else {
            throw malformedRecoveryCode()
        }
        let body = Data(bytes.dropLast(Self.checkLength))
        guard Data(bytes.suffix(Self.checkLength)) == Self.check(prefix, body) else { throw malformedRecoveryCode() }
        let setID = Data(body.prefix(RecoverySecret.setIDLength))
        let rest = Data(body.dropFirst(RecoverySecret.setIDLength))
        if prefix == Self.movePrefix {
            self = .move(try RecoverySecret(setID: setID, key: rest))
            return
        }
        guard rest.count == 1 + RecoverySecret.keyLength, let first = rest.first, let holder = RecoveryHolder(rawValue: first) else {
            throw malformedRecoveryCode()
        }
        self = .piece(RecoveryPiece(setID: setID, holder: holder, share: Data(rest.dropFirst())))
    }

    private static func normalized(_ text: String) -> String {
        String(text.uppercased().filter { $0.isASCII && ($0.isLetter || $0.isNumber) })
    }

    /// Catches typing mistakes. It is not a secret.
    private static func check(_ prefix: String, _ body: Data) -> Data {
        var hashed = Data(prefix.utf8)
        hashed.append(body)
        return Data(SHA256.hash(data: hashed)).prefix(checkLength)
    }
}

private func malformedRecoveryCode() -> WalletError {
    WalletError(code: "malformed", message: "That recovery code isn't right. Check it and try again.")
}

/// Crockford base32: no I, L, O or U, and look-alikes are read as the digit.
enum RecoveryBase32 {
    private static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    static func encode(_ data: Data) -> String {
        var out = ""
        var buffer: UInt32 = 0
        var bits = 0
        for byte in data {
            buffer = (buffer << 8) | UInt32(byte)
            bits += 8
            while bits >= 5 {
                bits -= 5
                out.append(alphabet[Int((buffer >> UInt32(bits)) & 31)])
            }
            buffer &= (1 << UInt32(bits)) - 1
        }
        if bits > 0 {
            out.append(alphabet[Int((buffer << UInt32(5 - bits)) & 31)])
        }
        return out
    }

    static func decode(_ text: some StringProtocol) -> Data? {
        var out = Data()
        var buffer: UInt32 = 0
        var bits = 0
        for character in text {
            let letter: Character
            switch character {
            case "O": letter = "0"
            case "I", "L": letter = "1"
            default: letter = character
            }
            guard let value = alphabet.firstIndex(of: letter) else { return nil }
            buffer = (buffer << 5) | UInt32(value)
            bits += 5
            if bits >= 8 {
                bits -= 8
                out.append(UInt8((buffer >> UInt32(bits)) & 255))
                buffer &= (1 << UInt32(bits)) - 1
            }
        }
        // Leftover bits are padding and must be zero.
        guard bits < 5, buffer == 0 else { return nil }
        return out
    }
}

// MARK: - Splitting

/// GF(256) with the AES polynomial. No tables and no branches on secret bytes.
enum RecoveryField {
    static func multiply(_ a: UInt8, _ b: UInt8) -> UInt8 {
        var a = a
        var b = b
        var product: UInt8 = 0
        for _ in 0..<8 {
            product ^= a & (0 &- (b & 1))
            let carry: UInt8 = 0 &- (a >> 7)
            a = (a << 1) ^ (0x1B & carry)
            b >>= 1
        }
        return product
    }

    /// a^254, which is 1/a for every a except 0.
    static func inverse(_ a: UInt8) -> UInt8 {
        var result: UInt8 = 1
        var power = a
        for _ in 0..<7 {
            power = multiply(power, power)
            result = multiply(result, power)
        }
        return result
    }
}

extension RecoverySecret {
    /// The three pieces. Pass the same `slope` to get the same pieces again;
    /// a new random one for the same key would make pieces that don't match.
    public func pieces(slope: Data) throws -> [RecoveryPiece] {
        guard slope.count == Self.keyLength else { throw malformedRecoveryCode() }
        return RecoveryHolder.allCases.map { holder in
            let share = zip(key, slope).map { secret, coefficient in
                secret ^ RecoveryField.multiply(coefficient, holder.rawValue)
            }
            return RecoveryPiece(setID: setID, holder: holder, share: Data(share))
        }
    }

    public static func newSlope() -> Data { randomBytes(keyLength) }

    /// Rebuilds the key from two different pieces of the same set.
    public init(_ first: RecoveryPiece, _ second: RecoveryPiece) throws {
        guard first.setID == second.setID else {
            throw WalletError(code: "recovery_set", message: "Those two pieces are for different backups.")
        }
        guard first.holder != second.holder else {
            throw WalletError(code: "recovery_same", message: "That is the same piece twice. You need two different ones.")
        }
        let x1 = first.holder.rawValue
        let x2 = second.holder.rawValue
        let scale = RecoveryField.inverse(x1 ^ x2)
        let weight1 = RecoveryField.multiply(x2, scale)
        let weight2 = RecoveryField.multiply(x1, scale)
        let key = zip(first.share, second.share).map { a, b in
            RecoveryField.multiply(a, weight1) ^ RecoveryField.multiply(b, weight2)
        }
        try self.init(setID: first.setID, key: Data(key))
    }
}

// MARK: - The sealed seed in a backup file

/// The backup seed sealed under the recovery key. Sits next to the sealed
/// contents in a version 2 file; older apps ignore it.
public struct RecoveryWrap: Equatable, Sendable {
    public var setName: String
    var salt: Data
    var iv: Data
    var ciphertext: Data

    private static let info = "last1-wallet-recovery-v1"

    private static func aad(setName: String, walletID: String) -> Data {
        Data("\(info)|\(setName)|\(walletID)".utf8)
    }

    init(seed: Data, secret: RecoverySecret, walletID: String) throws {
        guard seed.count == 64 else {
            throw WalletError(code: "malformed", message: "backup seed must be 64 bytes")
        }
        setName = secret.setName
        salt = randomBytes(16)
        iv = randomBytes(12)
        let sealing = hkdfSHA256(ikm: secret.key, salt: salt, info: Data(Self.info.utf8), outputLength: 32)
        ciphertext = try sealAESGCM(plaintext: seed, key: sealing, iv: iv, aad: Self.aad(setName: setName, walletID: walletID))
    }

    init?(object: [String: Any]) {
        guard intValue(object["v"]) == 1,
              let setName = object["set"] as? String,
              let salt = (object["salt"] as? String).flatMap({ Data(base64URLEncoded: $0) }),
              let iv = (object["iv"] as? String).flatMap({ Data(base64URLEncoded: $0) }),
              let ciphertext = (object["ciphertext"] as? String).flatMap({ Data(base64URLEncoded: $0) }) else { return nil }
        self.setName = setName
        self.salt = salt
        self.iv = iv
        self.ciphertext = ciphertext
    }

    var object: [String: Any] {
        [
            "v": 1,
            "set": setName,
            "salt": salt.base64URLEncodedString(),
            "iv": iv.base64URLEncodedString(),
            "ciphertext": ciphertext.base64URLEncodedString(),
        ]
    }

    /// The 64-byte backup seed.
    public func open(with secret: RecoverySecret, walletID: String) throws -> Data {
        guard secret.setName == setName else {
            throw WalletError(code: "recovery_set", message: "That piece is for a different backup, or for pieces that were replaced.")
        }
        do {
            let sealing = hkdfSHA256(ikm: secret.key, salt: salt, info: Data(Self.info.utf8), outputLength: 32)
            let seed = try openAESGCM(ciphertext: ciphertext, key: sealing, iv: iv, aad: Self.aad(setName: setName, walletID: walletID))
            guard seed.count == 64 else { throw WalletError(code: "malformed", message: "backup seed must be 64 bytes") }
            return seed
        } catch {
            throw WalletError(code: "decrypt_failed", message: "Those pieces did not open this backup.")
        }
    }
}

/// Collects pieces for one backup until there is enough to open it.
public struct RecoveryAttempt: Sendable {
    public let setName: String
    private let wrap: RecoveryWrap
    private let walletID: String
    public private(set) var pieces: [RecoveryPiece] = []

    /// Nil when the file was saved before recovery pieces existed.
    public init?(backup: PortableBackup) {
        guard let wrap = backup.recoveryWrap else { return nil }
        self.wrap = wrap
        walletID = backup.walletID
        setName = wrap.setName
    }

    /// Adds one code. Returns the backup seed once there is enough.
    public mutating func add(_ text: String) throws -> Data? {
        switch try RecoveryCode(text: text) {
        case .move(let secret):
            return try wrap.open(with: secret, walletID: walletID)
        case .piece(let piece):
            guard piece.setName == setName else {
                throw WalletError(code: "recovery_set", message: "That piece is for a different backup, or for pieces that were replaced.")
            }
            if pieces.contains(where: { $0.holder == piece.holder }) {
                throw WalletError(code: "recovery_same", message: "You already added that piece. You need a different one.")
            }
            guard let first = pieces.first else {
                pieces.append(piece)
                return nil
            }
            return try wrap.open(with: try RecoverySecret(first, piece), walletID: walletID)
        }
    }
}

// MARK: - What the wallet remembers

/// This wallet's own recovery key and who has a piece. Kept in the encrypted
/// store, and inside the sealed part of a backup so pieces stay good after a
/// restore.
public struct OwnRecovery: Codable, Equatable, Sendable {
    var setID: Data
    var key: Data
    var slope: Data
    /// Which Last1 ID holds piece 1.
    public var last1Identity: String?
    public var last1Label: String?
    /// Who holds piece 2, as the person wrote it.
    public var personName: String?
    public var hasCard = false

    public init() {
        let secret = RecoverySecret()
        setID = secret.setID
        key = secret.key
        slope = RecoverySecret.newSlope()
    }

    public var setName: String { setID.base64URLEncodedString() }

    public func secret() throws -> RecoverySecret {
        try RecoverySecret(setID: setID, key: key)
    }

    public func code(for holder: RecoveryHolder) throws -> String {
        guard let piece = try secret().pieces(slope: slope).first(where: { $0.holder == holder }) else { throw malformedRecoveryCode() }
        return RecoveryCode.piece(piece).text
    }

    public func moveCode() throws -> String {
        RecoveryCode.move(try secret()).text
    }

    public var piecesSetUp: Int {
        (last1Identity == nil ? 0 : 1) + (personName == nil ? 0 : 1) + (hasCard ? 1 : 0)
    }
}

/// A piece this wallet keeps for someone else.
public struct KeptRecoveryPiece: Codable, Equatable, Identifiable, Sendable {
    public var owner: String
    public var code: String
    public var savedAt: Date

    public var id: String { code }

    /// Only the trusted person's piece can be kept for someone.
    public init(owner: String, scanned text: String, savedAt: Date = Date()) throws {
        guard case .piece(let piece) = try RecoveryCode(text: text) else {
            throw WalletError(code: "malformed", message: "That code moves a wallet to a new iPhone. It isn't a piece to keep.")
        }
        guard piece.holder == .person else {
            throw WalletError(code: "malformed", message: "That is the owner's own piece. Ask them to open Recovery, then A trusted person.")
        }
        self.owner = owner
        code = RecoveryCode.piece(piece).text
        self.savedAt = savedAt
    }
}

public struct RecoveryState: Codable, Equatable, Sendable {
    public var own: OwnRecovery?
    public var kept: [KeptRecoveryPiece] = []

    public init(own: OwnRecovery? = nil, kept: [KeptRecoveryPiece] = []) {
        self.own = own
        self.kept = kept
    }
}
