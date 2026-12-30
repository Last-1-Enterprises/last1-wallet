import CryptoKit
import Foundation

/// The exact bytes the phone signs for each room action.
///
/// The record's name and every value follow each other in a fixed order, each
/// with its length in front (four bytes, big-endian), so two different records
/// can never give the same bytes. The name comes first, so a signature for one
/// action is useless for another. Times are whole Unix seconds, written as
/// decimal digits. ts/packages/core/src/room/record.ts makes the same bytes.
public struct RoomRecord: Equatable, Sendable {
    public enum Kind: String, CaseIterable, Sendable {
        case approval = "last1-room-approval-v1"
        case open = "last1-room-open-v1"
        case extend = "last1-room-extend-v1"
        case resume = "last1-room-continue-v1"
        case handshake = "last1-room-confirm-handshake-v1"
        case guestEmail = "last1-room-guest-email-v1"
        case seeFirstOff = "last1-room-see-first-off-v1"
        /// Signed with the reading key: it proves which phone is asking.
        case request = "last1-room-request-v1"
    }

    /// A signature is accepted for two minutes.
    public static let lifetime = 120

    public let kind: Kind
    public let values: [Data]

    /// What is signed.
    public var bytes: Data { Self.encode([Data(kind.rawValue.utf8)] + values) }

    static func encode(_ values: [Data]) -> Data {
        var out = Data()
        for value in values {
            withUnsafeBytes(of: UInt32(value.count).bigEndian) { out.append(contentsOf: $0) }
            out.append(value)
        }
        return out
    }

    // MARK: - Approval key

    /// Deliver one message, with exactly this text.
    public static func approval(
        service: String, room: UUID, proposal: UUID, recipient: UUID,
        text: String, salt: Data, rulebook: Data, signedAt: Int
    ) throws -> RoomRecord {
        try make(.approval, service, room, [
            id(proposal), id(recipient), RoomText.commitment(text: text, salt: salt),
            utf8("deliver"), digest(rulebook),
        ], signedAt)
    }

    /// Open a room. The phone picks the room's id.
    public static func open(service: String, room: UUID, terms: RoomTerms, rulebook: Data, signedAt: Int) throws -> RoomRecord {
        try terms.check()
        return try make(.open, service, room, [
            utf8(terms.guestName), utf8(terms.guestEmail), utf8(terms.purpose),
            number(terms.hours * 3_600), utf8(terms.seeFirst ? "on" : "off"), digest(rulebook),
        ], signedAt)
    }

    /// Let the room run until `endsAt`.
    public static func extend(service: String, room: UUID, request: UUID, endsAt: Int, signedAt: Int) throws -> RoomRecord {
        try make(.extend, service, room, [id(request), number(endsAt)], signedAt)
    }

    /// Continue after the pause that follows ten messages. `delivered` is the
    /// count on the screen, so an old signature can't end a later pause.
    public static func resume(service: String, room: UUID, request: UUID, delivered: Int, signedAt: Int) throws -> RoomRecord {
        try make(.resume, service, room, [id(request), number(delivered)], signedAt)
    }

    public static func confirmHandshake(service: String, request: UUID, handshake: RoomHandshake, signedAt: Int) throws -> RoomRecord {
        try make(.handshake, service, handshake.room, [id(request), handshake.digest()], signedAt)
    }

    /// Send the invitation to another address.
    public static func guestEmail(service: String, room: UUID, request: UUID, email: String, signedAt: Int) throws -> RoomRecord {
        try make(.guestEmail, service, room, [id(request), utf8(RoomTerms.checkedEmail(email))], signedAt)
    }

    /// Let your assistant read new messages from the other side before you do.
    public static func seeFirstOff(service: String, room: UUID, request: UUID, signedAt: Int) throws -> RoomRecord {
        try make(.seeFirstOff, service, room, [id(request)], signedAt)
    }

    // MARK: - Reading key

    /// One call to the room service. `path` has no query.
    public static func request(service: String, method: String, path: String, body: Data, request: UUID, signedAt: Int) throws -> RoomRecord {
        guard path.hasPrefix("/"), !path.contains("?"), !path.contains("#") else {
            throw WalletError(code: "malformed", message: "That address is not one of the room's.")
        }
        return RoomRecord(kind: .request, values: [
            utf8(try checkedService(service)), utf8(method.uppercased()), utf8(path),
            Data(SHA256.hash(data: body)), id(request), try number(signedAt), try number(signedAt + lifetime),
        ])
    }

    // MARK: - Values

    private static func make(_ kind: Kind, _ service: String, _ room: UUID, _ values: [Data], _ signedAt: Int) throws -> RoomRecord {
        RoomRecord(kind: kind, values: [
            utf8(try checkedService(service)), id(room),
        ] + values + [
            try number(signedAt), try number(signedAt + lifetime),
        ])
    }

    /// An https address with no path, so a signature names one service.
    static func checkedService(_ service: String) throws -> String {
        guard service.range(of: "^https://[a-z0-9.-]+$", options: .regularExpression) != nil else {
            throw WalletError(code: "malformed", message: "The room's address is not valid.")
        }
        return service
    }

    static func utf8(_ text: String) -> Data { Data(text.utf8) }
    static func id(_ id: UUID) -> Data { Data(id.uuidString.lowercased().utf8) }

    static func number(_ value: Int) throws -> Data {
        guard value >= 0 else { throw WalletError(code: "malformed", message: "A number in the record is not valid.") }
        return Data(String(value).utf8)
    }

    static func digest(_ value: Data) throws -> Data {
        guard value.count == 32 else { throw WalletError(code: "malformed", message: "A fingerprint in the record is not 32 bytes.") }
        return value
    }
}

/// What you agree to when you open a room.
public struct RoomTerms: Codable, Equatable, Sendable {
    public static let lengths = [24, 48, 168]
    public static let maxNameLength = 80
    public static let maxPurposeLength = 200

    public var guestName: String
    public var guestEmail: String
    public var purpose: String
    public var hours: Int
    /// You see the other side's messages before your assistant does.
    public var seeFirst: Bool

    public init(guestName: String, guestEmail: String, purpose: String, hours: Int = 48, seeFirst: Bool = true) {
        self.guestName = guestName
        self.guestEmail = guestEmail
        self.purpose = purpose
        self.hours = hours
        self.seeFirst = seeFirst
    }

    /// The same terms with typed text tidied.
    public func normalized() -> RoomTerms {
        var out = self
        out.guestName = RoomText.normalized(guestName)
        out.guestEmail = guestEmail.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        out.purpose = RoomText.normalized(purpose)
        return out
    }

    public func check() throws {
        try Self.checkLine(guestName, max: Self.maxNameLength, name: "guest's name")
        try Self.checkLine(purpose, max: Self.maxPurposeLength, name: "purpose")
        _ = try Self.checkedEmail(guestEmail)
        guard Self.lengths.contains(hours) else {
            throw WalletError(code: "terms", message: "Choose how long the room stays open.")
        }
    }

    static func checkedEmail(_ email: String) throws -> String {
        guard email.count <= 254, email == email.lowercased(),
              email.range(of: "^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(\\.[a-z0-9-]+)+$", options: .regularExpression) != nil else {
            throw WalletError(code: "terms", message: "Enter your guest's email address.")
        }
        return email
    }

    private static func checkLine(_ text: String, max: Int, name: String) throws {
        if text.isEmpty { throw WalletError(code: "terms", message: "Enter the \(name).") }
        if text.unicodeScalars.count > max { throw WalletError(code: "terms", message: "The \(name) is too long. Keep it under \(max) characters.") }
        if text.contains("\n") { throw WalletError(code: "terms", message: "Keep the \(name) on one line.") }
        if let problem = RoomText.problem(text) { throw WalletError(code: "terms", message: "Check the \(name). \(problem)") }
    }
}

/// Everything both sides checked before the first message. Your confirmation
/// signs its fingerprint, and the room's four words come from it. Any change
/// gives other words and breaks the signature.
public struct RoomHandshake: Codable, Equatable, Sendable {
    /// One assistant's connection, as Last1 ID reported it.
    public struct Assistant: Codable, Equatable, Sendable {
        /// The app registration that signed in.
        public var client: String
        /// Where the sign-in returned to.
        public var returnAddress: String
        /// When its two words were matched, in Unix seconds.
        public var wordsMatchedAt: Int

        public init(client: String, returnAddress: String, wordsMatchedAt: Int) {
            self.client = client
            self.returnAddress = returnAddress
            self.wordsMatchedAt = wordsMatchedAt
        }
    }

    static let label = "last1-room-handshake-v1"
    static let wordsLabel = "last1-room-words-v1"

    public var room: UUID
    /// SHA-256 fingerprint of the approval key, 32 bytes.
    public var approvalKey: Data
    public var guest: UUID
    public var guestName: String
    public var guestEmail: String
    public var emailVerifiedAt: Int
    public var yourAssistant: Assistant
    public var guestAssistant: Assistant

    public init(
        room: UUID, approvalKey: Data, guest: UUID, guestName: String, guestEmail: String,
        emailVerifiedAt: Int, yourAssistant: Assistant, guestAssistant: Assistant
    ) {
        self.room = room
        self.approvalKey = approvalKey
        self.guest = guest
        self.guestName = guestName
        self.guestEmail = guestEmail
        self.emailVerifiedAt = emailVerifiedAt
        self.yourAssistant = yourAssistant
        self.guestAssistant = guestAssistant
    }

    public func bytes() throws -> Data {
        func side(_ assistant: Assistant) throws -> [Data] {
            guard !assistant.client.isEmpty, assistant.returnAddress.hasPrefix("https://") else {
                throw WalletError(code: "malformed", message: "The room did not say which assistant is connected.")
            }
            return [RoomRecord.utf8(assistant.client), RoomRecord.utf8(assistant.returnAddress), try RoomRecord.number(assistant.wordsMatchedAt)]
        }
        return RoomRecord.encode([
            RoomRecord.utf8(Self.label), RoomRecord.id(room), try RoomRecord.digest(approvalKey), RoomRecord.id(guest),
            RoomRecord.utf8(guestName), RoomRecord.utf8(guestEmail), try RoomRecord.number(emailVerifiedAt),
        ] + (try side(yourAssistant)) + (try side(guestAssistant)))
    }

    public func digest() throws -> Data {
        Data(SHA256.hash(data: try bytes()))
    }

    /// Four words to compare on a call: ten bits each, from the front of the hash.
    public func words() throws -> [String] {
        let hash = Array(SHA256.hash(data: Data(Self.wordsLabel.utf8) + (try bytes())))
        let bits = hash.prefix(5).reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        let list = RoomWordList.words
        return (0..<4).map { list[Int(bits >> UInt64(30 - 10 * $0) & 1_023)] }
    }
}
