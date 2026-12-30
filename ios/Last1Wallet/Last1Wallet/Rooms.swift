import Foundation
import Last1WalletCore

/// Rooms: a temporary place where your assistant and a guest's assistant write
/// to each other. You open the room, approve every message your assistant
/// sends, and see what the other side writes. This file holds what the wallet
/// knows about a room and the checks it makes itself, without the network.

/// Rules the room service checks messages against before you see them.
struct RoomRulebook: Codable, Equatable, Hashable, Identifiable, Sendable {
    var id: String
    var title: String
    /// SHA-256 of the rules.
    var digest: Data
}

// MARK: - The wallet's own copy

/// A room as you opened it, kept on this iPhone. The guest and the purpose on
/// the approval screen come from here, never from the server.
struct RoomCopy: Codable, Equatable, Identifiable, Sendable {
    static let longest: TimeInterval = 14 * 86_400

    var id: UUID
    var accountID: String
    var terms: RoomTerms
    var rulebook: RoomRulebook
    var openedAt: Date
    var endsAt: Date
    var closedAt: Date?
    /// The connection checks you confirmed.
    var confirmed: RoomHandshake?
    var confirmedAt: Date?

    func hasEnded(_ now: Date = Date()) -> Bool {
        closedAt != nil || endsAt <= now
    }

    /// Why this record of the connection checks can't be confirmed, or nil. The
    /// server writes the record, so each part the phone knows is compared.
    func problem(with handshake: RoomHandshake, approvalKey: Data, now: Date = Date()) -> String? {
        if handshake.room != id { return "These checks are for another room." }
        if handshake.approvalKey != approvalKey { return "These checks name another iPhone's approval key." }
        if handshake.guestEmail != terms.guestEmail { return "Someone joined with an address you did not invite." }
        if handshake.guestName != terms.guestName { return "These checks name another guest." }
        let latest = Int(now.timeIntervalSince1970) + 300
        let times = [handshake.emailVerifiedAt, handshake.yourAssistant.wordsMatchedAt, handshake.guestAssistant.wordsMatchedAt]
        if times.contains(where: { $0 <= 0 || $0 > latest }) { return "A check has no valid time." }
        // You judge these by eye, so nothing in them may look like something else.
        let shown = [handshake.yourAssistant, handshake.guestAssistant].flatMap { [$0.client, $0.returnAddress] }
        if shown.contains(where: { $0.utf8.contains { !(0x21...0x7E).contains($0) } }) {
            return "An assistant's app or return address has characters that could mislead you."
        }
        if (try? handshake.bytes()) == nil { return "The room did not say which assistants are connected." }
        return nil
    }

    /// New end times you can pick, none past 14 days after the room opened.
    func extensions(now: Date = Date()) -> [(hours: Int, endsAt: Date)] {
        guard !hasEnded(now) else { return [] }
        return RoomTerms.lengths.compactMap { hours in
            let end = endsAt.addingTimeInterval(TimeInterval(hours) * 3_600)
            return end <= openedAt.addingTimeInterval(Self.longest) ? (hours, end) : nil
        }
    }
}

/// One approval this iPhone signed, to compare with the room's receipt. The
/// text is not kept.
struct RoomApprovalEntry: Codable, Equatable, Identifiable, Sendable {
    var room: UUID
    var proposal: UUID
    var guestName: String
    var salt: Data
    var commitment: Data
    var signedAt: Date

    var id: UUID { proposal }
}

struct RoomPerson: Codable, Equatable, Hashable, Identifiable, Sendable {
    var name: String
    var email: String
    var id: String { email }
}

/// Everything about rooms that this iPhone keeps.
struct RoomBook: Codable, Equatable, Sendable {
    static let keep: TimeInterval = 365 * 86_400
    static let manyApprovals = 20

    var rooms: [RoomCopy] = []
    var approvals: [RoomApprovalEntry] = []
    var people: [RoomPerson] = []
    /// What rooms are for, to pick from. Nil until the person changes the list,
    /// so a ready-made one they deleted stays deleted.
    var savedPurposes: [String]?
    /// Names this iPhone in the list of phones that get alerts.
    var deviceID = UUID()
    /// The account and push token last given to Last1 ID.
    var alertAccount: String?
    var alertToken: String?

    mutating func remember(_ room: RoomCopy) {
        rooms.removeAll { $0.id == room.id }
        rooms.insert(room, at: 0)
        let person = RoomPerson(name: room.terms.guestName, email: room.terms.guestEmail)
        people.removeAll { $0.email == person.email }
        people.insert(person, at: 0)
    }

    mutating func remember(_ approval: RoomApprovalEntry) {
        approvals.removeAll { $0.proposal == approval.proposal }
        approvals.insert(approval, at: 0)
    }

    static let readyPurposes = [
        "Find a time to meet", "Agree on a date for a call", "Share a project update", "Get a quote", "Go over a document",
    ]

    var purposes: [String] { savedPurposes ?? Self.readyPurposes }

    /// Adds one at the top. The same words, in any case, are kept once.
    mutating func addPurpose(_ typed: String) {
        let text = RoomText.normalized(typed)
        guard !text.isEmpty, text.count <= RoomTerms.maxPurposeLength else { return }
        savedPurposes = [text] + purposes.filter { $0.caseInsensitiveCompare(text) != .orderedSame }
    }

    mutating func removePurposes(at offsets: IndexSet) {
        savedPurposes = purposes.enumerated().filter { !offsets.contains($0.offset) }.map(\.element)
    }

    /// Puts the ready-made ones back after the person's own.
    mutating func restoreReadyPurposes() {
        let own = purposes
        savedPurposes = own + Self.readyPurposes.filter { !own.contains($0) }
    }

    /// Drops rooms and approvals after a year.
    mutating func prune(now: Date = Date()) {
        approvals.removeAll { now.timeIntervalSince($0.signedAt) > Self.keep }
        rooms.removeAll { $0.hasEnded(now) && now.timeIntervalSince($0.closedAt ?? $0.endsAt) > Self.keep }
    }

    func approvalsToday(now: Date = Date(), calendar: Calendar = .current) -> Int {
        approvals.filter { calendar.isDate($0.signedAt, inSameDayAs: now) }.count
    }
}

/// The book's file: readable only while the iPhone is unlocked, and in no
/// backup, neither iCloud's nor the wallet's own.
struct RoomStore: Sendable {
    var url: URL

    static var live: RoomStore {
        RoomStore(url: WalletEnvironment.live.root.appendingPathComponent("rooms/rooms.json"))
    }

    /// Throws when a file is there but can't be read, so it is never replaced
    /// by an empty one.
    func load() throws -> RoomBook {
        guard FileManager.default.fileExists(atPath: url.path) else { return RoomBook() }
        return try JSONDecoder().decode(RoomBook.self, from: Data(contentsOf: url))
    }

    func save(_ book: RoomBook) throws {
        var folder = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try folder.setResourceValues(values)
        try JSONEncoder().encode(book).write(to: url, options: [.atomic, .completeFileProtection])
    }

    func delete() {
        try? FileManager.default.removeItem(at: url.deletingLastPathComponent())
    }
}

// MARK: - What the room service says

/// A message your assistant wants to send.
struct RoomDraft: Equatable, Hashable, Identifiable, Sendable {
    /// The proposal's id.
    var id: UUID
    var recipient: UUID
    var text: String
    var salt: Data
    /// SHA-256 of the rules the text was checked against.
    var rulebook: Data
    /// Why your assistant wants to send it, in its own words.
    var reason = ""
    /// What the rules ask you to look at.
    var labels: [String] = []
}

struct RoomMessage: Equatable, Identifiable, Sendable {
    enum Side: Equatable, Sendable { case yours, guest }
    /// Whether your assistant can read a message from the other side.
    enum Handling: Equatable, Sendable { case waiting, passed, kept }

    var id: UUID
    var side: Side
    var text: String
    var sentAt: Date
    var handling: Handling
}

struct RoomCheck: Equatable, Identifiable, Sendable {
    var title: String
    var done: Bool
    var id: String { title }
}

/// A room as the service reports it now.
struct RoomState: Equatable, Sendable {
    var room: UUID
    var endsAt: Date
    var ended = false
    var seeFirst = true
    /// Why nothing is delivered right now, in the service's words.
    var paused: String?
    /// Ten messages went out without you opening the room.
    var needsContinue = false
    var delivered = 0
    var invitation: URL?
    /// Two words to compare with your assistant's chat.
    var assistantWords: [String]?
    var checks: [RoomCheck] = []
    /// Present once every check has passed.
    var handshake: RoomHandshake?
    var drafts: [RoomDraft] = []
    var messages: [RoomMessage] = []

    var waitingCount: Int {
        drafts.count + messages.filter { $0.handling == .waiting }.count
    }

    /// True only when the checks you signed are still the ones in force.
    func isConnected(_ copy: RoomCopy) -> Bool {
        paused == nil && copy.confirmed != nil && handshake == copy.confirmed
    }

    /// Why a draft can't be approved, or nil.
    func problem(with draft: RoomDraft, copy: RoomCopy, now: Date = Date()) -> String? {
        if ended || copy.hasEnded(now) { return "This room has ended." }
        guard let confirmed = copy.confirmed, isConnected(copy) else {
            return "The connection checks are not complete, so nothing can be sent."
        }
        if draft.recipient != confirmed.guest { return "This message is not for the guest you confirmed." }
        if let problem = RoomText.problem(draft.text) { return problem + " Refuse it and ask your assistant to write it again." }
        if draft.salt.count != RoomText.saltByteCount || draft.rulebook.count != 32 { return "The request is incomplete." }
        return nil
    }
}

/// What you can do in a room. Those that let something out, or lower a guard,
/// are sent with a signature from the approval key.
enum RoomAction: Equatable, Sendable {
    case approve(proposal: UUID)
    case refuse(proposal: UUID, note: String)
    case pass(message: UUID)
    case keep(message: UUID)
    /// The two words on the screen, and whether your assistant said them.
    case words([String], match: Bool)
    case confirmHandshake
    case extend(endsAt: Int)
    case resume(delivered: Int)
    case guestEmail(String)
    case seeFirst(Bool)
    case close

    var needsApproval: Bool {
        switch self {
        case .approve, .confirmHandshake, .extend, .resume, .guestEmail, .seeFirst(false): true
        case .refuse, .pass, .keep, .words, .seeFirst(true), .close: false
        }
    }
}

struct SignedRoomRecord: Equatable, Sendable {
    var record: RoomRecord
    var signature: Data
}

/// The room service, as the wallet uses it. Calls without a signed record are
/// signed with the reading key by the service's client.
protocol RoomService: Sendable {
    /// The https address that signatures name.
    var address: String { get }
    func rulebooks() async throws -> [RoomRulebook]
    func states() async throws -> [RoomState]
    func open(room: UUID, terms: RoomTerms, rulebook: RoomRulebook, signed: SignedRoomRecord) async throws -> RoomState
    func perform(_ action: RoomAction, room: UUID, signed: SignedRoomRecord?) async throws -> RoomState
}

// MARK: - Links and alerts

/// `https://wallet.last1.id/room?r=<room>&p=<proposal>`. Your assistant puts it
/// in the chat, and an alert carries the same two ids. It names what to show
/// and can do nothing itself.
struct RoomLink: Equatable, Hashable, Identifiable, Sendable {
    var room: UUID
    var proposal: UUID?

    var id: String { "\(room)|\(proposal?.uuidString ?? "")" }

    init(room: UUID, proposal: UUID? = nil) {
        self.room = room
        self.proposal = proposal
    }

    init?(url: URL) {
        guard url.scheme?.lowercased() == "https", url.host?.lowercased() == "wallet.last1.id", url.path == "/room",
              let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems,
              let room = items.first(where: { $0.name == "r" })?.value.flatMap(UUID.init(uuidString:)) else { return nil }
        self.init(room: room, proposal: items.first { $0.name == "p" }?.value.flatMap(UUID.init(uuidString:)))
    }
}

/// An alert from Last1 ID about a room. It holds ids, never text.
struct RoomAlert: Equatable, Sendable {
    /// Nil for a test alert.
    var link: RoomLink?

    init?(userInfo: [AnyHashable: Any]) {
        guard userInfo["room_alert"] is String else { return nil }
        link = (userInfo["room"] as? String).flatMap(UUID.init(uuidString:)).map { room in
            RoomLink(room: room, proposal: (userInfo["request"] as? String).flatMap(UUID.init(uuidString:)))
        }
    }
}
