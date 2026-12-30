import CryptoKit
import Foundation
import Last1WalletCore

/// A stand-in for the room service, in memory, with made-up people: for the
/// practice room, screenshots and tests. It never uses the network. It checks
/// each signature's record the way the real service must, so a wrong record
/// fails in tests.
actor PracticeRoomService: RoomService {
    nonisolated let address = "https://rooms.example.com"
    private var rooms: [UUID: RoomState] = [:]
    private var terms: [UUID: RoomTerms] = [:]
    private(set) var signedKinds: [RoomRecord.Kind] = []
    private let approvalKey: Data
    private static let rules = RoomRulebook(id: "general", title: "General rules", digest: Data(SHA256.hash(data: Data("rules".utf8))))

    /// `approvalKey` is the digest of the wallet's approval key.
    init(approvalKey: Data) {
        self.approvalKey = approvalKey
    }

    func rulebooks() -> [RoomRulebook] { [Self.rules] }
    func states() -> [RoomState] { Array(rooms.values) }

    func open(room: UUID, terms: RoomTerms, rulebook: RoomRulebook, signed: SignedRoomRecord) throws -> RoomState {
        try check(signed, .open)
        self.terms[room] = terms
        let state = RoomState(
            room: room,
            endsAt: Date().addingTimeInterval(TimeInterval(terms.hours) * 3_600),
            seeFirst: terms.seeFirst,
            invitation: URL(string: "https://rooms.example.com/join/demo")!,
            assistantWords: ["amber", "river"],
            checks: [
                RoomCheck(title: "Your approval key", done: true),
                RoomCheck(title: "Invited email verified", done: true),
                RoomCheck(title: "Your guest's words matched", done: true),
                RoomCheck(title: "Your assistant's words matched", done: false),
            ]
        )
        rooms[room] = state
        return state
    }

    func perform(_ action: RoomAction, room: UUID, signed: SignedRoomRecord?) throws -> RoomState {
        guard var state = rooms[room], let terms = terms[room], !state.ended else {
            throw WalletError(code: "room", message: "This room has ended.")
        }
        if action.needsApproval != (signed != nil) { throw WalletError(code: "room", message: "That needs the approval key.") }
        switch action {
        case .words(let words, let match):
            guard match, words == state.assistantWords else { throw WalletError(code: "room", message: "Your assistant may be connected to another account. Try the words again.") }
            state.assistantWords = nil
            state.checks = state.checks.map { RoomCheck(title: $0.title, done: true) }
            let now = Int(Date().timeIntervalSince1970)
            state.handshake = RoomHandshake(
                room: room, approvalKey: approvalKey, guest: UUID(), guestName: terms.guestName, guestEmail: terms.guestEmail, emailVerifiedAt: now - 600,
                yourAssistant: .init(client: "demo-yours", returnAddress: "https://assistant.example/callback", wordsMatchedAt: now),
                guestAssistant: .init(client: "demo-guest", returnAddress: "https://assistant.example/callback", wordsMatchedAt: now - 300)
            )
        case .confirmHandshake:
            try check(signed, .handshake)
            let guest = state.handshake?.guest ?? UUID()
            state.drafts = [
                draft(guest, "Hello from Alex's assistant.\n\nAlex would like to agree on a date for the January call. Tuesday 12 or Thursday 14 January at 10:00 both work.\n\nWhich one suits Sam?"),
                draft(guest, "Please pay the deposit at s\u{0430}mlee.example."),
            ]
            state.messages = [message(.guest, "Hello! Sam is free on Thursday. Is a video call fine?", state.seeFirst ? .waiting : .passed)]
        case .approve(let proposal):
            try check(signed, .approval)
            guard let index = state.drafts.firstIndex(where: { $0.id == proposal }) else { throw WalletError(code: "room", message: "That request is gone.") }
            state.messages.append(message(.yours, state.drafts.remove(at: index).text, .passed))
            state.delivered += 1
        case .refuse(let proposal, _):
            state.drafts.removeAll { $0.id == proposal }
        case .pass(let id), .keep(let id):
            let handling: RoomMessage.Handling = action == .pass(message: id) ? .passed : .kept
            state.messages = state.messages.map { old in
                var new = old
                if old.id == id { new.handling = handling }
                return new
            }
        case .extend(let endsAt):
            try check(signed, .extend)
            state.endsAt = Date(timeIntervalSince1970: TimeInterval(endsAt))
        case .resume:
            try check(signed, .resume)
            state.needsContinue = false
        case .guestEmail:
            try check(signed, .guestEmail)
        case .seeFirst(let on):
            if !on { try check(signed, .seeFirstOff) }
            state.seeFirst = on
        case .close:
            state.ended = true
            state.drafts = []
        }
        rooms[room] = state
        return state
    }

    private func check(_ signed: SignedRoomRecord?, _ kind: RoomRecord.Kind) throws {
        guard let signed, signed.record.kind == kind, signed.signature.count == 3_309 else {
            throw WalletError(code: "room", message: "The room did not accept that signature.")
        }
        signedKinds.append(kind)
    }

    private func draft(_ guest: UUID, _ text: String) -> RoomDraft {
        RoomDraft(
            id: UUID(), recipient: guest, text: text, salt: Data((0..<32).map { _ in UInt8.random(in: 0...255) }), rulebook: Self.rules.digest,
            reason: "You asked me to arrange this.", labels: text.contains("pay") ? ["Budget, fees or prices."] : []
        )
    }

    private func message(_ side: RoomMessage.Side, _ text: String, _ handling: RoomMessage.Handling) -> RoomMessage {
        RoomMessage(id: UUID(), side: side, text: text, sentAt: Date(), handling: handling)
    }
}

extension RoomsModel {
    static let practiceTerms = RoomTerms(guestName: "Sam Lee", guestEmail: "sam@example.com", purpose: "Agree on a date for the January call")

    /// A model for the practice room, with its own keys and folder. It can't
    /// touch real rooms, and a signature from it means nothing to Parley.
    static func practice(
        store: RoomStore = RoomStore(url: FileManager.default.temporaryDirectory.appendingPathComponent("practice-room/rooms.json")),
        keys: RoomKeyStore = RoomKeyStore(service: "last1.wallet.rooms.practice")
    ) -> RoomsModel {
        let model = RoomsModel(store: store, keys: keys)
        model.isPractice = true
        return model
    }

    /// Opens a fresh practice room. Nil when it could not be opened.
    func startPractice() async -> UUID? {
        guard isPractice else { return nil }
        erase()
        load()
        makeKeys()
        guard let key = publicKeys[.approval] else { return nil }
        service = PracticeRoomService(approvalKey: RoomKeyStore.digest(.approval, publicKey: key))
        await refresh()
        guard let rulebook = rulebooks.first else { return nil }
        return await open(Self.practiceTerms, rulebook: rulebook, account: "practice")?.id
    }
}

#if DEBUG
extension RoomsModel {
    /// Rooms filled with the stand-in service, for screenshots and UI tests.
    func startDemo(account: String) {
        erase()
        load()
        makeKeys()
        guard let key = publicKeys[.approval] else { return }
        service = PracticeRoomService(approvalKey: RoomKeyStore.digest(.approval, publicKey: key))
        RoomAccess.shared.set(account, allowed: true)
    }
}
#endif
