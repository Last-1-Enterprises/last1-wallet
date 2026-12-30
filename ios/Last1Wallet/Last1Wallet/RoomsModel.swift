import Foundation
import Last1WalletCore
import SwiftUI

/// The state behind the room screens.
@MainActor
final class RoomsModel: ObservableObject {
    static let shared = RoomsModel(service: RoomClient(keys: RoomKeyStore()))

    @Published private(set) var book = RoomBook()
    @Published private(set) var states: [UUID: RoomState] = [:]
    /// Rooms from this iPhone that the service no longer lists. They ended.
    @Published private(set) var gone: Set<UUID> = []
    @Published private(set) var rulebooks: [RoomRulebook] = []
    @Published private(set) var working = false
    @Published var message: String?
    /// A room to show: from an alert or a link in the assistant's chat.
    @Published var link: RoomLink?
    @Published private(set) var publicKeys: [RoomKeyRole: Data] = [:]

    let store: RoomStore
    let keys: RoomKeyStore
    /// Without one, only the keys and alerts show.
    var service: (any RoomService)?
    /// The practice room: made-up people, nothing sent.
    var isPractice = false
    private var loadedBook = false

    init(store: RoomStore = .live, keys: RoomKeyStore = RoomKeyStore(), service: (any RoomService)? = nil) {
        self.store = store
        self.keys = keys
        self.service = service
    }

    // MARK: - On this iPhone

    func load() {
        if !loadedBook {
            do {
                book = try store.load()
                book.prune()
                loadedBook = true
            } catch {
                message = "The rooms saved on this iPhone could not be read. Unlock it and try again."
            }
        }
        for role in RoomKeyRole.allCases {
            publicKeys[role] = (try? keys.publicKey(role)) ?? nil
        }
    }

    /// Changes the book and saves it, or changes nothing.
    func update(_ change: (inout RoomBook) -> Void) throws {
        guard loadedBook else { throw WalletError(code: "rooms", message: "The rooms saved on this iPhone could not be read.") }
        var next = book
        change(&next)
        next.prune()
        try store.save(next)
        book = next
    }

    func makeKeys() {
        do {
            for role in RoomKeyRole.allCases { publicKeys[role] = try keys.ensureKey(role) }
            message = nil
        } catch {
            message = walletScreenMessage(error, fallback: "This iPhone could not make its room keys.")
        }
    }

    /// Messages and drafts that wait for the person, in every open room.
    var waitingCount: Int { states.values.filter { !$0.ended }.map(\.waitingCount).reduce(0, +) }

    var hasKeys: Bool { RoomKeyRole.allCases.allSatisfy { publicKeys[$0] != nil } }

    func copy(_ room: UUID) -> RoomCopy? {
        book.rooms.first { $0.id == room }
    }

    /// Erases rooms from this iPhone, keys included.
    func erase() {
        keys.deleteAll()
        store.delete()
        book = RoomBook()
        states = [:]
        gone = []
        publicKeys = [:]
        link = nil
        message = nil
        loadedBook = false
    }

    // MARK: - With the service

    func refresh() async {
        load()
        guard let service, hasKeys else { return }
        do {
            let known = Set(book.rooms.map(\.id))
            // A room this iPhone did not open is never shown.
            let found = try await service.states().filter { known.contains($0.room) }
            states = Dictionary(found.map { ($0.room, $0) }, uniquingKeysWith: { $1 })
            gone = known.subtracting(found.map(\.room))
            for state in found { note(state) }
            rulebooks = try await service.rulebooks()
            message = nil
        } catch {
            message = walletScreenMessage(error, fallback: "The room service could not be reached.")
        }
    }

    /// Opens a room. The phone picks its id and signs exactly these terms.
    func open(_ typed: RoomTerms, rulebook: RoomRulebook, account: String) async -> RoomCopy? {
        guard let service else { return nil }
        return await run("The room could not be opened.") {
            let terms = typed.normalized()
            try terms.check()
            let room = UUID()
            let now = Date()
            let signed = try await self.sign(
                try .open(service: service.address, room: room, terms: terms, rulebook: rulebook.digest, signedAt: Self.seconds(now)),
                reason: "Open a room with \(terms.guestName)."
            )
            // Saved first: a room must never be open without this iPhone's copy.
            let copy = RoomCopy(
                id: room, accountID: account, terms: terms, rulebook: rulebook,
                openedAt: now, endsAt: now.addingTimeInterval(TimeInterval(terms.hours) * 3_600)
            )
            try self.update { $0.remember(copy) }
            do {
                self.states[room] = try await service.open(room: room, terms: terms, rulebook: rulebook, signed: signed)
            } catch let error as WalletError where error.code == RoomClient.refused {
                try? self.update { book in book.rooms.removeAll { $0.id == room } }
                throw error
            } catch {
                // The room may be open, so this copy stays.
                throw WalletError(code: "room", message: "The room may be open. Look for it in your list before you open another.")
            }
            return copy
        }
    }

    /// Approves one draft: what is signed is worked out here from `draft`, the
    /// text that was on the screen.
    func approve(_ draft: RoomDraft, room: UUID) async -> Bool {
        guard let service, let copy = copy(room), let state = states[room] else { return false }
        return await run("The approval could not be sent. Nothing was delivered unless the room says so.") {
            if let problem = state.problem(with: draft, copy: copy) { throw WalletError(code: "room", message: problem) }
            let now = Date()
            let record = try RoomRecord.approval(
                service: service.address, room: room, proposal: draft.id, recipient: draft.recipient,
                text: draft.text, salt: draft.salt, rulebook: draft.rulebook, signedAt: Self.seconds(now)
            )
            let signed = try await self.sign(record, reason: "Send this message to \(copy.terms.guestName).")
            let entry = RoomApprovalEntry(
                room: room, proposal: draft.id, guestName: copy.terms.guestName, salt: draft.salt,
                commitment: try RoomText.commitment(text: draft.text, salt: draft.salt), signedAt: now
            )
            try self.update { $0.remember(entry) }
            self.accept(try await service.perform(.approve(proposal: draft.id), room: room, signed: signed), room: room)
            return true
        } ?? false
    }

    /// Everything else you can do in a room.
    @discardableResult
    func perform(_ action: RoomAction, room: UUID) async -> Bool {
        guard let service, let copy = copy(room), let state = states[room] else { return false }
        return await run("That could not be done. Try again.") {
            let at = Self.seconds(Date())
            let address = service.address
            var confirming: RoomHandshake?
            var signed: SignedRoomRecord?
            switch action {
            case .approve:
                // Only approve(_:room:) signs a message, with its text.
                throw WalletError(code: "room", message: "Open the message to approve it.")
            case .confirmHandshake:
                guard let handshake = state.handshake, let key = self.publicKeys[.approval] else {
                    throw WalletError(code: "room", message: "Some connection checks are missing.")
                }
                if let problem = copy.problem(with: handshake, approvalKey: RoomKeyStore.digest(.approval, publicKey: key)) {
                    throw WalletError(code: "room", message: problem)
                }
                confirming = handshake
                signed = try await self.sign(
                    try .confirmHandshake(service: address, request: UUID(), handshake: handshake, signedAt: at),
                    reason: "Finish the connection checks with \(copy.terms.guestName)."
                )
            case .extend(let endsAt):
                guard copy.extensions().contains(where: { Self.seconds($0.endsAt) == endsAt }) else {
                    throw WalletError(code: "room", message: "A room can run for 14 days at most.")
                }
                signed = try await self.sign(
                    try .extend(service: address, room: room, request: UUID(), endsAt: endsAt, signedAt: at),
                    reason: "Extend the room with \(copy.terms.guestName)."
                )
            case .resume(let delivered):
                signed = try await self.sign(
                    try .resume(service: address, room: room, request: UUID(), delivered: delivered, signedAt: at),
                    reason: "Let both assistants continue."
                )
            case .guestEmail(let email):
                signed = try await self.sign(
                    try .guestEmail(service: address, room: room, request: UUID(), email: email, signedAt: at),
                    reason: "Invite \(email) instead."
                )
            case .seeFirst(false):
                signed = try await self.sign(
                    try .seeFirstOff(service: address, room: room, request: UUID(), signedAt: at),
                    reason: "Let your assistant read new messages before you do."
                )
            case .refuse, .pass, .keep, .words, .seeFirst(true), .close:
                break
            }
            let next = try await service.perform(action, room: room, signed: signed)
            try self.update { book in
                guard let index = book.rooms.firstIndex(where: { $0.id == room }) else { return }
                switch action {
                case .confirmHandshake:
                    book.rooms[index].confirmed = confirming
                    book.rooms[index].confirmedAt = Date()
                case .extend(let endsAt):
                    book.rooms[index].endsAt = Date(timeIntervalSince1970: TimeInterval(endsAt))
                case .guestEmail(let email):
                    book.rooms[index].terms.guestEmail = email
                case .close:
                    book.rooms[index].closedAt = Date()
                default:
                    break
                }
            }
            self.accept(next, room: room)
            return true
        } ?? false
    }

    // MARK: - Helpers

    private func accept(_ state: RoomState, room: UUID) {
        guard state.room == room else { return }
        states[room] = state
        note(state)
    }

    /// The service can end a room early. It can't make one last longer than you
    /// signed for: the wallet's own end time stays.
    private func note(_ state: RoomState) {
        guard state.ended, let copy = copy(state.room), !copy.hasEnded() else { return }
        try? update { book in
            if let index = book.rooms.firstIndex(where: { $0.id == state.room }) { book.rooms[index].closedAt = Date() }
        }
    }

    /// Off the main thread, because Face ID holds the call until it is answered.
    private func sign(_ record: RoomRecord, reason: String) async throws -> SignedRoomRecord {
        let keys = self.keys
        let signature = try await Task.detached { try keys.sign(record, reason: reason) }.value
        return SignedRoomRecord(record: record, signature: signature)
    }

    private func run<T: Sendable>(_ fallback: String, _ work: @MainActor () async throws -> T) async -> T? {
        guard !working else { return nil }
        working = true
        defer { working = false }
        do {
            let result = try await work()
            message = nil
            return result
        } catch {
            message = walletScreenMessage(error, fallback: fallback)
            return nil
        }
    }

    private static func seconds(_ date: Date) -> Int { Int(date.timeIntervalSince1970) }
}
