import CryptoKit
import Last1WalletCore
import XCTest
@testable import Last1Wallet

@MainActor
final class RoomsTests: XCTestCase {
    private var folder: URL!
    private var keys: RoomKeyStore!

    override func setUp() async throws {
        folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        keys = RoomKeyStore(service: "last1.wallet.rooms.test.\(UUID().uuidString)")
    }

    override func tearDown() async throws {
        keys.deleteAll()
        try? FileManager.default.removeItem(at: folder)
    }

    private let terms = RoomTerms(guestName: "Sam Lee", guestEmail: "sam@example.com", purpose: "Agree on a date")

    private func model() throws -> RoomsModel {
        let model = RoomsModel(store: RoomStore(url: folder.appendingPathComponent("rooms/rooms.json")), keys: keys)
        model.load()
        model.makeKeys()
        let key = try XCTUnwrap(model.publicKeys[.approval])
        model.service = DemoRoomService(approvalKey: RoomKeyStore.digest(.approval, publicKey: key))
        return model
    }

    private func openRoom(_ model: RoomsModel) async throws -> UUID {
        await model.refresh()
        let opened = await model.open(terms, rulebook: try XCTUnwrap(model.rulebooks.first), account: "account")
        return try XCTUnwrap(opened, model.message ?? "").id
    }

    func testARoomFromOpenToClose() async throws {
        let model = try model()
        let room = try await openRoom(model)
        XCTAssertFalse(try XCTUnwrap(model.states[room]).isConnected(try XCTUnwrap(model.copy(room))))

        // The checks can't be finished before the words match.
        var done = await model.perform(.confirmHandshake, room: room)
        XCTAssertFalse(done)
        done = await model.perform(.wordsMatch(true), room: room)
        XCTAssertTrue(done, model.message ?? "")
        done = await model.perform(.confirmHandshake, room: room)
        XCTAssertTrue(done, model.message ?? "")
        XCTAssertTrue(try XCTUnwrap(model.states[room]).isConnected(try XCTUnwrap(model.copy(room))))

        let draft = try XCTUnwrap(model.states[room]?.drafts.first)
        done = await model.approve(draft, room: room)
        XCTAssertTrue(done, model.message ?? "")
        let entry = try XCTUnwrap(model.book.approvals.first)
        XCTAssertEqual(entry.commitment, try RoomText.commitment(text: draft.text, salt: draft.salt))
        XCTAssertEqual(entry.proposal, draft.id)

        let message = try XCTUnwrap(model.states[room]?.messages.first)
        XCTAssertEqual(message.handling, .waiting)
        done = await model.perform(.pass(message: message.id), room: room)
        XCTAssertTrue(done)
        XCTAssertEqual(model.states[room]?.messages.first?.handling, .passed)

        for action in [RoomAction.seeFirst(false), .seeFirst(true), .close] {
            done = await model.perform(action, room: room)
            XCTAssertTrue(done, "\(action) \(model.message ?? "")")
        }
        XCTAssertTrue(try XCTUnwrap(model.copy(room)).hasEnded())
        let kinds = await (model.service as? DemoRoomService)?.signedKinds
        XCTAssertEqual(kinds, [.open, .handshake, .approval, .seeFirstOff])

        // The saved book holds no message text.
        let saved = try String(contentsOf: model.store.url, encoding: .utf8)
        XCTAssertFalse(saved.contains("January call"))
        XCTAssertEqual(try model.store.load(), model.book)
    }

    func testAChangedConnectionStopsApprovals() async throws {
        let model = try model()
        let room = try await openRoom(model)
        await model.perform(.wordsMatch(true), room: room)
        await model.perform(.confirmHandshake, room: room)
        let copy = try XCTUnwrap(model.copy(room))
        var state = try XCTUnwrap(model.states[room])
        let draft = try XCTUnwrap(state.drafts.first)
        XCTAssertNil(state.problem(with: draft, copy: copy))

        var other = draft
        other.recipient = UUID()
        XCTAssertNotNil(state.problem(with: other, copy: copy))
        other = draft
        other.text += "\u{202E}"
        XCTAssertNotNil(state.problem(with: other, copy: copy))
        XCTAssertNotNil(state.problem(with: draft, copy: copy, now: copy.endsAt))

        state.handshake?.guestAssistant.client = "another app"
        XCTAssertNotNil(state.problem(with: draft, copy: copy))
        state.handshake = copy.confirmed
        state.paused = "Your guest's assistant connected again."
        XCTAssertNotNil(state.problem(with: draft, copy: copy))
    }

    func testTheHandshakeMustMatchTheRoomThatWasOpened() throws {
        let key = Data(repeating: 1, count: 32)
        let now = Date()
        let at = Int(now.timeIntervalSince1970)
        let book = RoomRulebook(id: "general", title: "General", digest: key)
        let copy = RoomCopy(id: UUID(), accountID: "a", terms: terms, rulebook: book, openedAt: now, endsAt: now.addingTimeInterval(172_800))
        let side = RoomHandshake.Assistant(client: "c", returnAddress: "https://a.example/cb", wordsMatchedAt: at)
        let good = RoomHandshake(room: copy.id, approvalKey: key, guest: UUID(), guestName: terms.guestName, guestEmail: terms.guestEmail,
                                 emailVerifiedAt: at, yourAssistant: side, guestAssistant: side)
        XCTAssertNil(copy.problem(with: good, approvalKey: key, now: now))
        let changes: [(inout RoomHandshake) -> Void] = [
            { $0.room = UUID() },
            { $0.guestEmail = "other@example.com" },
            { $0.guestName = "Someone else" },
            { $0.guestAssistant.wordsMatchedAt = 0 },
            { $0.emailVerifiedAt = at + 86_400 },
            { $0.yourAssistant.returnAddress = "http://a.example" },
            { $0.approvalKey = Data(repeating: 2, count: 32) },
        ]
        for (index, change) in changes.enumerated() {
            var bad = good
            change(&bad)
            XCTAssertNotNil(copy.problem(with: bad, approvalKey: key, now: now), "\(index)")
        }
        // 48 hours can grow by 24 h, 48 h or 7 days, but not past 14 days.
        XCTAssertEqual(copy.extensions(now: now).map(\.hours), [24, 48, 168])
        var long = copy
        long.endsAt = now.addingTimeInterval(13 * 86_400)
        XCTAssertEqual(long.extensions(now: now).map(\.hours), [24])
    }

    func testTheKeysAreDifferentAndSignWhatTheyShould() throws {
        let approval = try keys.ensureKey(.approval)
        let reading = try keys.ensureKey(.reading)
        XCTAssertNotEqual(approval, reading)
        XCTAssertEqual(try keys.ensureKey(.approval), approval)
        let room = UUID()
        let off = try RoomRecord.seeFirstOff(service: "https://rooms.example.com", room: room, request: UUID(), signedAt: 1_800_000_000)
        let read = try RoomRecord.request(service: "https://rooms.example.com", method: "GET", path: "/v1/rooms", body: Data(), request: UUID(), signedAt: 1_800_000_000)
        func valid(_ record: RoomRecord, _ key: Data) throws -> Bool {
            try MLDSA65.PublicKey(rawRepresentation: key).isValidSignature(try keys.sign(record, reason: "Test"), for: record.bytes)
        }
        XCTAssertTrue(try valid(off, approval))
        XCTAssertFalse(try valid(off, reading))
        XCTAssertTrue(try valid(read, reading))
        keys.deleteAll()
        XCTAssertNil(try keys.publicKey(.approval))
    }

    func testLinksAndAlertsCarryOnlyIds() throws {
        let room = UUID(), proposal = UUID()
        let link = RoomLink(room: room, proposal: proposal)
        XCTAssertEqual(RoomLink(url: try XCTUnwrap(URL(string: "https://wallet.last1.id/room?r=\(room)&p=\(proposal)"))), link)
        for bad in ["http://wallet.last1.id/room?r=\(room)", "https://example.com/room?r=\(room)", "https://wallet.last1.id/room?r=x", "https://wallet.last1.id/pair?r=\(room)"] {
            XCTAssertNil(RoomLink(url: try XCTUnwrap(URL(string: bad))), bad)
        }
        XCTAssertEqual(RoomAlert(userInfo: ["room_alert": "approval_waiting", "room": room.uuidString, "request": proposal.uuidString])?.link, link)
        XCTAssertNil(try XCTUnwrap(RoomAlert(userInfo: ["room_alert": "test"])).link)
        // A login request from a computer is not a room alert.
        XCTAssertNil(RoomAlert(userInfo: ["desktop_request": "1"]))
    }

    func testTheBookForgetsAfterAYearAndIsNotReplacedWhenUnreadable() throws {
        var book = RoomBook()
        let old = Date().addingTimeInterval(-366 * 86_400)
        book.remember(RoomApprovalEntry(room: UUID(), proposal: UUID(), guestName: "Sam", salt: Data(), commitment: Data(), signedAt: old))
        book.remember(RoomApprovalEntry(room: UUID(), proposal: UUID(), guestName: "Sam", salt: Data(), commitment: Data(), signedAt: Date()))
        XCTAssertEqual(book.approvalsToday(), 1)
        book.prune()
        XCTAssertEqual(book.approvals.count, 1)

        let store = RoomStore(url: folder.appendingPathComponent("rooms/rooms.json"))
        try store.save(book)
        XCTAssertEqual(try store.url.deletingLastPathComponent().resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
        try Data("broken".utf8).write(to: store.url)
        let model = RoomsModel(store: store, keys: keys)
        model.load()
        XCTAssertNotNil(model.message)
        XCTAssertThrowsError(try model.update { $0.people = [] })
        XCTAssertEqual(try Data(contentsOf: store.url), Data("broken".utf8))
    }

    func testRoomsShowOnlyForAllowedAccounts() throws {
        let name = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        let access = RoomAccess(defaults: defaults)
        let account = Last1Account(identityId: "one", email: nil, name: nil, rpID: "auth.last1.id", credentialID: Data(), linkedAt: Date())
        XCTAssertNil(access.account(in: [account]))
        access.set("one", allowed: true)
        XCTAssertEqual(RoomAccess(defaults: defaults).account(in: [account]), account)
        access.set("one", allowed: false)
        XCTAssertNil(RoomAccess(defaults: defaults).account(in: [account]))
    }

    func testMarkedTextKeepsEveryCharacter() {
        let text = "Pay at p\u{0430}ypal **now** [x](https://example.com)"
        XCTAssertEqual(String(RoomApprovalView.text(text).characters), text)
    }
}
