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
        model.service = PracticeRoomService(approvalKey: RoomKeyStore.digest(.approval, publicKey: key))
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
        done = await model.perform(.words(["amber", "river"], match: true), room: room)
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
        let kinds = await (model.service as? PracticeRoomService)?.signedKinds
        XCTAssertEqual(kinds, [.open, .handshake, .approval, .seeFirstOff])

        // The saved book holds no message text.
        let saved = try String(contentsOf: model.store.url, encoding: .utf8)
        XCTAssertFalse(saved.contains("January call"))
        XCTAssertEqual(try model.store.load(), model.book)
    }

    func testAChangedConnectionStopsApprovals() async throws {
        let model = try model()
        let room = try await openRoom(model)
        await model.perform(.words(["amber", "river"], match: true), room: room)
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
            { $0.guestAssistant.returnAddress = "https://a.example/\u{202E}bc" },
            { $0.guestAssistant.returnAddress = "https://\u{0430}.example/cb" },
            { $0.yourAssistant.client = "c\u{200B}" },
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

    /// One room as the service writes it, and one call as the wallet signs it.
    func testTheClientSignsEachCallAndReadsTheAnswer() async throws {
        let reading = try keys.ensureKey(.reading)
        let approval = try keys.ensureKey(.approval)
        let room = UUID(), draft = UUID(), request = UUID()
        let id = room.uuidString.lowercased()
        let answer = """
        {"room":"\(id)","ends_at":1800000000,"ended":false,"see_first":false,"paused":"Paused here.","needs_continue":true,"delivered":3,
         "invitation":"http://not-secure.example/join","assistant_words":null,"checks":[{"title":"Your side: Words matched","done":true}],
         "handshake":{"room":"\(id)","approval_fingerprint":"\(String(repeating: "0a", count: 32))","guest":"\(id)","guest_name":"Sam Lee",
          "guest_email":"sam@example.com","email_verified_at":1,"your_client":"a","your_return_address":"https://a.example/cb","your_words_matched_at":2,
          "guest_client":"b","guest_return_address":"https://b.example/cb","guest_words_matched_at":3},
         "drafts":[{"id":"\(draft.uuidString.lowercased())","recipient":"\(id)","text":"Hello","salt":"\(Data(repeating: 255, count: 32).base64URL)",
          "rulebook":"\(String(repeating: "ff", count: 32))","reason":"To say hello","labels":["Look at this."],"at":1}],
         "messages":[{"id":"\(id)","side":"someone new","text":"Hi","sent_at":5,"handling":"something new"}],"history":[]}
        """
        let service = "https://rooms.example.com"
        let client = RoomClient(address: service, keys: keys) { call in
            func header(_ name: String) -> String { call.value(forHTTPHeaderField: "room-\(name)") ?? "" }
            let body = call.httpBody ?? Data()
            let record = try RoomRecord.request(
                service: service, method: call.httpMethod ?? "", path: call.url?.path ?? "", body: body,
                request: try XCTUnwrap(UUID(uuidString: header("request"))), signedAt: try XCTUnwrap(Int(header("signed-at")))
            )
            let signature = try XCTUnwrap(Data(base64URL: header("signature")))
            XCTAssertTrue(try MLDSA65.PublicKey(rawRepresentation: reading).isValidSignature(signature, for: record.bytes))
            XCTAssertEqual(header("key"), RoomKeyStore.digest(.reading, publicKey: reading).map { String(format: "%02x", $0) }.joined())
            XCTAssertEqual(call.url?.path, "/wallet/rooms/\(id)/actions")
            let sent = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
            XCTAssertEqual(sent["action"] as? String, "resume")
            let signed = try XCTUnwrap(sent["approval"] as? [String: Any])
            XCTAssertEqual(signed["request"] as? String, request.uuidString.lowercased())
            XCTAssertEqual(signed["signed_at"] as? Int, 1_700_000_000)
            XCTAssertEqual(signed["expires_at"] as? Int, 1_700_000_120)
            return (Data(answer.utf8), 200)
        }
        let record = try RoomRecord.resume(service: service, room: room, request: request, delivered: 3, signedAt: 1_700_000_000)
        let signed = SignedRoomRecord(record: record, signature: try keys.sign(record, reason: "Test"))
        let state = try await client.perform(.resume(delivered: 3), room: room, signed: signed)
        XCTAssertEqual(state.handshake?.approvalKey, Data(repeating: 10, count: 32))
        XCTAssertEqual(state.handshake?.guestAssistant.wordsMatchedAt, 3)
        XCTAssertEqual(state.drafts.first?.id, draft)
        XCTAssertEqual(state.drafts.first?.labels, ["Look at this."])
        XCTAssertNil(state.invitation)
        // Anything the wallet doesn't know is treated as unread text from outside.
        XCTAssertEqual(state.messages.first?.side, .guest)
        XCTAssertEqual(state.messages.first?.handling, .waiting)
        XCTAssertNotEqual(approval, reading)

        // An action that needs Face ID is never sent without its signature.
        do {
            _ = try await client.perform(.resume(delivered: 3), room: room, signed: nil)
            XCTFail("sent without a signature")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "room")
        }
    }

    /// A room that may be open is never dropped from this iPhone.
    func testOnlyAClearRefusalForgetsARoomBeingOpened() async throws {
        let no = Data(#"{"error":"terms","message":"No."}"#.utf8)
        let cases: [(name: String, answers: [(Data, Int)?], kept: Int)] = [
            ("refused", [(no, 409)], 0),
            ("an answer the wallet can't read", [(Data("{}".utf8), 200)], 1),
            ("lost, then refused", [nil, (no, 429)], 1),
            ("lost twice", [nil, nil], 1),
        ]
        for item in cases {
            let model = RoomsModel(store: RoomStore(url: folder.appendingPathComponent("\(UUID().uuidString)/rooms.json")), keys: keys)
            model.load()
            model.makeKeys()
            let answers = Answers(item.answers)
            model.service = RoomClient(address: "https://rooms.example.com", keys: keys) { _ in
                guard let answer = await answers.next() else { throw RoomClient.Unreachable() }
                return answer
            }
            let rules = RoomRulebook(id: "general", title: "General", digest: Data(repeating: 1, count: 32))
            let opened = await model.open(terms, rulebook: rules, account: "a")
            XCTAssertNil(opened, item.name)
            XCTAssertEqual(model.message?.contains("may be open"), item.kept == 1, item.name)
            XCTAssertEqual(model.book.rooms.count, item.kept, item.name)
        }
    }

    func testNotesWithHiddenCharactersAreNotShown() {
        XCTAssertEqual(RoomClient.shown(""), "")
        XCTAssertEqual(RoomClient.shown(" To say hello\n"), "To say hello")
        XCTAssertFalse(RoomClient.shown("Safe\u{202E}elif").contains("elif"))
    }

    private actor Answers {
        private var left: [(Data, Int)?]
        init(_ answers: [(Data, Int)?]) { left = answers }
        func next() -> (Data, Int)? { left.isEmpty ? nil : left.removeFirst() }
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

    func testPurposesCanBeAddedDeletedAndBroughtBack() throws {
        var book = RoomBook()
        XCTAssertEqual(book.purposes, RoomBook.readyPurposes)
        book.addPurpose("  Pick a venue ")
        book.addPurpose("pick a venue")
        book.addPurpose("   ")
        XCTAssertEqual(book.purposes, ["pick a venue"] + RoomBook.readyPurposes)
        book.removePurposes(at: IndexSet(1...RoomBook.readyPurposes.count))
        XCTAssertEqual(book.purposes, ["pick a venue"])
        // A deleted ready-made one stays deleted after saving.
        let store = RoomStore(url: folder.appendingPathComponent("rooms/rooms.json"))
        try store.save(book)
        XCTAssertEqual(try store.load().purposes, ["pick a venue"])
        book.removePurposes(at: [0])
        XCTAssertEqual(book.purposes, [])
        book.restoreReadyPurposes()
        XCTAssertEqual(book.purposes, RoomBook.readyPurposes)
        // A book saved before the list existed still opens.
        var older = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(RoomBook())) as? [String: Any])
        older["savedPurposes"] = nil
        let read = try JSONDecoder().decode(RoomBook.self, from: JSONSerialization.data(withJSONObject: older))
        XCTAssertEqual(read.purposes, RoomBook.readyPurposes)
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

    func testThePracticeRoomStartsOverAndLeavesRealRoomsAlone() async throws {
        let real = try model()
        let kept = try await openRoom(real)
        let practice = RoomsModel.practice(
            store: RoomStore(url: folder.appendingPathComponent("practice/rooms.json")),
            keys: RoomKeyStore(service: "last1.wallet.rooms.test.practice.\(UUID().uuidString)")
        )
        let started = await practice.startPractice()
        let first = try XCTUnwrap(started, practice.message ?? "")
        XCTAssertNotEqual(practice.publicKeys[.approval], real.publicKeys[.approval])
        let again = await practice.startPractice()
        XCTAssertNotEqual(try XCTUnwrap(again), first)
        XCTAssertEqual(practice.book.rooms.count, 1)
        practice.erase()
        XCTAssertEqual(try real.store.load().rooms.map(\.id), [kept])
        XCTAssertNotNil(try real.keys.publicKey(.approval))
        let refused = await real.startPractice()
        XCTAssertNil(refused)
        XCTAssertEqual(real.book.rooms.map(\.id), [kept])
    }

    func testAnAccountWithoutRoomsIsAskedAboutAgainSoon() {
        let now = Date(timeIntervalSince1970: 1_000_000)
        let ago = { (seconds: Double) in now.timeIntervalSince1970 - seconds }
        XCTAssertTrue(RoomAccess.isDue(last: nil, allowed: false, now: now))
        XCTAssertFalse(RoomAccess.isDue(last: ago(5 * 60), allowed: false, now: now))
        XCTAssertTrue(RoomAccess.isDue(last: ago(10 * 60), allowed: false, now: now))
        XCTAssertFalse(RoomAccess.isDue(last: ago(3_600), allowed: true, now: now))
        XCTAssertTrue(RoomAccess.isDue(last: ago(12 * 3_600), allowed: true, now: now))
    }

    func testMarkedTextKeepsEveryCharacter() {
        let text = "Pay at p\u{0430}ypal **now** [x](https://example.com)"
        XCTAssertEqual(String(RoomApprovalView.text(text).characters), text)
    }
}
