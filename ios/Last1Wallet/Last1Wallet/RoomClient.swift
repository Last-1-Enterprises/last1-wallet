import Foundation
import Last1WalletCore

/// The room service over the network. Each call is signed with the reading key,
/// so the service knows which iPhone asks. What needs Face ID also carries the
/// approval key's signature. No sign-in token is sent or kept.
struct RoomClient: RoomService {
    static let live = "https://gate.ourparley.com"

    /// The answer did not arrive, so the service may or may not have acted.
    struct Unreachable: Error {}

    /// Notes beside a message are not signed, so any that could mislead the
    /// reader with hidden characters are replaced.
    static func shown(_ note: String) -> String {
        let note = RoomText.normalized(note)
        return note.isEmpty || RoomText.isCanonical(note) ? note : "This note has hidden characters, so it is not shown."
    }

    /// The service read the request and said no.
    static let refused = "room_refused"

    let address: String
    let keys: RoomKeyStore
    /// Sends one request and gives the body and the status.
    var transport: @Sendable (URLRequest) async throws -> (Data, Int)

    init(
        address: String = RoomClient.live, keys: RoomKeyStore,
        transport: @escaping @Sendable (URLRequest) async throws -> (Data, Int) = RoomClient.network
    ) {
        self.address = address
        self.keys = keys
        self.transport = transport
    }

    func rulebooks() async throws -> [RoomRulebook] {
        struct Listing: Decodable {
            struct Item: Decodable { var id: String, title: String, digest: String }
            var rulebooks: [Item]
        }
        return try decode(Listing.self, try await send("GET", "/wallet/rulebooks")).rulebooks.map {
            RoomRulebook(id: $0.id, title: $0.title, digest: try Self.bytes(Data(hex: $0.digest)))
        }
    }

    func states() async throws -> [RoomState] {
        struct Listing: Decodable { var rooms: [RoomWire] }
        return try decode(Listing.self, try await send("GET", "/wallet/rooms")).rooms.map { try $0.state() }
    }

    func open(room: UUID, terms: RoomTerms, rulebook: RoomRulebook, signed: SignedRoomRecord) async throws -> RoomState {
        let body: [String: Any] = [
            "guest_name": terms.guestName, "guest_email": terms.guestEmail, "purpose": terms.purpose,
            "hours": terms.hours, "see_first": terms.seeFirst, "rulebook": rulebook.id, "approval": try approval(signed),
        ]
        let path = "/wallet/rooms/\(room.uuidString.lowercased())"
        do {
            return try await state(path, body)
        } catch is Unreachable {
            // The same signature opens the same room, so asking again is safe.
            // The first request may have opened it, so a no here proves nothing.
            do {
                return try await state(path, body)
            } catch let error as WalletError {
                throw WalletError(code: "room", message: error.message)
            }
        }
    }

    func perform(_ action: RoomAction, room: UUID, signed: SignedRoomRecord?) async throws -> RoomState {
        guard action.needsApproval == (signed != nil) else { throw WalletError(code: "room", message: "That needs the approval key.") }
        var body: [String: Any] = switch action {
        case .approve(let proposal): ["action": "approve", "proposal": proposal.uuidString.lowercased()]
        case .refuse(let proposal, let note): ["action": "refuse", "proposal": proposal.uuidString.lowercased(), "note": note]
        case .pass(let message): ["action": "pass", "message": message.uuidString.lowercased()]
        case .keep(let message): ["action": "keep", "message": message.uuidString.lowercased()]
        case .words(let words, let match): ["action": "words", "words": words, "match": match]
        case .confirmHandshake: ["action": "confirm"]
        case .extend(let endsAt): ["action": "extend", "ends_at": endsAt]
        case .resume(let delivered): ["action": "resume", "delivered": delivered]
        case .guestEmail(let email): ["action": "guest_email", "email": email]
        case .seeFirst(let on): ["action": "see_first", "on": on]
        case .close: ["action": "close"]
        }
        if let signed { body["approval"] = try approval(signed) }
        return try await state("/wallet/rooms/\(room.uuidString.lowercased())/actions", body)
    }

    // MARK: - One call

    private func state(_ path: String, _ body: [String: Any]) async throws -> RoomState {
        let json = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys, .withoutEscapingSlashes])
        return try decode(RoomWire.self, try await send("POST", path, json)).state()
    }

    private func send(_ method: String, _ path: String, _ body: Data = Data()) async throws -> Data {
        let id = UUID()
        let at = Int(Date().timeIntervalSince1970)
        let record = try RoomRecord.request(service: address, method: method, path: path, body: body, request: id, signedAt: at)
        guard let url = URL(string: address + path), let key = try keys.publicKey(.reading) else {
            throw WalletError(code: "room", message: "Make this iPhone's room keys first.")
        }
        var request = URLRequest(url: url, timeoutInterval: 30)
        request.httpMethod = method
        if !body.isEmpty {
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "content-type")
        }
        request.setValue(RoomKeyStore.digest(.reading, publicKey: key).hex, forHTTPHeaderField: "room-key")
        request.setValue(id.uuidString.lowercased(), forHTTPHeaderField: "room-request")
        request.setValue(String(at), forHTTPHeaderField: "room-signed-at")
        request.setValue(String(at + RoomRecord.lifetime), forHTTPHeaderField: "room-expires-at")
        request.setValue(try keys.sign(record, reason: "Load your rooms.").base64URL, forHTTPHeaderField: "room-signature")
        let (data, status) = try await transport(request)
        if (200..<300).contains(status) { return data }
        struct Problem: Decodable { var error: String, message: String }
        guard status < 500, let problem = try? JSONDecoder().decode(Problem.self, from: data) else { throw Unreachable() }
        // Only the list is asked for without anything else that could be wrong.
        if method == "GET", problem.error == "bad_signature" {
            throw WalletError(code: Self.refused, message: "Parley doesn't know this iPhone yet. Share its keys once, under Room keys.")
        }
        throw WalletError(code: Self.refused, message: problem.message)
    }

    private func decode<T: Decodable>(_ type: T.Type, _ data: Data) throws -> T {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        do {
            return try decoder.decode(type, from: data)
        } catch {
            throw WalletError(code: "malformed", message: "The room service sent an answer the wallet could not read.")
        }
    }

    /// The last two values of every signed record are its times.
    private func approval(_ signed: SignedRoomRecord) throws -> [String: Any] {
        let times = signed.record.values.suffix(2).compactMap { Int(String(decoding: $0, as: UTF8.self)) }
        guard times.count == 2 else { throw WalletError(code: "malformed", message: "The signed record has no time.") }
        return [
            "request": signed.record.request ?? UUID().uuidString.lowercased(),
            "signed_at": times[0], "expires_at": times[1], "signature": signed.signature.base64URL,
        ]
    }

    static func bytes(_ value: Data?) throws -> Data {
        guard let value, value.count == 32 else {
            throw WalletError(code: "malformed", message: "The room service sent an answer the wallet could not read.")
        }
        return value
    }

    // MARK: - Network

    /// Keeps nothing on disk, sends no cookies and follows no redirect.
    static let network: @Sendable (URLRequest) async throws -> (Data, Int) = { request in
        let settings = URLSessionConfiguration.ephemeral
        settings.httpShouldSetCookies = false
        let session = URLSession(configuration: settings, delegate: NoRedirects(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        guard let (data, response) = try? await session.data(for: request) else { throw Unreachable() }
        return (data, (response as? HTTPURLResponse)?.statusCode ?? 0)
    }

    private final class NoRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(
            _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest
        ) async -> URLRequest? { nil }
    }
}

extension RoomRecord {
    /// The request's own id, in the records that have one.
    fileprivate var request: String? {
        switch kind {
        case .extend, .resume, .handshake, .guestEmail, .seeFirstOff: String(decoding: values[2], as: UTF8.self)
        case .approval, .open, .request: nil
        }
    }
}

extension Data {
    fileprivate var hex: String { map { String(format: "%02x", $0) }.joined() }

    fileprivate init?(hex: String) {
        guard hex.utf8.count.isMultiple(of: 2) else { return nil }
        var out = Data()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            out.append(byte)
            index = next
        }
        self = out
    }
}

/// A room as the service writes it. Absent parts of a closed room are empty.
struct RoomWire: Decodable {
    struct Check: Decodable { var title: String, done: Bool }
    struct Message: Decodable { var id: UUID, side: String, text: String, sentAt: Int, handling: String }
    struct Draft: Decodable {
        var id: UUID, recipient: UUID, text: String, salt: String, rulebook: String
        var reason: String?, labels: [String]?
    }
    struct Handshake: Decodable {
        var room: UUID, approvalFingerprint: String, guest: UUID, guestName: String, guestEmail: String, emailVerifiedAt: Int
        var yourClient: String, yourReturnAddress: String, yourWordsMatchedAt: Int
        var guestClient: String, guestReturnAddress: String, guestWordsMatchedAt: Int
    }

    var room: UUID
    var endsAt: Int
    var ended: Bool
    var seeFirst: Bool?
    var paused: String?
    var needsContinue: Bool?
    var delivered: Int?
    var invitation: String?
    var assistantWords: [String]?
    var checks: [Check]?
    var handshake: Handshake?
    var drafts: [Draft]?
    var messages: [Message]?

    func state() throws -> RoomState {
        RoomState(
            room: room, endsAt: Self.date(endsAt), ended: ended, seeFirst: seeFirst ?? true, paused: paused,
            needsContinue: needsContinue ?? false, delivered: delivered ?? 0,
            invitation: invitation.flatMap(URL.init(string:)).flatMap { $0.scheme == "https" ? $0 : nil },
            assistantWords: assistantWords,
            checks: (checks ?? []).map { RoomCheck(title: $0.title, done: $0.done) },
            handshake: try handshake.map {
                RoomHandshake(
                    room: $0.room, approvalKey: try RoomClient.bytes(Data(hex: $0.approvalFingerprint)), guest: $0.guest,
                    guestName: $0.guestName, guestEmail: $0.guestEmail, emailVerifiedAt: $0.emailVerifiedAt,
                    yourAssistant: .init(client: $0.yourClient, returnAddress: $0.yourReturnAddress, wordsMatchedAt: $0.yourWordsMatchedAt),
                    guestAssistant: .init(client: $0.guestClient, returnAddress: $0.guestReturnAddress, wordsMatchedAt: $0.guestWordsMatchedAt)
                )
            },
            drafts: try (drafts ?? []).map {
                RoomDraft(
                    id: $0.id, recipient: $0.recipient, text: $0.text, salt: try RoomClient.bytes(Data(base64URL: $0.salt)),
                    rulebook: try RoomClient.bytes(Data(hex: $0.rulebook)), reason: RoomClient.shown($0.reason ?? ""),
                    labels: ($0.labels ?? []).map(RoomClient.shown)
                )
            },
            messages: (messages ?? []).map {
                // Anything unknown counts as not passed on, and as coming from outside.
                RoomMessage(
                    id: $0.id, side: $0.side == "yours" ? .yours : .guest, text: $0.text, sentAt: Self.date($0.sentAt),
                    handling: $0.handling == "passed" ? .passed : $0.handling == "kept" ? .kept : .waiting
                )
            }
        )
    }

    private static func date(_ seconds: Int) -> Date { Date(timeIntervalSince1970: TimeInterval(seconds)) }
}
