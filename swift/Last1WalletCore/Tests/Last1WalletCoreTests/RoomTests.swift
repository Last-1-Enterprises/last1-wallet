import CryptoKit
import XCTest
@testable import Last1WalletCore

/// Runs the examples the room service runs too: vectors/room/room-v1.json.
final class RoomTests: XCTestCase {
    struct File: Decodable {
        struct Text: Decodable { var name: String; var text: String; var problem: String?; var commitment: String? }
        struct Typed: Decodable { var text: String; var normalized: String }
        struct Record: Decodable { var name: String; var bytes: String }
        struct Handshake: Decodable { var bytes: String; var words: [String] }
        struct Keys: Decodable { var public_key: String; var approval: String; var reading: String }
        var salt: String
        var texts: [Text]
        var typed: [Typed]
        var records: [Record]
        var handshake: Handshake
        var keys: Keys
    }

    static let service = "https://rooms.example.com"
    static let room = UUID(uuidString: "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d")!
    static let request = UUID(uuidString: "11111111-2222-4333-8444-555555555555")!
    static let guest = UUID(uuidString: "66666666-7777-4888-9999-aaaaaaaaaaaa")!
    static let time = 1_800_000_000

    private func load() throws -> File {
        let file = try vectorsRoot().appendingPathComponent("room/room-v1.json")
        return try JSONDecoder().decode(File.self, from: Data(contentsOf: file))
    }

    static func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }
    static func bytes(_ hex: String) -> Data {
        var out = Data()
        var rest = Substring(hex)
        while !rest.isEmpty {
            out.append(UInt8(rest.prefix(2), radix: 16)!)
            rest = rest.dropFirst(2)
        }
        return out
    }

    private var rulebook: Data { Self.sha("rules") }
    static func sha(_ text: String) -> Data { Data(SHA256.hash(data: Data(text.utf8))) }

    func handshake() -> RoomHandshake {
        RoomHandshake(
            room: Self.room, approvalKey: Self.sha("approval key"), guest: Self.guest,
            guestName: "Alex Rivera", guestEmail: "alex@example.com", emailVerifiedAt: 1_799_999_000,
            yourAssistant: .init(client: "https://assistant.example/client", returnAddress: "https://assistant.example/callback", wordsMatchedAt: 1_799_999_400),
            guestAssistant: .init(client: "dcr_4f0c", returnAddress: "https://other.example/callback", wordsMatchedAt: 1_799_999_700)
        )
    }

    func testSharedTexts() throws {
        let file = try load()
        let salt = Self.bytes(file.salt)
        for example in file.texts {
            XCTAssertTrue((RoomText.problem(example.text) == nil) == (example.problem == nil), "\(example.name)")
            if let commitment = example.commitment {
                XCTAssertEqual(Self.hex(try RoomText.commitment(text: example.text, salt: salt)), commitment, "\(example.name)")
            } else {
                XCTAssertThrowsError(try RoomText.commitment(text: example.text, salt: salt), "\(example.name)")
            }
        }
        for example in file.typed {
            // Compare bytes: Swift strings are equal across Unicode forms.
            XCTAssertEqual(Array(RoomText.normalized(example.text).utf8), Array(example.normalized.utf8))
        }
    }

    func testSharedRecords() throws {
        let file = try load()
        let s = Self.service, room = Self.room, request = Self.request, at = Self.time
        let terms = RoomTerms(guestName: "Alex Rivera", guestEmail: "alex@example.com", purpose: "Find a time for a call")
        let made: [RoomRecord] = [
            try .approval(service: s, room: room, proposal: request, recipient: Self.guest, text: file.texts[0].text,
                          salt: Self.bytes(file.salt), rulebook: rulebook, signedAt: at),
            try .open(service: s, room: room, terms: terms, rulebook: rulebook, signedAt: at),
            try .extend(service: s, room: room, request: request, endsAt: at + 172_800, signedAt: at),
            try .resume(service: s, room: room, request: request, delivered: 10, signedAt: at),
            try .confirmHandshake(service: s, request: request, handshake: handshake(), signedAt: at),
            try .guestEmail(service: s, room: room, request: request, email: "alex@example.org", signedAt: at),
            try .seeFirstOff(service: s, room: room, request: request, signedAt: at),
            try .request(service: s, method: "get", path: "/v1/rooms/\(room.uuidString.lowercased())", body: Data(), request: request, signedAt: at),
        ]
        XCTAssertTrue(made.count == RoomRecord.Kind.allCases.count && made.count == file.records.count)
        for (record, expected) in zip(made, file.records) {
            XCTAssertEqual(record.kind.rawValue, expected.name)
            XCTAssertEqual(Self.hex(record.bytes), expected.bytes, "\(expected.name)")
        }
    }

    func testSharedHandshakeWords() throws {
        let file = try load()
        let record = handshake()
        XCTAssertEqual(Self.hex(try record.bytes()), file.handshake.bytes)
        XCTAssertEqual(try record.words(), file.handshake.words)
        var later = record
        later.guestAssistant.wordsMatchedAt += 1
        XCTAssertTrue(try later.words() != file.handshake.words)
        var elsewhere = record
        elsewhere.guestAssistant.returnAddress = "http://other.example/callback"
        XCTAssertThrowsError(try elsewhere.bytes())
        XCTAssertEqual(Set(RoomWordList.words).count, 1_024)
        XCTAssertTrue(Set(RoomWordList.words).isDisjoint(with: bip39English))
    }

    func testKeysAreNamedByRole() throws {
        let file = try load()
        let key = Self.bytes(file.keys.public_key)
        XCTAssertEqual(RoomKeyStore.fingerprint(.approval, publicKey: key), file.keys.approval)
        XCTAssertEqual(RoomKeyStore.fingerprint(.reading, publicKey: key), file.keys.reading)
    }

    func testOnlyRequestsUseTheReadingKey() throws {
        for kind in RoomRecord.Kind.allCases {
            XCTAssertTrue(RoomKeyStore.role(for: kind) == (kind == .request ? .reading : .approval))
        }
    }

    func testTermsAreChecked() throws {
        let good = RoomTerms(guestName: " Alex ", guestEmail: " Alex@Example.com ", purpose: "A call").normalized()
        try good.check()
        XCTAssertTrue(good.guestName == "Alex" && good.guestEmail == "alex@example.com")
        XCTAssertTrue(good.hours == 48 && good.seeFirst)
        var bad: [RoomTerms] = Array(repeating: good, count: 5)
        bad[0].guestName = ""
        bad[1].guestEmail = "alex"
        bad[2].purpose = "two\nlines"
        bad[3].hours = 500
        bad[4].guestName = "Al\u{202E}ex"
        for terms in bad { XCTAssertThrowsError(try terms.check()) }
    }

    func testWordsThatMixAlphabetsAreMarked() throws {
        func marked(_ text: String) -> [String] { RoomText.mixedAlphabetWords(text).map { String(text[$0]) } }
        XCTAssertEqual(marked("Pay with p\u{0430}ypal2 today"), ["p\u{0430}ypal2"])
        XCTAssertEqual(marked("Привет, Alex. Ελλάδα and 5µm naïve Đà Nẵng"), [])
        XCTAssertEqual(marked("שלום Alex"), [])
        XCTAssertEqual(marked("\u{1D421}ello"), ["\u{1D421}ello"])
    }
}
