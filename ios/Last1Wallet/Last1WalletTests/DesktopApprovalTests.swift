import CryptoKit
import XCTest
@testable import Last1Wallet

/// Desktop approval (the Last1 extension for Chrome). The fixed vectors are
/// the ones the extension's tests check: browser/chrome/test/vectors.json.
final class DesktopApprovalTests: XCTestCase {
    private func vectors() throws -> [String: Any] {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // Last1WalletTests
            .deletingLastPathComponent() // Last1Wallet
            .deletingLastPathComponent() // ios
            .deletingLastPathComponent() // repo
            .appendingPathComponent("browser/chrome/test/vectors.json")
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    private func hex(_ text: String) -> Data {
        var data = Data()
        var index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index, offsetBy: 2)
            data.append(UInt8(text[index..<next], radix: 16)!)
            index = next
        }
        return data
    }

    private func b64(_ value: Any?) throws -> Data {
        try XCTUnwrap(Data(base64URL: try XCTUnwrap(value as? String)))
    }

    func testFixedVectorsMatchTheChromeExtension() throws {
        let v = try vectors()
        let privateKey = try MLKEM768.PrivateKey(seedRepresentation: hex(try XCTUnwrap(v["generation_seed"] as? String)), publicKey: nil)
        let ek = try b64(v["ek"])
        XCTAssertEqual(privateKey.publicKey.rawRepresentation, ek)
        XCTAssertEqual(DesktopCrypto.handle(for: ek), v["handle"] as? String)

        let shared = try privateKey.decapsulate(try b64(v["kem_ciphertext"]))
        XCTAssertEqual(shared.withUnsafeBytes { Data($0) }, try b64(v["kem_output"]))
        let key = DesktopCrypto.deriveKey(sharedSecret: shared, encapsulationKey: ek)
        XCTAssertEqual(key.withUnsafeBytes { Data($0) }, try b64(v["aes_material"]))

        let purpose = try XCTUnwrap(v["purpose"] as? String)
        let opened = try DesktopCrypto.open(try XCTUnwrap(v["sealed"] as? String), key: key, purpose: purpose)
        XCTAssertEqual(opened["status"] as? String, "approved")
        XCTAssertEqual(opened["rid"] as? String, "vector")
        XCTAssertThrowsError(try DesktopCrypto.open(try XCTUnwrap(v["sealed"] as? String), key: key, purpose: "request"))

        // The phone's own seal opens the same way (byte order of JSON keys may differ).
        let nonce = try AES.GCM.Nonce(data: hex(try XCTUnwrap(v["nonce"] as? String)))
        let sealed = try DesktopCrypto.seal(["v": 1, "rid": "x"], key: key, purpose: purpose, nonce: nonce)
        XCTAssertEqual(try DesktopCrypto.open(sealed, key: key, purpose: purpose)["rid"] as? String, "x")
    }

    func testEncapsulateRefusesAKeyThatDoesNotMatchTheQR() throws {
        let computer = try MLKEM768.PrivateKey()
        let ek = computer.publicKey.rawRepresentation
        let handle = DesktopCrypto.handle(for: ek)
        let (kem, key) = try DesktopCrypto.encapsulate(encapsulationKey: ek, handle: handle)
        let computerKey = DesktopCrypto.deriveKey(sharedSecret: try computer.decapsulate(kem), encapsulationKey: ek)
        XCTAssertEqual(key.withUnsafeBytes { Data($0) }, computerKey.withUnsafeBytes { Data($0) })

        let other = try MLKEM768.PrivateKey().publicKey.rawRepresentation
        XCTAssertThrowsError(try DesktopCrypto.encapsulate(encapsulationKey: other, handle: handle))
    }

    func testPairLinks() {
        let handle = String(repeating: "A", count: 43)
        let link = DesktopPairLink(text: "https://wallet.last1.id/pair?h=\(handle)&n=Chrome%20on%20Mac")
        XCTAssertEqual(link?.handle, handle)
        XCTAssertEqual(link?.name, "Chrome on Mac")
        XCTAssertNil(DesktopPairLink(text: "https://evil.example/pair?h=\(handle)"))
        XCTAssertNil(DesktopPairLink(text: "http://wallet.last1.id/pair?h=\(handle)"))
        XCTAssertNil(DesktopPairLink(text: "https://wallet.last1.id/pair?h=short"))
        XCTAssertEqual(DesktopPairLink(text: "https://wallet.last1.id/pair?h=\(handle)")?.name, "Chrome")
        XCTAssertEqual(DesktopPairLink(text: "https://wallet.last1.id/pair?h=\(handle)&n=%0A%20")?.name, "Chrome")
        if case .pairComputer = WalletQR.scan("https://wallet.last1.id/pair?h=\(handle)&n=Mac") {} else {
            XCTFail("A pairing code opens the pair sheet")
        }
    }

    private func pairing(_ key: SymmetricKey) -> DesktopPairing {
        DesktopPairing(id: "11111111-1111-1111-1111-111111111111", identityId: "me", label: "Mac",
                       key: key.withUnsafeBytes { Data($0) }.base64URL, pairedAt: Date())
    }

    private func pending(_ key: SymmetricKey, _ body: [String: Any], purpose: String = "request") throws -> DesktopPendingRequest {
        DesktopPendingRequest(
            id: "22222222-2222-2222-2222-222222222222",
            pairingId: "11111111-1111-1111-1111-111111111111",
            label: "Mac",
            sealedRequest: try DesktopCrypto.seal(body, key: key, purpose: purpose)
        )
    }

    func testRequestsAreCheckedBeforeTheyAreShown() throws {
        let key = SymmetricKey(size: .bits256)
        let now = Date()
        let at = now.timeIntervalSince1970 * 1000
        let fill = try pending(key, ["v": 1, "rid": "r", "type": "fill", "host": "www.Shop.example", "at": at])
        let opened = try XCTUnwrap(DesktopRequest.open(fill, pairing: pairing(key), now: now))
        XCTAssertEqual(opened.host, "shop.example")
        XCTAssertEqual(opened.kind, .fill)

        // Wrong purpose, wrong key, too old, unknown type: never shown.
        XCTAssertNil(DesktopRequest.open(try pending(key, ["v": 1, "rid": "r", "type": "fill", "host": "shop.example", "at": at], purpose: "hello"), pairing: pairing(key), now: now))
        XCTAssertNil(DesktopRequest.open(fill, pairing: pairing(SymmetricKey(size: .bits256)), now: now))
        XCTAssertNil(DesktopRequest.open(fill, pairing: pairing(key), now: now.addingTimeInterval(5 * 60)))
        XCTAssertNil(DesktopRequest.open(try pending(key, ["v": 1, "rid": "r", "type": "export", "host": "shop.example", "at": at]), pairing: pairing(key), now: now))

        let save = try pending(key, ["v": 1, "rid": "s", "type": "save", "host": "shop.example", "username": " bob ", "password": "pw-from-test", "at": at])
        XCTAssertEqual(DesktopRequest.open(save, pairing: pairing(key), now: now)?.kind, .save(username: "bob", password: "pw-from-test"))
    }

    private func login(_ site: String, _ username: String, used: TimeInterval, code: Bool = false) -> LoginRecord {
        let date = Date(timeIntervalSince1970: used)
        return LoginRecord(id: "\(site)/\(username)", site: site, username: username, createdAt: date, updatedAt: date, lastUsedAt: nil, hasCode: code)
    }

    func testCodeProfileRelayAndListRequests() throws {
        let key = SymmetricKey(size: .bits256)
        let now = Date()
        let at = now.timeIntervalSince1970 * 1000
        func open(_ body: [String: Any]) throws -> DesktopRequest? {
            let full = body.merging(["v": 1, "rid": "r", "at": at]) { a, _ in a }
            return DesktopRequest.open(try pending(key, full), pairing: pairing(key), now: now)
        }
        XCTAssertEqual(try open(["type": "code", "host": "shop.example"])?.kind, .code)
        XCTAssertEqual(try open(["type": "profile", "host": "shop.example"])?.kind, .profile)
        XCTAssertEqual(try open(["type": "relay", "host": "www.shop.example"])?.host, "shop.example")
        XCTAssertEqual(try open(["type": "list"])?.kind, .list)
        // Everything but the list is about one site.
        for type in ["fill", "code", "profile", "relay"] { XCTAssertNil(try open(["type": type])) }

        let all = [
            login("shop.example", "old", used: 1, code: true),
            login("shop.example", "new", used: 2),
            login("notshop.example", "other", used: 3, code: true),
        ]
        XCTAssertEqual(try open(["type": "fill", "host": "shop.example"])?.logins(in: all).map(\.username), ["new", "old"])
        XCTAssertEqual(try open(["type": "fill", "host": "shop.example", "username": "old"])?.logins(in: all).map(\.username), ["old", "new"])
        XCTAssertEqual(try open(["type": "code", "host": "shop.example"])?.logins(in: all).map(\.username), ["old"])
    }

    func testTheListFitsOneReplyAndHoldsNoSecrets() throws {
        let many = (0..<3000).map { login("site\($0).example", "person\($0)@example.com", used: TimeInterval($0), code: $0 == 2999) }
        let alias = RelayAlias(id: "a", address: "k7f2@last1mail.com", site: "shop.example", label: nil, enabled: true, createdAt: nil, lastForwardedAt: nil, forwardedCount: 0)
        let reply = DesktopReplies.list(logins: many, aliases: [alias])
        let logins = try XCTUnwrap(reply["logins"] as? [[String: Any]])
        XCTAssertEqual(reply["total"] as? Int, 3000)
        XCTAssertGreaterThan(logins.count, 500)
        XCTAssertLessThan(logins.count, 3000)
        // Last used first, with only these fields.
        XCTAssertEqual(logins.first?["site"] as? String, "site2999.example")
        XCTAssertEqual(logins.first?["code"] as? Bool, true)
        for row in logins { XCTAssertEqual(Set(row.keys), ["site", "username", "code"]) }
        XCTAssertEqual((reply["relays"] as? [[String: Any]])?.first?["address"] as? String, "k7f2@last1mail.com")

        let key = SymmetricKey(size: .bits256)
        let request = DesktopRequest(id: "22222222-2222-2222-2222-222222222222", rid: "r", pairing: pairing(key), computer: "Mac", host: "", kind: .list)
        // Last1 ID refuses a sealed reply over 90,000 characters.
        XCTAssertLessThanOrEqual(try request.sealReply(reply).count, 90_000)
    }

    func testAProfileReplyHoldsOnlyFilledFields() throws {
        var profile = AutofillProfile()
        profile.set(.givenName, " Ana ")
        profile.set(.city, "Austin")
        let reply = DesktopReplies.profile(NamedAutofillProfile(name: "Work", profile: profile))
        let sent = try XCTUnwrap((reply["profiles"] as? [[String: Any]])?.first)
        XCTAssertEqual(sent["name"] as? String, "Work")
        XCTAssertEqual(sent["fields"] as? [String: String], ["givenName": "Ana", "city": "Austin"])
    }

    @MainActor
    func testANewlyPairedComputerNeedsThePushTokenAgain() {
        let one = DesktopCenter.pushMarker(identityId: "me", token: "ab", pairingIDs: ["p1"])
        XCTAssertEqual(DesktopCenter.pushMarker(identityId: "me", token: "ab", pairingIDs: ["p1"]), one)
        XCTAssertNotEqual(DesktopCenter.pushMarker(identityId: "me", token: "ab", pairingIDs: ["p1", "p2"]), one)
        XCTAssertNotEqual(DesktopCenter.pushMarker(identityId: "me", token: "cd", pairingIDs: ["p1"]), one)
        XCTAssertEqual(
            DesktopCenter.pushMarker(identityId: "me", token: "ab", pairingIDs: ["p2", "p1"]),
            DesktopCenter.pushMarker(identityId: "me", token: "ab", pairingIDs: ["p1", "p2"])
        )
        XCTAssertTrue(one.hasPrefix("me:"))
    }

    func testRepliesAreBoundToTheirRequest() throws {
        let key = SymmetricKey(size: .bits256)
        let at = Date().timeIntervalSince1970 * 1000
        let request = try XCTUnwrap(DesktopRequest.open(
            try pending(key, ["v": 1, "rid": "r9", "type": "fill", "host": "shop.example", "at": at]),
            pairing: pairing(key)
        ))
        let sealed = try request.sealReply(["status": "declined"])
        let reply = try DesktopCrypto.open(sealed, key: key, purpose: "reply|22222222-2222-2222-2222-222222222222")
        XCTAssertEqual(reply["rid"] as? String, "r9")
        XCTAssertEqual(reply["v"] as? Int, 1)
        XCTAssertThrowsError(try DesktopCrypto.open(sealed, key: key, purpose: "reply|33333333-3333-3333-3333-333333333333"))
    }
}
