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

    // MARK: Trusted computers

    func testPairingsSavedByOlderVersionsStillOpen() throws {
        let old = Data(#"{"id":"p","identityId":"me","label":"Mac","key":"AA","pairedAt":0}"#.utf8)
        XCTAssertNil(try JSONDecoder().decode(DesktopPairing.self, from: old).trustToken)
    }

    @MainActor
    func testTheTrustRouteIsAllowed() {
        let id = "11111111-1111-1111-1111-111111111111"
        for (path, allowed) in ["/api/desktop/pairings/\(id)/trust": true, "/api/desktop/pairings/\(id)": true, "/api/desktop/pairings/trust": false, "/api/desktop/trust/saves": false] {
            XCTAssertEqual(path.range(of: DesktopClient.allowedPaths, options: .regularExpression) != nil, allowed, path)
        }
    }

    @MainActor
    func testTheDigestIgnoresOrderOnly() {
        let a = login("a.example", "ana", used: 1), b = login("b.example", "bob", used: 2)
        var usedLater = a
        usedLater.lastUsedAt = Date(timeIntervalSince1970: 9)
        func digest(_ logins: [LoginRecord]) -> String { DesktopTrust.digest(DesktopReplies.list(logins: logins, aliases: [])) }
        XCTAssertEqual(digest([a, b]), digest([usedLater, b]))
        XCTAssertNotEqual(digest([a, b]), digest([a]))
        var withCode = a
        withCode.hasCode = true
        XCTAssertNotEqual(digest([a, b]), digest([withCode, b]))
    }

    @MainActor
    func testATrustedComputerAddsNewLoginsAndGetsTheListButNeverReplacesAPassword() async throws {
        let environment = PasskeyEnvironment(
            directory: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true),
            secItemService: "last1.wallet.test.trust.\(UUID().uuidString)",
            keychainAccessGroup: nil
        )
        let vault = PasswordVault(environment: environment)
        let store = DesktopPairingStore(service: "last1.wallet.test.desktop.\(UUID().uuidString)")
        defer {
            store.removeAll()
            PasskeyStore(environment: environment).reset()
        }
        let key = SymmetricKey(size: .bits256)
        var mac = pairing(key)
        mac.trustToken = "phone-token"
        try store.save(mac)
        try vault.save(site: "bank.example", username: "ana", password: "old")

        func waiting(_ id: String, _ host: String, _ password: String, key: SymmetricKey, purpose: String = "save") throws -> [String: String] {
            let body: [String: Any] = ["v": 1, "sid": "sid-\(id)", "at": Date().timeIntervalSince1970 * 1000, "host": host, "username": "ana", "password": password]
            return ["id": id, "sealed_save": try DesktopCrypto.seal(body, key: key, purpose: purpose)]
        }
        let settings = URLSessionConfiguration.ephemeral
        settings.protocolClasses = [FakeTrustServer.self]
        FakeTrustServer.reset(saves: [
            try waiting("new", "www.shop.example", "fresh", key: key),
            try waiting("change", "bank.example", "different", key: key),
            try waiting("same", "bank.example", "old", key: key),
            // Other spellings of a site that already has a password.
            try waiting("www", "www.www.bank.example", "different", key: key),
            try waiting("dots", "bank.example..", "different", key: key),
            try waiting("escaped", "bank.example%2Fx", "different", key: key),
            try waiting("user", "x%40bank.example", "different", key: key),
            // Not from this computer, or not a login.
            try waiting("forged", "evil.example", "x", key: SymmetricKey(size: .bits256)),
            try waiting("wrong", "evil.example", "x", key: key, purpose: "request"),
        ])
        let trust = DesktopTrust(
            client: DesktopTrustClient(session: URLSession(configuration: settings)),
            pairings: store, vault: vault, aliases: RelayAliasCache(directory: environment.directory)
        )

        let changed = await trust.sync(identityIDs: ["me"])
        XCTAssertEqual(changed.map(\.id), ["change", "www", "dots"])
        XCTAssertEqual(Set(changed.map(\.host)), ["bank.example"])
        XCTAssertEqual(vault.list().map(\.site), ["bank.example", "shop.example"])
        let bank = try XCTUnwrap(vault.list().first)
        XCTAssertEqual(try vault.password(id: bank.id), "old")
        XCTAssertEqual(FakeTrustServer.saves.map { $0["id"] }, ["change", "www", "dots"])
        FakeTrustServer.saves.removeAll { $0["id"] != "change" }

        // The list went out sealed, with the new login and no password.
        let list = try DesktopCrypto.open(try XCTUnwrap(FakeTrustServer.lists.first), key: key, purpose: "list")
        XCTAssertEqual((list["logins"] as? [[String: Any]])?.count, 2)
        XCTAssertNotNil(list["at"] as? Double)
        for row in try XCTUnwrap(list["logins"] as? [[String: Any]]) { XCTAssertEqual(Set(row.keys), ["site", "username", "code"]) }

        // Nothing changed: no second list. A deleted login played back isn't added again.
        try vault.delete(id: try XCTUnwrap(vault.list().last).id)
        FakeTrustServer.saves.append(try waiting("new", "shop.example", "fresh", key: key))
        _ = await trust.sync(identityIDs: ["me"])
        XCTAssertEqual(vault.list().count, 1)
        XCTAssertEqual(FakeTrustServer.lists.count, 2)
        _ = await trust.sync(identityIDs: ["me"])
        XCTAssertEqual(FakeTrustServer.lists.count, 2)
        // Another account's computers are left alone.
        let others = await trust.sync(identityIDs: ["someone"])
        XCTAssertTrue(others.isEmpty)

        let change = try XCTUnwrap(changed.first)
        XCTAssertFalse(trust.wasHandled(change))
        try await trust.resolve(change, change: true)
        XCTAssertTrue(trust.wasHandled(change))
        XCTAssertEqual(try vault.password(id: bank.id), "different")
        XCTAssertTrue(FakeTrustServer.saves.isEmpty)

        // Unpaired or stopped elsewhere: the switch goes off here too.
        FakeTrustServer.trusted = false
        _ = await trust.sync(identityIDs: ["me"])
        XCTAssertNil(store.pairing(id: mac.id)?.trustToken)
        XCTAssertEqual(store.pairing(id: mac.id)?.key, mac.key)
    }

    @MainActor
    func testSigningOutAndErasingEndTrustAtLast1ID() async throws {
        let environment = PasskeyEnvironment(
            directory: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true),
            secItemService: "last1.wallet.test.trust.\(UUID().uuidString)",
            keychainAccessGroup: nil
        )
        let vault = PasswordVault(environment: environment)
        let store = DesktopPairingStore(service: "last1.wallet.test.desktop.\(UUID().uuidString)")
        defer {
            store.removeAll()
            PasskeyStore(environment: environment).reset()
        }
        let key = SymmetricKey(size: .bits256)
        var mac = pairing(key)
        mac.trustToken = "phone-token"
        try store.save(mac)
        let body: [String: Any] = ["v": 1, "sid": "s", "at": Date().timeIntervalSince1970 * 1000, "host": "shop.example", "username": "ana", "password": "fresh"]
        let settings = URLSessionConfiguration.ephemeral
        settings.protocolClasses = [FakeTrustServer.self]
        let waiting = [["id": "new", "sealed_save": try DesktopCrypto.seal(body, key: key, purpose: "save")]]
        FakeTrustServer.reset(saves: waiting)
        let trust = DesktopTrust(
            client: DesktopTrustClient(session: URLSession(configuration: settings)),
            pairings: store, vault: vault, aliases: RelayAliasCache(directory: environment.directory)
        )

        // Another account signing out changes nothing here.
        await trust.signOut(identityID: "someone")
        XCTAssertTrue(FakeTrustServer.trusted)

        // The waiting login can't be fetched: trust stays on, so it isn't deleted.
        FakeTrustServer.savesFail = true
        await trust.signOut(identityID: "me")
        XCTAssertTrue(FakeTrustServer.trusted)
        XCTAssertEqual(FakeTrustServer.saves.count, 1)
        XCTAssertNotNil(store.pairing(id: mac.id)?.trustToken)
        // Unpairing stops it all the same.
        await trust.endForUnpairing(mac.id)
        XCTAssertFalse(FakeTrustServer.trusted)
        FakeTrustServer.reset(saves: waiting)

        // The waiting login is added before trust ends. The pairing stays.
        await trust.signOut(identityID: "me")
        XCTAssertFalse(FakeTrustServer.trusted)
        XCTAssertEqual(vault.list().map(\.site), ["shop.example"])
        XCTAssertNil(store.pairing(id: mac.id)?.trustToken)
        XCTAssertNotNil(store.pairing(id: mac.id))

        FakeTrustServer.reset(saves: [])
        try store.save(mac)
        let told = trust.erase()
        XCTAssertTrue(store.all().isEmpty)
        await told.value
        XCTAssertFalse(FakeTrustServer.trusted)
    }
}

/// Last1 ID's side of a trusted computer.
private final class FakeTrustServer: URLProtocol {
    nonisolated(unsafe) static var saves: [[String: String]] = []
    nonisolated(unsafe) static var lists: [String] = []
    nonisolated(unsafe) static var trusted = true
    nonisolated(unsafe) static var savesFail = false

    static func reset(saves: [[String: String]]) {
        self.saves = saves
        lists = []
        trusted = true
        savesFail = false
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        let sent = (try? JSONSerialization.jsonObject(with: body())) as? [String: Any] ?? [:]
        var status = 204
        var answer = Data()
        if !Self.trusted || request.value(forHTTPHeaderField: "Authorization") != "Bearer phone-token" {
            status = 401
        } else {
            switch (request.httpMethod ?? "", request.url?.path ?? "") {
            case ("GET", "/api/desktop/trust/saves") where Self.savesFail:
                status = 503
            case ("GET", "/api/desktop/trust/saves"):
                status = 200
                answer = (try? JSONSerialization.data(withJSONObject: ["saves": Self.saves])) ?? Data()
            case ("POST", "/api/desktop/trust/saves/done"):
                let ids = sent["ids"] as? [String] ?? []
                Self.saves.removeAll { ids.contains($0["id"] ?? "") }
            case ("DELETE", "/api/desktop/trust"):
                Self.trusted = false
                Self.saves = []
            case ("PUT", "/api/desktop/trust/list"):
                Self.lists.append(sent["sealed_list"] as? String ?? "")
            default:
                status = 404
            }
        }
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: answer)
        client?.urlProtocolDidFinishLoading(self)
    }

    /// URLSession hands a protocol the body as a stream.
    private func body() -> Data {
        guard let stream = request.httpBodyStream else { return request.httpBody ?? Data() }
        stream.open()
        defer { stream.close() }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while case let count = stream.read(&buffer, maxLength: buffer.count), count > 0 { data.append(contentsOf: buffer[0..<count]) }
        return data
    }
}
