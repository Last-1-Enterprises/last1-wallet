import XCTest
@testable import Last1Wallet

final class SafariBridgeTests: XCTestCase {
    /// Test values made at run time, so secret scanners don't flag fixtures.
    private let first = UUID().uuidString
    private let second = UUID().uuidString

    /// Counts Face ID prompts and can refuse them.
    private final class Verifier: @unchecked Sendable {
        var reasons: [String] = []
        var refuse = false
    }

    private func makeBridge(_ verifier: Verifier) -> (SafariBridge, PasswordVault, URL) {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let vault = PasswordVault(environment: PasskeyEnvironment(
            directory: directory,
            secItemService: "last1.wallet.test.safari.\(UUID().uuidString)",
            keychainAccessGroup: nil
        ))
        let bridge = SafariBridge(
            vault: vault,
            profiles: AutofillProfileStore(directory: directory),
            aliases: RelayAliasCache(directory: directory),
            verify: { reason in
                verifier.reasons.append(reason)
                if verifier.refuse { throw PasskeyError(code: "uv", message: "Cancelled.") }
            },
            didSave: { _ in }
        )
        return (bridge, vault, directory)
    }

    func testListsOnlyThisSitesLoginsWithoutPasswords() async throws {
        let verifier = Verifier()
        let (bridge, vault, _) = makeBridge(verifier)
        _ = try vault.save(site: "shop.com", username: "me", password: first)
        _ = try vault.save(site: "other.com", username: "you", password: second)

        let reply = await bridge.handle(["action": "logins", "host": "accounts.shop.com"])
        XCTAssertEqual(reply["ok"] as? Bool, true)
        let logins = try XCTUnwrap(reply["logins"] as? [[String: String]])
        XCTAssertEqual(logins.map { $0["username"] }, ["me"])
        XCTAssertNil(logins.first?["password"])
        XCTAssertTrue(verifier.reasons.isEmpty)
    }

    func testPasswordNeedsFaceIDAndTheRightSite() async throws {
        let verifier = Verifier()
        let (bridge, vault, _) = makeBridge(verifier)
        let record = try vault.save(site: "shop.com", username: "me", password: first)

        let elsewhere = await bridge.handle(["action": "password", "id": record.id, "host": "notshop.com"])
        XCTAssertEqual(elsewhere["ok"] as? Bool, false)
        XCTAssertTrue(verifier.reasons.isEmpty)

        verifier.refuse = true
        let refused = await bridge.handle(["action": "password", "id": record.id, "host": "shop.com"])
        XCTAssertEqual(refused["ok"] as? Bool, false)
        XCTAssertNil(refused["password"])

        verifier.refuse = false
        let reply = await bridge.handle(["action": "password", "id": record.id, "host": "shop.com"])
        XCTAssertEqual(reply["password"] as? String, first)
        XCTAssertEqual(verifier.reasons.count, 2)
    }

    func testSavingNewIsQuietButReplacingAsks() async throws {
        let verifier = Verifier()
        let (bridge, vault, _) = makeBridge(verifier)

        let saved = await bridge.handle(["action": "save", "host": "www.shop.com", "username": " me ", "password": first])
        XCTAssertEqual(saved["state"] as? String, "saved")
        XCTAssertTrue(verifier.reasons.isEmpty)
        XCTAssertEqual(vault.list().map(\.site), ["shop.com"])
        XCTAssertEqual(vault.list().map(\.username), ["me"])

        let same = await bridge.handle(["action": "exists", "host": "shop.com", "username": "me", "password": first])
        XCTAssertEqual(same["state"] as? String, "same")

        verifier.refuse = true
        let refused = await bridge.handle(["action": "save", "host": "shop.com", "username": "me", "password": second])
        XCTAssertEqual(refused["ok"] as? Bool, false)
        let id = try XCTUnwrap(vault.list().first?.id)
        XCTAssertEqual(try vault.password(id: id), first)

        verifier.refuse = false
        let replaced = await bridge.handle(["action": "save", "host": "shop.com", "username": "me", "password": second])
        XCTAssertEqual(replaced["state"] as? String, "saved")
        XCTAssertEqual(try vault.password(id: id), second)
    }

    func testProfileAsksFaceIDAndSkipsEmptyProfiles() async throws {
        let verifier = Verifier()
        let (bridge, _, directory) = makeBridge(verifier)
        let empty = await bridge.handle(["action": "profile", "host": "shop.com"])
        XCTAssertEqual(empty["code"] as? String, "empty")
        XCTAssertTrue(verifier.reasons.isEmpty)

        var profile = AutofillProfile()
        profile.set(.givenName, "Ana")
        profile.set(.email, "ana@example.com")
        try AutofillProfileStore(directory: directory).save(profile)
        let reply = await bridge.handle(["action": "profile", "host": "shop.com"])
        let profiles = try XCTUnwrap(reply["profiles"] as? [[String: Any]])
        let fields = try XCTUnwrap(profiles.first?["fields"] as? [String: String])
        XCTAssertEqual(fields["givenName"], "Ana")
        XCTAssertEqual(fields["email"], "ana@example.com")
        XCTAssertEqual(verifier.reasons.count, 1)
    }

    func testRefusesMissingHostAndUnknownActions() async {
        let (bridge, _, _) = makeBridge(Verifier())
        let noHost = await bridge.handle(["action": "logins"])
        XCTAssertEqual(noHost["code"] as? String, "host")
        let unknown = await bridge.handle(["action": "export", "host": "shop.com"])
        XCTAssertEqual(unknown["code"] as? String, "action")
    }
}
