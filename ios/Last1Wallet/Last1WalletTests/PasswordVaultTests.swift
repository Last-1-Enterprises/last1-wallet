import AuthenticationServices
import Security
import XCTest
@testable import Last1Wallet

final class PasswordVaultTests: XCTestCase {
    private func makeVault() -> PasswordVault {
        PasswordVault(environment: PasskeyEnvironment(
            directory: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true),
            secItemService: "last1.wallet.test.passwords.\(UUID().uuidString)",
            keychainAccessGroup: nil
        ))
    }

    func testHostNormalizesURLsAndBareHosts() {
        XCTAssertEqual(PasswordVault.host(from: "https://www.Amazon.com/ap/signin?x=1"), "amazon.com")
        XCTAssertEqual(PasswordVault.host(from: " amazon.com "), "amazon.com")
        XCTAssertEqual(PasswordVault.host(from: "accounts.google.com"), "accounts.google.com")
        XCTAssertEqual(PasswordVault.host(from: "www.www.bank.example"), "bank.example")
        XCTAssertEqual(PasswordVault.host(from: "www.bank.example.."), "bank.example")
        XCTAssertEqual(PasswordVault.host(from: "www.com"), "www.com")
        XCTAssertEqual(PasswordVault.host(from: "%42ank.example"), "bank.example")
        for escaped in ["bank.example%2Fx", "x%40bank.example", "bank.example%3A80", "bank%252eexample", "bank.example%09", "bank.example%0A", "ba%00nk.example"] {
            XCTAssertNil(PasswordVault.host(from: escaped), escaped)
        }
        XCTAssertNil(PasswordVault.host(from: ""))
        XCTAssertNil(PasswordVault.host(from: "not a site"))
    }

    func testMatchingIsExactOrSubdomainOnly() {
        XCTAssertTrue(PasswordVault.matches(site: "amazon.com", host: "amazon.com"))
        XCTAssertTrue(PasswordVault.matches(site: "amazon.com", host: "smile.amazon.com"))
        XCTAssertFalse(PasswordVault.matches(site: "amazon.com", host: "notamazon.com"))
        XCTAssertFalse(PasswordVault.matches(site: "smile.amazon.com", host: "amazon.com"))
    }

    func testSaveFillsUpdatesAndDeletes() throws {
        let vault = makeVault()
        defer { PasskeyStore(environment: vault.environment).reset() }
        let first = try vault.save(site: "https://www.example.com/login", username: " pat ", password: "one")
        XCTAssertEqual(first.site, "example.com")
        XCTAssertEqual(first.username, "pat")
        XCTAssertEqual(try vault.password(id: first.id), "one")

        // Same site and username replaces the password, not a second login.
        let again = try vault.save(site: "example.com", username: "pat", password: "two")
        XCTAssertEqual(again.id, first.id)
        XCTAssertEqual(vault.list().count, 1)
        XCTAssertEqual(try vault.password(id: first.id), "two")

        let ids = [ASCredentialServiceIdentifier(identifier: "https://login.example.com/", type: .URL)]
        XCTAssertEqual(vault.logins(matching: ids).map(\.id), [first.id])
        XCTAssertTrue(vault.logins(matching: [ASCredentialServiceIdentifier(identifier: "other.com", type: .domain)]).isEmpty)

        let edited = try vault.update(id: first.id, site: "example.org", username: "pat2", password: nil)
        XCTAssertEqual(edited.site, "example.org")
        XCTAssertEqual(try vault.password(id: first.id), "two")

        try vault.delete(id: first.id)
        XCTAssertTrue(vault.list().isEmpty)
        XCTAssertThrowsError(try vault.password(id: first.id))
    }

    func testResetRemovesSavedPasswords() throws {
        let vault = makeVault()
        let record = try vault.save(site: "example.com", username: "pat", password: "secret")
        PasskeyStore(environment: vault.environment).reset()
        XCTAssertTrue(vault.list().isEmpty)
        XCTAssertThrowsError(try vault.password(id: record.id))
    }

    func testSaveRefusesMissingSiteOrPassword() {
        let vault = makeVault()
        XCTAssertThrowsError(try vault.save(site: "", username: "pat", password: "x"))
        XCTAssertThrowsError(try vault.save(site: "example.com", username: "pat", password: ""))
    }

    func testAllWithPasswordsReturnsEverySavedLogin() throws {
        let vault = makeVault()
        defer { PasskeyStore(environment: vault.environment).reset() }
        try vault.save(site: "a.com", username: "pat", password: "one")
        try vault.save(site: "b.com", username: "sam", password: "two", createdAt: Date(timeIntervalSince1970: 5))
        let items = try vault.allWithPasswords().saved
        XCTAssertEqual(items.map(\.record.site), ["a.com", "b.com"])
        XCTAssertEqual(items.map(\.password), ["one", "two"])
        XCTAssertEqual(items[1].record.createdAt, Date(timeIntervalSince1970: 5))
    }

    func testAPasswordGoneFromTheKeychainIsReportedNotDropped() throws {
        let vault = makeVault()
        defer { PasskeyStore(environment: vault.environment).reset() }
        let lost = try vault.save(site: "a.com", username: "pat", password: "one")
        try vault.save(site: "b.com", username: "sam", password: "two")
        XCTAssertEqual(vault.missingPasswords(), [])
        removePassword(of: lost, in: vault)
        XCTAssertEqual(vault.missingPasswords().map(\.id), [lost.id])
        let all = try vault.allWithPasswords()
        XCTAssertEqual(all.saved.map(\.password), ["two"])
        XCTAssertEqual(all.missing.map(\.id), [lost.id])

        // Typing the password again brings the login back.
        try vault.update(id: lost.id, site: "a.com", username: "pat", password: "new")
        XCTAssertEqual(vault.missingPasswords(), [])
        XCTAssertEqual(try vault.password(id: lost.id), "new")
    }

    func testAnUnreadableListIsNeverOverwritten() throws {
        let vault = makeVault()
        defer { PasskeyStore(environment: vault.environment).reset() }
        try vault.save(site: "a.com", username: "pat", password: "one")
        let broken = Data("{".utf8)
        try broken.write(to: vault.url)
        XCTAssertThrowsError(try vault.save(site: "b.com", username: "sam", password: "two"))
        XCTAssertEqual(try Data(contentsOf: vault.url), broken)
    }

    func testBackupNudgeWhenPasswordsChangedAfterTheLastSave() {
        XCTAssertEqual(
            BackupHealth.nudge(savedAt: 100, savedCredentialIDs: [], currentCredentialIDs: [], passwordsChangedAt: 200, now: 300),
            "Passwords saved or changed since your last backup are not in it."
        )
        XCTAssertNil(BackupHealth.nudge(savedAt: 100, savedCredentialIDs: [], currentCredentialIDs: [], passwordsChangedAt: 50, now: 300))
        XCTAssertNil(BackupHealth.nudge(savedAt: 100, savedCredentialIDs: [], currentCredentialIDs: [], now: 300))
    }

    func testGeneratedPasswordsAreLongAndMixed() {
        for _ in 0..<50 {
            let password = PasswordGenerator.make()
            XCTAssertEqual(password.count, 20)
            XCTAssertTrue(password.contains { PasswordGenerator.lower.contains($0) })
            XCTAssertTrue(password.contains { PasswordGenerator.upper.contains($0) })
            XCTAssertTrue(password.contains { PasswordGenerator.digits.contains($0) })
            XCTAssertTrue(password.contains { PasswordGenerator.symbols.contains($0) })
        }
        XCTAssertNotEqual(PasswordGenerator.make(), PasswordGenerator.make())
    }
}

/// What iOS does to a saved password when the passcode is turned off.
func removePassword(of record: LoginRecord, in vault: PasswordVault) {
    let status = SecItemDelete([
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: vault.environment.secItemService,
        kSecAttrAccount as String: PasswordVault.keychainAccount(record.id),
        kSecUseDataProtectionKeychain as String: true,
    ] as CFDictionary)
    XCTAssertEqual(status, errSecSuccess)
}
