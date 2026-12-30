import XCTest
import Last1WalletCore
@testable import Last1Wallet

private struct TestFolder: BackupFolder {
    var url: URL?

    func directory() -> URL? { url }

    @MainActor
    func find(_ found: @MainActor ([AutomaticBackupFile]) -> Void) async {}
}

@MainActor
final class AutomaticBackupTests: XCTestCase {
    private var root: URL!
    private var environments: [WalletEnvironment] = []
    private var defaults: UserDefaults!
    private var suiteName = ""
    private let day0 = Date(timeIntervalSince1970: 1_700_000_000)

    override func setUp() async throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("auto-backup-\(UUID().uuidString)", isDirectory: true)
        suiteName = "auto-backup-\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suiteName)
    }

    override func tearDown() async throws {
        for environment in environments { WalletFiles.reset(environment) }
        environments = []
        try? FileManager.default.removeItem(at: root)
        defaults.removePersistentDomain(forName: suiteName)
    }

    func testSavesOnceADayAndAgainWhenSomethingChanged() async throws {
        let model = try openWallet()
        await model.backUpAutomatically(now: day0)
        let first = try XCTUnwrap(model.automaticBackup)
        XCTAssertEqual(try files().count, 1)
        XCTAssertNil(model.automaticBackupProblem)

        // Same day, nothing changed: no new save.
        await model.backUpAutomatically(now: day0.addingTimeInterval(60))
        XCTAssertEqual(model.automaticBackup, first)

        // Same day, a new password: saved again into the same day's file.
        try PasswordVault(environment: model.passkeyStore.environment).save(site: "example.com", username: "pat", password: "one")
        await model.backUpAutomatically(now: day0.addingTimeInterval(120))
        XCTAssertEqual(model.automaticBackup?.savedAt, day0.addingTimeInterval(120))
        XCTAssertEqual(try files().count, 1)

        // Next day, nothing changed: a new day's file.
        await model.backUpAutomatically(now: day0.addingTimeInterval(86_400))
        XCTAssertEqual(try files().count, 2)
    }

    func testTheFirstBackupIsAnnouncedOnce() async throws {
        let model = try openWallet()
        XCTAssertFalse(model.showsAutomaticBackupNotice)
        await model.backUpAutomatically(now: day0)
        XCTAssertTrue(model.showsAutomaticBackupNotice)
        model.dismissAutomaticBackupNotice()
        XCTAssertFalse(model.showsAutomaticBackupNotice)
        await model.backUpAutomatically(now: day0.addingTimeInterval(86_400))
        XCTAssertFalse(model.showsAutomaticBackupNotice)
    }

    func testBackupRestoresPasswordsWithThePhrase() async throws {
        let phrase = try generateRecoveryPhrase()
        let model = try openWallet(phrase: phrase)
        try PasswordVault(environment: model.passkeyStore.environment).save(
            site: "example.com",
            username: "pat",
            password: "secret-one",
            code: OneTimeCode(key: Data("test".utf8))
        )
        await model.backUpAutomatically(now: day0)
        let url = root.appendingPathComponent(try XCTUnwrap(files().first))
        let data = try AutomaticBackupFiles.read(url)
        XCTAssertFalse(String(decoding: data, as: UTF8.self).contains("secret-one"))
        XCTAssertFalse(String(decoding: data, as: UTF8.self).contains("example.com"))

        let restored = makeModel()
        try restored.restorePortableBackup(data: data, phrase: phrase)
        let logins = try PasswordVault(environment: restored.passkeyStore.environment).allWithPasswords().saved
        XCTAssertEqual(logins.map(\.password), ["secret-one"])
        XCTAssertEqual(logins.map(\.code), [try OneTimeCode(key: Data("test".utf8))])
        XCTAssertEqual(model.automaticBackup?.contents?.codes, 1)

        // The restored iPhone writes its own file next to the old iPhone's.
        await restored.backUpAutomatically(now: day0)
        XCTAssertEqual(try files().count, 2)
    }

    func testBackupRestoresSitePasskeysButNotTheLast1IDOne() async throws {
        let phrase = try generateRecoveryPhrase()
        let model = try openWallet(phrase: phrase)
        func register(_ rpID: String, _ algorithms: [Int]) throws -> PasskeyRecord {
            try PasskeyProviderCeremony.register(
                store: model.passkeyStore,
                rpID: rpID,
                userName: "pat",
                userHandle: Data("pat".utf8),
                clientDataHash: Data(repeating: 1, count: 32),
                supportedAlgorithms: algorithms,
                authenticationContext: nil
            ).record
        }
        await model.backUpAutomatically(now: day0)
        let standard = try register("example.com", [-7])
        let postQuantum = try register("example.org", [-7, -49])
        _ = try register("last1.id", [-49])
        // A new passkey is a change, so the same day's backup is saved again.
        await model.backUpAutomatically(now: day0.addingTimeInterval(60))
        XCTAssertEqual(model.automaticBackup?.contents?.passkeys, 2)
        XCTAssertEqual(model.automaticBackup?.contents?.isPartial, false)
        let data = try AutomaticBackupFiles.read(root.appendingPathComponent(try XCTUnwrap(files().first)))
        XCTAssertFalse(String(decoding: data, as: UTF8.self).contains("example.com"))

        let restored = makeModel()
        try restored.restorePortableBackup(data: data, phrase: phrase)
        let records = try restored.passkeyStore.list()
        XCTAssertEqual(Set(records.map(\.credentialID)), [standard.credentialID, postQuantum.credentialID])
        for old in [standard, postQuantum] {
            let new = try XCTUnwrap(records.first { $0.credentialID == old.credentialID })
            XCTAssertEqual(new.publicKey, old.publicKey)
            XCTAssertEqual(new.userHandle, old.userHandle)
            XCTAssertEqual(new.coseAlgorithm, old.coseAlgorithm)
            XCTAssertEqual(
                try restored.passkeyStore.keyBlob(credentialID: old.credentialID),
                try model.passkeyStore.keyBlob(credentialID: old.credentialID)
            )
        }
    }

    func testAnUnreadablePasswordListNeverReplacesABackup() async throws {
        let model = try openWallet()
        let vault = PasswordVault(environment: model.passkeyStore.environment)
        try vault.save(site: "example.com", username: "pat", password: "one")
        await model.backUpAutomatically(now: day0)
        let url = root.appendingPathComponent(try XCTUnwrap(files().first))
        let good = try Data(contentsOf: url)

        try Data("{".utf8).write(to: vault.url)
        XCTAssertThrowsError(try vault.allWithPasswords())
        await model.backUpAutomatically(now: day0.addingTimeInterval(60))
        XCTAssertEqual(model.automaticBackupProblem, .passwordsUnreadable)
        XCTAssertEqual(try Data(contentsOf: url), good)
        XCTAssertEqual(model.automaticBackup?.savedAt, day0)
    }

    func testABackupMissingAPasswordKeepsEveryFullOne() async throws {
        let model = try openWallet()
        let vault = PasswordVault(environment: model.passkeyStore.environment)
        let lost = try vault.save(site: "example.com", username: "pat", password: "one")
        try vault.save(site: "example.org", username: "pat", password: "two")
        await model.backUpAutomatically(now: day0)
        XCTAssertEqual(model.automaticBackup?.contents?.passwords, 2)
        XCTAssertEqual(model.automaticBackup?.contents?.isPartial, false)
        let full = try XCTUnwrap(model.automaticBackup?.fileName)
        let good = try Data(contentsOf: root.appendingPathComponent(full))

        removePassword(of: lost, in: vault)
        await model.backUpAutomatically(force: true, now: day0.addingTimeInterval(60))
        XCTAssertNil(model.automaticBackupProblem)
        XCTAssertEqual(model.automaticBackup?.contents?.passwords, 1)
        XCTAssertEqual(model.automaticBackup?.contents?.missingPasswords, 1)
        XCTAssertEqual(model.sitesWithMissingPasswords(), ["example.com"])
        XCTAssertEqual(try files().count, 2)
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent(full)), good)

        // Older full copies stay, even past the usual number and when the
        // recovery key changed.
        for day in 1...(AutomaticBackupFiles.keep + 1) {
            await model.backUpAutomatically(now: day0.addingTimeInterval(Double(day) * 86_400))
        }
        XCTAssertTrue(try files().contains(full))
        let removal = await model.deleteBackupsBeforeNewest()
        XCTAssertEqual(removal, .failed)
        XCTAssertTrue(try files().contains(full))

        // Fixed: full backups again, and old copies are pruned as usual.
        try vault.update(id: lost.id, site: "example.com", username: "pat", password: "one")
        await model.backUpAutomatically(now: day0.addingTimeInterval(40 * 86_400))
        XCTAssertEqual(model.automaticBackup?.contents?.isPartial, false)
        XCTAssertEqual(try files().count, AutomaticBackupFiles.keep)
    }

    func testTheSummaryNamesWhatIsInTheBackup() {
        XCTAssertEqual(BackupContents().summary, "no passwords")
        XCTAssertEqual(BackupContents(passwords: 1, accounts: 1).summary, "1 password and 1 Last1 ID")
        XCTAssertEqual(
            BackupContents(passwords: 12, credentials: 2, profiles: 1, accounts: 3).summary,
            "12 passwords, 2 credentials, 1 AutoFill profile, and 3 Last1 IDs"
        )
        XCTAssertEqual(BackupContents(passwords: 1, passkeys: 2).summary, "1 password and 2 passkeys")
        XCTAssertNotNil(BackupContents(missingPasskeys: 1).missingPasswordsText)
        XCTAssertNil(BackupContents(passwords: 1).missingPasswordsText)
        XCTAssertNotNil(BackupContents(missingPasswords: 1).missingPasswordsText)
    }

    func testARecordFromTheLastVersionIsBackedUpAgain() throws {
        let old = Data(#"{"fileName":"a","fingerprint":"f","firstSavedAt":0,"savedAt":0}"#.utf8)
        let record = try JSONDecoder().decode(AutomaticBackupRecord.self, from: old)
        XCTAssertNil(record.contents)
        XCTAssertTrue(record.isDue(fingerprint: "f", now: record.savedAt))
    }

    func testKeepsTheNewestCopiesOfThisWalletOnly() throws {
        let mine = AutomaticBackupFiles.suffix(walletID: "wallet", deviceKeyID: "phone")
        let other = AutomaticBackupFiles.name(day: "2020-01-01", walletID: "wallet", deviceKeyID: "other phone")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        try Data("other".utf8).write(to: root.appendingPathComponent(other))
        try Data("mine".utf8).write(to: root.appendingPathComponent("notes.json"))
        for index in 0..<(AutomaticBackupFiles.keep + 3) {
            let day = AutomaticBackupFiles.day(day0.addingTimeInterval(Double(index) * 86_400))
            _ = try AutomaticBackupFiles.write(
                Data("\(index)".utf8),
                named: AutomaticBackupFiles.name(day: day, walletID: "wallet", deviceKeyID: "phone"),
                suffix: mine,
                in: root
            )
        }
        let names = try files()
        let kept = names.filter { $0.hasSuffix(mine) }.sorted()
        XCTAssertEqual(kept.count, AutomaticBackupFiles.keep)
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent(try XCTUnwrap(kept.first))), Data("3".utf8))
        XCTAssertTrue(names.contains(other))

        try AutomaticBackupFiles.deleteAll(walletID: "another wallet", in: root)
        XCTAssertEqual(try files().count, names.count)
        try AutomaticBackupFiles.deleteAll(walletID: "wallet", in: root)
        XCTAssertEqual(try files(), [])
        XCTAssertTrue(FileManager.default.fileExists(atPath: root.appendingPathComponent("notes.json").path))

        // A file that is only in iCloud, listed as a hidden placeholder.
        let remote = AutomaticBackupFiles.name(day: "2026-01-01", walletID: "wallet", deviceKeyID: "other phone")
        let placeholder = root.appendingPathComponent(".\(remote).icloud")
        try Data().write(to: placeholder)
        XCTAssertEqual(try files(), [remote])
        try AutomaticBackupFiles.deleteAll(walletID: "wallet", in: root)
        XCTAssertFalse(FileManager.default.fileExists(atPath: placeholder.path))
    }

    func testOffAndNoICloudWriteNothing() async throws {
        let model = try openWallet()
        model.setAutomaticBackup(false)
        await model.backUpAutomatically(now: day0)
        XCTAssertNil(model.automaticBackup)

        model.setAutomaticBackup(true)
        model.backupFolder = TestFolder(url: nil)
        await model.backUpAutomatically(now: day0)
        XCTAssertEqual(model.automaticBackupProblem, .iCloudOff)
        XCTAssertNil(model.automaticBackup)
        XCTAssertNotNil(model.backupNudge)
    }

    func testReminderFollowsTheAutomaticBackup() async throws {
        let model = try openWallet()
        XCTAssertNotNil(model.backupNudge)
        await model.backUpAutomatically()
        XCTAssertNil(model.backupNudge)
        await model.deleteAutomaticBackups()
        XCTAssertFalse(model.automaticBackupEnabled)
        XCTAssertNotNil(model.backupNudge)
        XCTAssertEqual(try files(), [])
    }

    func testReminderReturnsWhenBackupsOrUploadsStop() {
        let days: (Double) -> Date = { self.day0.addingTimeInterval($0 * 86_400) }
        var record = AutomaticBackupRecord(firstSavedAt: day0, savedAt: day0, fileName: "a", fingerprint: "f")
        XCTAssertTrue(record.coversReminder(now: days(1)))
        XCTAssertFalse(record.coversReminder(now: days(4)))
        // Saved every day, never uploaded.
        record.savedAt = days(5)
        XCTAssertFalse(record.coversReminder(now: days(5)))
        XCTAssertTrue(automaticBackupStatusText(record: record, problem: nil, now: days(5)).contains("storage is not full"))
        record.uploadedAt = record.savedAt
        XCTAssertTrue(record.coversReminder(now: days(5)))
    }

    func testEraseKeepsICloudFilesAndForgetsTheRecord() async throws {
        let model = try openWallet()
        await model.backUpAutomatically(now: day0)
        model.eraseWallet()
        XCTAssertNil(model.automaticBackup)
        XCTAssertFalse(FileManager.default.fileExists(atPath: model.automaticBackupURL.path))
        XCTAssertEqual(try files().count, 1)
    }

    func testMovedIPhoneCanBeSetUpAndRestored() async throws {
        let phrase = try generateRecoveryPhrase()
        let old = try openWallet(phrase: phrase)
        try PasswordVault(environment: old.passkeyStore.environment).save(site: "example.com", username: "pat", password: "one")
        let backup = try old.portableBackupData()

        // iOS copies the in-app bundle to the new iPhone, and no keys.
        let moved = makeModel()
        try FileManager.default.createDirectory(at: moved.environment.exportDirectory, withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: old.environment.backupURL, to: moved.environment.backupURL)
        moved.bootstrap()
        XCTAssertEqual(moved.stage, .needsRecovery)
        XCTAssertTrue(moved.movedFromAnotherIPhone)
        try moved.setUpMovedIPhone()
        XCTAssertEqual(moved.stage, .onboarding)
        let kept = try FileManager.default.contentsOfDirectory(atPath: moved.environment.exportDirectory.path)
        XCTAssertEqual(kept.filter { $0.hasPrefix("moved-") }.count, 1)

        try moved.restorePortableBackup(data: backup, phrase: phrase)
        XCTAssertEqual(moved.stage, .ready)
        XCTAssertEqual(try PasswordVault(environment: moved.passkeyStore.environment).allWithPasswords().saved.map(\.password), ["one"])
    }

    func testAWalletWithKeysIsNotTreatedAsMoved() throws {
        let model = try openWallet()
        try FileManager.default.removeItem(at: model.environment.setupURL)
        let relaunch = WalletModel(environment: model.environment)
        relaunch.bootstrap()
        XCTAssertEqual(relaunch.stage, .needsRecovery)
        XCTAssertFalse(relaunch.movedFromAnotherIPhone)
        XCTAssertThrowsError(try relaunch.setUpMovedIPhone())
        XCTAssertTrue(WalletFiles.backupExists(model.environment))
    }

    private func files() throws -> [String] {
        guard FileManager.default.fileExists(atPath: root.path) else { return [] }
        return try AutomaticBackupFiles.names(in: root)
    }

    private func openWallet(phrase: String? = nil) throws -> WalletModel {
        let model = makeModel()
        try model.completeRecovery(phrase: try phrase ?? generateRecoveryPhrase())
        return model
    }

    private func makeModel() -> WalletModel {
        let id = UUID().uuidString
        let environment = WalletEnvironment(
            root: FileManager.default.temporaryDirectory.appendingPathComponent("last1-wallet-auto-tests/\(id)", isDirectory: true),
            holderService: "last1.wallet.test.holder.\(id)",
            storeService: "last1.wallet.test.store.\(id)",
            backupService: "last1.wallet.test.backup.\(id)"
        )
        environments.append(environment)
        let model = WalletModel(environment: environment)
        model.backupFolder = TestFolder(url: root)
        model.backupDefaults = defaults
        return model
    }
}
