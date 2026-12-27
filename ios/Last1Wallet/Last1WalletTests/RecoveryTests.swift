import XCTest
import Last1WalletCore
@testable import Last1Wallet

private struct RecoveryTestFolder: BackupFolder {
    var url: URL
    var uploaded: Bool?

    func directory() -> URL? { url }
    func isUploaded(_ url: URL) -> Bool? { uploaded }

    @MainActor
    func find(_ found: @MainActor ([AutomaticBackupFile]) -> Void) async {}
}

@MainActor
final class RecoveryTests: XCTestCase {
    private var root: URL!
    private var environments: [WalletEnvironment] = []
    private var defaults: UserDefaults!
    private var suiteName = ""
    private let day0 = Date(timeIntervalSince1970: 1_700_000_000)

    override func setUp() async throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("recovery-\(UUID().uuidString)", isDirectory: true)
        suiteName = "recovery-\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suiteName)
    }

    override func tearDown() async throws {
        for environment in environments { WalletFiles.reset(environment) }
        environments = []
        try? FileManager.default.removeItem(at: root)
        defaults.removePersistentDomain(forName: suiteName)
    }

    func testTwoPiecesRestoreTheWalletAndStayGood() throws {
        let old = try openWallet()
        try PasswordVault(environment: old.passkeyStore.environment).save(site: "example.com", username: "pat", password: "one")
        try old.setTrustedPerson(" Sam ")
        try old.setHasRecoveryCard(true)
        let own = try old.ownRecovery()
        let data = try old.portableBackupData()

        var attempt = try startAttempt(data)
        XCTAssertNil(try attempt.add(own.code(for: .person)))
        let seed = try XCTUnwrap(try attempt.add(own.code(for: .card)))

        let new = makeModel()
        try new.restorePortableBackup(data: data, seed: seed)
        XCTAssertEqual(new.stage, .ready)
        XCTAssertEqual(try PasswordVault(environment: new.passkeyStore.environment).allWithPasswords().saved.map(\.password), ["one"])
        // The same key, so the pieces already given out open new backups too.
        XCTAssertEqual(new.recovery.own, own)
        XCTAssertEqual(new.recovery.own?.personName, "Sam")
        XCTAssertEqual(new.recovery.own?.piecesSetUp, 2)
    }

    func testTheOldIPhoneCodeOpensABackupByItself() throws {
        let old = try openWallet()
        let data = try old.portableBackupData()
        var attempt = try startAttempt(data)
        let seed = try XCTUnwrap(try attempt.add(old.ownRecovery().moveCode()))
        let new = makeModel()
        try new.restorePortableBackup(data: data, seed: seed)
        XCTAssertEqual(new.stage, .ready)
    }

    func testTheKeySurvivesARelaunchAndNotAnErase() throws {
        let model = try openWallet()
        let own = try model.ownRecovery()
        let relaunch = WalletModel(environment: model.environment)
        relaunch.bootstrap()
        XCTAssertEqual(relaunch.recovery.own, own)
        relaunch.eraseWallet()
        XCTAssertNil(relaunch.recovery.own)
    }

    func testKeepingAPieceForSomeone() throws {
        let owner = try openWallet()
        let friend = try openWallet()
        let code = try owner.ownRecovery().code(for: .person)
        XCTAssertEqual(WalletQR.scan(code), .recoveryPiece(code))

        XCTAssertThrowsError(try friend.keepPiece(code, owner: "  "))
        XCTAssertThrowsError(try friend.keepPiece(owner.ownRecovery().code(for: .card), owner: "Pat"))
        XCTAssertThrowsError(try friend.keepPiece(owner.ownRecovery().moveCode(), owner: "Pat"))
        XCTAssertThrowsError(try owner.keepPiece(code, owner: "Me"))

        try friend.keepPiece(code, owner: "Pat")
        try friend.keepPiece(code.lowercased(), owner: "Pat H")
        XCTAssertEqual(friend.recovery.kept.map(\.owner), ["Pat H"])
        XCTAssertEqual(friend.recovery.kept.first?.code, code)

        // It is in the friend's own backup, so a new iPhone still has it.
        let own = try friend.ownRecovery()
        let data = try friend.portableBackupData()
        XCTAssertFalse(String(decoding: data, as: UTF8.self).contains(code))
        var attempt = try startAttempt(data)
        let seed = try XCTUnwrap(try attempt.add(own.moveCode()))
        let restored = makeModel()
        try restored.restorePortableBackup(data: data, seed: seed)
        XCTAssertEqual(restored.recovery.kept.map(\.code), [code])
        try restored.deleteKeptPiece(XCTUnwrap(restored.recovery.kept.first))
        XCTAssertTrue(restored.recovery.kept.isEmpty)
    }

    func testAChangeToThePiecesIsBackedUp() async throws {
        let model = try openWallet()
        await model.backUpAutomatically(now: day0)
        await model.backUpAutomatically(now: day0.addingTimeInterval(60))
        XCTAssertEqual(model.automaticBackup?.savedAt, day0)
        try model.setHasRecoveryCard(true)
        await model.backUpAutomatically(now: day0.addingTimeInterval(120))
        XCTAssertEqual(model.automaticBackup?.savedAt, day0.addingTimeInterval(120))
    }

    func testOlderBackupsAreRemovedOnlyAfterANewOneIsSaved() async throws {
        let model = try openWallet()
        await model.backUpAutomatically(now: day0)
        await model.backUpAutomatically(now: day0.addingTimeInterval(86_400))
        XCTAssertEqual(try AutomaticBackupFiles.names(in: root).count, 2)

        // The key changed but no new backup holds it yet.
        try model.saveRecovery(RecoveryState(own: OwnRecovery()))
        let early = await model.deleteBackupsBeforeNewest()
        XCTAssertEqual(early, .failed)
        XCTAssertEqual(try AutomaticBackupFiles.names(in: root).count, 2)

        await model.backUpAutomatically(force: true, now: day0.addingTimeInterval(86_460))
        let done = await model.deleteBackupsBeforeNewest()
        XCTAssertEqual(done, .done)
        XCTAssertEqual(try AutomaticBackupFiles.names(in: root), [try XCTUnwrap(model.automaticBackup?.fileName)])
    }

    func testOlderBackupsWaitForTheUpload() async throws {
        let model = try openWallet()
        await model.backUpAutomatically(now: day0)
        try model.saveRecovery(RecoveryState(own: OwnRecovery()))
        model.askToRemoveOlderBackups()

        // Saved on the iPhone, not uploaded: the older file stays.
        model.backupFolder = RecoveryTestFolder(url: root, uploaded: false)
        let next = day0.addingTimeInterval(86_400)
        await model.backUpAutomatically(now: next)
        await model.backUpAutomatically(now: next.addingTimeInterval(120))
        XCTAssertEqual(try AutomaticBackupFiles.names(in: root).count, 2)

        // Uploaded: the next run removes it without being asked again.
        model.backupFolder = RecoveryTestFolder(url: root, uploaded: true)
        await model.backUpAutomatically(now: next.addingTimeInterval(180))
        XCTAssertEqual(try AutomaticBackupFiles.names(in: root), [try XCTUnwrap(model.automaticBackup?.fileName)])
        XCTAssertNil(defaults.string(forKey: WalletModel.removeOlderBackupsKey))
    }

    func testReleaseRequestCarriesTheSignInAndTheSetOnly() throws {
        let own = OwnRecovery()
        let request = try RecoveryClient.releaseRequest(setName: own.setName, bearer: "abc")
        XCTAssertEqual(request.httpMethod, "POST")
        XCTAssertEqual(request.url?.path, "/api/recovery-pieces/release")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer abc")
        let body = try JSONSerialization.jsonObject(with: XCTUnwrap(request.httpBody)) as? [String: String]
        XCTAssertEqual(body, ["set_id": own.setName])
        XCTAssertNotNil("\(RecoveryClient.path)/\(own.setName)".range(of: RecoveryClient.allowedPath, options: .regularExpression))
    }

    func testThePrintedCardIsAPDF() throws {
        let pdf = RecoveryCard.pdf(code: try OwnRecovery().code(for: .card), made: day0)
        XCTAssertTrue(pdf.starts(with: Data("%PDF".utf8)))
    }

    private func startAttempt(_ data: Data) throws -> RecoveryAttempt {
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        return try XCTUnwrap(RecoveryAttempt(backup: parsePortableBackup(object)))
    }

    private func openWallet() throws -> WalletModel {
        let model = makeModel()
        try model.completeRecovery(phrase: generateRecoveryPhrase())
        return model
    }

    private func makeModel() -> WalletModel {
        let id = UUID().uuidString
        let environment = WalletEnvironment(
            root: FileManager.default.temporaryDirectory.appendingPathComponent("last1-wallet-recovery-tests/\(id)", isDirectory: true),
            holderService: "last1.wallet.test.holder.\(id)",
            storeService: "last1.wallet.test.store.\(id)",
            backupService: "last1.wallet.test.backup.\(id)"
        )
        environments.append(environment)
        let model = WalletModel(environment: environment)
        model.backupFolder = RecoveryTestFolder(url: root)
        model.backupDefaults = defaults
        return model
    }
}
