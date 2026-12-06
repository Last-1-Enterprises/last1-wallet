import Security
import XCTest
@_spi(Testing) import Last1WalletCore
@testable import Last1Wallet

@MainActor
final class PasskeyUnlockTests: XCTestCase {
    private var environment: WalletEnvironment!

    override func setUpWithError() throws {
        let base = try XCTUnwrap(FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first)
        environment = WalletEnvironment(
            root: base.appendingPathComponent("last1-wallet-passkey-tests/\(UUID().uuidString)", isDirectory: true),
            holderService: "last1.wallet.test.holder.\(UUID().uuidString)",
            storeService: "last1.wallet.test.store.\(UUID().uuidString)",
            backupService: "last1.wallet.test.backup.\(UUID().uuidString)"
        )
    }

    override func tearDownWithError() throws {
        if let environment {
            WalletFiles.reset(environment)
        }
        environment = nil
    }

    func testPasskeyDoesNotCreateTheWallet() async {
        let model = WalletModel(environment: environment)
        await model.addPasskeyUnlock(using: ScriptedPasskeyAuthorizer(prf: Data(repeating: 0x11, count: 32), supported: true))
        XCTAssertEqual(model.stage, .onboarding)
        XCTAssertFalse(model.passkeyUnlockEnabled)
        XCTAssertEqual(model.passkeyMessage, "A 24-word recovery phrase is required before a passkey can be added.")
    }

    func testPasskeyWrapsTheStoreKeyAndRejectsTheWrongPRF() async throws {
        let model = try openWallet()
        let recordKey = try WalletFiles.copyRecordKey(environment)
        let holders = try SecureEnclaveKeyStore(service: environment.holderService).holderKeyIds()
        let prf = Data(repeating: 0x11, count: 32)
        let authorizer = ScriptedPasskeyAuthorizer(prf: prf, supported: true)

        await model.addPasskeyUnlock(using: authorizer)

        XCTAssertTrue(model.passkeyUnlockEnabled)
        XCTAssertEqual(try WalletFiles.copyRecordKey(environment), recordKey)
        XCTAssertEqual(try SecureEnclaveKeyStore(service: environment.holderService).holderKeyIds(), holders)
        XCTAssertFalse(passkeyWrapIsInHolderService())
        let wrapped = try XCTUnwrap(try WalletFiles.loadPasskeyWrap(environment))
        let walletID = try XCTUnwrap(self.walletID())
        XCTAssertEqual(wrapped.walletID, walletID)
        XCTAssertEqual(try unwrapRecordKey(wrapped, prf: prf, walletID: walletID), recordKey)

        await model.assertPasskeyUnlock(using: authorizer)
        XCTAssertEqual(model.passkeyMessage, "Passkey quick unlock matched the store key on this device. It does not replace the 24-word phrase.")

        await model.assertPasskeyUnlock(using: ScriptedPasskeyAuthorizer(prf: Data(repeating: 0x22, count: 32), supported: true))
        XCTAssertEqual(model.passkeyMessage, "This passkey did not unlock the store key. The 24-word phrase is unchanged.")
        XCTAssertEqual(try WalletFiles.copyRecordKey(environment), recordKey)
        XCTAssertTrue(WalletFiles.passkeyWrapExists(environment))
    }

    func testPasskeyQuickUnlockOpensALockedWallet() async throws {
        let model = try openWallet()
        let recordKey = try WalletFiles.copyRecordKey(environment)
        let prf = Data(repeating: 0x11, count: 32)
        await model.addPasskeyUnlock(using: ScriptedPasskeyAuthorizer(prf: prf, supported: true))
        WalletFiles.deleteRecordKey(environment)

        let locked = WalletModel(environment: environment)
        locked.bootstrap()
        XCTAssertEqual(locked.stage, .needsRecovery)
        XCTAssertTrue(locked.passkeyUnlockEnabled)

        await locked.assertPasskeyUnlock(using: ScriptedPasskeyAuthorizer(prf: prf, supported: true))

        XCTAssertEqual(locked.stage, .ready)
        XCTAssertEqual(try WalletFiles.copyRecordKey(environment), recordKey)
        XCTAssertEqual(locked.passkeyMessage, "Passkey quick unlock restored the store key on this device. It does not replace the 24-word phrase, and it does not survive a lost device.")
    }

    func testNewSetupAndOrphanCleanupDropThePasskeyWrap() async throws {
        let model = try openWallet()
        await model.addPasskeyUnlock(using: ScriptedPasskeyAuthorizer(prf: Data(repeating: 0x11, count: 32), supported: true))
        try FileManager.default.removeItem(at: environment.root)
        XCTAssertTrue(WalletFiles.passkeyWrapExists(environment))
        try WalletFiles.clearOrphanKeychainItems(environment)
        XCTAssertFalse(WalletFiles.passkeyWrapExists(environment))

        let again = try openWallet()
        await again.addPasskeyUnlock(using: ScriptedPasskeyAuthorizer(prf: Data(repeating: 0x11, count: 32), supported: true))
        let stale = try XCTUnwrap(try WalletFiles.loadPasskeyWrap(environment))
        try wipeWalletFilesAndKeys()
        let replacement = WalletModel(environment: environment)
        try replacement.completeRecovery(phrase: try generateRecoveryPhrase())
        XCTAssertFalse(WalletFiles.passkeyWrapExists(environment))
        try WalletFiles.savePasskeyWrap(stale, environment)
        WalletFiles.deleteRecordKey(environment)
        let locked = WalletModel(environment: environment)
        locked.bootstrap()
        XCTAssertEqual(locked.stage, .needsRecovery)
        await locked.assertPasskeyUnlock(using: ScriptedPasskeyAuthorizer(prf: Data(repeating: 0x11, count: 32), supported: true))
        XCTAssertEqual(locked.stage, .needsRecovery)
        XCTAssertFalse(WalletFiles.recordKeyExists(environment))
    }

    func testSupportedRegistrationWithoutOutputAssertsWithTheSameSalt() async throws {
        let model = try openWallet()
        let authorizer = ScriptedPasskeyAuthorizer(prf: Data(repeating: 0x11, count: 32), supported: true, createReturnsOutput: false)
        await model.addPasskeyUnlock(using: authorizer)
        XCTAssertEqual(authorizer.assertCalls, 1)
        XCTAssertEqual(authorizer.assertedSalt, authorizer.createdSalt)
        XCTAssertTrue(model.passkeyUnlockEnabled)
        XCTAssertNotNil(try WalletFiles.loadPasskeyWrap(environment))
    }

    func testUnsupportedRegistrationDoesNotAssert() async throws {
        let model = try openWallet()
        let authorizer = ScriptedPasskeyAuthorizer(prf: nil, supported: false)
        await model.addPasskeyUnlock(using: authorizer)
        XCTAssertEqual(authorizer.assertCalls, 0)
        XCTAssertFalse(model.passkeyUnlockEnabled)
        XCTAssertNil(try WalletFiles.loadPasskeyWrap(environment))
    }

    func testMismatchedCredentialIDIsRejected() async throws {
        let model = try openWallet()
        let prf = Data(repeating: 0x11, count: 32)
        let recordKey = try WalletFiles.copyRecordKey(environment)
        await model.addPasskeyUnlock(using: ScriptedPasskeyAuthorizer(prf: prf, supported: true))
        await model.assertPasskeyUnlock(using: ScriptedPasskeyAuthorizer(
            prf: prf,
            supported: true,
            assertCredentialID: Data(repeating: 0x07, count: 16)
        ))
        XCTAssertEqual(model.passkeyMessage, "This passkey does not match the one stored for this wallet. The 24-word phrase is unchanged.")
        XCTAssertEqual(try WalletFiles.copyRecordKey(environment), recordKey)
        XCTAssertEqual(model.stage, .ready)
    }

    func testRemovePasskeyUnlockDeletesTheWrap() async throws {
        let model = try openWallet()
        let prf = Data(repeating: 0x11, count: 32)
        await model.addPasskeyUnlock(using: ScriptedPasskeyAuthorizer(prf: prf, supported: true))
        model.removePasskeyUnlock()
        XCTAssertFalse(model.passkeyUnlockEnabled)
        XCTAssertEqual(
            model.passkeyMessage,
            "Passkey quick unlock was removed from this wallet. The passkey stays in the password manager. The 24-word phrase is unchanged."
        )
        XCTAssertNil(try WalletFiles.loadPasskeyWrap(environment))
        await model.addPasskeyUnlock(using: ScriptedPasskeyAuthorizer(prf: prf, supported: true))
        XCTAssertTrue(model.passkeyUnlockEnabled)
    }

    func testUnsupportedPRFDoesNotStoreAWrap() async throws {
        let model = try openWallet()
        await model.addPasskeyUnlock(using: ScriptedPasskeyAuthorizer(prf: nil, supported: false))
        XCTAssertEqual(model.stage, .ready)
        XCTAssertFalse(model.passkeyUnlockEnabled)
        XCTAssertNil(try WalletFiles.loadPasskeyWrap(environment))
        XCTAssertEqual(model.passkeyMessage, PasskeyRecordKeyWrap.unsupportedMessage)
    }

    func testSetupWithoutIDStillOpens() throws {
        _ = try openWallet()
        var object = try JSONSerialization.jsonObject(with: Data(contentsOf: environment.setupURL)) as! [String: Any]
        object.removeValue(forKey: "id")
        try JSONSerialization.data(withJSONObject: object).write(to: environment.setupURL, options: .atomic)
        let unbound: [String: String] = [
            "credentialID": Data(repeating: 1, count: 16).base64EncodedString(),
            "salt": Data(repeating: 2, count: 32).base64EncodedString(),
            "nonce": Data(repeating: 3, count: 12).base64EncodedString(),
            "ciphertext": Data(repeating: 4, count: 48).base64EncodedString(),
        ]
        try storePasskeyWrap(JSONSerialization.data(withJSONObject: unbound))

        let model = WalletModel(environment: environment)
        model.bootstrap()

        XCTAssertEqual(model.stage, .ready)
        guard case .ready(let record) = WalletFiles.readSetup(environment) else {
            XCTFail("setup was not rewritten")
            return
        }
        XCTAssertFalse(record.id.isEmpty)
        let rewritten = try JSONSerialization.jsonObject(with: Data(contentsOf: environment.setupURL)) as! [String: Any]
        XCTAssertEqual(rewritten["id"] as? String, record.id)
        XCTAssertFalse(WalletFiles.passkeyWrapExists(environment))
    }

    func testSetupWithoutIDKeepsABoundWrap() throws {
        _ = try openWallet()
        let wrapped = PasskeyWrappedRecordKey(
            credentialID: Data(repeating: 1, count: 16),
            walletID: "kept-wallet",
            salt: Data(repeating: 2, count: 32),
            nonce: Data(repeating: 3, count: 12),
            ciphertext: Data(repeating: 4, count: 48)
        )
        try WalletFiles.savePasskeyWrap(wrapped, environment)
        var object = try JSONSerialization.jsonObject(with: Data(contentsOf: environment.setupURL)) as! [String: Any]
        object.removeValue(forKey: "id")
        try JSONSerialization.data(withJSONObject: object).write(to: environment.setupURL, options: .atomic)

        let model = WalletModel(environment: environment)
        model.bootstrap()

        XCTAssertEqual(model.stage, .ready)
        XCTAssertEqual(try WalletFiles.loadPasskeyWrap(environment)?.walletID, "kept-wallet")
    }

    func testUndecodableWrapIsNotADecryptFailure() throws {
        _ = try openWallet()
        try storePasskeyWrap(Data("not-json".utf8))
        XCTAssertThrowsError(try WalletFiles.loadPasskeyWrap(environment)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "passkey_wrap")
        }
    }

    func testCorruptDatabaseIsNotADecryptFailure() throws {
        _ = try openWallet()
        let database = environment.databaseURL
        try? FileManager.default.removeItem(at: URL(fileURLWithPath: database.path + "-wal"))
        try? FileManager.default.removeItem(at: URL(fileURLWithPath: database.path + "-shm"))
        try Data("not a database".utf8).write(to: database)
        XCTAssertThrowsError(try CredentialRecordStore(environment: environment)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "store_unreadable")
        }
    }

    func testSimulatorPasskeyReportsPRFUnsupported() async throws {
        try XCTSkipUnless(PasskeyPlatform.isSimulator, "A device build presents the system passkey sheet.")
        let created = try await PlatformPasskeyAuthorizer().create(
            challenge: Data(repeating: 1, count: 32),
            userID: Data(repeating: 2, count: 32),
            displayName: "Last1 Wallet",
            prfSalt: Data(repeating: 3, count: 32)
        )
        XCTAssertFalse(created.prfSupported)
        XCTAssertNil(created.prfOutput)
    }

    private func openWallet() throws -> WalletModel {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        return model
    }

    private func walletID() -> String? {
        guard case .ready(let record) = WalletFiles.readSetup(environment) else { return nil }
        return record.id
    }

    private func wipeWalletFilesAndKeys() throws {
        let keys = SecureEnclaveKeyStore(service: environment.holderService)
        for id in try keys.holderKeyIds() {
            try keys.delete(keyId: id)
        }
        BackupKeyStore.delete(service: environment.backupService)
        WalletFiles.deleteRecordKey(environment)
        try FileManager.default.removeItem(at: environment.root)
    }

    private func storePasskeyWrap(_ data: Data) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: environment.storeService,
            kSecAttrAccount as String: PasskeyRecordKeyWrap.account,
            kSecUseDataProtectionKeychain as String: true,
        ]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        add[kSecAttrSynchronizable as String] = false
        let status = SecItemAdd(add as CFDictionary, nil)
        XCTAssertEqual(status, errSecSuccess)
    }

    private func passkeyWrapIsInHolderService() -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: environment.holderService,
            kSecAttrAccount as String: PasskeyRecordKeyWrap.account,
            kSecUseDataProtectionKeychain as String: true,
        ]
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }
}

private final class ScriptedPasskeyAuthorizer: PasskeyAuthorizing, @unchecked Sendable {
    var prf: Data?
    var supported: Bool
    var credentialID: Data
    var assertCredentialID: Data?
    var createReturnsOutput: Bool
    var assertCalls = 0
    var createdSalt: Data?
    var assertedSalt: Data?

    init(prf: Data?, supported: Bool, credentialID: Data = Data(repeating: 0x09, count: 16), assertCredentialID: Data? = nil, createReturnsOutput: Bool = true) {
        self.prf = prf
        self.supported = supported
        self.credentialID = credentialID
        self.assertCredentialID = assertCredentialID
        self.createReturnsOutput = createReturnsOutput
    }

    func create(challenge: Data, userID: Data, displayName: String, prfSalt: Data) async throws -> PasskeyCeremony {
        createdSalt = prfSalt
        return PasskeyCeremony(
            credentialID: credentialID,
            prfOutput: createReturnsOutput ? prf : nil,
            prfSupported: supported
        )
    }

    func assert(challenge: Data, credentialID: Data, prfSalt: Data) async throws -> PasskeyCeremony {
        assertCalls += 1
        assertedSalt = prfSalt
        return PasskeyCeremony(
            credentialID: assertCredentialID ?? credentialID,
            prfOutput: prf,
            prfSupported: supported && prf != nil
        )
    }
}
