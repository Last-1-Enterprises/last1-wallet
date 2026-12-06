import Security
import UIKit
import XCTest
@_spi(Testing) import Last1WalletCore
@testable import Last1Wallet

@MainActor
final class DeviceUnlockAppTests: XCTestCase {
    private var environment: WalletEnvironment!

    override func setUpWithError() throws {
        let base = try XCTUnwrap(FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first)
        environment = WalletEnvironment(
            root: base.appendingPathComponent("last1-wallet-device-unlock-tests/\(UUID().uuidString)", isDirectory: true),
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

    func testFaceIDDoesNotCreateTheWallet() async {
        let model = WalletModel(environment: environment)
        await model.addFaceIDUnlock()
        XCTAssertEqual(model.stage, .onboarding)
        XCTAssertFalse(model.faceIDUnlockEnabled)
        XCTAssertEqual(model.unlockMessage, "A 24-word recovery phrase is required before Face ID unlock can be added.")
    }

    func testFaceIDWrapsTheStoreKeyAndRejectsTheWrongWrap() async throws {
        guard #available(iOS 26.0, *) else {
            throw XCTSkip("ML-KEM-768 needs iOS 26")
        }
        let model = try openWallet()
        let recordKey = try WalletFiles.copyRecordKey(environment)
        let holders = try SecureEnclaveKeyStore(service: environment.holderService).holderKeyIds()

        await model.addFaceIDUnlock()

        XCTAssertTrue(model.faceIDUnlockEnabled)
        XCTAssertEqual(try WalletFiles.copyRecordKey(environment), recordKey)
        XCTAssertEqual(try SecureEnclaveKeyStore(service: environment.holderService).holderKeyIds(), holders)
        XCTAssertFalse(deviceUnlockIsInHolderService())
        let wrapped = try XCTUnwrap(try WalletFiles.loadDeviceUnlockWrap(environment))
        let walletID = try XCTUnwrap(self.walletID())
        XCTAssertEqual(wrapped.walletID, walletID)
        XCTAssertEqual(wrapped.algorithm, DeviceUnlock.algorithm)
        XCTAssertEqual(
            try DeviceUnlockKeyStore(service: environment.storeService).unwrapRecordKey(wrapped, walletID: walletID),
            recordKey
        )

        await model.assertFaceIDUnlock()
        XCTAssertEqual(model.unlockMessage, "Face ID matched the store key on this iPhone. It does not replace the 24-word phrase.")

        var foreign = wrapped
        foreign.walletID = "other-setup"
        try WalletFiles.saveDeviceUnlockWrap(foreign, environment)
        await model.assertFaceIDUnlock()
        XCTAssertEqual(model.unlockMessage, "Face ID did not unlock the store key. The 24-word phrase is unchanged.")
        XCTAssertEqual(try WalletFiles.copyRecordKey(environment), recordKey)
        XCTAssertTrue(WalletFiles.deviceUnlockWrapExists(environment))
    }

    func testFaceIDQuickUnlockOpensALockedWallet() async throws {
        guard #available(iOS 26.0, *) else {
            throw XCTSkip("ML-KEM-768 needs iOS 26")
        }
        let model = try openWallet()
        let recordKey = try WalletFiles.copyRecordKey(environment)
        await model.addFaceIDUnlock()
        WalletFiles.deleteRecordKey(environment)

        let locked = WalletModel(environment: environment)
        locked.bootstrap()
        XCTAssertEqual(locked.stage, .needsRecovery)
        XCTAssertTrue(locked.faceIDUnlockEnabled)

        await locked.assertFaceIDUnlock()

        XCTAssertEqual(locked.stage, .ready)
        XCTAssertEqual(try WalletFiles.copyRecordKey(environment), recordKey)
        XCTAssertEqual(
            locked.unlockMessage,
            "Face ID restored the store key on this iPhone. It does not replace the 24-word phrase, and it does not survive a lost device."
        )
    }

    func testNewSetupAndOrphanCleanupDropTheFaceIDWrap() async throws {
        guard #available(iOS 26.0, *) else {
            throw XCTSkip("ML-KEM-768 needs iOS 26")
        }
        let model = try openWallet()
        await model.addFaceIDUnlock()
        try FileManager.default.removeItem(at: environment.root)
        XCTAssertTrue(WalletFiles.deviceUnlockWrapExists(environment))
        try WalletFiles.clearOrphanKeychainItems(environment)
        XCTAssertFalse(WalletFiles.deviceUnlockWrapExists(environment))
        XCTAssertFalse(DeviceUnlockKeyStore(service: environment.storeService).keyExists())

        let again = try openWallet()
        await again.addFaceIDUnlock()
        let stale = try XCTUnwrap(try WalletFiles.loadDeviceUnlockWrap(environment))
        try wipeWalletFilesAndKeys()
        let replacement = WalletModel(environment: environment)
        try replacement.completeRecovery(phrase: try generateRecoveryPhrase())
        XCTAssertFalse(WalletFiles.deviceUnlockWrapExists(environment))
        try WalletFiles.saveDeviceUnlockWrap(stale, environment)
        WalletFiles.deleteRecordKey(environment)
        let locked = WalletModel(environment: environment)
        locked.bootstrap()
        XCTAssertEqual(locked.stage, .needsRecovery)
        await locked.assertFaceIDUnlock()
        XCTAssertEqual(locked.stage, .needsRecovery)
        XCTAssertFalse(WalletFiles.recordKeyExists(environment))
    }

    func testRemoveFaceIDUnlockDeletesTheWrap() async throws {
        guard #available(iOS 26.0, *) else {
            throw XCTSkip("ML-KEM-768 needs iOS 26")
        }
        let model = try openWallet()
        await model.addFaceIDUnlock()
        model.removeFaceIDUnlock()
        XCTAssertFalse(model.faceIDUnlockEnabled)
        XCTAssertEqual(
            model.unlockMessage,
            "Face ID unlock was removed from this iPhone. The 24-word phrase is unchanged."
        )
        XCTAssertNil(try WalletFiles.loadDeviceUnlockWrap(environment))
        XCTAssertFalse(DeviceUnlockKeyStore(service: environment.storeService).keyExists())
        await model.addFaceIDUnlock()
        XCTAssertTrue(model.faceIDUnlockEnabled)
    }

    func testLegacyPasskeyUnlockStateIsDroppedWithoutDeletingTheWallet() throws {
        let model = try openWallet()
        let recordKey = try WalletFiles.copyRecordKey(environment)
        let credential = try sampleCredential()
        try model.saveCredentials([credential])
        let backup = try Data(contentsOf: environment.backupURL)
        let wrapped = PasskeyWrappedRecordKey(
            credentialID: Data(repeating: 1, count: 16),
            walletID: try XCTUnwrap(walletID()),
            salt: Data(repeating: 2, count: 32),
            nonce: Data(repeating: 3, count: 12),
            ciphertext: Data(repeating: 4, count: 48)
        )
        try WalletFiles.savePasskeyWrap(wrapped, environment)
        try WalletFiles.saveBackupKeyWrap(
            PasskeyWrappedBackupKey(
                credentialID: Data(repeating: 5, count: 16),
                walletID: try XCTUnwrap(walletID()),
                salt: Data(repeating: 6, count: 32),
                nonce: Data(repeating: 7, count: 12),
                ciphertext: Data(repeating: 8, count: 80)
            ),
            environment
        )
        XCTAssertTrue(WalletFiles.passkeyWrapExists(environment))

        let relaunch = WalletModel(environment: environment)
        relaunch.bootstrap()

        XCTAssertEqual(relaunch.stage, .ready)
        XCTAssertFalse(WalletFiles.passkeyWrapExists(environment))
        XCTAssertNil(try WalletFiles.loadBackupKeyWrap(environment))
        XCTAssertEqual(try WalletFiles.copyRecordKey(environment), recordKey)
        XCTAssertEqual(relaunch.credentials.map(\.credentialId), [credential.credentialId])
        XCTAssertEqual(try Data(contentsOf: environment.backupURL), backup)
        XCTAssertFalse(relaunch.faceIDUnlockEnabled)
    }

    func testMissingStoreKeyWithOnlyLegacyPasskeyWrapGoesToPhraseRecovery() throws {
        _ = try openWallet()
        try WalletFiles.savePasskeyWrap(
            PasskeyWrappedRecordKey(
                credentialID: Data(repeating: 1, count: 16),
                walletID: try XCTUnwrap(walletID()),
                salt: Data(repeating: 2, count: 32),
                nonce: Data(repeating: 3, count: 12),
                ciphertext: Data(repeating: 4, count: 48)
            ),
            environment
        )
        WalletFiles.deleteRecordKey(environment)

        let locked = WalletModel(environment: environment)
        locked.bootstrap()

        XCTAssertEqual(locked.stage, .needsRecovery)
        XCTAssertFalse(locked.faceIDUnlockEnabled)
        XCTAssertFalse(WalletFiles.passkeyWrapExists(environment))
        XCTAssertTrue(WalletFiles.backupExists(environment))
        XCTAssertTrue(WalletFiles.databaseExists(environment))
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

    func testUndecodableWrapIsNotADecryptFailure() throws {
        _ = try openWallet()
        try storePasskeyWrap(Data("not-json".utf8))
        XCTAssertThrowsError(try WalletFiles.loadPasskeyWrap(environment)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "passkey_wrap")
        }
        let model = WalletModel(environment: environment)
        model.bootstrap()
        XCTAssertEqual(model.stage, .ready)
        XCTAssertFalse(WalletFiles.passkeyWrapExists(environment))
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

    func testAuthenticationPresentationAnchorIsSceneBacked() {
        let window = appPresentationAnchorOnMain()
        XCTAssertNotNil(window.windowScene)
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
        WalletFiles.deleteDeviceUnlock(environment)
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

    private func deviceUnlockIsInHolderService() -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: environment.holderService,
            kSecAttrAccount as String: DeviceUnlock.wrapAccount,
            kSecUseDataProtectionKeychain as String: true,
        ]
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }

    private func sampleCredential() throws -> StoredCredential {
        let issuer = SoftwareMLDSA65Key()
        let holder = SoftwareMLDSA65Key()
        let issued = try issueSoftwareCredential(
            issuer: issuer,
            holder: holder,
            iss: "https://example.test",
            vct: "https://example.test/vct/last1",
            statusURI: "https://example.test/status",
            claims: [("proof_of_age", .string("example"))],
            now: 1_700_000_000,
            lifetimeSeconds: 86_400
        )
        return StoredCredential(
            credentialId: issued.credentialId,
            sdJwt: issued.sdJwt,
            disclosures: issued.disclosures.map(\.disclosure),
            holderKeyId: "holder-test",
            holderBinding: "software",
            status: "valid",
            statusIndex: issued.statusIndex,
            statusURI: issued.statusURI,
            vct: "https://example.test/vct/last1",
            iss: "https://example.test",
            claims: []
        )
    }
}
