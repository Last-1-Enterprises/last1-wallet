import XCTest
@_spi(Testing) import Last1WalletCore
@testable import Last1Wallet

@MainActor
final class M24BackupStatusTests: XCTestCase {
    private var environment: WalletEnvironment!
    private var extraEnvironments: [WalletEnvironment] = []

    override func setUpWithError() throws {
        environment = Self.makeRootEnvironment()
    }

    override func tearDownWithError() throws {
        if let environment {
            WalletFiles.reset(environment)
        }
        for extra in extraEnvironments where extra.root != environment?.root {
            WalletFiles.reset(extra)
        }
        extraEnvironments = []
        environment = nil
    }

    func testBackupNudgeCoversMissingStaleAndNewCredentials() {
        let now = 1_700_000_000
        XCTAssertEqual(
            BackupHealth.nudge(savedAt: nil, savedCredentialIDs: [], currentCredentialIDs: [], now: now),
            "No backup is saved in Files yet. Save one when you can. The 24-word phrase stays the way to restore it."
        )
        XCTAssertNil(BackupHealth.nudge(savedAt: now - 10, savedCredentialIDs: ["a"], currentCredentialIDs: ["a"], now: now))
        XCTAssertEqual(
            BackupHealth.nudge(savedAt: now - 10, savedCredentialIDs: ["a"], currentCredentialIDs: ["a", "b"], now: now),
            "New credentials are not in the saved backup."
        )
        XCTAssertEqual(
            BackupHealth.nudge(savedAt: now - BackupHealth.staleAfterSeconds, savedCredentialIDs: ["a"], currentCredentialIDs: ["a"], now: now),
            "The saved backup is more than 30 days old."
        )
    }

    func testOfflineStatusRefreshKeepsTheCachedList() async throws {
        let model = try openWallet()
        let credential = try sampleCredential()
        try model.saveCredentials([credential])
        let uri = visibleStatusURI(credential)
        let fetchedAt = 1_700_000_000
        let now = fetchedAt + 90
        try model.rememberStatusList(uri: uri, token: "cached-token", fetchedAt: fetchedAt, maxAge: 30)
        let issuer = SoftwareP256Key().publicJWK
        let trust = TrustStore(keysByIssuer: [credential.iss: [issuer]])
        let refreshing = RecordingStatusRefresh()
        let message = await model.refreshHeldStatus(trust: trust, refreshing: refreshing, now: now)
        XCTAssertEqual(message, offlineStatusMessage(fetchedAt: fetchedAt, now: now))
        XCTAssertEqual(refreshing.uris, [uri])
        XCTAssertFalse(refreshing.uris.joined().contains(credential.sdJwt))
        XCTAssertFalse(refreshing.uris.joined().contains(credential.credentialId))
        XCTAssertEqual(model.statusCacheAge(uri: uri, now: now), 90)
    }

    func testPhraseRestoreMarksCredentialsForReissue() async throws {
        let phrase = try generateRecoveryPhrase()
        let source = WalletModel(environment: environment)
        try source.completeRecovery(phrase: phrase)
        let credential = try sampleCredential()
        try source.saveCredentials([credential])
        let data = try source.portableBackupData()
        let restored = WalletModel(environment: makeEnvironment())
        try restored.restorePortableBackup(data: data, phrase: phrase)
        XCTAssertEqual(restored.credentials.map(\.needsReissue), [true])
        XCTAssertEqual(restored.credentials.map(\.status), ["needs re-issue"])
        XCTAssertEqual(source.credentials.map(\.credentialId), [credential.credentialId])
        XCTAssertFalse(source.credentials[0].needsReissue)
        let request = VerifierRequest(nonce: "nonce-1", aud: "https://verifier.example.test", expiresAt: Int(Date().timeIntervalSince1970) + 60)
        do {
            _ = try await restored.present(credential: try XCTUnwrap(restored.credentials.first), disclose: [], request: request)
            XCTFail("a restored credential was presented")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "needs_reissue")
        }
    }

    func testRestoreOnAnOpenWalletLeavesCredentialsAndHolderKeys() throws {
        let phrase = try generateRecoveryPhrase()
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: phrase)
        let credential = try sampleCredential()
        try model.saveCredentials([credential])
        let keys = SecureEnclaveKeyStore(service: environment.holderService)
        let holderKeys = try keys.holderKeyIds()
        XCTAssertFalse(holderKeys.isEmpty)
        let before = model.credentials
        let data = try model.portableBackupData()
        XCTAssertThrowsError(try model.restorePortableBackup(data: data, phrase: phrase)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "wallet_exists")
        }
        XCTAssertEqual(model.credentials, before)
        XCTAssertEqual(model.stage, .ready)
        XCTAssertEqual(try keys.holderKeyIds(), holderKeys)
        XCTAssertFalse(model.credentials[0].needsReissue)
    }

    func testReissueGateUsesTheFlagNotTheStatusString() throws {
        var credential = try sampleCredential()
        credential.status = "needs re-issue"
        XCTAssertFalse(presentationBlockedForReissue(credential))
        credential.needsReissue = true
        XCTAssertTrue(presentationBlockedForReissue(credential))
        credential.needsReissue = false
        credential.holderKeyId = ""
        XCTAssertTrue(presentationBlockedForReissue(credential))
    }

    func testColdStatusRefreshKeepsTheCachedList() async throws {
        let model = WalletModel(environment: environment)
        XCTAssertEqual(model.stage, .onboarding)
        let uri = "https://example.test/status"
        let other = "https://example.test/status-other"
        let fetchedAt = 1_700_000_000
        let now = fetchedAt + 90
        try WalletFiles.saveStatusCache(
            [
                uri: StatusCacheEntry(token: "cached-token", fetchedAt: fetchedAt, maxAge: 30),
                other: StatusCacheEntry(token: "other-token", fetchedAt: fetchedAt, maxAge: 30),
            ],
            checkedAt: [uri: fetchedAt, other: fetchedAt],
            environment: environment
        )
        let issuer = SoftwareP256Key().publicJWK
        let trust = TrustStore(
            keysByIssuer: ["https://example.test": [issuer]],
            statusURIByIssuer: ["https://example.test": uri]
        )
        let refreshing = RecordingStatusRefresh()
        let message = await model.refreshHeldStatus(trust: trust, refreshing: refreshing, now: now)
        XCTAssertEqual(refreshing.uris, [uri])
        XCTAssertEqual(message, offlineStatusMessage(fetchedAt: fetchedAt, now: now))
        XCTAssertEqual(model.statusCacheAge(uri: uri, now: now), 90)
        XCTAssertEqual(model.statusCacheAge(uri: other, now: now), 90)
        let stored = WalletFiles.loadStatusCache(environment)
        XCTAssertEqual(stored.entries[uri]?.token, "cached-token")
        XCTAssertEqual(stored.entries[other]?.token, "other-token")
        XCTAssertTrue(model.credentials.isEmpty)
    }

    func testRefreshKeepsANewerDiskListOverAnOlderMemoryCopy() async throws {
        let model = WalletModel(environment: environment)
        let uri = "https://example.test/status"
        let older = 1_700_000_000
        let newer = older + 50
        try WalletFiles.saveStatusCache(
            [uri: StatusCacheEntry(token: "older-token", fetchedAt: older, maxAge: 30)],
            checkedAt: [uri: older],
            environment: environment
        )
        let issuer = SoftwareP256Key().publicJWK
        let trust = TrustStore(
            keysByIssuer: ["https://example.test": [issuer]],
            statusURIByIssuer: ["https://example.test": uri]
        )
        let refreshing = NewerDiskStatusRefresh(environment: environment, uri: uri, fetchedAt: newer)
        _ = await model.refreshHeldStatus(trust: trust, refreshing: refreshing, now: newer + 10)
        let stored = WalletFiles.loadStatusCache(environment)
        XCTAssertEqual(stored.entries[uri]?.token, "newer-token")
        XCTAssertEqual(stored.entries[uri]?.fetchedAt, newer)
        XCTAssertEqual(model.statusCacheAge(uri: uri, now: newer + 10), 10)
    }

    func testPasskeyRestoreInstallsAFreshWallet() async throws {
        let phrase = try generateRecoveryPhrase()
        let source = WalletModel(environment: environment)
        try source.completeRecovery(phrase: phrase)
        try source.saveCredentials([try sampleCredential()])
        let prf = Data(repeating: 0x41, count: 32)
        await source.addPasskeyBackupRecovery(using: ScriptedBackupAuthorizer(prf: prf))
        XCTAssertTrue(source.passkeyRecoveryEnabled)
        let data = try source.portableBackupData()
        let restored = WalletModel(environment: makeEnvironment())
        try restored.restorePortableBackup(data: data, prf: prf)
        XCTAssertEqual(restored.stage, .ready)
        XCTAssertEqual(restored.credentials.map(\.needsReissue), [true])
        XCTAssertTrue(restored.passkeyRecoveryEnabled)
        let request = VerifierRequest(nonce: "nonce-1", aud: "https://verifier.example.test", expiresAt: Int(Date().timeIntervalSince1970) + 60)
        do {
            _ = try await restored.present(credential: try XCTUnwrap(restored.credentials.first), disclose: [], request: request)
            XCTFail("a restored credential was presented")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "needs_reissue")
        }
    }

    func testStrippedOrForeignPasskeyWrapDoesNotInstallAWallet() async throws {
        let phrase = try generateRecoveryPhrase()
        let source = WalletModel(environment: environment)
        try source.completeRecovery(phrase: phrase)
        try source.saveCredentials([try sampleCredential()])
        let prf = Data(repeating: 0x41, count: 32)
        await source.addPasskeyBackupRecovery(using: ScriptedBackupAuthorizer(prf: prf))
        XCTAssertTrue(source.passkeyRecoveryEnabled)
        let data = try source.portableBackupData()
        var object = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        object["passkeyWrap"] = ["walletID": "wallet-a"]
        let stripped = try JSONSerialization.data(withJSONObject: object)
        let strippedWallet = WalletModel(environment: makeEnvironment())
        XCTAssertThrowsError(try strippedWallet.restorePortableBackup(data: stripped, prf: prf)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
        XCTAssertFalse(WalletFiles.protectsStoredWallet(strippedWallet.environment))

        var foreign = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        var wrap = try XCTUnwrap(foreign["passkeyWrap"] as? [String: Any])
        wrap["ciphertext"] = Data(repeating: 0x01, count: 32).base64URLEncodedString()
        foreign["passkeyWrap"] = wrap
        let foreignData = try JSONSerialization.data(withJSONObject: foreign)
        let foreignWallet = WalletModel(environment: makeEnvironment())
        XCTAssertThrowsError(try foreignWallet.restorePortableBackup(data: foreignData, prf: prf)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
        XCTAssertFalse(WalletFiles.protectsStoredWallet(foreignWallet.environment))
        XCTAssertNil(try? WalletFiles.loadBackupKeyWrap(foreignWallet.environment))
    }

    func testPortableRestoreRefusesAVersionOneBundle() throws {
        let phrase = try generateRecoveryPhrase()
        let bundle = try exportBackup(credentials: [], exportedAt: 1_700_000_000, key: .bip39(phrase: phrase))
        let data = try JSONSerialization.data(withJSONObject: backupBundleObject(bundle))
        let model = WalletModel(environment: makeEnvironment())
        XCTAssertThrowsError(try model.restorePortableBackup(data: data, phrase: phrase)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
        XCTAssertFalse(WalletFiles.databaseExists(model.environment))
    }

    func testPasskeyRecoveryUnwrapsTheBackupSeed() async throws {
        let phrase = try generateRecoveryPhrase()
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: phrase)
        let prf = Data(repeating: 0x41, count: 32)
        await model.addPasskeyBackupRecovery(using: ScriptedBackupAuthorizer(prf: prf))
        XCTAssertTrue(model.passkeyRecoveryEnabled)
        let data = try model.portableBackupData()
        let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        let bundle = try parsePortableBackup(object)
        let wrap = try XCTUnwrap(bundle.passkeyWrap)
        guard case .ready(let record) = WalletFiles.readSetup(environment) else {
            return XCTFail("missing setup")
        }
        let seed = try unwrapBackupKey(wrap, prf: prf, walletID: record.id)
        XCTAssertEqual(seed, try BackupKeyStore.load(service: environment.backupService))
        XCTAssertNotEqual(PasskeyBackupKeyWrap.info, PasskeyRecordKeyWrap.info)
    }

    private func openWallet() throws -> WalletModel {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        return model
    }

    private func makeEnvironment() -> WalletEnvironment {
        let created = Self.makeRootEnvironment()
        extraEnvironments.append(created)
        return created
    }

    nonisolated private static func makeRootEnvironment() -> WalletEnvironment {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        return WalletEnvironment(
            root: base.appendingPathComponent("last1-wallet-m24-tests/\(UUID().uuidString)", isDirectory: true),
            holderService: "last1.wallet.test.holder.\(UUID().uuidString)",
            storeService: "last1.wallet.test.store.\(UUID().uuidString)",
            backupService: "last1.wallet.test.backup.\(UUID().uuidString)"
        )
    }

    private func sampleCredential() throws -> StoredCredential {
        let issuer = SoftwareP256Key()
        let holder = SoftwareP256Key()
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

private final class NewerDiskStatusRefresh: StatusListRefreshing, @unchecked Sendable {
    let environment: WalletEnvironment
    let uri: String
    let fetchedAt: Int

    init(environment: WalletEnvironment, uri: String, fetchedAt: Int) {
        self.environment = environment
        self.uri = uri
        self.fetchedAt = fetchedAt
    }

    func refresh(uri: String, keys: [PublicJWK], now: Int) async throws -> StatusCacheEntry {
        try WalletFiles.saveStatusCache(
            [self.uri: StatusCacheEntry(token: "newer-token", fetchedAt: fetchedAt, maxAge: 30)],
            checkedAt: [self.uri: fetchedAt],
            environment: environment
        )
        throw URLError(.notConnectedToInternet)
    }
}

private final class RecordingStatusRefresh: StatusListRefreshing, @unchecked Sendable {
    var uris: [String] = []

    func refresh(uri: String, keys: [PublicJWK], now: Int) async throws -> StatusCacheEntry {
        uris.append(uri)
        throw URLError(.notConnectedToInternet)
    }
}

private final class ScriptedBackupAuthorizer: PasskeyAuthorizing, @unchecked Sendable {
    var prf: Data

    init(prf: Data) {
        self.prf = prf
    }

    func create(challenge: Data, userID: Data, displayName: String, prfSalt: Data) async throws -> PasskeyCeremony {
        PasskeyCeremony(credentialID: Data(repeating: 0x09, count: 16), prfOutput: prf, prfSupported: true)
    }

    func assert(challenge: Data, credentialID: Data, prfSalt: Data) async throws -> PasskeyCeremony {
        PasskeyCeremony(credentialID: credentialID, prfOutput: prf, prfSupported: true)
    }
}

final class WalletScreenMessageTests: XCTestCase {
    func testHolderKeyCodesBecomeSigningKeyCopyWithoutChangingTheError() {
        let cases: [(WalletError, String)] = [
            (
                WalletError(code: "malformed", message: "holder keys require user presence"),
                "A signing key needs you to confirm on this device."
            ),
            (
                WalletError(code: "keychain", message: "could not delete the holder key (-1)"),
                "The signing key could not be used on this device."
            ),
            (
                WalletError(code: "keychain", message: "could not list holder keys (-1)"),
                "The signing key could not be used on this device."
            ),
            (
                WalletError(code: "keychain", message: "could not store the holder key (-1)"),
                "The signing key could not be used on this device."
            ),
            (
                WalletError(code: "not_found", message: "holder key is not in the keychain"),
                "The signing key is not on this device."
            ),
            (
                WalletError(code: "holder_key_reused", message: "restore reused the credential's original holder key"),
                "Restore tried to reuse the original signing key. Each credential needs a new signing key."
            ),
        ]
        let fallback = "Something went wrong. Try again."
        for (error, expected) in cases {
            let before = error
            XCTAssertEqual(walletScreenMessage(error, fallback: fallback), expected)
            XCTAssertEqual(error.code, before.code)
            XCTAssertEqual(error.message, before.message)
            XCTAssertNotEqual(expected, error.message)
        }
    }

    func testPlainAppCopyStaysAndRawCoreCopyUsesTheFallback() {
        let plain = WalletError(code: "keychain", message: "The signing keys could not be read.")
        XCTAssertEqual(
            walletScreenMessage(plain, fallback: "Something went wrong. Try again."),
            "The signing keys could not be read."
        )
        let raw = WalletError(code: "decrypt_failed", message: "backup could not be opened")
        XCTAssertEqual(
            walletScreenMessage(raw, fallback: "The backup could not be opened."),
            "The backup could not be opened."
        )
        let other = NSError(domain: "test", code: 1)
        XCTAssertEqual(
            walletScreenMessage(other, fallback: "Could not add a test credential."),
            "Could not add a test credential."
        )
    }
}
