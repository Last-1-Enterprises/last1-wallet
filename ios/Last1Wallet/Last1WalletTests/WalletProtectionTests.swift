import Foundation
import Security
import AuthenticationServices
import UIKit
import XCTest
@_spi(Testing) import Last1WalletCore
@testable import Last1Wallet

@MainActor
final class WalletProtectionTests: XCTestCase {
    private var environment: WalletEnvironment!

    override func setUpWithError() throws {
        let base = try XCTUnwrap(FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first)
        environment = WalletEnvironment(
            root: base.appendingPathComponent("last1-wallet-tests/\(UUID().uuidString)", isDirectory: true),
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

    func testPastedRecoveryPhraseMatchesTheOriginal() throws {
        let phrase = try generateRecoveryPhrase()
        let words = phrase.split(separator: " ").map(String.init)
        XCTAssertEqual(plainRecoveryPhrase(phrase), phrase)
        let numbered = words.enumerated().map { "\($0.offset + 1). \($0.element.capitalized)" }.joined(separator: "\n")
        XCTAssertEqual(plainRecoveryPhrase(numbered), phrase)
        XCTAssertEqual(plainRecoveryPhrase("  " + words.joined(separator: "\n") + "\n"), phrase)
        XCTAssertEqual(try bip39BackupSeed(phrase: plainRecoveryPhrase(numbered)), try bip39BackupSeed(phrase: phrase))
        XCTAssertEqual(plainRecoveryPhrase("1. 2. 3."), "")
    }

    func testRecoveryPictureHoldsEveryWord() throws {
        let words = try generateRecoveryPhrase().split(separator: " ").map(String.init)
        let made = Date(timeIntervalSince1970: 1_800_000_000)
        let picture = RecoveryPicture.png(words: words, made: made)
        let image = try XCTUnwrap(UIImage(data: picture))
        XCTAssertEqual(image.size.width * image.scale, 1170)
        XCTAssertEqual(image.size.height * image.scale, 1920)
        XCTAssertEqual(RecoveryPicture.png(words: words, made: made), picture)
        // Changing any one word changes the picture, so none is left out.
        for index in words.indices {
            var changed = words
            changed[index] = "zzzzzzzz"
            XCTAssertNotEqual(RecoveryPicture.png(words: changed, made: made), picture, "word \(index + 1) is not in the picture")
        }
    }

    func testSafariLinksAreNotStorefronts() {
        let urls = WalletLinks.safariPages
        XCTAssertEqual(urls.map(\.absoluteString), [
            "https://auth.last1.id/settings/delete-account?client=last1-wallet",
        ])
        XCTAssertEqual(WalletLinks.privacyMetadata.absoluteString, "https://last1.id/privacy#wallet")
        XCTAssertEqual(WalletLinks.termsMetadata.absoluteString, "https://last1.id/terms")
        XCTAssertEqual(WalletLinks.supportMetadata.absoluteString, "https://last1.id/support")
        // Shared to the person's computer, never opened on the phone.
        XCTAssertEqual(WalletLinks.chromeExtension.absoluteString, "https://chromewebstore.google.com/detail/aecblbpmnjljhoacajkkkofenmkneapc")
        XCTAssertFalse(urls.contains(WalletLinks.chromeExtension))
        for url in urls {
            let text = url.absoluteString.lowercased()
            XCTAssertFalse(text.contains("pricing"), url.absoluteString)
            XCTAssertFalse(text.contains("/plans"), url.absoluteString)
            XCTAssertFalse(text.contains("billing"), url.absoluteString)
            XCTAssertFalse(text.contains("subscribe"), url.absoluteString)
            XCTAssertFalse(text.contains("checkout"), url.absoluteString)
        }
    }

    func testWalletLegalCopyHasNoStorefront() {
        for page in [WalletLegalPage.privacy, .terms, .support] {
            let text = walletLegalParagraphs(page).joined(separator: " ").lowercased()
            XCTAssertFalse(text.contains("pricing"), page.rawValue)
            XCTAssertFalse(text.contains("subscribe"), page.rawValue)
            XCTAssertFalse(text.contains("upgrade"), page.rawValue)
            XCTAssertFalse(text.contains("billing"), page.rawValue)
            XCTAssertFalse(text.contains("premium"), page.rawValue)
            XCTAssertFalse(text.contains("checkout"), page.rawValue)
            XCTAssertFalse(text.contains("$"), page.rawValue)
            XCTAssertFalse(text.contains("human_verified"), page.rawValue)
            XCTAssertFalse(text.contains("identity_proofed"), page.rawValue)
        }
        XCTAssertTrue(walletLegalParagraphs(.terms).joined(separator: " ").contains("Last1 Wallet is free"))
    }

    func testAppSourcesHaveNoPaidContentSurfaces() throws {
        let iosRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let repoRoot = iosRoot.deletingLastPathComponent().deletingLastPathComponent()
        var files: [URL] = []
        files += try swiftFiles(under: iosRoot.appendingPathComponent("Last1Wallet"))
        files += try swiftFiles(under: iosRoot.appendingPathComponent("Last1PasskeyProvider"))
        files += try swiftFiles(under: iosRoot.appendingPathComponent("Passkeys"))
        files += try swiftFiles(under: repoRoot.appendingPathComponent("swift/Last1WalletCore/Sources"))
            .filter { $0.lastPathComponent != "BIP39Wordlist.swift" }
        XCTAssertFalse(files.isEmpty)

        let uiPhrases = [
            "Government ID checked",
            "Human verified",
            "last1.id/pricing",
            "last1.id/plans",
            "or ID at last1.id",
            "verified email",
        ]
        let forbidden = try NSRegularExpression(
            pattern: #"(\bsubscribe\b|\bsubscription\b|\bupgrade\b|/billing|in-app purchase|\bpricing\b|\bpremium\b|\bplans?\b)"#,
            options: [.caseInsensitive]
        )
        let paidClaim = try NSRegularExpression(pattern: #"\b(identity_proofed|human_verified)\b"#)
        var failures: [String] = []
        for file in files {
            let text = try String(contentsOf: file, encoding: .utf8)
            let path = file.path
            for phrase in uiPhrases where text.contains(phrase) {
                failures.append("\(path): \(phrase)")
            }
            if file.lastPathComponent != "CredentialCodec.swift" {
                forbidden.enumerateMatches(in: text, range: NSRange(text.startIndex..., in: text)) { match, _, _ in
                    guard let match, let range = Range(match.range, in: text) else { return }
                    failures.append("\(path): \(text[range])")
                }
            }
            if file.lastPathComponent == "CredentialCodec.swift" { continue }
            paidClaim.enumerateMatches(in: text, range: NSRange(text.startIndex..., in: text)) { match, _, _ in
                guard let match, let range = Range(match.range, in: text) else { return }
                failures.append("\(path): \(text[range])")
            }
        }
        XCTAssertEqual(failures, [], failures.joined(separator: "\n"))
    }

    private func swiftFiles(under root: URL) throws -> [URL] {
        guard FileManager.default.fileExists(atPath: root.path) else { return [] }
        let enumerator = FileManager.default.enumerator(
            at: root,
            includingPropertiesForKeys: [.isRegularFileKey],
            options: [.skipsHiddenFiles]
        )
        var files: [URL] = []
        while let url = enumerator?.nextObject() as? URL {
            if url.pathExtension == "swift" {
                files.append(url)
            }
        }
        return files
    }

    func testOAuthClientIDIsTheSlugFromTheBuiltApp() throws {
        let bundle = Bundle(for: WalletModel.self)
        let raw = try XCTUnwrap(bundle.object(forInfoDictionaryKey: "Last1OAuthClientID") as? String)
        XCTAssertEqual(raw, "last1-wallet")
        XCTAssertEqual(Last1OAuthClient.clientID(configured: raw), Last1OAuthClient.defaultClientID)
        XCTAssertNil(UUID(uuidString: raw))
        // Only two-factor setup links. OAuth never comes back on a custom scheme.
        let types = try XCTUnwrap(bundle.object(forInfoDictionaryKey: "CFBundleURLTypes") as? [[String: Any]])
        XCTAssertEqual(types.flatMap { $0["CFBundleURLSchemes"] as? [String] ?? [] }, ["otpauth"])
        let model = WalletModel(environment: environment)
        model.redeemAuthorization = { _, _ in }
        XCTAssertEqual(model.oauthClientID, "last1-wallet")
        let stray = URL(string: "https://wallet.last1.id/oauth/callback?code=1&state=none")!
        model.receiveAuthorizationCallback(stray)
        XCTAssertEqual(model.callbackAcceptCount, 0)
        XCTAssertFalse(model.authorizationReturned)
        let pending = model.prepareIssuerAuthorization()
        model.receiveAuthorizationCallback(URL(string: "https://example.test/oauth/callback?code=1&state=\(pending.state)")!)
        XCTAssertEqual(model.callbackAcceptCount, 0)
        let callback = try XCTUnwrap(URL(string: Last1OAuthClient.redirectURI + "?code=1&state=\(pending.state)"))
        model.receiveAuthorizationCallback(callback)
        XCTAssertEqual(model.callbackAcceptCount, 1)
        XCTAssertFalse(model.authorizationReturned)
        model.receiveAuthorizationCallback(callback)
        XCTAssertEqual(model.callbackAcceptCount, 1)
        let again = model.prepareIssuerAuthorization()
        model.receiveAuthorizationCallback(URL(string: Last1OAuthClient.redirectURI + "?error=access_denied&state=\(again.state)")!)
        XCTAssertEqual(model.callbackAcceptCount, 1)
        XCTAssertEqual(model.authorizationMessage, "Sign-in was cancelled.")
    }

    func testClosingTheSignInSheetKeepsTheEmailLinkUsable() throws {
        let model = WalletModel(environment: environment)
        model.redeemAuthorization = { _, _ in }
        let pending = model.prepareIssuerAuthorization()
        let closed = NSError(
            domain: ASWebAuthenticationSessionError.errorDomain,
            code: ASWebAuthenticationSessionError.canceledLogin.rawValue
        )
        model.completeIssuerSession(callbackURL: nil, error: closed)
        XCTAssertEqual(model.authorizationMessage, WalletModel.sheetClosedMessage)
        XCTAssertFalse(model.issuanceInFlight)
        // The emailed link finishes in another browser and returns through the universal link.
        let callback = try XCTUnwrap(URL(string: Last1OAuthClient.redirectURI + "?code=late&state=\(pending.state)"))
        model.receiveAuthorizationCallback(callback)
        XCTAssertEqual(model.callbackAcceptCount, 1)
        XCTAssertNil(model.authorizationMessage)
        // A cancel from the sheet after the callback was used changes nothing.
        model.completeIssuerSession(callbackURL: nil, error: closed)
        XCTAssertNil(model.authorizationMessage)
        XCTAssertEqual(model.callbackAcceptCount, 1)
    }

    func testSheetRefusedByIOSIsAFailureNotACancel() throws {
        let model = WalletModel(environment: environment)
        model.redeemAuthorization = { _, _ in }
        let pending = model.prepareIssuerAuthorization()
        let refused = NSError(
            domain: ASWebAuthenticationSessionError.errorDomain,
            code: ASWebAuthenticationSessionError.canceledLogin.rawValue,
            userInfo: [NSLocalizedFailureReasonErrorKey: "Using HTTPS callbacks requires Associated Domains using the webcredentials service type for wallet.last1.id."]
        )
        XCTAssertFalse(WalletModel.isUserCancel(refused))
        model.completeIssuerSession(callbackURL: nil, error: refused)
        XCTAssertEqual(model.authorizationMessage, "Sign-in could not be completed.")
        XCTAssertFalse(model.issuanceInFlight)
        // The refused attempt is cleared, so its state is not accepted later.
        let late = try XCTUnwrap(URL(string: Last1OAuthClient.redirectURI + "?code=late&state=\(pending.state)"))
        model.receiveAuthorizationCallback(late)
        XCTAssertEqual(model.callbackAcceptCount, 0)
    }

    func testDisplayStatusLabelsAnUncheckedCredential() {
        XCTAssertEqual(displayStatus("not_checked"), "not checked")
        XCTAssertEqual(displayStatus("unchecked"), "not checked")
        XCTAssertEqual(displayStatus("valid"), "valid")
    }

    func testIdentityClaimStateHidesTrueAndFalse() {
        XCTAssertEqual(IdentityClaimState("true"), .confirmed)
        XCTAssertEqual(IdentityClaimState("TRUE"), .confirmed)
        XCTAssertEqual(IdentityClaimState("false"), .notConfirmed)
        XCTAssertEqual(IdentityClaimState("False"), .notConfirmed)
        XCTAssertEqual(IdentityClaimState("veteran"), .value("veteran"))
        XCTAssertEqual(identityClaimLabel("email_verified"), "Email verified")
        XCTAssertEqual(identityClaimLabel("phone_verified"), "Phone verified")
        XCTAssertEqual(identityClaimLabel("profile_completed"), "Profile completed")
        XCTAssertEqual(identityClaimLabel("veteran_status"), "Veteran status")
        XCTAssertEqual(identityClaimLabel("human_verified"), "human_verified")
        XCTAssertEqual(identityClaimLabel("identity_proofed"), "identity_proofed")
        XCTAssertEqual(identityClaimLabel("custom_claim"), "custom_claim")
        XCTAssertEqual(identityClaimSymbol("email_verified"), "envelope.fill")
        XCTAssertEqual(identityClaimSymbol("phone_verified"), "phone.fill")
        XCTAssertEqual(identityClaimSymbol("profile_completed"), "list.bullet.clipboard.fill")
        XCTAssertEqual(identityClaimSymbol("veteran_status"), "medal.fill")
        XCTAssertEqual(identityClaimSymbol("human_verified"), "checkmark.seal.fill")
        XCTAssertEqual(identityClaimSymbol("identity_proofed"), "checkmark.seal.fill")
        XCTAssertEqual(identityClaimSymbol("custom_claim"), "checkmark.seal.fill")
        XCTAssertTrue(walletWithholdsPaidClaim("human_verified"))
        XCTAssertTrue(walletWithholdsPaidClaim("identity_proofed"))
        XCTAssertTrue(walletWithholdsPaidClaim("last1_verified"))
        XCTAssertTrue(walletWithholdsPaidClaim("plan"))
        XCTAssertTrue(walletWithholdsPaidClaim("tier"))
        XCTAssertTrue(walletWithholdsPaidClaim("subscription"))
        XCTAssertTrue(walletWithholdsPaidClaim("premium"))
        XCTAssertTrue(walletWithholdsPaidClaim("app_plan"))
        XCTAssertFalse(walletWithholdsPaidClaim("email_verified"))
        XCTAssertFalse(walletWithholdsPaidClaim("explanation"))
        XCTAssertFalse(walletWithholdsPaidClaim("veteran_status"))
        XCTAssertTrue(walletShowsIdentityClaim("email_verified"))
        XCTAssertTrue(walletShowsIdentityClaim("phone_verified"))
        XCTAssertTrue(walletShowsIdentityClaim("profile_completed"))
        XCTAssertTrue(walletShowsIdentityClaim("veteran_status"))
        XCTAssertFalse(walletShowsIdentityClaim("human_verified"))
        XCTAssertFalse(walletShowsIdentityClaim("identity_proofed"))
        XCTAssertFalse(walletShowsIdentityClaim("last1_verified"))
        XCTAssertFalse(walletShowsIdentityClaim("plan"))
        XCTAssertFalse(walletShowsIdentityClaim("custom_claim"))
        let mixed = [
            StoredClaim(name: "email_verified", value: "true"),
            StoredClaim(name: "human_verified", value: "true"),
            StoredClaim(name: "identity_proofed", value: "true"),
            StoredClaim(name: "last1_verified", value: "true"),
            StoredClaim(name: "plan", value: "verified"),
            StoredClaim(name: "veteran_status", value: "true"),
            StoredClaim(name: "custom_claim", value: "x"),
        ]
        XCTAssertEqual(freeIdentityClaims(mixed).map(\.name), ["email_verified", "veteran_status", "custom_claim"])
        XCTAssertEqual(walletIdentityClaims(mixed).map(\.name), ["email_verified", "veteran_status"])
        XCTAssertEqual(freeIdentityDisclose(["email_verified", "human_verified", "identity_proofed", "plan"]), ["email_verified"])
        XCTAssertEqual(walletIdentityDisclose(["email_verified", "human_verified", "custom_claim"]), ["email_verified"])
        let claim = StoredClaim(name: "email_verified", value: "true")
        XCTAssertEqual("identity.claim.\(claim.name)", "identity.claim.email_verified")
    }

    func testUnreadableSetupDoesNotStartOverOrWipeCredentials() throws {
        let model = WalletModel(environment: environment)
        let phrase = try generateRecoveryPhrase()
        try model.completeRecovery(phrase: phrase)
        let credential = try sampleCredential(status: "not_checked")
        try model.saveCredentials([credential])
        try Data("{".utf8).write(to: environment.setupURL, options: .atomic)

        let relaunch = WalletModel(environment: environment)
        relaunch.bootstrap()
        XCTAssertEqual(relaunch.stage, .needsRecovery)
        XCTAssertThrowsError(try relaunch.completeRecovery(phrase: try generateRecoveryPhrase())) { error in
            XCTAssertEqual((error as? WalletError)?.code, "wallet_exists")
        }
        let loaded = try CredentialRecordStore(environment: environment).load()
        XCTAssertEqual(loaded.map(\.credentialId), [credential.credentialId])
        let backup = try relaunch.readBackupBundle()
        let restored = try decryptBackup(bundle: backup, key: .bip39(phrase: phrase))
        XCTAssertEqual(restored.credentials.map(\.credentialId), [credential.credentialId])
    }

    func testLoadFailureDoesNotReplaceTheStore() throws {
        let phrase = try generateRecoveryPhrase()
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: phrase)
        let credential = try sampleCredential(status: "valid")
        try model.saveCredentials([credential])
        let store = try EncryptedCredentialStore(directory: environment.storeDirectory, service: environment.storeService)
        try store.corruptRecordForTesting(id: CredentialRecordStore.recordID)

        let relaunch = WalletModel(environment: environment)
        relaunch.bootstrap()
        XCTAssertEqual(relaunch.stage, .needsRecovery)
        XCTAssertThrowsError(try relaunch.completeRecovery(phrase: try generateRecoveryPhrase())) { error in
            XCTAssertEqual((error as? WalletError)?.code, "wallet_exists")
        }
        XCTAssertTrue(WalletFiles.recordKeyExists(environment))
        if let loaded = try? CredentialRecordStore(environment: environment).load() {
            XCTAssertEqual(loaded.map(\.credentialId), [credential.credentialId])
        }
        let backup = try decryptBackup(bundle: try relaunch.readBackupBundle(), key: .bip39(phrase: phrase))
        XCTAssertEqual(backup.credentials.map(\.credentialId), [credential.credentialId])
    }

    func testMissingSetupWithAnExistingRecordKeyDoesNotOnboard() throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        let credential = try sampleCredential(status: "valid")
        try model.saveCredentials([credential])
        try FileManager.default.removeItem(at: environment.setupURL)

        let relaunch = WalletModel(environment: environment)
        relaunch.bootstrap()
        XCTAssertEqual(relaunch.stage, .needsRecovery)
        XCTAssertThrowsError(try relaunch.completeRecovery(phrase: try generateRecoveryPhrase())) { error in
            XCTAssertEqual((error as? WalletError)?.code, "wallet_exists")
        }
        let loaded = try CredentialRecordStore(environment: environment).load()
        XCTAssertEqual(loaded.map(\.credentialId), [credential.credentialId])
    }

    func testEraseWalletRemovesEverythingAndAllowsANewSetup() throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        try model.saveCredentials([try sampleCredential(status: "not_checked")])
        XCTAssertEqual(model.stage, .ready)
        XCTAssertTrue(WalletFiles.protectsStoredWallet(environment))
        XCTAssertTrue(WalletFiles.recordKeyExists(environment))
        XCTAssertTrue(BackupKeyStore.exists(service: environment.backupService))
        XCTAssertGreaterThan(holderKeyCount(service: environment.holderService), 0)

        model.eraseWallet()

        XCTAssertEqual(model.stage, .onboarding)
        XCTAssertTrue(model.credentials.isEmpty)
        XCTAssertTrue(model.identityBatches.isEmpty)
        XCTAssertFalse(WalletFiles.protectsStoredWallet(environment))
        XCTAssertFalse(WalletFiles.recordKeyExists(environment))
        XCTAssertFalse(WalletFiles.deviceUnlockWrapExists(environment))
        XCTAssertFalse(BackupKeyStore.exists(service: environment.backupService))
        XCTAssertEqual(holderKeyCount(service: environment.holderService), 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: environment.root.path))

        let fresh = WalletModel(environment: environment)
        fresh.bootstrap()
        XCTAssertEqual(fresh.stage, .onboarding)
        try fresh.completeRecovery(phrase: try generateRecoveryPhrase())
        XCTAssertEqual(fresh.stage, .ready)
    }

    func testBackupRestoresCredentialsAddedAfterSetup() throws {
        let phrase = try generateRecoveryPhrase()
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: phrase)
        let empty = try decryptBackup(bundle: try model.readBackupBundle(), key: .bip39(phrase: phrase))
        XCTAssertTrue(empty.credentials.isEmpty)

        let credential = try sampleCredential(status: "not_checked")
        try model.saveCredentials([credential])

        let bundle = try model.readBackupBundle()
        XCTAssertEqual(bundle.ikm, "bip39")
        let fromPhrase = try decryptBackup(bundle: bundle, key: .bip39(phrase: phrase))
        XCTAssertEqual(fromPhrase.credentials.map(\.credentialId), [credential.credentialId])
        XCTAssertEqual(fromPhrase.credentials.first?.sdJwt, credential.sdJwt)
        let seed = try BackupKeyStore.load(service: environment.backupService)
        XCTAssertEqual(seed, try bip39BackupSeed(phrase: phrase))
        XCTAssertNotEqual(seed, Data(phrase.utf8))
        let fromSeed = try decryptBackup(bundle: bundle, key: .bip39Seed(seed))
        XCTAssertEqual(fromSeed.credentials.map(\.credentialId), [credential.credentialId])
        let restored = try restoreBackup(bundle: bundle, key: .bip39Seed(seed)) {
            SoftwareMLDSA65Key().publicJWK
        }
        XCTAssertEqual(restored.map(\.credential.credentialId), [credential.credentialId])
        XCTAssertEqual(restored.first?.needsReissue, true)

        let file = try Data(contentsOf: environment.backupURL)
        XCTAssertFalse(file.contains(Data(phrase.utf8)))
        let attributes = try BackupKeyStore.attributes(service: environment.backupService)
        XCTAssertEqual(
            attributes[kSecAttrAccessible as String] as? String,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String
        )
        let synchronizable = attributes[kSecAttrSynchronizable as String]
        if let number = synchronizable as? NSNumber {
            XCTAssertFalse(number.boolValue)
        } else if let flag = synchronizable as? Bool {
            XCTAssertFalse(flag)
        } else {
            XCTFail("backup key did not report whether it is synchronizable")
        }
        let database = try environment.databaseURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
        let exported = try environment.backupURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
        XCTAssertEqual(database.isExcludedFromBackup, true)
        XCTAssertEqual(exported.isExcludedFromBackup, false)
        XCTAssertNotEqual(environment.backupURL.deletingLastPathComponent().path, environment.storeDirectory.path)
    }

    func testBundleAloneGoesToRecoveryAndStaysByteIdentical() throws {
        let original = Data("restored-backup-bundle".utf8)
        try plantBundle(original)
        let model = WalletModel(environment: environment)
        model.bootstrap()
        XCTAssertEqual(model.stage, .needsRecovery)
        XCTAssertEqual(try Data(contentsOf: environment.backupURL), original)
        model.setupFailureAfterHolderKey = WalletError(code: "malformed", message: "must not run")
        XCTAssertThrowsError(try model.completeRecovery(phrase: try generateRecoveryPhrase())) { error in
            XCTAssertEqual((error as? WalletError)?.code, "wallet_exists")
        }
        XCTAssertEqual(try Data(contentsOf: environment.backupURL), original)
        XCTAssertThrowsError(try WalletFiles.writeBackup(emptyBundle(), environment: environment, mode: .createNew)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "wallet_exists")
        }
        XCTAssertEqual(try Data(contentsOf: environment.backupURL), original)
    }

    func testFailedSetupLeavesAPreexistingBundleUntouched() throws {
        let original = Data("preexisting-backup-bundle".utf8)
        try plantBundle(original)
        try BackupKeyStore.save(seed: Data(repeating: 9, count: 64), service: environment.backupService)
        let model = WalletModel(environment: environment)
        model.setupFailureAfterHolderKey = WalletError(code: "malformed", message: "must not run")
        XCTAssertThrowsError(try model.completeRecovery(phrase: try generateRecoveryPhrase())) { error in
            XCTAssertEqual((error as? WalletError)?.code, "wallet_exists")
        }
        XCTAssertEqual(try Data(contentsOf: environment.backupURL), original)
        XCTAssertEqual(try BackupKeyStore.load(service: environment.backupService), Data(repeating: 9, count: 64))
        model.bootstrap()
        XCTAssertEqual(model.stage, .needsRecovery)
        XCTAssertEqual(try Data(contentsOf: environment.backupURL), original)
    }

    func testReinstallClearsOrphanKeychainItemsAndOnboards() throws {
        try plantRecordKey()
        let keys = SecureEnclaveKeyStore(service: environment.holderService)
        _ = try keys.generateSigningKey(requireUserPresence: true)
        try BackupKeyStore.save(seed: Data(repeating: 4, count: 64), service: environment.backupService)
        XCTAssertFalse(WalletFiles.protectsStoredWallet(environment))

        let model = WalletModel(environment: environment)
        model.bootstrap()
        XCTAssertEqual(model.stage, .onboarding)
        XCTAssertFalse(WalletFiles.recordKeyExists(environment))
        XCTAssertEqual(holderKeyCount(service: environment.holderService), 0)
        XCTAssertFalse(BackupKeyStore.exists(service: environment.backupService))
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        XCTAssertEqual(model.stage, .ready)
    }

    func testOrphanCleanupRefusesWhenADatabaseExists() throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        let credential = try sampleCredential(status: "valid")
        try model.saveCredentials([credential])
        let seed = try BackupKeyStore.load(service: environment.backupService)
        try FileManager.default.removeItem(at: environment.setupURL)
        try FileManager.default.removeItem(at: environment.backupURL)
        XCTAssertTrue(WalletFiles.databaseExists(environment))
        XCTAssertFalse(WalletFiles.backupExists(environment))

        let relaunch = WalletModel(environment: environment)
        relaunch.bootstrap()
        XCTAssertEqual(relaunch.stage, .needsRecovery)
        XCTAssertThrowsError(try WalletFiles.clearOrphanKeychainItems(environment)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "wallet_exists")
        }
        XCTAssertTrue(WalletFiles.recordKeyExists(environment))
        XCTAssertEqual(try BackupKeyStore.load(service: environment.backupService), seed)
        let loaded = try CredentialRecordStore(environment: environment).load()
        XCTAssertEqual(loaded.map(\.credentialId), [credential.credentialId])
    }

    func testBundleWithKeychainItemsIsNotCleared() throws {
        let original = Data("bundle-with-keychain".utf8)
        try plantBundle(original)
        try plantRecordKey()
        _ = try SecureEnclaveKeyStore(service: environment.holderService).generateSigningKey(requireUserPresence: true)
        let seed = Data(repeating: 5, count: 64)
        try BackupKeyStore.save(seed: seed, service: environment.backupService)

        let model = WalletModel(environment: environment)
        model.bootstrap()
        XCTAssertEqual(model.stage, .needsRecovery)
        XCTAssertThrowsError(try WalletFiles.clearOrphanKeychainItems(environment)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "wallet_exists")
        }
        XCTAssertEqual(try Data(contentsOf: environment.backupURL), original)
        XCTAssertTrue(WalletFiles.recordKeyExists(environment))
        XCTAssertEqual(holderKeyCount(service: environment.holderService), 1)
        XCTAssertEqual(try BackupKeyStore.load(service: environment.backupService), seed)
    }

    func testBackupKeySaveDoesNotReplaceAnExistingItem() throws {
        let original = Data(repeating: 3, count: 64)
        try BackupKeyStore.save(seed: original, service: environment.backupService)
        XCTAssertThrowsError(try BackupKeyStore.save(seed: Data(repeating: 8, count: 64), service: environment.backupService)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "wallet_exists")
        }
        XCTAssertEqual(try BackupKeyStore.load(service: environment.backupService), original)
    }

    func testBackupTempIsProtectedAndLaunchRemovesStaleTemps() throws {
        try FileManager.default.createDirectory(at: environment.exportDirectory, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: environment.storeDirectory, withIntermediateDirectories: true)
        let kept = Data("kept-bundle".utf8)
        try kept.write(to: environment.backupURL, options: .atomic)
        let staleExport = environment.exportDirectory.appendingPathComponent(".backup-bundle.old.json")
        let staleStore = environment.storeDirectory.appendingPathComponent(".backup-bundle.old.json")
        try Data("stale".utf8).write(to: staleExport)
        try Data("stale".utf8).write(to: staleStore)
        let temp = try WalletFiles.makeProtectedTemp(in: environment.storeDirectory)
        let values = try temp.resourceValues(forKeys: [.isExcludedFromBackupKey])
        XCTAssertEqual(values.isExcludedFromBackup, true)
        try assertCompleteProtection(temp.path)

        let model = WalletModel(environment: environment)
        model.bootstrap()
        XCTAssertFalse(FileManager.default.fileExists(atPath: temp.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: staleExport.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: staleStore.path))
        XCTAssertEqual(try Data(contentsOf: environment.backupURL), kept)
        XCTAssertEqual(model.stage, .needsRecovery)
    }

    func testFinishedBackupLeavesNoTempFile() throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        for directory in [environment.storeDirectory, environment.exportDirectory] {
            let names = try FileManager.default.contentsOfDirectory(atPath: directory.path)
            XCTAssertFalse(names.contains(where: WalletFiles.isStaleBackupTemp))
        }
        try assertCompleteProtection(environment.backupURL.path)
        XCTAssertEqual(scanStatusLabel(VerifiedScan(disclosed: [], holderBinding: nil, status: "not_checked", statusCacheAge: 12)), "not checked (stale cache, 12 seconds old)")
        XCTAssertTrue(coversSensitiveScreen(sceneIsActive: false))
        XCTAssertFalse(coversSensitiveScreen(sceneIsActive: true))
    }

    func testRecoveryPhraseCoverFollowsScenePhase() {
        XCTAssertTrue(coversRecoveryPhrase(sceneIsActive: false, showingPhraseOrConfirmation: true))
        XCTAssertFalse(coversRecoveryPhrase(sceneIsActive: true, showingPhraseOrConfirmation: true))
        XCTAssertFalse(coversRecoveryPhrase(sceneIsActive: false, showingPhraseOrConfirmation: false))
    }

    func testHolderKeyIsRemovedWhenSetupFailsAfterTheBackup() throws {
        let model = WalletModel(environment: environment)
        model.setupFailureAfterHolderKey = WalletError(code: "malformed", message: "test failure after the holder key")
        XCTAssertThrowsError(try model.completeRecovery(phrase: try generateRecoveryPhrase())) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
        XCTAssertEqual(model.stage, .onboarding)
        XCTAssertEqual(holderKeyCount(service: environment.holderService), 0)
        XCTAssertFalse(BackupKeyStore.exists(service: environment.backupService))
        XCTAssertFalse(FileManager.default.fileExists(atPath: environment.setupURL.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: environment.backupURL.path))
        XCTAssertFalse(WalletFiles.hasExistingStoreOrRecordKey(environment))
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        XCTAssertEqual(model.stage, .ready)
    }

    func testOneOfTwoSimultaneousVerificationsSucceeds() async throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        model.addTestCredential()
        let credential = try XCTUnwrap(model.credentials.first, model.notice ?? "no credential")
        let issued = try model.issueRequest()
        let held = try await model.present(credential: credential, disclose: ["proof_of_age"], request: issued.request)
        var assembler = PresentationQRAssembler()
        for frame in held.frames {
            try assembler.add(frame)
        }
        let presentation = try XCTUnwrap(try assembler.presentation())
        let issuedDuringCheck = RequestBox()
        model.verificationPause = {
            issuedDuringCheck.request = try model.issueRequest().request
            for _ in 0..<8 {
                await Task.yield()
            }
        }
        async let first = Self.verification(model, presentation: presentation, vct: credential.vct)
        async let second = Self.verification(model, presentation: presentation, vct: credential.vct)
        let outcomes = await [first, second]
        let successes = outcomes.compactMap { try? $0.get() }
        let failures = outcomes.compactMap { result -> WalletError? in
            if case .failure(let error) = result { return error }
            return nil
        }
        XCTAssertEqual(successes.count, 1)
        XCTAssertEqual(successes.first?.status, "valid")
        XCTAssertEqual(failures.map(\.code), ["nonce_replay"])
        model.verificationPause = nil
        let kept = try XCTUnwrap(issuedDuringCheck.request)
        let later = try await model.present(credential: credential, disclose: ["proof_of_age"], request: kept)
        var laterAssembler = PresentationQRAssembler()
        for frame in later.frames {
            try laterAssembler.add(frame)
        }
        let laterPresentation = try XCTUnwrap(try laterAssembler.presentation())
        let accepted = try await model.verify(presentation: laterPresentation, vct: credential.vct)
        XCTAssertEqual(accepted.status, "valid")
    }

    private final class RequestBox {
        var request: VerifierRequest?
    }

    private static func verification(_ model: WalletModel, presentation: String, vct: String) async -> Result<VerifiedScan, WalletError> {
        do {
            return .success(try await model.verify(presentation: presentation, vct: vct))
        } catch let error as WalletError {
            return .failure(error)
        } catch {
            return .failure(WalletError(code: "unexpected", message: "The presentation was rejected."))
        }
    }

    private func assertCompleteProtection(_ path: String, file: StaticString = #filePath, line: UInt = #line) throws {
        let attributes = try FileManager.default.attributesOfItem(atPath: path)
        let protection = attributes[.protectionKey]
        let reported = (protection as? FileProtectionType)?.rawValue ?? (protection as? String)
        if reported == nil {
            // The iOS Simulator accepts the protection class but does not report it back.
            return
        }
        XCTAssertEqual(reported, FileProtectionType.complete.rawValue, file: file, line: line)
    }

    private func plantBundle(_ bytes: Data) throws {
        try FileManager.default.createDirectory(at: environment.exportDirectory, withIntermediateDirectories: true)
        try bytes.write(to: environment.backupURL, options: .atomic)
    }

    private func plantRecordKey() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: environment.storeService,
            kSecAttrAccount as String: EncryptedCredentialStore.recordKeyAccount,
            kSecUseDataProtectionKeychain as String: true,
            kSecValueData as String: Data(repeating: 7, count: 32),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            kSecAttrSynchronizable as String: false,
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        XCTAssertEqual(status, errSecSuccess)
    }

    private func emptyBundle() -> BackupBundle {
        BackupBundle(v: 1, format: "last1-wallet-backup", kdf: "hkdf-sha256", ikm: "bip39", salt: "aa", iv: "bb", ciphertext: "cc")
    }

    private func sampleCredential(status: String) throws -> StoredCredential {
        let issuer = SoftwareMLDSA65Key()
        let holder = SoftwareMLDSA65Key()
        let iss = "https://example.test"
        let issued = try issueSoftwareCredential(
            issuer: issuer,
            holder: holder,
            iss: iss,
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
            status: status,
            statusIndex: issued.statusIndex,
            statusURI: issued.statusURI,
            vct: "https://example.test/vct/last1",
            iss: iss,
            claims: []
        )
    }
}
