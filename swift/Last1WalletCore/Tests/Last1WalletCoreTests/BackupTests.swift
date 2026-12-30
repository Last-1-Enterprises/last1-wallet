import Foundation
import XCTest
@_spi(Testing) @testable import Last1WalletCore

final class BackupTests: XCTestCase {
    func testPbkdf2MatchesTheRfc6070StyleVector() throws {
        let once = try pbkdf2SHA256(password: Data("password".utf8), salt: Data("salt".utf8), iterations: 1, outputLength: 32)
        XCTAssertEqual(hex(once), "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
        let twice = try pbkdf2SHA256(password: Data("password".utf8), salt: Data("salt".utf8), iterations: 2, outputLength: 32)
        XCTAssertEqual(hex(twice), "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")
        let many = try pbkdf2SHA256(password: Data("password".utf8), salt: Data("salt".utf8), iterations: 4096, outputLength: 32)
        XCTAssertEqual(hex(many), "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
        let sha512 = try pbkdf2SHA512(password: Data("password".utf8), salt: Data("salt".utf8), iterations: 1, outputLength: 64)
        XCTAssertEqual(hex(sha512), "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce")
    }

    func testSharedBackupAndVaultVectors() throws {
        let fixture = try fixtureObject()
        let phrase = try XCTUnwrap(fixture["phrase"] as? String)
        let seed = try mnemonicToSeed(phrase)
        XCTAssertEqual(hex(seed), fixture["phraseSeedHex"] as? String)
        let phraseBundle = try parseBackupBundle(try XCTUnwrap(fixture["phraseBundle"] as? [String: Any]))
        let opened = try decryptBackup(bundle: phraseBundle, key: .bip39(phrase: phrase))
        let seedKey = try bip39BackupSeed(phrase: phrase)
        XCTAssertEqual(seedKey, seed)
        let openedWithSeed = try decryptBackup(bundle: phraseBundle, key: .bip39Seed(seedKey))
        XCTAssertEqual(openedWithSeed.credentials[0].credentialId, opened.credentials[0].credentialId)
        XCTAssertEqual(openedWithSeed.credentials[0].sdJwt, opened.credentials[0].sdJwt)
        let expected = try XCTUnwrap(fixture["expected"] as? [String: Any])
        XCTAssertEqual(opened.credentials[0].credentialId, expected["credentialId"] as? String)
        XCTAssertEqual(opened.credentials[0].sdJwt, expected["sdJwt"] as? String)
        XCTAssertEqual(opened.credentials[0].vct, expected["vct"] as? String)
        XCTAssertEqual(opened.credentials[0].holderBinding, "software")
        XCTAssertFalse(containsPrivateKey(try jsonData(backupBundleObject(phraseBundle))))
        let prf = try XCTUnwrap(Data(base64URLEncoded: try XCTUnwrap(fixture["prfBase64Url"] as? String)))
        let prfBundle = try parseBackupBundle(try XCTUnwrap(fixture["prfBundle"] as? [String: Any]))
        let fromPrf = try decryptBackup(bundle: prfBundle, key: .prf(prf))
        XCTAssertEqual(fromPrf.credentials[0].credentialId, expected["credentialId"] as? String)
        XCTAssertThrowsError(try decryptBackup(bundle: phraseBundle, key: .bip39(phrase: phrase + " extra"))) { error in
            XCTAssertEqual((error as? WalletError)?.code, "checksum")
        }
        var wrong = prf
        wrong[0] ^= 0xFF
        XCTAssertThrowsError(try decryptBackup(bundle: prfBundle, key: .prf(wrong))) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }

        let passphrase = try XCTUnwrap(fixture["passphrase"] as? String)
        let store = MemoryVaultStore()
        try store.write(try XCTUnwrap(fixture["vaultPassphraseBlob"] as? String))
        let vault = try EncryptedVault.openWithPassphrase(store, passphrase: passphrase)
        let records = try vault.load()
        let first = try XCTUnwrap(records.first as? [String: Any])
        XCTAssertEqual(first["credentialId"] as? String, fixture["vaultCredentialId"] as? String)
        XCTAssertThrowsError(try EncryptedVault.createWithPassphrase(store, passphrase: "another passphrase value")) { error in
            XCTAssertEqual((error as? WalletError)?.code, "vault_exists")
        }
        let prfStore = MemoryVaultStore()
        try prfStore.write(try XCTUnwrap(fixture["vaultPrfBlob"] as? String))
        let prfVault = try EncryptedVault.openWithPrf(prfStore, prf: prf)
        let prfRecords = try prfVault.load()
        let prfFirst = try XCTUnwrap(prfRecords.first as? [String: Any])
        XCTAssertEqual(prfFirst["credentialId"] as? String, fixture["vaultCredentialId"] as? String)
    }

    func testVaultHeaderIsAuthenticatedAndReplaceIsExplicit() throws {
        let store = MemoryVaultStore()
        let prf = Data(repeating: 0x11, count: 32)
        let created = try EncryptedVault.createWithPrf(store, prf: prf)
        try created.save(records: [["credentialId": "cred-example"]])
        XCTAssertThrowsError(try EncryptedVault.createWithPrf(store, prf: prf)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "vault_exists")
        }
        guard var blob = try JSONSerialization.jsonObject(with: Data(try XCTUnwrap(store.read()).utf8)) as? [String: Any],
              let ciphertext = blob["ciphertext"] as? String else {
            return XCTFail("expected a vault blob")
        }
        let flippedCiphertext = try flipMiddleDecodedByte(ciphertext)
        XCTAssertNotEqual(flippedCiphertext.before, flippedCiphertext.after)
        blob["ciphertext"] = flippedCiphertext.encoded
        try store.write(String(data: try JSONSerialization.data(withJSONObject: blob), encoding: .utf8) ?? "")
        XCTAssertThrowsError(try EncryptedVault.openWithPrf(store, prf: prf)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
        _ = try EncryptedVault.replaceWithPrf(store, prf: prf)
        let opened = try EncryptedVault.openWithPrf(store, prf: prf)
        let records = try opened.load()
        XCTAssertEqual(records.count, 0)

        let vaultKey = "example vault passphrase"
        try assertVaultHeaderRejects(vaultKey) { blob in
            let flipped = try flipMiddleDecodedByte(try XCTUnwrap(blob["salt"] as? String))
            XCTAssertNotEqual(flipped.before, flipped.after)
            blob["salt"] = flipped.encoded
        }
        try assertVaultHeaderRejects(vaultKey) { blob in
            blob["iterations"] = 1
        }
        try assertVaultHeaderRejects(vaultKey) { blob in
            blob["kdf"] = "pbkdf2-sha1"
        }
        try assertVaultHeaderRejects(vaultKey) { blob in
            blob["v"] = 1
        }
    }

    private func assertVaultHeaderRejects(_ passphrase: String, mutate: (inout [String: Any]) throws -> Void) throws {
        let store = MemoryVaultStore()
        let created = try EncryptedVault.createWithPassphrase(store, passphrase: passphrase)
        try created.save(records: [["credentialId": "cred-example"]])
        guard var blob = try JSONSerialization.jsonObject(with: Data(try XCTUnwrap(store.read()).utf8)) as? [String: Any] else {
            return XCTFail("expected a vault blob")
        }
        try mutate(&blob)
        try store.write(try XCTUnwrap(String(data: try JSONSerialization.data(withJSONObject: blob), encoding: .utf8)))
        XCTAssertThrowsError(try EncryptedVault.openWithPassphrase(store, passphrase: passphrase)) { error in
            let code = (error as? WalletError)?.code
            XCTAssertTrue(code == "decrypt_failed" || code == "malformed")
        }
    }

    func testHeaderAdditionalDataRejectsAFieldTheKeyDoesNotUse() throws {
        let store = MemoryVaultStore()
        let prf = Data(repeating: 0x22, count: 32)
        let created = try EncryptedVault.createWithPrf(store, prf: prf)
        try created.save(records: [["credentialId": "cred-example"]])
        guard var blob = try JSONSerialization.jsonObject(with: Data(try XCTUnwrap(store.read()).utf8)) as? [String: Any],
              let salt = blob["salt"] as? String,
              let saltBytes = Data(base64URLEncoded: salt) else {
            return XCTFail("expected a vault blob")
        }
        XCTAssertNil(blob["iterations"])
        blob["iterations"] = 1
        try store.write(try XCTUnwrap(String(data: try JSONSerialization.data(withJSONObject: blob), encoding: .utf8)))
        let reread = try JSONSerialization.jsonObject(with: Data(try XCTUnwrap(store.read()).utf8)) as? [String: Any]
        XCTAssertEqual(Data(base64URLEncoded: try XCTUnwrap(reread?["salt"] as? String)), saltBytes)
        XCTAssertThrowsError(try EncryptedVault.openWithPrf(store, prf: prf)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
    }

    func testPortableBackupRoundTripRejectsTamperingAndTheWrongWallet() throws {
        let phrase = try generateRecoveryPhrase()
        let walletID = "wallet-a"
        let exported = try exportPortableBackup(
            credentials: [sampleBackupCredential()],
            exportedAt: 1_700_000_000,
            walletID: walletID,
            key: .bip39(phrase: phrase)
        )
        let opened = try decryptPortableBackup(bundle: exported, key: .bip39(phrase: phrase), walletID: walletID)
        XCTAssertEqual(portableBackupHKDFInfo, "last1-wallet-backup-v2")
        XCTAssertEqual(opened.exportedAt, 1_700_000_000)
        XCTAssertEqual(opened.credentials.map(\.credentialId), ["cred-example"])
        XCTAssertFalse(containsPrivateKey(try jsonData(portableBackupObject(exported))))

        var tampered = portableBackupObject(exported)
        let flipped = try flipMiddleDecodedByte(try XCTUnwrap(tampered["ciphertext"] as? String))
        tampered["ciphertext"] = flipped.encoded
        let tamperedBundle = try parsePortableBackup(tampered)
        XCTAssertThrowsError(try decryptPortableBackup(bundle: tamperedBundle, key: .bip39(phrase: phrase), walletID: walletID)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
        XCTAssertThrowsError(try decryptPortableBackup(bundle: exported, key: .bip39(phrase: phrase), walletID: "wallet-b")) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
    }

    func testPortableBackupCarriesSavedLoginsInsideTheCiphertext() throws {
        let phrase = try generateRecoveryPhrase()
        let login = BackupLogin(site: "example.com", username: "pat", password: "correct horse", createdAt: 1, updatedAt: 2, otpauth: "otpauth://totp/x")
        let exported = try exportPortableBackup(
            credentials: [sampleBackupCredential()],
            logins: [login],
            exportedAt: 1_700_000_000,
            walletID: "wallet-a",
            key: .bip39(phrase: phrase)
        )
        let file = String(decoding: try jsonData(portableBackupObject(exported)), as: UTF8.self)
        XCTAssertFalse(file.contains("correct horse"))
        XCTAssertFalse(file.contains("example.com"))
        XCTAssertFalse(file.contains("otpauth"))
        let opened = try openPortableBackup(bundle: exported, key: .bip39(phrase: phrase), walletID: "wallet-a")
        XCTAssertEqual(opened.logins, [login])
        XCTAssertEqual(opened.credentials.map(\.credentialId), ["cred-example"])
        // The older entry point still opens the same file.
        XCTAssertEqual(try decryptPortableBackup(bundle: exported, key: .bip39(phrase: phrase), walletID: "wallet-a").credentials.count, 1)

        let none = try exportPortableBackup(
            credentials: [sampleBackupCredential()],
            exportedAt: 1_700_000_000,
            walletID: "wallet-a",
            key: .bip39(phrase: phrase)
        )
        XCTAssertEqual(try openPortableBackup(bundle: none, key: .bip39(phrase: phrase), walletID: "wallet-a").logins, [])
    }

    func testPortableBackupCarriesSitePasskeysInsideTheCiphertext() throws {
        let phrase = try generateRecoveryPhrase()
        let passkey = BackupPasskey(
            credentialId: Data(repeating: 1, count: 32),
            site: "example.com",
            userName: "pat",
            userHandle: Data([2, 3]),
            name: "Pat",
            algorithm: -7,
            createdAt: 5,
            key: Data(repeating: 7, count: 32)
        )
        func export(_ passkeys: [BackupPasskey]) throws -> PortableBackup {
            try exportPortableBackup(
                credentials: [sampleBackupCredential()],
                passkeys: passkeys,
                exportedAt: 1_700_000_000,
                walletID: "wallet-a",
                key: .bip39(phrase: phrase)
            )
        }
        let exported = try export([passkey])
        let file = String(decoding: try jsonData(portableBackupObject(exported)), as: UTF8.self)
        XCTAssertFalse(file.contains("example.com"))
        XCTAssertFalse(file.contains(passkey.key.base64URLEncodedString()))
        XCTAssertEqual(try openPortableBackup(bundle: exported, key: .bip39(phrase: phrase), walletID: "wallet-a").passkeys, [passkey])
        XCTAssertEqual(try openPortableBackup(bundle: export([]), key: .bip39(phrase: phrase), walletID: "wallet-a").passkeys, [])
    }

    func testPortableBackupListsSignedInAccountsInsideTheCiphertext() throws {
        let phrase = try generateRecoveryPhrase()
        let accounts = [
            BackupAccount(identityId: "id-personal", email: "pat@example.com", name: "Pat"),
            BackupAccount(identityId: "id-work", email: nil, name: "Pat at Work"),
        ]
        let exported = try exportPortableBackup(
            credentials: [sampleBackupCredential()],
            accounts: accounts,
            exportedAt: 1_700_000_000,
            walletID: "wallet-a",
            key: .bip39(phrase: phrase)
        )
        let file = String(decoding: try jsonData(portableBackupObject(exported)), as: UTF8.self)
        XCTAssertFalse(file.contains("pat@example.com"))
        let opened = try openPortableBackup(bundle: exported, key: .bip39(phrase: phrase), walletID: "wallet-a")
        XCTAssertEqual(opened.accounts, accounts)
        XCTAssertEqual(opened.logins, [])
    }

    func testPortableBackupCarriesProfilesAndDeletionRequestsInsideTheCiphertext() throws {
        let phrase = try generateRecoveryPhrase()
        let profiles = [
            BackupAutofillProfile(id: "p1", name: "Personal", values: ["email": "pat@example.com", "city": "Austin"], fromLast1: ["email"], updatedAt: 5),
            BackupAutofillProfile(id: "p2", name: "Work", values: ["phone": "555-0100"]),
        ]
        let requests = [
            BackupDeletionRequest(id: "r1", site: "example.com", law: "ccpa", sentFrom: "pat@example.com", to: "privacy@example.com", sentAt: 10, dueAt: 20),
        ]
        let exported = try exportPortableBackup(
            credentials: [sampleBackupCredential()],
            autofillProfiles: profiles,
            deletionRequests: requests,
            exportedAt: 1_700_000_000,
            walletID: "wallet-a",
            key: .bip39(phrase: phrase)
        )
        let file = String(decoding: try jsonData(portableBackupObject(exported)), as: UTF8.self)
        XCTAssertFalse(file.contains("pat@example.com"))
        XCTAssertFalse(file.contains("Austin"))
        let opened = try openPortableBackup(bundle: exported, key: .bip39(phrase: phrase), walletID: "wallet-a")
        XCTAssertEqual(opened.autofillProfiles, profiles)
        XCTAssertEqual(opened.deletionRequests, requests)
        XCTAssertEqual(opened.logins, [])
    }

    func testPasskeyUnwrapsTheBackupSeedAndRejectsTheWrongWallet() throws {
        let seed = Data(repeating: 0x11, count: 64)
        let prf = Data(repeating: 0x22, count: 32)
        let wrapped = try wrapBackupKey(
            seed: seed,
            prf: prf,
            credentialID: Data(repeating: 0x33, count: 16),
            walletID: "wallet-a",
            salt: Data(repeating: 0x44, count: 32),
            nonce: Data(repeating: 0x55, count: 12)
        )
        XCTAssertEqual(PasskeyBackupKeyWrap.info, "last1-wallet-backup-key-wrap-v1")
        XCTAssertNotEqual(PasskeyBackupKeyWrap.info, PasskeyRecordKeyWrap.info)
        XCTAssertEqual(try unwrapBackupKey(wrapped, prf: prf, walletID: "wallet-a"), seed)
        var wrong = prf
        wrong[0] ^= 0xFF
        XCTAssertThrowsError(try unwrapBackupKey(wrapped, prf: wrong, walletID: "wallet-a")) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
        XCTAssertThrowsError(try unwrapBackupKey(wrapped, prf: prf, walletID: "wallet-b")) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }

        let phrase = try generateRecoveryPhrase()
        let exported = try exportPortableBackup(
            credentials: [sampleBackupCredential()],
            exportedAt: 1_700_000_100,
            walletID: "wallet-a",
            key: .bip39Seed(try bip39BackupSeed(phrase: phrase)),
            passkeyWrap: wrapped
        )
        let restoredSeed = try unwrapBackupKey(try XCTUnwrap(exported.passkeyWrap), prf: prf, walletID: "wallet-a")
        XCTAssertEqual(restoredSeed, seed)
        let opened = try decryptPortableBackup(bundle: exported, key: .bip39(phrase: phrase), walletID: "wallet-a")
        XCTAssertEqual(opened.credentials.count, 1)
    }

    func testPortableRestoreRefusesAVersionOneBundle() throws {
        let phrase = try generateRecoveryPhrase()
        let versionOne = try exportBackup(
            credentials: [sampleBackupCredential()],
            exportedAt: 1_700_000_000,
            key: .bip39(phrase: phrase)
        )
        XCTAssertThrowsError(try parsePortableBackup(backupBundleObject(versionOne))) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
        let labeled = PortableBackup(
            v: 1,
            format: portableBackupFormat,
            kdf: "hkdf-sha256",
            ikm: "bip39",
            walletID: "wallet-a",
            salt: versionOne.salt,
            iv: versionOne.iv,
            ciphertext: versionOne.ciphertext
        )
        XCTAssertThrowsError(try decryptPortableBackup(bundle: labeled, key: .bip39(phrase: phrase), walletID: "wallet-a")) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
    }

    func testStrippedOrForeignPasskeyWrapDoesNotOpen() throws {
        let phrase = try generateRecoveryPhrase()
        let seed = try bip39BackupSeed(phrase: phrase)
        let prf = Data(repeating: 0x22, count: 32)
        let wrapped = try wrapBackupKey(
            seed: seed,
            prf: prf,
            credentialID: Data(repeating: 0x33, count: 16),
            walletID: "wallet-a",
            salt: Data(repeating: 0x44, count: 32),
            nonce: Data(repeating: 0x55, count: 12)
        )
        let exported = try exportPortableBackup(
            credentials: [sampleBackupCredential()],
            exportedAt: 1_700_000_000,
            walletID: "wallet-a",
            key: .bip39Seed(seed),
            passkeyWrap: wrapped
        )
        var stripped = portableBackupObject(exported)
        stripped["passkeyWrap"] = ["walletID": "wallet-a"]
        let parsed = try parsePortableBackup(stripped)
        XCTAssertNil(parsed.passkeyWrap)
        XCTAssertEqual(
            try decryptPortableBackup(bundle: parsed, key: .bip39(phrase: phrase), walletID: "wallet-a").credentials.count,
            1
        )

        var cipher = wrapped.ciphertext
        cipher[cipher.count / 2] ^= 0xFF
        let foreign = PasskeyWrappedBackupKey(
            credentialID: wrapped.credentialID,
            walletID: wrapped.walletID,
            salt: wrapped.salt,
            nonce: wrapped.nonce,
            ciphertext: cipher
        )
        XCTAssertThrowsError(try unwrapBackupKey(foreign, prf: prf, walletID: "wallet-a")) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
        let otherWallet = PasskeyWrappedBackupKey(
            credentialID: wrapped.credentialID,
            walletID: "wallet-b",
            salt: wrapped.salt,
            nonce: wrapped.nonce,
            ciphertext: wrapped.ciphertext
        )
        XCTAssertThrowsError(try unwrapBackupKey(otherWallet, prf: prf, walletID: "wallet-a")) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
    }
}

private func sampleBackupCredential() -> BackupCredential {
    BackupCredential(
        credentialId: "cred-example",
        sdJwt: "issuer.payload",
        disclosures: [],
        boundPublicJwk: PublicJWK(pub: "example-pub"),
        holderDid: "did:example:holder",
        holderBinding: "hardware",
        statusIndex: 1,
        statusURI: "https://example.test/status",
        vct: "https://example.test/vct",
        iss: "https://example.test",
        used: false
    )
}

private func flipMiddleDecodedByte(_ token: String) throws -> (before: Data, after: Data, encoded: String) {
    guard var bytes = Data(base64URLEncoded: token), !bytes.isEmpty else {
        throw WalletError(code: "malformed", message: "token is not base64url")
    }
    let before = bytes
    bytes[bytes.count / 2] ^= 0xFF
    return (before, bytes, bytes.base64URLEncodedString())
}

private func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}
