import CryptoKit
import XCTest
@testable import Last1Wallet

final class PasskeyProviderTests: XCTestCase {
    func testCOSEKeyEncodesAKPMLDSA65() throws {
        let publicKey = Data(repeating: 0xAB, count: PasskeyAlgorithm.publicKeyByteCount)
        let encoded = try WebAuthnPasskey.encodeCOSEKey(publicKey: publicKey)
        XCTAssertEqual(encoded.prefix(8), Data([0xA3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59]))
        XCTAssertEqual(encoded[8], 0x07)
        XCTAssertEqual(encoded[9], 0xA0)
        XCTAssertEqual(encoded.dropFirst(10), publicKey)
        let decoded = try WebAuthnPasskey.decodeCOSEKey(encoded)
        XCTAssertEqual(decoded.algorithm, PasskeyAlgorithm.mlDSA65)
        XCTAssertEqual(decoded.publicKey, publicKey)
    }

    func testCOSEKeyRefusesWrongLengthAndClassicalAlgs() {
        XCTAssertThrowsError(
            try WebAuthnPasskey.encodeCOSEKey(publicKey: Data(repeating: 1, count: 64), algorithm: PasskeyAlgorithm.mlDSA65)
        )
        XCTAssertThrowsError(
            try WebAuthnPasskey.encodeCOSEKey(
                publicKey: Data(repeating: 0xAB, count: PasskeyAlgorithm.publicKeyByteCount),
                algorithm: PasskeyAlgorithm.es256
            )
        )
    }

    func testAuthenticatorDataHasRpIdHashFlagsAndCOSEKey() throws {
        let publicKey = Data(repeating: 0xCD, count: PasskeyAlgorithm.publicKeyByteCount)
        let credentialID = Data(repeating: 0x11, count: 32)
        let authData = try WebAuthnPasskey.registrationAuthenticatorData(
            rpID: "last1.id",
            credentialID: credentialID,
            publicKey: publicKey,
            signCount: 7
        )
        let parsed = try WebAuthnPasskey.parseAuthenticatorData(authData)
        XCTAssertEqual(parsed.rpIDHash, Data(SHA256.hash(data: Data("last1.id".utf8))))
        XCTAssertEqual(parsed.flags, WebAuthnFlags.userPresent | WebAuthnFlags.userVerified | WebAuthnFlags.attestedCredentialData)
        XCTAssertEqual(parsed.signCount, 7)
        let attested = try XCTUnwrap(parsed.attested)
        XCTAssertEqual(attested.aaguid, WebAuthnPasskey.aaguid)
        XCTAssertEqual(attested.credentialID, credentialID)
        let cose = try WebAuthnPasskey.decodeCOSEKey(attested.coseKey)
        XCTAssertEqual(cose.algorithm, -49)
        XCTAssertEqual(cose.publicKey, publicKey)
        XCTAssertEqual(authData.count, 37 + 16 + 2 + 32 + attested.coseKey.count)
    }

    func testAttestationObjectIsFmtNone() throws {
        let publicKey = Data(repeating: 0xEE, count: PasskeyAlgorithm.publicKeyByteCount)
        let credentialID = Data(repeating: 0x22, count: 32)
        let authData = try WebAuthnPasskey.registrationAuthenticatorData(
            rpID: "last1.id",
            credentialID: credentialID,
            publicKey: publicKey
        )
        let object = WebAuthnPasskey.attestationObject(authenticatorData: authData)
        let decoded = try WebAuthnPasskey.decodeAttestationObject(object)
        XCTAssertEqual(decoded.fmt, "none")
        XCTAssertEqual(decoded.authenticatorData, authData)
        let cbor = try CBORCodec.decode(object)
        guard case .map(let map) = cbor else {
            return XCTFail("attestation object is not a map")
        }
        guard case .map(let stmt) = map[.text("attStmt")] else {
            return XCTFail("attStmt missing")
        }
        XCTAssertTrue(stmt.isEmpty)
    }

    func testAssertionAuthenticatorDataOmitsAttestedCredential() throws {
        let authData = try WebAuthnPasskey.assertionAuthenticatorData(rpID: "last1.id", signCount: 3)
        let parsed = try WebAuthnPasskey.parseAuthenticatorData(authData)
        XCTAssertEqual(parsed.flags, WebAuthnFlags.userPresent | WebAuthnFlags.userVerified)
        XCTAssertNil(parsed.attested)
        XCTAssertEqual(parsed.signCount, 3)
        XCTAssertEqual(authData.count, 37)
    }

    func testLatticeOnlyRegistrationPolicy() {
        XCTAssertNoThrow(try PasskeyAlgorithm.requireMLDSA65(supportedAlgorithms: [-7, -49]))
        XCTAssertNoThrow(try PasskeyAlgorithm.requireMLDSA65(supportedAlgorithms: [-49]))
        XCTAssertThrowsError(try PasskeyAlgorithm.requireMLDSA65(supportedAlgorithms: [-7, -257])) { error in
            let passkey = error as? PasskeyError
            XCTAssertEqual(passkey?.code, "alg_unsupported")
            XCTAssertTrue(passkey?.message.contains("COSE -49") == true)
            XCTAssertTrue(passkey?.message.contains("ES256") == true)
        }
        XCTAssertThrowsError(try PasskeyAlgorithm.requireMLDSA65(supportedAlgorithms: [-48, -50])) { error in
            XCTAssertEqual((error as? PasskeyError)?.code, "alg_mismatch")
        }
        XCTAssertThrowsError(try PasskeyAlgorithm.refuseClassicalAssertion(coseAlgorithm: -7))
        XCTAssertNoThrow(try PasskeyAlgorithm.refuseClassicalAssertion(coseAlgorithm: -49))
    }

    func testWalletRelyingPartyIsRefusedWithFriendlyCopy() {
        XCTAssertEqual(PasskeyAlgorithm.walletRelyingPartyID, "wallet.last1.id")
        XCTAssertThrowsError(try PasskeyAlgorithm.refuseWalletRelyingParty("wallet.last1.id")) { error in
            let passkey = error as? PasskeyError
            XCTAssertEqual(passkey?.code, "wallet_rp")
            XCTAssertEqual(passkey?.message, PasskeyAlgorithm.walletRelyingPartyMessage)
            XCTAssertFalse(passkey?.message.contains("lattice-only") == true)
            XCTAssertTrue(passkey?.message.contains("Face ID") == true)
        }
        XCTAssertNoThrow(try PasskeyAlgorithm.refuseWalletRelyingParty("last1.id"))
        XCTAssertThrowsError(
            try PasskeyProviderCeremony.register(
                store: PasskeyStore(environment: PasskeyEnvironment(
                    directory: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true),
                    secItemService: "last1.wallet.test.passkeys.\(UUID().uuidString)",
                    keychainAccessGroup: nil
                )),
                rpID: "wallet.last1.id",
                userName: "wallet",
                userHandle: Data("wallet".utf8),
                clientDataHash: Data(repeating: 1, count: 32),
                supportedAlgorithms: [PasskeyAlgorithm.mlDSA65],
                authenticationContext: nil
            )
        ) { error in
            XCTAssertEqual((error as? PasskeyError)?.code, "wallet_rp")
        }
    }

    func testSignatureRoundTripOverAuthenticatorDataAndClientDataHash() throws {
        guard #available(iOS 26.0, *) else {
            throw XCTSkip("ML-DSA-65 needs iOS 26")
        }
        let generated = try PasskeyKeyStore.generate(authenticationContext: nil)
        XCTAssertEqual(generated.publicKey.count, PasskeyAlgorithm.publicKeyByteCount)
        let credentialID = Data(repeating: 0x33, count: 32)
        let authData = try WebAuthnPasskey.assertionAuthenticatorData(rpID: "last1.id", signCount: 1)
        let clientDataHash = Data(SHA256.hash(data: Data("{\"type\":\"webauthn.get\"}".utf8)))
        let message = WebAuthnPasskey.signedBytes(authenticatorData: authData, clientDataHash: clientDataHash)
        let signature = try PasskeyKeyStore.sign(
            blob: generated.blob,
            backend: generated.backend,
            message: message,
            authenticationContext: nil
        )
        XCTAssertEqual(signature.count, PasskeyAlgorithm.signatureByteCount)
        XCTAssertTrue(try PasskeyKeyStore.verify(publicKey: generated.publicKey, signature: signature, message: message))
        let cose = try WebAuthnPasskey.encodeCOSEKey(publicKey: generated.publicKey)
        XCTAssertEqual(try WebAuthnPasskey.decodeCOSEKey(cose).publicKey, generated.publicKey)
        let other = Data(SHA256.hash(data: Data("other".utf8)))
        XCTAssertFalse(try PasskeyKeyStore.verify(
            publicKey: generated.publicKey,
            signature: signature,
            message: WebAuthnPasskey.signedBytes(authenticatorData: authData, clientDataHash: other)
        ))
    }

    func testStoreRenameAndDelete() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("last1-passkeys-\(UUID().uuidString)", isDirectory: true)
        let store = PasskeyStore(environment: PasskeyEnvironment(
            directory: directory,
            secItemService: "last1.wallet.test.passkeys.\(UUID().uuidString)",
            keychainAccessGroup: nil
        ))
        defer { store.reset() }

        let credentialID = Data(repeating: 0x44, count: 32)
        let record = PasskeyRecord(
            credentialID: credentialID,
            relyingPartyID: "last1.id",
            userName: "user@last1.id",
            userHandle: Data("user".utf8),
            displayName: "user@last1.id",
            coseAlgorithm: PasskeyAlgorithm.mlDSA65,
            signCount: 0,
            createdAt: Date(),
            backend: .simulatorSoftware,
            publicKey: Data(repeating: 0x01, count: PasskeyAlgorithm.publicKeyByteCount)
        )
        try store.insert(record, keyBlob: Data("blob".utf8))
        XCTAssertEqual(try store.list().map(\.userName), ["user@last1.id"])
        try store.updateDisplayName(credentialID: credentialID, displayName: "Phone")
        XCTAssertEqual(try store.list().first?.displayName, "Phone")
        XCTAssertEqual(try store.incrementSignCount(credentialID: credentialID), 1)
        try store.delete(credentialID: credentialID)
        XCTAssertTrue(try store.list().isEmpty)
        XCTAssertThrowsError(try store.keyBlob(credentialID: credentialID))
    }

    @MainActor
    func testWalletListsRenamesAndDeletesPasskeys() throws {
        let base = try XCTUnwrap(FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first)
        let environment = WalletEnvironment(
            root: base.appendingPathComponent("last1-wallet-passkey-ui/\(UUID().uuidString)", isDirectory: true),
            holderService: "last1.wallet.test.holder.\(UUID().uuidString)",
            storeService: "last1.wallet.test.store.\(UUID().uuidString)",
            backupService: "last1.wallet.test.backup.\(UUID().uuidString)"
        )
        defer {
            WalletFiles.reset(environment)
            // Passkey keychain items use a service derived from the directory name.
        }
        let model = WalletModel(environment: environment)
        let credentialID = Data(repeating: 0x55, count: 32)
        let record = PasskeyRecord(
            credentialID: credentialID,
            relyingPartyID: "last1.id",
            userName: "user@last1.id",
            userHandle: Data("user".utf8),
            displayName: "user@last1.id",
            coseAlgorithm: PasskeyAlgorithm.mlDSA65,
            signCount: 0,
            createdAt: Date(),
            backend: .simulatorSoftware,
            publicKey: Data(repeating: 0x02, count: PasskeyAlgorithm.publicKeyByteCount)
        )
        try model.passkeyStore.insert(record, keyBlob: Data("blob".utf8))
        defer { model.passkeyStore.reset() }
        model.reloadSavedPasskeys()
        XCTAssertEqual(model.savedPasskeys.map(\.userName), ["user@last1.id"])
        model.renameSavedPasskey(id: credentialID, displayName: "Phone")
        XCTAssertEqual(model.savedPasskeys.first?.displayName, "Phone")
        model.deleteSavedPasskey(id: credentialID)
        XCTAssertTrue(model.savedPasskeys.isEmpty)
    }
}
