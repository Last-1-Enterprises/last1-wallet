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

    func testCOSEKeyRefusesWrongLengths() {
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

    func testPostQuantumWhereAcceptedStandardElsewhere() throws {
        XCTAssertEqual(try PasskeyAlgorithm.choose(rpID: "example.com", supportedAlgorithms: [-7, -49]), -49)
        XCTAssertEqual(try PasskeyAlgorithm.choose(rpID: "example.com", supportedAlgorithms: [-7, -257]), -7)
        XCTAssertEqual(try PasskeyAlgorithm.choose(rpID: "example.com", supportedAlgorithms: []), -7)
        XCTAssertThrowsError(try PasskeyAlgorithm.choose(rpID: "example.com", supportedAlgorithms: [-257])) { error in
            XCTAssertEqual((error as? PasskeyError)?.code, "alg_unsupported")
        }
    }

    func testLast1IDNeverFallsBackToAStandardKey() {
        for rpID in ["last1.id", "auth.last1.id", "LAST1.ID"] {
            XCTAssertEqual(try PasskeyAlgorithm.choose(rpID: rpID, supportedAlgorithms: [-49, -7]), -49)
            XCTAssertThrowsError(try PasskeyAlgorithm.choose(rpID: rpID, supportedAlgorithms: [-7, -257]))
            XCTAssertThrowsError(try PasskeyAlgorithm.choose(rpID: rpID, supportedAlgorithms: []))
            XCTAssertThrowsError(try PasskeyAlgorithm.requireUsable(rpID: rpID, coseAlgorithm: -7))
        }
        XCTAssertFalse(PasskeyAlgorithm.isLast1("notlast1.id"))
        XCTAssertNoThrow(try PasskeyAlgorithm.requireUsable(rpID: "example.com", coseAlgorithm: -7))
    }

    func testStandardPasskeyRegistersAndSignsIn() throws {
        let store = makeStore()
        defer { store.reset() }
        let made = try PasskeyProviderCeremony.register(
            store: store,
            rpID: "dash.example.com",
            userName: "pat",
            userHandle: Data("pat".utf8),
            clientDataHash: Data(repeating: 1, count: 32),
            supportedAlgorithms: [-7, -257],
            authenticationContext: nil
        )
        XCTAssertEqual(made.record.coseAlgorithm, -7)
        XCTAssertTrue(made.record.isBackedUp)
        let authData = try WebAuthnPasskey.decodeAttestationObject(made.attestationObject).authenticatorData
        let parsed = try WebAuthnPasskey.parseAuthenticatorData(authData)
        // User present, user verified, backup eligible, backed up, attested data.
        XCTAssertEqual(parsed.flags, 0x5D)
        let cose = try XCTUnwrap(parsed.attested).coseKey
        // {1: 2, 3: -7, -1: 1, -2: x, -3: y}, the bytes a site expects.
        let raw = made.record.publicKey
        var expected = Data([0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20])
        expected.append(raw.prefix(32))
        expected.append(Data([0x22, 0x58, 0x20]))
        expected.append(raw.suffix(32))
        XCTAssertEqual(cose, expected)

        // Check a sign-in the way the site does.
        let hash = Data(SHA256.hash(data: Data("client data".utf8)))
        let signIn = try PasskeyProviderCeremony.assert(store: store, record: made.record, clientDataHash: hash, authenticationContext: nil)
        let key = try P256.Signing.PublicKey(rawRepresentation: raw)
        let signature = try P256.Signing.ECDSASignature(derRepresentation: signIn.signature)
        XCTAssertTrue(key.isValidSignature(signature, for: signIn.authenticatorData + hash))
        let signInData = try WebAuthnPasskey.parseAuthenticatorData(signIn.authenticatorData)
        XCTAssertEqual(signInData.flags, 0x1D)
        XCTAssertEqual(signInData.signCount, 0)
    }

    func testAnAccountThatAlreadyHasAPasskeyIsNotGivenASecond() throws {
        let store = makeStore()
        defer { store.reset() }
        func register(excluding ids: [Data]) throws -> Data {
            try PasskeyProviderCeremony.register(
                store: store,
                rpID: "example.com",
                userName: "pat",
                userHandle: Data("pat".utf8),
                clientDataHash: Data(repeating: 1, count: 32),
                supportedAlgorithms: [-7],
                excludedCredentialIDs: ids,
                authenticationContext: nil
            ).credentialID
        }
        let first = try register(excluding: [Data(repeating: 9, count: 32)])
        XCTAssertThrowsError(try register(excluding: [first])) { error in
            XCTAssertEqual((error as? PasskeyError)?.code, "excluded")
        }
        XCTAssertEqual(try store.list().count, 1)
    }

    func testRestoreReplacesAKeyLeftBehindWhenTheAppWasDeleted() throws {
        let store = makeStore()
        defer { store.reset() }
        let made = try PasskeyProviderCeremony.register(
            store: store,
            rpID: "example.com",
            userName: "pat",
            userHandle: Data("pat".utf8),
            clientDataHash: Data(repeating: 1, count: 32),
            supportedAlgorithms: [-7],
            authenticationContext: nil
        ).record
        let key = try store.keyBlob(credentialID: made.credentialID)
        XCTAssertFalse(try store.restore(made, key: key))

        // Deleting the app takes the list and leaves the keychain item.
        try FileManager.default.removeItem(at: store.environment.recordsURL)
        XCTAssertTrue(try store.list().isEmpty)
        XCTAssertEqual(try store.keyBlob(credentialID: made.credentialID), key)
        XCTAssertTrue(try store.restore(made, key: key))
        XCTAssertEqual(try store.list().map(\.credentialID), [made.credentialID])
        XCTAssertEqual(try store.keyBlob(credentialID: made.credentialID), key)
    }

    private func makeStore() -> PasskeyStore {
        PasskeyStore(environment: PasskeyEnvironment(
            directory: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true),
            secItemService: "last1.wallet.test.passkeys.\(UUID().uuidString)",
            keychainAccessGroup: nil
        ))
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
