import XCTest
@testable import Last1WalletCore

final class DeviceUnlockTests: XCTestCase {
    func testSharedSecretWrapRoundTrip() throws {
        let recordKey = Data(repeating: 0x03, count: 32)
        let shared = Data(repeating: 0x11, count: 32)
        let salt = Data(repeating: 0x22, count: 32)
        let nonce = Data(repeating: 0x44, count: 12)
        let walletID = "setup-test"
        let ciphertext = try wrapRecordKeyWithSharedSecret(
            recordKey: recordKey,
            sharedSecret: shared,
            walletID: walletID,
            salt: salt,
            nonce: nonce
        )
        XCTAssertEqual(
            try unwrapRecordKeyWithSharedSecret(
                ciphertext: ciphertext,
                sharedSecret: shared,
                walletID: walletID,
                salt: salt,
                nonce: nonce
            ),
            recordKey
        )
        var wrong = shared
        wrong[0] ^= 0x01
        XCTAssertThrowsError(
            try unwrapRecordKeyWithSharedSecret(
                ciphertext: ciphertext,
                sharedSecret: wrong,
                walletID: walletID,
                salt: salt,
                nonce: nonce
            )
        ) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
        XCTAssertThrowsError(
            try unwrapRecordKeyWithSharedSecret(
                ciphertext: ciphertext,
                sharedSecret: shared,
                walletID: "other-setup",
                salt: salt,
                nonce: nonce
            )
        ) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
    }

    func testMLKEM768RoundTripWrapsTheStoreKey() throws {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw XCTSkip("ML-KEM-768 needs iOS 26")
        }
        let service = "last1.wallet.test.device-unlock.\(UUID().uuidString)"
        let store = DeviceUnlockKeyStore(service: service)
        defer { store.delete() }
        let recordKey = Data(repeating: 0xA5, count: 32)
        let walletID = "wallet-device-unlock"
        let wrapped = try store.wrapRecordKey(recordKey: recordKey, walletID: walletID)
        XCTAssertEqual(wrapped.algorithm, DeviceUnlock.algorithm)
        XCTAssertEqual(wrapped.backend, DeviceUnlockKeyStore.backend)
        XCTAssertEqual(wrapped.walletID, walletID)
        XCTAssertFalse(wrapped.encapsulated.isEmpty)
        XCTAssertEqual(try store.unwrapRecordKey(wrapped, walletID: walletID), recordKey)
        XCTAssertTrue(store.keyExists())
        XCTAssertThrowsError(try store.unwrapRecordKey(wrapped, walletID: "other-wallet")) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
        store.delete()
        XCTAssertFalse(store.keyExists())
        XCTAssertThrowsError(try store.unwrapRecordKey(wrapped, walletID: walletID)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "not_found")
        }
    }

    func testWrongWalletBackendIsRejected() throws {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw XCTSkip("ML-KEM-768 needs iOS 26")
        }
        let service = "last1.wallet.test.device-unlock.\(UUID().uuidString)"
        let store = DeviceUnlockKeyStore(service: service)
        defer { store.delete() }
        let recordKey = Data(repeating: 0x5A, count: 32)
        var wrapped = try store.wrapRecordKey(recordKey: recordKey, walletID: "wallet-a")
        wrapped.backend = wrapped.backend == .secureEnclave ? .simulatorSoftware : .secureEnclave
        XCTAssertThrowsError(try store.unwrapRecordKey(wrapped, walletID: "wallet-a")) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
    }
}
