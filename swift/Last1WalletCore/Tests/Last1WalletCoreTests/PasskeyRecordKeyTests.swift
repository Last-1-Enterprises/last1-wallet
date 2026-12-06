import XCTest
@testable import Last1WalletCore

final class PasskeyRecordKeyTests: XCTestCase {
    // Node crypto.hkdfSync('sha256', prf, salt, info, 32) and AES-256-GCM.
    // prf 0x01 * 32, salt 0x02 * 32, record key 0x03 * 32, nonce 0x04 * 12,
    // credential id 0x05 * 16, info last1-wallet-record-key-wrap-v1,
    // AAD is the UTF-8 prefix record-key-v1, then a big-endian length and the credential id,
    // then a big-endian length and the UTF-8 wallet id.
    // The salt is both the PRF input and the HKDF salt.
    private let prf = Data(repeating: 0x01, count: 32)
    private let salt = Data(repeating: 0x02, count: 32)
    private let recordKey = Data(repeating: 0x03, count: 32)
    private let nonce = Data(repeating: 0x04, count: 12)
    private let credentialID = Data(repeating: 0x05, count: 16)
    private let walletID = "setup-test"
    private let wrappingKey = Data(hex: "008cc565f450911dc9bd2e7664c2c9adb494ccb1589be68daa77c340c0a8c2d4")
    private let ciphertext = Data(hex: "c094343cedd3eb24f42ecb8619fd1c5e15487704dff2d29376bf66a433a0a90b16d32d9659a49ab6f70395102c7d5a1e")

    func testRelyingPartyIsSeparateFromLast1ID() {
        XCTAssertEqual(PasskeyRelyingParty.id, "wallet.last1.id")
        XCTAssertEqual(PasskeyRelyingParty.name, "Last1 Wallet")
    }

    func testPrfDerivationMatchesTheVector() throws {
        let derived = try recordKeyWrappingKey(prf: prf, salt: salt)
        XCTAssertEqual(derived, wrappingKey)
    }

    func testWrapAndUnwrapRoundTrip() throws {
        let wrapped = try wrapRecordKey(
            recordKey: recordKey,
            prf: prf,
            credentialID: credentialID,
            walletID: walletID,
            salt: salt,
            nonce: nonce
        )
        XCTAssertEqual(wrapped.ciphertext, ciphertext)
        let opened = try unwrapRecordKey(wrapped, prf: prf, walletID: walletID)
        XCTAssertEqual(opened, recordKey)
    }

    func testWrongPrfIsRejected() throws {
        let wrapped = try wrapRecordKey(
            recordKey: recordKey,
            prf: prf,
            credentialID: credentialID,
            walletID: walletID,
            salt: salt,
            nonce: nonce
        )
        var wrong = prf
        wrong[0] ^= 0x01
        XCTAssertThrowsError(try unwrapRecordKey(wrapped, prf: wrong, walletID: walletID)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
    }

    func testWrapFromAnotherWalletIsRejected() throws {
        let wrapped = try wrapRecordKey(
            recordKey: recordKey,
            prf: prf,
            credentialID: credentialID,
            walletID: walletID,
            salt: salt,
            nonce: nonce
        )
        XCTAssertThrowsError(try unwrapRecordKey(wrapped, prf: prf, walletID: "other-setup")) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
        var relabeled = wrapped
        relabeled.walletID = "other-setup"
        XCTAssertThrowsError(try unwrapRecordKey(relabeled, prf: prf, walletID: "other-setup")) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
    }

    func testMissingPrfDoesNotWrapTheStoreKey() throws {
        let missing = try passkeyUnlockFromCeremony(
            recordKey: recordKey,
            credentialID: credentialID,
            prf: nil,
            prfSupported: false,
            walletID: walletID,
            salt: salt,
            nonce: nonce
        )
        XCTAssertEqual(missing, .unsupported)

        let claimed = try passkeyUnlockFromCeremony(
            recordKey: recordKey,
            credentialID: credentialID,
            prf: nil,
            prfSupported: true,
            walletID: walletID,
            salt: salt,
            nonce: nonce
        )
        XCTAssertEqual(claimed, .unsupported)
    }
}

private extension Data {
    init(hex: String) {
        var data = Data()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            data.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        self = data
    }
}
