import Foundation
import XCTest
@testable import Last1WalletCore

final class RecoveryTests: XCTestCase {
    private let walletID = "wallet-1"

    /// Codes computed by a separate Python implementation from fixed bytes.
    private let reference = [
        "L1RP1-000G4-0R40M-30E20-9185G-R38E1-W0M8H-248H6-4RK2C-8H248-H2WBH-E5RH2-48H24-RK2C9-H248H-24QJY-BSF01-J2WCT",
        "L1RP1-000G4-0R40M-30E20-9185G-R38E1-W1EHT-ZEXQT-FFWQH-Y3SZD-XECSZ-5CKP6-VVVEW-9HY2R-70C7H-P54WJ-228PM-765W0",
        "L1RP1-000G4-0R40M-30E20-9185G-R38E1-W1RS3-M8HAE-9X64T-KJF9H-6NWQT-WBNB5-EN2NB-SFNRQ-AYBXE-5TMYJ-T78FF-HKN7E",
    ]

    func testPiecesMatchTheReference() throws {
        let secret = try RecoverySecret(setID: Data(0..<16), key: Data(32..<64))
        let codes = try secret.pieces(slope: Data(100..<132)).map { RecoveryCode.piece($0).text }
        XCTAssertEqual(codes, reference)
    }

    func testAnyTwoPiecesRebuildTheKeyInAnyOrder() throws {
        let secret = RecoverySecret()
        let pieces = try secret.pieces(slope: RecoverySecret.newSlope())
        for a in pieces {
            for b in pieces where a.holder != b.holder {
                XCTAssertEqual(try RecoverySecret(a, b), secret)
            }
            XCTAssertThrowsError(try RecoverySecret(a, a))
            XCTAssertNotEqual(a.share, secret.key)
        }
        let others = try RecoverySecret().pieces(slope: RecoverySecret.newSlope())
        XCTAssertThrowsError(try RecoverySecret(pieces[0], others[1]))
    }

    func testFieldInverse() {
        XCTAssertEqual(RecoveryField.multiply(0x57, 0x83), 0xC1)
        for value in UInt8(1)...255 {
            XCTAssertEqual(RecoveryField.multiply(value, RecoveryField.inverse(value)), 1)
        }
    }

    func testCodesSurviveSloppyTypingAndCatchMistakes() throws {
        let code = reference[1]
        let parsed = try RecoveryCode(text: code)
        XCTAssertEqual(parsed.text, code)
        XCTAssertEqual(try RecoveryCode(text: "  " + code.lowercased().replacingOccurrences(of: "-", with: " ") + "\n"), parsed)
        // O for 0 after the prefix.
        XCTAssertEqual(try RecoveryCode(text: "L1RP1-" + code.dropFirst(6).replacingOccurrences(of: "0", with: "O")), parsed)
        XCTAssertThrowsError(try RecoveryCode(text: code.replacingOccurrences(of: "ZEXQT", with: "ZEXQS")))
        XCTAssertThrowsError(try RecoveryCode(text: String(code.dropLast())))
        XCTAssertThrowsError(try RecoveryCode(text: ""))
        XCTAssertThrowsError(try RecoveryCode(text: "L1RP1"))
        // A piece can't be passed off as the whole key.
        XCTAssertThrowsError(try RecoveryCode(text: code.replacingOccurrences(of: "L1RP1", with: "L1RM1")))
        XCTAssertFalse(RecoveryCode.looksLike("https://last1.id"))
    }

    func testABackupOpensWithTwoPiecesOrTheMoveCode() throws {
        var own = OwnRecovery()
        own.personName = "Sam"
        let phrase = try generateRecoveryPhrase()
        let seed = try bip39BackupSeed(phrase: phrase)
        let backup = try makeBackup(own: own, phrase: phrase)

        for pair in [(RecoveryHolder.last1ID, RecoveryHolder.person), (.card, .last1ID), (.person, .card)] {
            var attempt = try XCTUnwrap(RecoveryAttempt(backup: backup))
            XCTAssertNil(try attempt.add(own.code(for: pair.0)))
            XCTAssertThrowsError(try attempt.add(own.code(for: pair.0)))
            XCTAssertEqual(try attempt.add(own.code(for: pair.1)), seed)
        }
        var moved = try XCTUnwrap(RecoveryAttempt(backup: backup))
        XCTAssertEqual(try moved.add(own.moveCode()), seed)

        let opened = try openPortableBackup(bundle: backup, key: .bip39Seed(seed), walletID: walletID)
        XCTAssertEqual(opened.recovery?.own, own)
    }

    func testOtherPiecesAndAChangedFileAreRefused() throws {
        let own = OwnRecovery()
        let backup = try makeBackup(own: own, phrase: try generateRecoveryPhrase())
        var attempt = try XCTUnwrap(RecoveryAttempt(backup: backup))
        XCTAssertThrowsError(try attempt.add(OwnRecovery().code(for: .card)))
        XCTAssertThrowsError(try attempt.add(OwnRecovery().moveCode()))
        XCTAssertTrue(attempt.pieces.isEmpty)

        var moved = backup
        moved.walletID = "wallet-2"
        var wrong = try XCTUnwrap(RecoveryAttempt(backup: moved))
        XCTAssertThrowsError(try wrong.add(own.moveCode()))
    }

    func testABackupWithoutRecoveryStillWorks() throws {
        let phrase = try generateRecoveryPhrase()
        let backup = try exportPortableBackup(credentials: [], exportedAt: 1, walletID: walletID, key: .bip39(phrase: phrase))
        XCTAssertNil(portableBackupObject(backup)["recoveryWrap"])
        XCTAssertNil(RecoveryAttempt(backup: backup))
        XCTAssertNil(try openPortableBackup(bundle: backup, key: .bip39(phrase: phrase), walletID: walletID).recovery)
    }

    /// Goes through the JSON file, as a restore does.
    private func makeBackup(own: OwnRecovery, phrase: String) throws -> PortableBackup {
        let backup = try exportPortableBackup(
            credentials: [],
            recovery: RecoveryState(own: own),
            exportedAt: 1,
            walletID: walletID,
            key: .bip39(phrase: phrase)
        )
        let data = try JSONSerialization.data(withJSONObject: portableBackupObject(backup))
        return try parsePortableBackup(try parseJSONObject(data))
    }
}
