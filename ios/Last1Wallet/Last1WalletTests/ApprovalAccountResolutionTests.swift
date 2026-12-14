import XCTest
@testable import Last1Wallet

/// Pen test (2026-12-11): a cross-device sign-in approval must never pick an
/// account silently when the wallet holds more than one, so a relayed or
/// phished code cannot be approved for an account the person did not choose.
final class ApprovalAccountResolutionTests: XCTestCase {
    func testNoAccountsIsNotLinked() {
        XCTAssertEqual(
            WalletModel.resolveApprovalAccount(accountIDs: [], pinned: nil, chosen: nil),
            .notLinked
        )
    }

    func testSingleAccountIsUsedWithoutAChoice() {
        XCTAssertEqual(
            WalletModel.resolveApprovalAccount(accountIDs: ["a"], pinned: nil, chosen: nil),
            .account("a")
        )
    }

    func testMultipleAccountsWithoutAChoiceMustChoose() {
        XCTAssertEqual(
            WalletModel.resolveApprovalAccount(accountIDs: ["a", "b"], pinned: nil, chosen: nil),
            .chooseAccount
        )
    }

    func testMultipleAccountsUseTheExplicitChoice() {
        XCTAssertEqual(
            WalletModel.resolveApprovalAccount(accountIDs: ["a", "b"], pinned: nil, chosen: "b"),
            .account("b")
        )
    }

    func testAChoiceTheWalletDoesNotHoldStillMustChoose() {
        XCTAssertEqual(
            WalletModel.resolveApprovalAccount(accountIDs: ["a", "b"], pinned: nil, chosen: "z"),
            .chooseAccount
        )
    }

    func testPinnedAccountTheWalletHoldsIsUsed() {
        XCTAssertEqual(
            WalletModel.resolveApprovalAccount(accountIDs: ["a", "b"], pinned: "b", chosen: "a"),
            .account("b")
        )
    }

    func testPinnedAccountTheWalletDoesNotHoldIsRejected() {
        XCTAssertEqual(
            WalletModel.resolveApprovalAccount(accountIDs: ["a", "b"], pinned: "z", chosen: "a"),
            .wrongAccount
        )
    }
}
