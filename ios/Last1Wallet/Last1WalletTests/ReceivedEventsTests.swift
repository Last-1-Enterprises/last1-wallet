import XCTest
@_spi(Testing) import Last1WalletCore
@testable import Last1Wallet

@MainActor
final class ReceivedEventsTests: XCTestCase {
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
        if let environment { WalletFiles.reset(environment) }
        environment = nil
    }

    private func sample() throws -> SavedReceivedEvents {
        let json = #"""
        {"truncated":false,"events":[
          {"id":"e3","app_id":"b","app_name":"Second App","label":"Completed session","kind":"activity","occurred_at":"2026-12-23T17:00:00.000Z"},
          {"id":"e2","app_id":"a","app_name":"First App","label":"Positive peer feedback","kind":"peer","occurred_at":"2026-12-22T17:00:00.000Z"},
          {"id":"e1","app_id":"b","app_name":"Second App","label":"New kind","kind":"something_new","occurred_at":"2026-12-21T17:00:00Z"}
        ]}
        """#
        let listing = try ReceivedEventsClient.decode(Data(json.utf8))
        return SavedReceivedEvents(events: listing.events, truncated: listing.truncated, fetchedAt: Date(timeIntervalSince1970: 1_800_000_000))
    }

    func testDecodesAndGroupsByApp() throws {
        let saved = try sample()
        XCTAssertEqual(saved.groups.map(\.name), ["Second App", "First App"])
        XCTAssertEqual(saved.groups[0].events.map(\.id), ["e3", "e1"])
        XCTAssertEqual(saved.events.map(\.isPeer), [false, true, false])
    }

    func testAnUnreadableAnswerIsAnError() {
        XCTAssertThrowsError(try ReceivedEventsClient.decode(Data(#"{"error":"no"}"#.utf8)))
    }

    func testSavedPerAccountAndReadBackAfterRelaunch() throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        let saved = try sample()
        try model.saveReceivedEvents(saved, account: "id-personal")
        try model.saveReceivedEvents(SavedReceivedEvents(events: [], truncated: false, fetchedAt: saved.fetchedAt), account: "id-work")

        let store = try CredentialRecordStore(environment: environment)
        XCTAssertEqual(store.loadReceivedEvents()["id-personal"], saved)
        XCTAssertEqual(store.loadReceivedEvents()["id-work"]?.events, [])

        model.removeReceivedEvents(account: "id-work")
        XCTAssertNil(try CredentialRecordStore(environment: environment).loadReceivedEvents()["id-work"])
        XCTAssertEqual(model.receivedEvents["id-personal"], saved)
    }

    func testEraseWalletRemovesTheList() throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        try model.saveReceivedEvents(try sample(), account: "id-personal")
        model.eraseWallet()
        XCTAssertTrue(model.receivedEvents.isEmpty)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        XCTAssertTrue(model.receivedEvents.isEmpty)
        XCTAssertTrue(try CredentialRecordStore(environment: environment).loadReceivedEvents().isEmpty)
    }
}
