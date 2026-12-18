import XCTest
@testable import Last1Wallet

final class AutofillProfileTests: XCTestCase {
    func testEntriesListFilledFieldsInOrderAndSkipEmptyOnes() {
        var profile = AutofillProfile()
        profile.set(.email, "pat@example.com")
        profile.set(.fullName, "Pat Doe")
        profile.set(.phone, "   ")
        XCTAssertEqual(profile.entries.map(\.id), ["fullName", "email"])
        XCTAssertFalse(profile.entries[0].needsUserVerification)
    }

    func testTypedTextKeepsSpacesWhileEditingAndIsTrimmedWhenFilled() {
        var profile = AutofillProfile()
        profile.set(.fullName, "Pat ")
        XCTAssertEqual(profile.value(.fullName), "Pat ")
        XCTAssertEqual(profile.filled(.fullName), "Pat")
        XCTAssertEqual(profile.entries.first?.text, "Pat")
    }

    func testWholeAddressFollowsTheLastAddressFieldWhenTwoOrMoreAreFilled() {
        var profile = AutofillProfile()
        profile.set(.streetAddress, "1 Main St")
        profile.set(.addressLine2, "Apt 2")
        profile.set(.city, "Austin")
        profile.set(.region, "TX")
        profile.set(.postalCode, "78701")
        profile.set(.birthday, "01/02/1990")
        let ids = profile.entries.map(\.id)
        XCTAssertEqual(ids, ["streetAddress", "addressLine2", "city", "region", "postalCode", "wholeAddress", "birthday"])
        let whole = profile.entries.first { $0.id == "wholeAddress" }
        XCTAssertEqual(whole?.text, "1 Main St Apt 2, Austin, TX 78701")
        XCTAssertEqual(whole?.needsUserVerification, true)
    }

    func testOneAddressFieldGetsNoWholeAddressLine() {
        var profile = AutofillProfile()
        profile.set(.city, "Austin")
        XCTAssertEqual(profile.entries.map(\.id), ["city"])
    }

    func testFillFromLast1OnlyFillsEmptyFieldsAndMarksThem() {
        var profile = AutofillProfile()
        profile.set(.email, "mine@example.com")
        let changed = profile.fillEmpty(fromLast1Name: "Mary Ann Smith", email: "last1@example.com")
        XCTAssertEqual(changed, 3)
        XCTAssertEqual(profile.filled(.email), "mine@example.com")
        XCTAssertFalse(profile.isFromLast1(.email))
        XCTAssertEqual(profile.filled(.givenName), "Mary Ann")
        XCTAssertEqual(profile.filled(.familyName), "Smith")
        XCTAssertTrue(profile.isFromLast1(.fullName))
        XCTAssertEqual(profile.fillEmpty(fromLast1Name: "Mary Ann Smith", email: "last1@example.com"), 0)
    }

    func testEditingALast1ValueDropsTheMark() {
        var profile = AutofillProfile()
        profile.fillEmpty(fromLast1Name: "Pat", email: nil)
        XCTAssertTrue(profile.isFromLast1(.givenName))
        XCTAssertNil(AutofillProfile.splitName("Pat").family)
        profile.set(.givenName, "Patricia")
        XCTAssertFalse(profile.isFromLast1(.givenName))
    }

    func testStoreRoundTripsAndDeletes() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = AutofillProfileStore(directory: directory)
        XCTAssertTrue(store.load().isEmpty)
        var profile = AutofillProfile()
        profile.set(.username, "pat_d")
        profile.fillEmpty(fromLast1Name: nil, email: "pat@example.com")
        try store.save(profile)
        let loaded = store.load()
        XCTAssertEqual(loaded.filled(.username), "pat_d")
        XCTAssertTrue(loaded.isFromLast1(.email))
        XCTAssertNotNil(loaded.updatedAt)
        store.delete()
        XCTAssertTrue(store.load().isEmpty)
    }

    func testProfilesKeepTheOldProfileAndNameEachLine() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        // Wallet 1.0 saved one profile in autofill-profile.json.
        var old = AutofillProfile()
        old.set(.email, "pat@example.com")
        try JSONEncoder().encode(old).write(to: directory.appendingPathComponent(AutofillProfileStore.legacyFileName))
        let store = AutofillProfileStore(directory: directory)
        var book = store.loadBook()
        XCTAssertEqual(book.profiles.map(\.name), ["Personal"])
        XCTAssertEqual(book.profiles[0].profile.filled(.email), "pat@example.com")
        XCTAssertEqual(book.entries.map(\.label), ["Email"])

        var work = AutofillProfile()
        work.set(.email, "pat@work.example")
        book.profiles.append(NamedAutofillProfile(name: book.suggestedNewName, profile: work))
        try store.saveBook(book)
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.legacyURL.path))
        let reloaded = store.loadBook()
        XCTAssertEqual(reloaded.profiles.map(\.name), ["Personal", "Work"])
        XCTAssertEqual(reloaded.entries.map(\.label), ["Personal · Email", "Work · Email"])
        XCTAssertEqual(Set(reloaded.entries.map(\.id)).count, 2)

        try store.save(AutofillProfile(), id: reloaded.profiles[1].id)
        XCTAssertEqual(store.loadBook().entries.map(\.label), ["Email"])
    }
}
