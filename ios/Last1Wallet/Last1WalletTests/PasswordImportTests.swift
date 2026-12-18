import XCTest
@testable import Last1Wallet

final class PasswordImportTests: XCTestCase {
    private func makeVault() -> PasswordVault {
        PasswordVault(environment: PasskeyEnvironment(
            directory: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true),
            secItemService: "last1.wallet.test.import.\(UUID().uuidString)",
            keychainAccessGroup: nil
        ))
    }

    func testRowsHandleQuotesCommasAndLineBreaks() {
        let text = "a,b,c\r\n\"x, y\",\"say \"\"hi\"\"\",\"two\nlines\"\n\n1,,3"
        XCTAssertEqual(PasswordCSV.rows(text), [
            ["a", "b", "c"],
            ["x, y", "say \"hi\"", "two\nlines"],
            ["1", "", "3"],
        ])
    }

    func testAppleExport() throws {
        let csv = "\u{FEFF}Title,URL,Username,Password,Notes,OTPAuth\n"
            + "amazon.com (me@example.com),https://www.amazon.com/,me@example.com,\"p,ss\"\"1\",,\n"
            + "Wi-Fi note,,,,just a note,\n"
        let batch = try PasswordCSV.parse(csv)
        XCTAssertEqual(batch.logins, [ImportedLogin(site: "amazon.com", username: "me@example.com", password: "p,ss\"1", createdAt: nil)])
        XCTAssertEqual(batch.otherSkipped, 1)
    }

    func testChromeFirefoxAndOnePasswordHeaders() throws {
        let chrome = try PasswordCSV.parse("name,url,username,password,note\nGitHub,https://github.com/login,octo,secret,\n")
        XCTAssertEqual(chrome.logins.first?.site, "github.com")
        let firefox = try PasswordCSV.parse("\"url\",\"username\",\"password\",\"httpRealm\"\n\"https://accounts.example.org\",\"me\",\"pw\",\"\"\n")
        XCTAssertEqual(firefox.logins.first?.site, "accounts.example.org")
        let onePassword = try PasswordCSV.parse("Title,Url,Username,Password,OTPAuth,Favorite\nShop,shop.example.com,me,pw,,false\n")
        XCTAssertEqual(onePassword.logins.first, ImportedLogin(site: "shop.example.com", username: "me", password: "pw", createdAt: nil))
    }

    func testBitwardenSkipsNonLoginsAndAppLinks() throws {
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
            + ",,login,Site,,,0,\"androidapp://com.example,https://example.com\",me,pw,\n"
            + ",,note,Secret note,text,,0,,,,\n"
            + ",,login,App only,,,0,android://abc@com.example.app,me,pw,\n"
        let batch = try PasswordCSV.parse(csv)
        XCTAssertEqual(batch.logins.map(\.site), ["example.com"])
        XCTAssertEqual(batch.otherSkipped, 2)
    }

    func testFileWithoutPasswordColumnsIsRefused() {
        XCTAssertThrowsError(try PasswordCSV.parse("first,last\nA,B\n")) { error in
            XCTAssertEqual((error as? PasskeyError)?.code, "csv_columns")
        }
        XCTAssertThrowsError(try PasswordCSV.parse(""))
    }

    func testSiteOnlyTakesWebAddresses() {
        XCTAssertEqual(PasswordImporter.site(from: "HTTPS://Www.Example.com/x"), "example.com")
        XCTAssertEqual(PasswordImporter.site(from: "example.com"), "example.com")
        XCTAssertNil(PasswordImporter.site(from: "android://hash@com.example.app/"))
        XCTAssertNil(PasswordImporter.site(from: "ftp://example.com"))
    }

    func testSaveKeepsWhatTheWalletAlreadyHas() throws {
        let vault = makeVault()
        defer { PasskeyStore(environment: vault.environment).reset() }
        try vault.save(site: "example.com", username: "me", password: "mine")
        let batch = PasswordImportBatch(source: "CSV file", logins: [
            ImportedLogin(site: "example.com", username: "me", password: "theirs", createdAt: nil),
            ImportedLogin(site: "other.com", username: "me", password: "a", createdAt: nil),
            ImportedLogin(site: "other.com", username: "me", password: "b", createdAt: nil),
        ])
        let (outcome, records) = PasswordImporter.save(batch, into: vault)
        XCTAssertEqual(outcome, PasswordImportOutcome(added: 1, alreadySaved: 2, failed: 0))
        XCTAssertEqual(records.map(\.site), ["other.com"])
        let mine = try XCTUnwrap(vault.list().first { $0.site == "example.com" })
        XCTAssertEqual(try vault.password(id: mine.id), "mine")
        XCTAssertEqual(try vault.password(id: records[0].id), "a")
    }

    func testResultText() {
        XCTAssertEqual(
            PasswordImportSheet.resultText(PasswordImportOutcome(added: 1, alreadySaved: 2, failed: 0)),
            "1 password imported. 2 were already saved, so Last1 Wallet kept its own copy."
        )
    }
}
