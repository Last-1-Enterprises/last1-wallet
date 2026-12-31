import AuthenticationServices
import XCTest
@testable import Last1Wallet

final class OneTimeCodeTests: XCTestCase {
    /// The published RFC 6238 test keys: "1234567890" repeated to a length.
    private func rfcKey(_ length: Int) -> Data {
        Data(String(repeating: "1234567890", count: 7).utf8.prefix(length))
    }

    private func makeVault() -> PasswordVault {
        PasswordVault(environment: PasskeyEnvironment(
            directory: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true),
            secItemService: "last1.wallet.test.codes.\(UUID().uuidString)",
            keychainAccessGroup: nil
        ))
    }

    func testRFC6238Vectors() throws {
        let sha1 = try OneTimeCode(key: rfcKey(20), algorithm: .sha1, digits: 8)
        let sha256 = try OneTimeCode(key: rfcKey(32), algorithm: .sha256, digits: 8)
        let sha512 = try OneTimeCode(key: rfcKey(64), algorithm: .sha512, digits: 8)
        let expected: [(TimeInterval, String, String, String)] = [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ]
        for (time, one, two, five) in expected {
            let date = Date(timeIntervalSince1970: time)
            XCTAssertEqual(sha1.code(at: date), one)
            XCTAssertEqual(sha256.code(at: date), two)
            XCTAssertEqual(sha512.code(at: date), five)
        }
        XCTAssertEqual(sha1.secondsLeft(at: Date(timeIntervalSince1970: 59)), 1)
        XCTAssertEqual(sha1.secondsLeft(at: Date(timeIntervalSince1970: 60)), 30)
    }

    func testBase32RoundTripsAndForgivesSpacing() {
        for length in 1...12 {
            let data = rfcKey(length)
            XCTAssertEqual(Base32.decode(Base32.encode(data)), data)
        }
        XCTAssertEqual(Base32.encode(Data("foobar".utf8)), "MZXW6YTBOI")
        XCTAssertEqual(Base32.decode("mzxw 6ytb-oi======"), Data("foobar".utf8))
        XCTAssertNil(Base32.decode("not base32!"))
        XCTAssertNil(Base32.decode(" "))
    }

    func testReadsQRCodesAndSetupKeys() throws {
        let key = Base32.encode(rfcKey(20))
        XCTAssertEqual(try OneTimeCode(key.lowercased()), try OneTimeCode(key: rfcKey(20)))
        let scanned = try OneTimeCode("otpauth://totp/Example%20Co:pat@example.com?issuer=Example%20Co&algorithm=SHA256&digits=8&period=60&secret=" + key)
        XCTAssertEqual(scanned, try OneTimeCode(key: rfcKey(20), algorithm: .sha256, digits: 8, period: 60))
        XCTAssertEqual(try OneTimeCode(scanned.uri), scanned)
        for bad in ["", "https://example.com", "otpauth://totp/x", "otpauth://hotp/x?counter=1&secret=" + key,
                    "otpauth://totp/x?digits=40&secret=" + key, "otpauth://totp/x?period=0&secret=" + key,
                    "otpauth-migration://offline?data=abc"] {
            XCTAssertThrowsError(try OneTimeCode(bad), bad)
        }
    }

    func testReadsWhoACodeIsFor() {
        let both = OneTimeCodeLabel("otpauth://totp/Example%20Co%3A%20pat@example.com?secret=MZXW6YTBOI&issuer=Example%20Co")
        XCTAssertEqual(both.issuer, "Example Co")
        XCTAssertEqual(both.account, "pat@example.com")
        XCTAssertNil(both.site)
        let prefix = OneTimeCodeLabel("otpauth://totp/example.com:pat?secret=MZXW6YTBOI")
        XCTAssertEqual(prefix.site, "example.com")
        XCTAssertEqual(prefix.account, "pat")
        let bare = OneTimeCodeLabel("otpauth://totp/pat?secret=MZXW6YTBOI")
        XCTAssertEqual(bare.issuer, "")
        XCTAssertEqual(bare.account, "pat")
        let typed = OneTimeCodeLabel("MZXW 6YTB OI")
        XCTAssertEqual(typed.issuer + typed.account, "")
    }

    func testSuggestsTheLoginACodeIsFor() throws {
        let vault = makeVault()
        defer { PasskeyStore(environment: vault.environment).reset() }
        for (site, username) in [("github.com", "alex"), ("github.com", "pat@example.com"), ("shop.example", "pat@example.com"), ("x.com", "pat")] {
            try vault.save(site: site, username: username, password: "pw")
        }
        func suggested(_ label: String) -> [String] {
            OneTimeCodeLabel("otpauth://totp/\(label)").suggestions(from: vault.list()).map { "\($0.site) \($0.username)" }
        }
        XCTAssertEqual(suggested("GitHub:pat@example.com"), ["github.com pat@example.com", "github.com alex"])
        XCTAssertEqual(suggested("gist.github.com:alex"), ["github.com alex", "github.com pat@example.com"])
        XCTAssertEqual(suggested("X:pat"), ["x.com pat"])
        XCTAssertEqual(suggested("Dropbox:pat@example.com"), [])
        XCTAssertEqual(suggested("pat@example.com"), ["github.com pat@example.com", "shop.example pat@example.com"])
        XCTAssertEqual(OneTimeCodeLabel("MZXW6YTBOI").suggestions(from: vault.list()), [])
    }

    func testOnlySetupLinksOpenTheCodeSheet() throws {
        let url = try XCTUnwrap(URL(string: "otpauth://totp/Example:pat?secret=MZXW6YTBOI&issuer=Example"))
        let link = try XCTUnwrap(OneTimeCodeLink(url: url))
        XCTAssertEqual(try OneTimeCode(link.text).key, Data("foobar".utf8))
        XCTAssertEqual(OneTimeCodeLabel(link.text).issuer, "Example")
        XCTAssertNil(OneTimeCodeLink(url: try XCTUnwrap(URL(string: "https://wallet.last1.id/oauth/callback?code=1"))))
    }

    @MainActor
    func testASetupLinkOpensOverTheFrontSheet() throws {
        func link(_ name: String) throws -> OneTimeCodeLink {
            try XCTUnwrap(OneTimeCodeLink(url: try XCTUnwrap(URL(string: "otpauth://totp/\(name)?secret=MZXW6YTBOI"))))
        }
        let center = OneTimeCodeLinkCenter()
        let (first, second, third) = (try link("first"), try link("second"), try link("third"))
        let (form, inner) = (UUID(), UUID())

        // Nothing is open: the main screen shows it, and a form opened later doesn't take it.
        center.open(first)
        center.sheetOpened(form)
        XCTAssertEqual(center.link(over: nil)?.id, first.id)
        XCTAssertNil(center.link(over: form))
        center.close(over: nil)

        // A form is open: the main screen has nothing to show, so the form stays.
        center.open(first)
        XCTAssertNil(center.link(over: nil))
        XCTAssertEqual(center.link(over: form)?.id, first.id)

        // A form inside that sheet takes the next link, and the first one stays under it.
        center.sheetOpened(inner)
        center.open(second)
        XCTAssertEqual(center.link(over: form)?.id, first.id)
        XCTAssertEqual(center.link(over: inner)?.id, second.id)
        center.open(third)
        XCTAssertEqual(center.link(over: inner)?.id, third.id)

        // Closing goes back one sheet at a time and never drops a link.
        center.close(over: form)
        center.sheetClosed(inner)
        XCTAssertEqual(center.link(over: form)?.id, third.id)
        center.close(over: form)
        center.sheetClosed(form)
        XCTAssertNil(center.link(over: nil))
        XCTAssertNil(center.link(over: form))
    }

    func testVaultKeepsACodeWithItsLogin() throws {
        let vault = makeVault()
        defer { PasskeyStore(environment: vault.environment).reset() }
        let code = try OneTimeCode(key: rfcKey(20))
        let login = try vault.save(site: "example.com", username: "pat", password: "one")
        XCTAssertNil(login.hasCode)
        XCTAssertEqual(LoginIdentitySync.identities(from: [login]).count, 1)

        let withCode = try vault.setCode(code, id: login.id)
        XCTAssertEqual(withCode.hasCode, true)
        XCTAssertEqual(try vault.code(id: login.id), code)
        XCTAssertEqual(LoginIdentitySync.identities(from: [withCode]).count, 2)
        // Turning AutoFill on later sends every login and code, and a list that
        // can't be read is not taken for an empty one.
        XCTAssertEqual(try PasskeyIdentitySync.allIdentities(vault.environment).count, 2)
        let saved = try Data(contentsOf: vault.url)
        try Data("not a list".utf8).write(to: vault.url)
        XCTAssertThrowsError(try PasskeyIdentitySync.allIdentities(vault.environment))
        try saved.write(to: vault.url)
        // The list on disk never holds the setup.
        XCTAssertFalse(try String(contentsOf: vault.url, encoding: .utf8).contains(Base32.encode(code.key)))

        // A new password keeps the code.
        XCTAssertEqual(try vault.save(site: "example.com", username: "pat", password: "two").hasCode, true)
        XCTAssertEqual(try vault.allWithPasswords().saved.first?.code, code)
        XCTAssertEqual(vault.missingPasswords(), [])

        XCTAssertNil(try vault.setCode(nil, id: login.id).hasCode)
        XCTAssertThrowsError(try vault.code(id: login.id))

        try vault.setCode(code, id: login.id)
        try vault.delete(id: login.id)
        XCTAssertThrowsError(try vault.code(id: login.id))
    }

    func testAListFromTheLastVersionStillOpens() throws {
        let old = Data(#"[{"id":"1","site":"example.com","username":"pat","createdAt":0,"updatedAt":0}]"#.utf8)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        XCTAssertNil(try XCTUnwrap(decoder.decode([LoginRecord].self, from: old).first).hasCode)
    }

    func testCSVImportBringsCodes() throws {
        let key = Base32.encode(rfcKey(20))
        let csv = "Title,URL,Username,Password,Notes,OTPAuth\n"
            + "A,https://a.example,pat,pw,,otpauth://totp/a?secret=\(key)\n"
            + "B,https://b.example,pat,pw,,steam://nope\n"
            + "C,https://c.example,pat,,,\(key)\n"
            + "D,https://d.example,pat,pw,,\n"
        let batch = try PasswordCSV.parse(csv)
        XCTAssertEqual(batch.logins.map(\.site), ["a.example", "b.example", "d.example"])
        XCTAssertEqual(batch.codes, 1)
        XCTAssertEqual(batch.codesSkipped, 2)
        XCTAssertEqual(batch.otherSkipped, 0)
    }

    func testImportAddsACodeToALoginAlreadySaved() throws {
        let vault = makeVault()
        defer { PasskeyStore(environment: vault.environment).reset() }
        let mine = try vault.save(site: "example.com", username: "me", password: "mine")
        let code = try OneTimeCode(key: rfcKey(20))
        let batch = PasswordImportBatch(source: "Passwords", logins: [
            ImportedLogin(site: "example.com", username: "me", password: "theirs", code: code),
        ])
        let (outcome, records) = PasswordImporter.save(batch, into: vault)
        XCTAssertEqual(outcome, PasswordImportOutcome(alreadySaved: 1, codes: 1))
        XCTAssertEqual(records.map(\.id), [mine.id])
        XCTAssertEqual(try vault.password(id: mine.id), "mine")
        XCTAssertEqual(try vault.code(id: mine.id), code)

        // A code the wallet already has is never replaced.
        let other = try OneTimeCode(key: rfcKey(10))
        let again = PasswordImportBatch(source: "Passwords", logins: [
            ImportedLogin(site: "example.com", username: "me", password: "theirs", code: other),
        ])
        XCTAssertEqual(PasswordImporter.save(again, into: vault).0, PasswordImportOutcome(alreadySaved: 1))
        XCTAssertEqual(try vault.code(id: mine.id), code)
    }

    func testReadsCodesFromACredentialExchange() throws {
        let json = #"{"type":"totp","secret":"\#(Base32.encode(rfcKey(32)))","period":60,"digits":8,"username":"pat","algorithm":"sha256","issuer":"Example"}"#
        let handed = try JSONDecoder().decode(ASImportableCredential.TOTP.self, from: Data(json.utf8))
        XCTAssertEqual(
            CredentialExchangeImport.oneTimeCode(from: handed),
            try OneTimeCode(key: rfcKey(32), algorithm: .sha256, digits: 8, period: 60)
        )
    }
}
