import XCTest
@testable import Last1Wallet

final class AccountsTests: XCTestCase {
    private func login(_ site: String, _ user: String) -> LoginRecord {
        let date = Date(timeIntervalSince1970: 1_800_000_000)
        return LoginRecord(id: UUID().uuidString, site: site, username: user, createdAt: date, updatedAt: date, lastUsedAt: nil)
    }

    private func alias(_ address: String, site: String?, enabled: Bool = true) -> RelayAlias {
        RelayAlias(id: UUID().uuidString, address: address, site: site, label: nil, enabled: enabled, createdAt: nil, lastForwardedAt: nil, forwardedCount: 0)
    }

    func testSitesGroupLoginsAndRelayAddresses() {
        let sites = SiteAccount.build(
            logins: [login("shop.com", "a@last1mail.com"), login("news.org", "me")],
            aliases: [
                OwnedRelayAlias(alias: alias("a@last1mail.com", site: "https://accounts.shop.com/signup"), accountId: "i1"),
                OwnedRelayAlias(alias: alias("b@last1mail.com", site: "games.net"), accountId: "i1"),
                OwnedRelayAlias(alias: alias("c@last1mail.com", site: nil), accountId: "i1"),
            ]
        )
        XCTAssertEqual(sites.map(\.site), ["games.net", "news.org", "shop.com"])
        let shop = sites[2]
        XCTAssertEqual(shop.logins.count, 1)
        XCTAssertEqual(shop.aliases.first?.alias.address, "a@last1mail.com")
        XCTAssertEqual(shop.accountEmail, "a@last1mail.com")
        XCTAssertNil(sites[1].accountEmail)
    }

    func testActiveAliasPrefersOneThatIsOn() {
        let site = SiteAccount(site: "shop.com", logins: [], aliases: [
            OwnedRelayAlias(alias: alias("off@last1mail.com", site: "shop.com", enabled: false), accountId: "i1"),
            OwnedRelayAlias(alias: alias("on@last1mail.com", site: "shop.com"), accountId: "i1"),
        ])
        XCTAssertEqual(site.activeAlias?.alias.address, "on@last1mail.com")
    }

    func testDirectoryDecodesAndMatchesSubdomains() throws {
        let json = #"{"source":"JustDeleteMe","updated":"2026-12-18","sites":[{"name":"Shop","domains":["shop.com"],"difficulty":"hard","url":"https://shop.com/delete","email":"privacy@shop.com"},{"name":"Odd","domains":["odd.io"],"difficulty":"impossible"}]}"#
        let directory = try JSONDecoder().decode(DeletionDirectory.self, from: Data(json.utf8))
        XCTAssertEqual(directory.site(for: "www.Shop.com")?.email, "privacy@shop.com")
        XCTAssertEqual(directory.site(for: "accounts.shop.com")?.name, "Shop")
        XCTAssertNil(directory.site(for: "notshop.com"))
        XCTAssertEqual(directory.site(for: "odd.io")?.difficulty, .impossible)
        XCTAssertEqual(directory.site(for: "shop.com")?.safeURL?.absoluteString, "https://shop.com/delete")
        let unsafe = DeletionSite(name: "X", domains: ["x.com"], difficulty: .easy, url: URL(string: "javascript:alert(1)"))
        XCTAssertNil(unsafe.safeURL)
    }

    func testDeletionRequestTextAndDeadlines() throws {
        var request = DeletionRequest(siteName: "Shop", accountEmail: "a@last1mail.com", username: "shopper", law: .gdpr)
        XCTAssertTrue(request.body.contains("Article 17"))
        XCTAssertTrue(request.body.contains("a@last1mail.com (username shopper)"))
        request.law = .ccpa
        XCTAssertTrue(request.body.contains("1798.105"))

        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        let sent = Date(timeIntervalSince1970: 1_797_552_000) // 2026-12-18
        let gdpr = DeletionRequest.Law.gdpr.deadline(from: sent, calendar: calendar)
        XCTAssertEqual(calendar.dateComponents([.month, .day], from: gdpr), DateComponents(month: 1, day: 18))
        let ccpa = DeletionRequest.Law.ccpa.deadline(from: sent, calendar: calendar)
        XCTAssertEqual(calendar.dateComponents([.day], from: sent, to: ccpa).day, 45)

        let url = try XCTUnwrap(request.mailURL(to: "re-bbbbbbbbbbbbbbbbbbbbbbbb@last1mail.com"))
        XCTAssertEqual(url.scheme, "mailto")
        XCTAssertTrue(url.absoluteString.hasPrefix("mailto:re-bbbbbbbbbbbbbbbbbbbbbbbb@last1mail.com?subject="))
    }

    func testRequestLogKeepsTheLatestPerSite() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).appendingPathComponent("log.json")
        let log = DeletionRequestLog(url: url)
        let early = Date(timeIntervalSince1970: 1_800_000_000)
        try log.add(SentDeletionRequest(id: "1", site: "shop.com", law: "gdpr", sentFrom: "a@x.com", to: "p@shop.com", sentAt: early, dueAt: early))
        try log.add(SentDeletionRequest(id: "2", site: "shop.com", law: "ccpa", sentFrom: "a@x.com", to: "p@shop.com", sentAt: early.addingTimeInterval(60), dueAt: early))
        XCTAssertEqual(log.latest(for: "shop.com")?.id, "2")
        try log.remove(site: "shop.com")
        XCTAssertNil(log.latest(for: "shop.com"))
    }

    func testEmailCheckForTheRequestForm() {
        XCTAssertTrue(DeletionRequestView.looksLikeEmail(" privacy@shop.com "))
        XCTAssertFalse(DeletionRequestView.looksLikeEmail("privacy at shop"))
    }
}
