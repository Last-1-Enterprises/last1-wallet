import XCTest
@testable import Last1Wallet

final class RelayAddressTests: XCTestCase {
    /// Same vector as walletRequestBinding on last1.id: the body hash is
    /// sha256 base64url of the exact bytes sent.
    func testBindingMatchesTheServer() {
        let binding = RelayClient.binding(
            issuer: "https://auth.last1.id",
            identityId: "11111111-1111-4111-8111-111111111111",
            method: "post",
            path: "/api/relay/aliases",
            time: 1_800_000_000,
            body: Data(#"{"site":"shop.com"}"#.utf8)
        )
        XCTAssertEqual(binding, """
        last1-wallet-request-v1
        issuer=https://auth.last1.id
        identity=11111111-1111-4111-8111-111111111111
        method=POST
        path=/api/relay/aliases
        time=1800000000
        body=7Elzt4f71sPpCjKIVGoprnWAftVCBKgYUry9KpTBlus
        """)
        XCTAssertTrue(RelayClient.binding(issuer: "i", identityId: "x", method: "GET", path: "/p", time: 1, body: Data())
            .hasSuffix("body=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"))
    }

    func testDecodesServerAliasesAndCachesThem() throws {
        let json = #"""
        {"domain":"last1mail.com","aliases":[
          {"id":"a1","address":"k7f2q9x3bc@last1mail.com","site":"shop.com","label":null,"enabled":true,
           "created_at":"2026-12-18T00:30:00.123Z","last_forwarded_at":null,"forwarded_count":3},
          {"id":"a2","address":"zz23456789@last1mail.com","site":null,"label":"Newsletters","enabled":false,
           "created_at":"2026-12-18T00:31:00Z","last_forwarded_at":"2026-12-18T01:00:00.000Z","forwarded_count":0}
        ]}
        """#
        struct Listing: Decodable { var aliases: [RelayAlias] }
        let aliases = try RelayAliasJSON.decoder().decode(Listing.self, from: Data(json.utf8)).aliases
        XCTAssertEqual(aliases.map(\.title), ["shop.com", "Newsletters"])
        XCTAssertEqual(aliases[0].forwardedCount, 3)
        XCTAssertNotNil(aliases[1].lastForwardedAt)

        let cache = RelayAliasCache(directory: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString))
        defer { try? FileManager.default.removeItem(at: cache.directory) }
        cache.save(aliases)
        XCTAssertEqual(cache.load(), aliases)
        // Paused addresses are not offered in AutoFill.
        XCTAssertEqual(cache.autofillEntries().map(\.text), ["k7f2q9x3bc@last1mail.com"])
        XCTAssertEqual(cache.autofillEntries().first?.label, "Relay address · shop.com")
        cache.delete()
        XCTAssertEqual(cache.load(), [])
    }

    func testCacheKeepsEachAccountsAddressesForAutoFill() {
        func alias(_ id: String, _ address: String, _ site: String) -> RelayAlias {
            RelayAlias(id: id, address: address, site: site, label: nil, enabled: true, createdAt: nil, lastForwardedAt: nil, forwardedCount: 0)
        }
        let cache = RelayAliasCache(directory: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString))
        defer { try? FileManager.default.removeItem(at: cache.directory) }
        // A list saved before accounts were kept apart is offered until an account saves its own.
        cache.save([alias("old", "old@last1mail.com", "old.com")])
        XCTAssertEqual(cache.autofillEntries().map(\.text), ["old@last1mail.com"])

        cache.save([alias("p1", "p1@last1mail.com", "shop.com")], account: "id-personal", label: "pat@example.com")
        cache.save([alias("w1", "w1@last1mail.com", "jobs.com")], account: "id-work", label: "pat@work.example")
        XCTAssertEqual(cache.load(account: "id-personal").map(\.address), ["p1@last1mail.com"])
        XCTAssertEqual(cache.load(account: "id-work").map(\.address), ["w1@last1mail.com"])
        // Both accounts' addresses are offered, each labeled with its account.
        let entries = cache.autofillEntries()
        XCTAssertEqual(Set(entries.map(\.text)), ["p1@last1mail.com", "w1@last1mail.com"])
        XCTAssertTrue(entries.contains { $0.label == "Relay address · shop.com (pat@example.com)" })

        cache.remove(account: "id-work")
        XCTAssertEqual(cache.autofillEntries().map(\.text), ["p1@last1mail.com"])
        XCTAssertEqual(cache.autofillEntries().first?.label, "Relay address · shop.com")
    }
}
