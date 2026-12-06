import XCTest
@_spi(Testing) @testable import Last1WalletCore

final class HeldStatusListTests: XCTestCase {
    func testHeldCredentialStatusURLsStayOnTheIssuerOrigin() throws {
        let key = SoftwareMLDSA65Key().publicJWK
        let trust = TrustStore(keysByIssuer: ["https://example.test": [key]])
        let batch = CredentialBatch(
            batchId: "batch-1",
            issuer: "https://example.test",
            vct: "https://example.test/vct",
            copies: [
                BatchCopy(
                    jti: "copy-1",
                    holderKeyId: "key-1",
                    sdJwt: "credential-contents-must-not-be-fetched",
                    disclosures: ["disclosure-contents"],
                    statusURI: "https://example.test/status/batch",
                    statusIndex: 0,
                    revoked: false
                ),
            ]
        )
        let lists = statusListsForBatches(
            [batch],
            trust: trust,
            credentialURIs: [
                (uri: "https://example.test/status/list", issuer: "https://example.test"),
                (uri: "https://evil.example/status", issuer: "https://example.test"),
            ]
        )
        XCTAssertEqual(lists.map(\.uri), ["https://example.test/status/batch", "https://example.test/status/list"])
        XCTAssertFalse(lists.map(\.uri).joined().contains("credential-contents"))
    }
}
