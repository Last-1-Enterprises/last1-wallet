import XCTest
@_spi(Testing) @testable import Last1WalletCore

final class IssuerTrustTests: XCTestCase {
    /// Public values from https://auth.last1.id/.well-known/jwks.json on 2026-11-18.
    /// Update these when that key rotates. See docs/CLIENT_REGISTRATION.md.
    private let pinnedKid = "last1-prod-rs256-v1"
    private let pinnedThumbprint = "y-2os_UQyvyQy0mpbl_WCnP-94q73uXniilf7fgczfs"

    func testClientIDDefaultsToTheSlugAndIsNotAUUID() throws {
        XCTAssertEqual(Last1OAuthClient.defaultClientID, "last1-wallet")
        XCTAssertEqual(Last1OAuthClient.clientID(configured: nil), "last1-wallet")
        XCTAssertEqual(Last1OAuthClient.clientID(configured: "  "), "last1-wallet")
        XCTAssertEqual(Last1OAuthClient.clientID(configured: " last1-wallet "), "last1-wallet")
        XCTAssertNil(UUID(uuidString: Last1OAuthClient.defaultClientID))
        XCTAssertNotNil(UUID(uuidString: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"))
        XCTAssertEqual(Last1OAuthClient.issuer, "https://auth.last1.id")
        XCTAssertEqual(Last1OAuthClient.redirectURI, "https://wallet.last1.id/oauth/callback")
        XCTAssertEqual(Last1OAuthClient.redirectHost, "wallet.last1.id")
        XCTAssertEqual(Last1OAuthClient.scopes, ["openid", "offline_access", "openid4vci:identity"])
        XCTAssertEqual(Last1OAuthClient.scopeString, "openid offline_access openid4vci:identity")
        let callback = URL(string: Last1OAuthClient.redirectURI + "?code=one&state=two")
        XCTAssertEqual(callback?.scheme, "https")
        XCTAssertEqual(callback?.host, Last1OAuthClient.redirectHost)
        XCTAssertEqual(callback?.path, Last1OAuthClient.redirectPath)
        XCTAssertTrue(Last1OAuthClient.isCallback(try XCTUnwrap(callback)))
        XCTAssertFalse(Last1OAuthClient.isCallback(URL(string: "app.last1.wallet:/oauth/callback")!))
        XCTAssertFalse(Last1OAuthClient.isCallback(URL(string: "https://wallet.last1.id/other")!))
    }

    func testPinnedDiscoveryKeyMatchesKidAndThumbprint() throws {
        let store = try TrustStore.bundled()
        XCTAssertEqual(store.placeholders, [])
        // Published at https://auth.last1.id/.well-known/jwt-vc-issuer, fetched 2026-12-05.
        let credentialKeys = try XCTUnwrap(store.keysByIssuer["https://auth.last1.id"])
        XCTAssertEqual(credentialKeys.count, 1)
        XCTAssertEqual(credentialKeys[0].x, "UDgR1WrpME4JAwh0yt6QZN62rWFa5NAFXcuLORPFhvA")
        XCTAssertEqual(credentialKeys[0].y, "k_DpnzW15EpNhQX1znNyw_tHf9vCyzEOx7JzXXBQdCo")
        // Last1 ID's kid is the RFC 7638 thumbprint of the public key.
        XCTAssertEqual(credentialKeys[0].kid, jwkThumbprint(credentialKeys[0]))
        XCTAssertEqual(store.oauthKeys.count, 1)
        let key = try XCTUnwrap(store.oauthKeys.first)
        XCTAssertEqual(key.iss, "https://auth.last1.id")
        XCTAssertEqual(key.kid, pinnedKid)
        XCTAssertEqual(key.thumbprint, pinnedThumbprint)
        XCTAssertEqual(key.kty, "RSA")
        XCTAssertEqual(key.alg, "RS256")
        XCTAssertEqual(key.use, "sig")
        XCTAssertEqual(key.e, "AQAB")
        XCTAssertEqual(rsaJwkThumbprint(n: key.n, e: key.e), key.thumbprint)
        XCTAssertNotEqual(key.kid, key.thumbprint)
    }

    func testCredentialKeyThumbprintMustMatchXAndY() throws {
        let jwk = SoftwareP256Key().publicJWK
        let thumbprint = jwkThumbprint(jwk)
        let good = """
        {"issuers":[{"iss":"https://issuer.example.test","placeholder":false,"kid":"\(thumbprint)","x":"\(jwk.x)","y":"\(jwk.y)","thumbprint":"\(thumbprint)"}]}
        """
        let store = try TrustStore.load(Data(good.utf8))
        XCTAssertEqual(store.keysByIssuer["https://issuer.example.test"]?.first?.kid, thumbprint)
        let wrong = """
        {"issuers":[{"iss":"https://issuer.example.test","placeholder":false,"kid":"\(thumbprint)","x":"\(jwk.x)","y":"\(jwk.y)","thumbprint":"not-the-thumbprint"}]}
        """
        XCTAssertThrowsError(try TrustStore.load(Data(wrong.utf8))) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
        let missing = """
        {"issuers":[{"iss":"https://issuer.example.test","placeholder":false,"kid":"\(thumbprint)","x":"\(jwk.x)","y":"\(jwk.y)"}]}
        """
        XCTAssertThrowsError(try TrustStore.load(Data(missing.utf8))) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
    }

    func testOAuthThumbprintMismatchIsRejected() throws {
        let bad = """
        {"issuers":[],"oauth_jwks":[{"iss":"https://auth.last1.id","kty":"RSA","alg":"RS256","use":"sig","kid":"last1-prod-rs256-v1","e":"AQAB","n":"\(String(repeating: "A", count: 342))","thumbprint":"\(pinnedThumbprint)"}]}
        """
        XCTAssertThrowsError(try TrustStore.load(Data(bad.utf8))) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
    }
}
