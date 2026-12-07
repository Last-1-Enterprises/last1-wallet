import XCTest
@_spi(Testing) @testable import Last1WalletCore

final class IssuerTrustTests: XCTestCase {
    /// Production OAuth kid Last1 ID will sign with after this wallet ships.
    private let pinnedKid = Last1OAuthJOSE.productionKid
    private let pinnedThumbprint = Last1OAuthJOSE.productionThumbprint
    private let pinnedThumbprintHex = "8efb6f253c6351e7cde6255ae79d3723ad4cc6e340b4acbb694e40868c7b6605"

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
        let row = try bundledIssuerRow()
        XCTAssertEqual(store.placeholders, [])
        let published = try XCTUnwrap(store.keysByIssuer["https://auth.last1.id"])
        XCTAssertEqual(published.count, 1)
        XCTAssertEqual(published[0].kid, row.kid)
        XCTAssertEqual(jwkThumbprint(published[0]), row.recorded)
        XCTAssertEqual(store.unpublishedOAuthKeys, [])
        XCTAssertEqual(store.oauthKeys.count, 1)
        let key = try XCTUnwrap(store.oauthKeys.first)
        XCTAssertEqual(key.iss, "https://auth.last1.id")
        XCTAssertEqual(key.kid, pinnedKid)
        XCTAssertEqual(key.kty, Last1OAuthJOSE.akp)
        XCTAssertEqual(key.alg, Last1OAuthJOSE.mlDSA65)
        XCTAssertEqual(key.use, "sig")
        XCTAssertFalse(key.pub.isEmpty)
        XCTAssertEqual(key.thumbprint, pinnedThumbprint)
        XCTAssertEqual(akpJwkThumbprint(alg: key.alg, pub: key.pub), key.thumbprint)
        XCTAssertNotEqual(key.kid, key.thumbprint)
    }

    func testBundledProductionCredentialKeyThumbprintMatchesPinnedPub() throws {
        let row = try bundledIssuerRow()
        let store = try TrustStore.bundled()
        XCTAssertEqual(store.placeholders, [])
        XCTAssertTrue(store.statusURIByIssuer.isEmpty)
        let key = try XCTUnwrap(store.keysByIssuer["https://auth.last1.id"]?.first)
        XCTAssertEqual(row.kid, ["last1", "cred", "mldsa65", "v1"].joined(separator: "-"))
        XCTAssertEqual(key.kid, row.kid)
        XCTAssertEqual(key.pub, row.pub)
        let fromPub = jwkThumbprint(key)
        XCTAssertEqual(fromPub, row.recorded)
        XCTAssertEqual(akpJwkThumbprint(alg: Last1OAuthJOSE.mlDSA65, pub: key.pub), row.recorded)
        let pub = try XCTUnwrap(Data(base64URLEncoded: key.pub))
        XCTAssertEqual(pub.count, Last1OAuthJOSE.mlDSA65PublicKeyByteCount)
        XCTAssertEqual(pub.count, 1952)
        XCTAssertEqual(try key.cryptoKey().count, 1952)
        XCTAssertNotEqual(key.kid, fromPub)
    }

    func testBundledProductionOAuthKeyThumbprintAndPubLength() throws {
        let store = try TrustStore.bundled()
        XCTAssertEqual(store.unpublishedOAuthKeys, [])
        let key = try XCTUnwrap(store.oauthKeys.first)
        XCTAssertEqual(store.oauthKeys.count, 1)
        XCTAssertEqual(key.iss, "https://auth.last1.id")
        XCTAssertEqual(key.kid, Last1OAuthJOSE.productionKid)
        XCTAssertEqual(key.kty, Last1OAuthJOSE.akp)
        XCTAssertEqual(key.alg, Last1OAuthJOSE.mlDSA65)
        XCTAssertEqual(key.use, "sig")
        let pub = try XCTUnwrap(Data(base64URLEncoded: key.pub))
        XCTAssertEqual(pub.count, Last1OAuthJOSE.mlDSA65PublicKeyByteCount)
        XCTAssertEqual(pub.count, 1952)
        XCTAssertEqual(key.thumbprint, pinnedThumbprint)
        XCTAssertEqual(akpJwkThumbprint(alg: key.alg, pub: key.pub), pinnedThumbprint)
        let canonical = "{\"alg\":\"\(key.alg)\",\"kty\":\"AKP\",\"pub\":\"\(key.pub)\"}"
        let digest = sha256(Data(canonical.utf8))
        XCTAssertEqual(digest.map { String(format: "%02x", $0) }.joined(), pinnedThumbprintHex)
        XCTAssertNotEqual(key.kid, key.thumbprint)
    }

    func testOAuthMLDSA87PinIsAccepted() throws {
        let pub = Data(repeating: 0x11, count: Last1OAuthJOSE.mlDSA87PublicKeyByteCount).base64URLEncodedString()
        let thumbprint = akpJwkThumbprint(alg: Last1OAuthJOSE.mlDSA87, pub: pub)
        let json = """
        {"issuers":[],"oauth_jwks":[{"iss":"https://auth.last1.id","kty":"AKP","alg":"ML-DSA-87","use":"sig","kid":"last1-mldsa87","pub":"\(pub)","thumbprint":"\(thumbprint)"}]}
        """
        let store = try TrustStore.load(Data(json.utf8))
        XCTAssertEqual(store.oauthKeys.count, 1)
        XCTAssertEqual(store.oauthKeys.first?.alg, Last1OAuthJOSE.mlDSA87)
        XCTAssertEqual(store.oauthKeys.first?.thumbprint, thumbprint)
        XCTAssertEqual(store.unpublishedOAuthKeys, [])
    }

    func testCredentialClassicalPinsAreRejected() throws {
        let cases = [
            """
            {"issuers":[{"iss":"https://auth.last1.id","placeholder":false,"kid":"es256","kty":"EC","alg":"ES256","crv":"P-256","x":"abc","y":"def","thumbprint":"x"}]}
            """,
            """
            {"issuers":[{"iss":"https://auth.last1.id","placeholder":false,"kid":"p256","kty":"EC","crv":"P-256","x":"abc","y":"def","thumbprint":"x"}]}
            """,
        ]
        for json in cases {
            XCTAssertThrowsError(try TrustStore.load(Data(json.utf8))) { error in
                XCTAssertEqual((error as? WalletError)?.code, "untrusted_issuer")
            }
        }
    }

    func testOAuthClassicalAndNonLatticePinsAreRejected() throws {
        let cases = [
            """
            {"issuers":[],"oauth_jwks":[{"iss":"https://auth.last1.id","kty":"EC","alg":"ES256","use":"sig","kid":"p256","crv":"P-256","x":"abc","y":"def","thumbprint":"x"}]}
            """,
            """
            {"issuers":[],"oauth_jwks":[{"iss":"https://auth.last1.id","kty":"OKP","alg":"EdDSA","use":"sig","kid":"ed","crv":"Ed25519","x":"abc","thumbprint":"x"}]}
            """,
            """
            {"issuers":[],"oauth_jwks":[{"iss":"https://auth.last1.id","kty":"AKP","alg":"ML-DSA-44","use":"sig","kid":"last1-mldsa44","pub":"\(String(repeating: "A", count: 2603))","thumbprint":"x"}]}
            """,
        ]
        for json in cases {
            XCTAssertThrowsError(try TrustStore.load(Data(json.utf8))) { error in
                XCTAssertEqual((error as? WalletError)?.code, "malformed")
            }
        }
    }

    func testCredentialKeyThumbprintMustMatchPub() throws {
        let jwk = SoftwareMLDSA65Key().publicJWK
        let thumbprint = jwkThumbprint(jwk)
        let good = """
        {"issuers":[{"iss":"https://issuer.example.test","placeholder":false,"kid":"\(thumbprint)","pub":"\(jwk.pub)","thumbprint":"\(thumbprint)"}]}
        """
        let store = try TrustStore.load(Data(good.utf8))
        XCTAssertEqual(store.keysByIssuer["https://issuer.example.test"]?.first?.kid, thumbprint)
        let wrong = """
        {"issuers":[{"iss":"https://issuer.example.test","placeholder":false,"kid":"\(thumbprint)","pub":"\(jwk.pub)","thumbprint":"not-the-thumbprint"}]}
        """
        XCTAssertThrowsError(try TrustStore.load(Data(wrong.utf8))) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
        let missing = """
        {"issuers":[{"iss":"https://issuer.example.test","placeholder":false,"kid":"\(thumbprint)","pub":"\(jwk.pub)"}]}
        """
        XCTAssertThrowsError(try TrustStore.load(Data(missing.utf8))) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
    }

    func testOAuthRSAPinIsRejected() throws {
        let bad = """
        {"issuers":[],"oauth_jwks":[{"iss":"https://auth.last1.id","kty":"RSA","alg":"RS256","use":"sig","kid":"last1-prod-rs256-v1","e":"AQAB","n":"\(String(repeating: "A", count: 342))","thumbprint":"y-2os_UQyvyQy0mpbl_WCnP-94q73uXniilf7fgczfs"}]}
        """
        XCTAssertThrowsError(try TrustStore.load(Data(bad.utf8))) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
    }

    func testUnpublishedOAuthRowIsRecordedAndNotTrusted() throws {
        let json = """
        {"issuers":[],"oauth_jwks":[{"iss":"https://auth.last1.id","kty":"AKP","alg":"ML-DSA-65","use":"sig","kid":"last1-mldsa65-test","pub":"","thumbprint":"","unpublished":true}]}
        """
        let store = try TrustStore.load(Data(json.utf8))
        XCTAssertEqual(store.oauthKeys, [])
        XCTAssertEqual(store.unpublishedOAuthKeys.count, 1)
        XCTAssertEqual(store.unpublishedOAuthKeys.first?.kid, "last1-mldsa65-test")
        XCTAssertEqual(store.unpublishedOAuthKeys.first?.pub, "")
    }

    func testOAuthThumbprintMismatchIsRejected() throws {
        let pub = String(repeating: "A", count: 2603)
        let bad = """
        {"issuers":[],"oauth_jwks":[{"iss":"https://auth.last1.id","kty":"AKP","alg":"ML-DSA-65","use":"sig","kid":"last1-mldsa65","pub":"\(pub)","thumbprint":"not-the-thumbprint"}]}
        """
        XCTAssertThrowsError(try TrustStore.load(Data(bad.utf8))) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
    }

    /// Kid, pub, and recorded RFC 7638 digest from the bundled issuers.json row.
    private func bundledIssuerRow() throws -> (kid: String, pub: String, recorded: String) {
        let url = Bundle.module.url(forResource: "issuers", withExtension: "json")
            ?? Bundle.module.url(forResource: "issuers", withExtension: "json", subdirectory: "Trust")
        guard let url else {
            throw WalletError(code: "malformed", message: "The issuer trust store is missing.")
        }
        guard let root = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any],
              let rows = root["issuers"] as? [[String: Any]],
              let row = rows.first,
              row["placeholder"] as? Bool == false,
              let kid = row["kid"] as? String, !kid.isEmpty,
              let pub = row["pub"] as? String, !pub.isEmpty,
              let recorded = row["thumbprint"] as? String, !recorded.isEmpty else {
            throw WalletError(code: "malformed", message: "The issuer row is missing kid, pub, or thumbprint.")
        }
        return (kid, pub, recorded)
    }
}
