import CryptoKit
import XCTest
@_spi(Testing) @testable import Last1WalletCore

final class OAuthAuthorizationTests: XCTestCase {
    func testCallbackIsSingleUseAndIgnoresAStrayURL() {
        var auth = OAuthAuthorization { count in Data(repeating: 7, count: count) }
        XCTAssertEqual(auth.consume(URL(string: "https://wallet.last1.id/oauth/callback?code=1&state=x")!), .ignored)

        let pending = auth.begin(clientID: "last1-wallet")
        XCTAssertEqual(pending.authorizeURL.host, "auth.last1.id")
        XCTAssertEqual(pending.authorizeURL.path, "/oauth/authorize")
        let query = URLComponents(url: pending.authorizeURL, resolvingAgainstBaseURL: false)?.queryItems ?? []
        XCTAssertEqual(query.first { $0.name == "redirect_uri" }?.value, Last1OAuthClient.redirectURI)
        XCTAssertEqual(query.first { $0.name == "code_challenge_method" }?.value, "S256")
        XCTAssertEqual(query.first { $0.name == "code_challenge" }?.value, sha256Base64URL(pending.verifier))

        let stray = auth.consume(URL(string: "https://example.test/oauth/callback?code=1&state=\(pending.state)")!)
        XCTAssertEqual(stray, .ignored)
        XCTAssertNotNil(auth.pending)

        let denied = auth.consume(URL(string: "https://wallet.last1.id/oauth/callback?error=access_denied&state=\(pending.state)")!)
        XCTAssertEqual(denied, .providerError("access_denied"))
        XCTAssertNil(auth.pending)
        XCTAssertEqual(auth.consume(URL(string: "https://wallet.last1.id/oauth/callback?code=1&state=\(pending.state)")!), .ignored)
    }

    func testStateMismatchLeavesThePendingRecord() {
        var auth = OAuthAuthorization { count in Data(repeating: 9, count: count) }
        let pending = auth.begin(clientID: "last1-wallet")
        let mismatch = auth.consume(URL(string: "https://wallet.last1.id/oauth/callback?code=one&state=wrong")!)
        XCTAssertEqual(mismatch, .rejected("Sign-in could not be completed."))
        XCTAssertNotNil(auth.pending)
        let late = auth.consume(URL(string: "https://wallet.last1.id/oauth/callback?code=one&state=\(pending.state)")!)
        guard case .code(let code, _) = late else {
            return XCTFail("expected the original sign-in to stay open")
        }
        XCTAssertEqual(code, "one")
    }

    func testErrorWithTheWrongStateDoesNotCancelSignIn() {
        var auth = OAuthAuthorization { count in Data(repeating: 4, count: count) }
        let pending = auth.begin(clientID: "last1-wallet")
        let wrong = auth.consume(URL(string: "https://wallet.last1.id/oauth/callback?error=access_denied&state=wrong")!)
        XCTAssertEqual(wrong, .rejected("Sign-in could not be completed."))
        XCTAssertEqual(auth.pending?.state, pending.state)
        let denied = auth.consume(URL(string: "https://wallet.last1.id/oauth/callback?error=access_denied&state=\(pending.state)")!)
        XCTAssertEqual(denied, .providerError("access_denied"))
        XCTAssertNil(auth.pending)
    }

    func testMatchingStateReturnsTheCodeOnce() {
        var auth = OAuthAuthorization { count in Data(repeating: 3, count: count) }
        let pending = auth.begin(clientID: "last1-wallet")
        let callback = URL(string: "https://wallet.last1.id/oauth/callback?code=the-code&state=\(pending.state)")!
        guard case .code(let code, let used) = auth.consume(callback) else {
            return XCTFail("expected a code")
        }
        XCTAssertEqual(code, "the-code")
        XCTAssertEqual(used.nonce, pending.nonce)
        XCTAssertEqual(auth.consume(callback), .ignored)
    }

    func testNobleMLDSA65VectorPasses() throws {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw XCTSkip("ML-DSA-65 needs iOS 26")
        }
        let vector = try nobleVector()
        let verified = try verifyIDToken(
            vector.token,
            pins: [vector.pin],
            issuer: Last1OAuthClient.issuer,
            audience: "last1-wallet",
            nonce: vector.nonce,
            now: vector.now
        )
        XCTAssertEqual(verified.subject, "person-1")
    }

    func testCryptoKitMLDSA65RoundTripPasses() throws {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw XCTSkip("ML-DSA-65 needs iOS 26")
        }
        let material = try mldsaMaterial(kid: Last1OAuthJOSE.productionKid)
        let verified = try verifyIDToken(
            material.token,
            pins: [pin(kid: material.kid, alg: material.alg, pub: material.pub)],
            issuer: Last1OAuthClient.issuer,
            audience: "last1-wallet",
            nonce: material.nonce,
            now: material.now
        )
        XCTAssertEqual(verified.subject, "person-1")
    }

    func testUnknownKidFailsClosed() throws {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw XCTSkip("ML-DSA-65 needs iOS 26")
        }
        let material = try mldsaMaterial(kid: "not-pinned")
        let error = try verifyFailure(material, pins: [pin(kid: Last1OAuthJOSE.productionKid, alg: material.alg, pub: material.pub)])
        XCTAssertEqual(error.code, "issuer_key_unpinned")
        XCTAssertEqual(error.message, "Please update Last1 Wallet")
    }

    func testBundledStoreTrustsProductionOAuthKidAndRejectsTheTestKey() throws {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw XCTSkip("ML-DSA-65 needs iOS 26")
        }
        let store = try TrustStore.bundled()
        XCTAssertEqual(store.unpublishedOAuthKeys, [])
        XCTAssertEqual(store.oauthKeys.count, 1)
        let key = try XCTUnwrap(store.oauthKeys.first)
        XCTAssertEqual(key.kid, Last1OAuthJOSE.productionKid)
        XCTAssertEqual(key.thumbprint, Last1OAuthJOSE.productionThumbprint)
        let pub = try XCTUnwrap(Data(base64URLEncoded: key.pub))
        XCTAssertEqual(pub.count, 1952)
        XCTAssertEqual(
            try rejectionCode(
                unsignedToken(alg: Last1OAuthJOSE.mlDSA65, kid: Last1OAuthJOSE.productionKid),
                pins: store.oauthKeys
            ),
            "signature_invalid"
        )
        let vector = try nobleVector()
        XCTAssertEqual(vector.pin.kid, key.kid)
        XCTAssertNotEqual(vector.pin.pub, key.pub)
        XCTAssertEqual(
            try rejectionCode(vector.token, pins: store.oauthKeys, now: vector.now),
            "signature_invalid"
        )
    }

    func testClassicalAndNoneAlgsAreRejected() throws {
        XCTAssertEqual(try rejectionCode(unsignedToken(alg: "none")), "alg_invalid")
        XCTAssertEqual(try rejectionCode(unsignedToken(alg: "HS256")), "alg_invalid")
        XCTAssertEqual(try rejectionCode(unsignedToken(alg: "RS256")), "alg_invalid")
        XCTAssertEqual(try rejectionCode(unsignedToken(alg: "ES256")), "alg_invalid")
        XCTAssertEqual(try rejectionCode(unsignedToken(alg: "EdDSA")), "alg_invalid")
        XCTAssertEqual(try rejectionCode(unsignedToken(alg: "Ed25519")), "alg_invalid")
        XCTAssertEqual(try rejectionCode(unsignedToken(alg: "ML-DSA-44")), "alg_invalid")
    }

    func testRejectedIDTokens() throws {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw XCTSkip("ML-DSA-65 needs iOS 26")
        }
        let material = try mldsaMaterial(kid: Last1OAuthJOSE.productionKid)
        let pins = [pin(kid: material.kid, alg: material.alg, pub: material.pub)]
        XCTAssertEqual(try rejectionCode(try signedToken(material: material, kid: material.kid, iss: "https://example.test"), pins: pins, now: material.now), "iss_invalid")
        XCTAssertEqual(try rejectionCode(try signedToken(material: material, kid: material.kid, aud: "other-app"), pins: pins, now: material.now), "aud_invalid")
        XCTAssertEqual(try rejectionCode(try signedToken(material: material, kid: material.kid, iat: material.now, exp: material.now - 120), pins: pins, now: material.now), "exp_invalid")
        XCTAssertEqual(try rejectionCode(try signedToken(material: material, kid: material.kid, iat: material.now + 120, exp: material.now + 600), pins: pins, now: material.now), "exp_invalid")
    }

    func testTamperedPayloadFails() throws {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw XCTSkip("ML-DSA-65 needs iOS 26")
        }
        let vector = try nobleVector()
        XCTAssertEqual(try rejectionCode(vector.tampered, pins: [vector.pin], now: vector.now), "signature_invalid")
    }

    func testUnpinnedKidOnNobleVectorFails() throws {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw XCTSkip("ML-DSA-65 needs iOS 26")
        }
        let vector = try nobleVector()
        XCTAssertEqual(try rejectionCode(vector.unpinnedKid, pins: [vector.pin], now: vector.now), "issuer_key_unpinned")
    }

    func testAKPJWKSIgnoresRSAAndClassicalAlgs() throws {
        let pub = Data(repeating: 0x11, count: Last1OAuthJOSE.mlDSA65PublicKeyByteCount).base64URLEncodedString()
        let json = """
        {"keys":[
          {"kty":"RSA","alg":"RS256","use":"sig","kid":"rsa","n":"abc","e":"AQAB"},
          {"kty":"EC","alg":"ES256","kid":"p256"},
          {"kty":"OKP","alg":"EdDSA","kid":"ed","crv":"Ed25519","x":"abc"},
          {"kty":"AKP","alg":"ML-DSA-44","use":"sig","kid":"mldsa44","pub":"\(pub)"},
          {"kty":"AKP","alg":"ML-DSA-65","use":"enc","kid":"enc","pub":"\(pub)"},
          {"kty":"AKP","alg":"ML-DSA-65","use":"sig","kid":"ok","pub":"\(pub)"}
        ]}
        """.data(using: .utf8)!
        let keys = try akpJWKs(from: json)
        XCTAssertEqual(keys, [AKPJWK(kid: "ok", alg: Last1OAuthJOSE.mlDSA65, pub: pub)])
    }

    func testWrongNonceIsRejected() throws {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw XCTSkip("ML-DSA-65 needs iOS 26")
        }
        let material = try mldsaMaterial(kid: Last1OAuthJOSE.productionKid)
        XCTAssertThrowsError(try verifyIDToken(
            material.token,
            pins: [pin(kid: material.kid, alg: material.alg, pub: material.pub)],
            issuer: Last1OAuthClient.issuer,
            audience: "last1-wallet",
            nonce: "other-nonce",
            now: material.now
        )) { error in
            XCTAssertEqual((error as? WalletError)?.code, "nonce_invalid")
        }
    }

    func testJWKSURLStaysOnTheIssuer() throws {
        let url = try issuerJWKSURL()
        XCTAssertEqual(url.absoluteString, "https://auth.last1.id/.well-known/jwks.json")
        XCTAssertThrowsError(try issuerJWKSURL(issuer: "http://auth.last1.id"))
    }

    func testWalletApprovalBindingAndQR() throws {
        let binding = walletApprovalBinding(
            issuer: Last1OAuthClient.issuer,
            session: "sess-1",
            challenge: "chal",
            purpose: "sign_in"
        )
        XCTAssertEqual(
            binding,
            "last1id-wallet-approval-v1\nissuer=https://auth.last1.id\nsession=sess-1\nchallenge=chal\npurpose=sign_in"
        )
        XCTAssertFalse(binding.hasSuffix("\n"))
        let qr = "last1id://wallet-approval?issuer=https%3A%2F%2Fauth.last1.id&session=sess-1&challenge=chal&purpose=sign_in&alg=ML-DSA-65&cose_alg=-49&expires_at=2099-01-01T00:00:00.000Z"
        guard case .walletApproval(let scan) = ScannedQRPayload.parse(qr) else {
            return XCTFail("last1id://wallet-approval must parse")
        }
        XCTAssertEqual(scan.session, "sess-1")
        XCTAssertEqual(scan.challenge, "chal")
        XCTAssertEqual(scan.purpose, "sign_in")
        XCTAssertEqual(scan.alg, Last1OAuthJOSE.mlDSA65)
        XCTAssertEqual(scan.coseAlg, walletApprovalCoseAlg)
        let complete = try walletApprovalCompleteJSON(
            WalletApprovalCompleteBody(publicKey: "pub", signature: "sig")
        )
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: complete) as? [String: Any])
        XCTAssertEqual(object["cose_alg"] as? Int, -49)
        XCTAssertEqual(object["device_name"] as? String, "Last1 app")
        let url = try walletApprovalCompleteURL(session: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
        XCTAssertEqual(url.absoluteString, "https://auth.last1.id/api/wallet-approval/sessions/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/complete")
        XCTAssertNil(object["identity_id"], "the account never comes from the body")
        let withIdentity = try walletApprovalCompleteJSON(
            WalletApprovalCompleteBody(publicKey: "pub", signature: "sig", identityId: "someone-else")
        )
        let withIdentityObject = try XCTUnwrap(JSONSerialization.jsonObject(with: withIdentity) as? [String: Any])
        XCTAssertNil(withIdentityObject["identity_id"])
    }

    func testWalletApprovalRequestChecksTheCode() throws {
        let future = "2099-01-01T00:00:00.000Z"
        func scan(_ query: String) -> WalletApprovalScan {
            WalletApprovalScan(url: URL(string: "last1id://wallet-approval?" + query)!)
        }
        let ok = try scan("issuer=https%3A%2F%2Fauth.last1.id&session=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa&challenge=chal&purpose=sign_in&alg=ML-DSA-65&cose_alg=-49&expires_at=\(future)").request()
        XCTAssertEqual(ok.purpose, "sign_in")
        XCTAssertEqual(ok.title, "Sign in to Last1 ID?")
        XCTAssertEqual(ok.binding, "last1id-wallet-approval-v1\nissuer=https://auth.last1.id\nsession=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\nchallenge=chal\npurpose=sign_in")

        XCTAssertThrowsError(try scan("issuer=https%3A%2F%2Fevil.example&session=aaaa&challenge=c&purpose=sign_in").request()) { error in
            XCTAssertEqual((error as? WalletError)?.code, "issuer")
        }
        XCTAssertThrowsError(try scan("issuer=https%3A%2F%2Fauth.last1.id&session=aaaa&challenge=c&purpose=delete_everything").request()) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
        XCTAssertThrowsError(try scan("issuer=https%3A%2F%2Fauth.last1.id&session=aaaa&challenge=c&purpose=sign_in&alg=ES256").request()) { error in
            XCTAssertEqual((error as? WalletError)?.code, "alg")
        }
        XCTAssertThrowsError(try scan("issuer=https%3A%2F%2Fauth.last1.id&session=aaaa&challenge=c&purpose=sign_in&expires_at=2001-01-01T00:00:00.000Z").request()) { error in
            XCTAssertEqual((error as? WalletError)?.code, "expired")
        }
    }

    func testWalletApprovalAppLinkParses() {
        let link = URL(string: "https://wallet.last1.id/approve?issuer=https%3A%2F%2Fauth.last1.id&session=s&challenge=c&purpose=sign_in")!
        XCTAssertTrue(isWalletApprovalAppLink(link))
        XCTAssertFalse(isWalletApprovalAppLink(URL(string: "https://wallet.last1.id/oauth/callback?code=x")!))
        XCTAssertFalse(isWalletApprovalAppLink(URL(string: "https://evil.example/approve?session=s")!))
        guard case .walletApproval(let scan) = ScannedQRPayload.parse(link.absoluteString) else {
            return XCTFail("the app link must parse as a wallet approval")
        }
        XCTAssertEqual(scan.session, "s")
    }

    func testWalletPasskeyLinkBindingAndConfig() throws {
        XCTAssertEqual(
            walletPasskeyLinkBinding(issuer: "https://auth.last1.id", identityId: "id-1", credentialId: "cred"),
            "last1id-wallet-passkey-link-v1\nissuer=https://auth.last1.id\nidentity=id-1\ncredential_id=cred"
        )
        let config = try WalletPasskeyConfig(json: Data(#"{"rp_id":"auth.last1.id","rp_name":"Last1 ID","cose_alg":-49,"identity_id":"id-1"}"#.utf8))
        XCTAssertEqual(config.rpID, "auth.last1.id")
        XCTAssertEqual(config.identityId, "id-1")
        XCTAssertThrowsError(try WalletPasskeyConfig(json: Data(#"{"rp_id":"auth.last1.id","cose_alg":-7}"#.utf8)))
        XCTAssertEqual(try walletPasskeyLinkURL().absoluteString, "https://auth.last1.id/api/wallet-approval/passkeys")
    }

    private func pin(kid: String, alg: String, pub: String) -> PinnedOAuthJWK {
        PinnedOAuthJWK(
            iss: Last1OAuthClient.issuer,
            kid: kid,
            thumbprint: akpJwkThumbprint(alg: alg, pub: pub),
            kty: Last1OAuthJOSE.akp,
            alg: alg,
            use: "sig",
            pub: pub
        )
    }

    private func rejectionCode(
        _ token: String,
        pins: [PinnedOAuthJWK] = [],
        now: Int = 1_700_000_000
    ) throws -> String {
        var caught: WalletError?
        XCTAssertThrowsError(try verifyIDToken(
            token,
            pins: pins,
            issuer: Last1OAuthClient.issuer,
            audience: "last1-wallet",
            nonce: "nonce-1",
            now: now
        )) { error in
            caught = error as? WalletError
        }
        return try XCTUnwrap(caught).code
    }

    @available(iOS 26.0, macOS 26.0, *)
    private func verifyFailure(_ material: MLDSAMaterial, pins: [PinnedOAuthJWK]) throws -> WalletError {
        var caught: WalletError?
        XCTAssertThrowsError(try verifyIDToken(
            material.token,
            pins: pins,
            issuer: Last1OAuthClient.issuer,
            audience: "last1-wallet",
            nonce: material.nonce,
            now: material.now
        )) { error in
            caught = error as? WalletError
        }
        return try XCTUnwrap(caught)
    }
}

private struct NobleVector {
    var token: String
    var tampered: String
    var unpinnedKid: String
    var nonce: String
    var now: Int
    var pin: PinnedOAuthJWK
}

@available(iOS 26.0, macOS 26.0, *)
private struct MLDSAMaterial {
    var kid: String
    var alg: String
    var pub: String
    var nonce: String
    var now: Int
    var token: String
    var signer: MLDSA65.PrivateKey
}

private func nobleVector() throws -> NobleVector {
    var url: URL?
    #if SWIFT_PACKAGE
    url = Bundle.module.url(forResource: "oauth-mldsa65-id-token", withExtension: "json", subdirectory: "OAuthVectors")
        ?? Bundle.module.url(forResource: "oauth-mldsa65-id-token", withExtension: "json")
    #endif
    let file = try XCTUnwrap(
        url
            ?? Bundle(for: OAuthAuthorizationTests.self).url(
                forResource: "oauth-mldsa65-id-token",
                withExtension: "json",
                subdirectory: "OAuthVectors"
            )
            ?? Bundle(for: OAuthAuthorizationTests.self).url(forResource: "oauth-mldsa65-id-token", withExtension: "json")
    )
    let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
    let alg = try XCTUnwrap(root["alg"] as? String)
    let kid = try XCTUnwrap(root["kid"] as? String)
    let pubBytes = try dataFromHex(try XCTUnwrap(root["akp_raw_hex"] as? String))
    XCTAssertEqual(pubBytes.count, try XCTUnwrap(root["akp_raw_bytes"] as? Int))
    let pub = pubBytes.base64URLEncodedString()
    let headerJSON = try XCTUnwrap(root["protected_header_json"] as? String)
    let claimsJSON = try XCTUnwrap(root["claims_json"] as? String)
    let tail = try dataFromHex(try XCTUnwrap(root["jws_tail_hex"] as? String))
    return NobleVector(
        token: compactJWS(headerJSON: headerJSON, claimsJSON: claimsJSON, tail: tail),
        tampered: compactJWS(
            headerJSON: headerJSON,
            claimsJSON: try XCTUnwrap(root["tampered_claims_json"] as? String),
            tail: tail
        ),
        unpinnedKid: compactJWS(
            headerJSON: try XCTUnwrap(root["unpinned_kid_header_json"] as? String),
            claimsJSON: claimsJSON,
            tail: try dataFromHex(try XCTUnwrap(root["unpinned_jws_tail_hex"] as? String))
        ),
        nonce: try XCTUnwrap(root["nonce"] as? String),
        now: try XCTUnwrap(root["now"] as? Int),
        pin: PinnedOAuthJWK(
            iss: Last1OAuthClient.issuer,
            kid: kid,
            thumbprint: akpJwkThumbprint(alg: alg, pub: pub),
            kty: Last1OAuthJOSE.akp,
            alg: alg,
            use: "sig",
            pub: pub
        )
    )
}

@available(iOS 26.0, macOS 26.0, *)
private func mldsaMaterial(kid: String) throws -> MLDSAMaterial {
    let signer = try MLDSA65.PrivateKey()
    let pubBytes = Data(signer.publicKey.rawRepresentation)
    XCTAssertEqual(pubBytes.count, Last1OAuthJOSE.mlDSA65PublicKeyByteCount)
    let pub = pubBytes.base64URLEncodedString()
    let now = 1_700_000_000
    let nonce = "nonce-1"
    let material = MLDSAMaterial(
        kid: kid,
        alg: Last1OAuthJOSE.mlDSA65,
        pub: pub,
        nonce: nonce,
        now: now,
        token: "",
        signer: signer
    )
    let token = try signedToken(material: material, kid: kid, iat: now, exp: now + 600, nonce: nonce)
    return MLDSAMaterial(
        kid: kid,
        alg: material.alg,
        pub: pub,
        nonce: nonce,
        now: now,
        token: token,
        signer: signer
    )
}

@available(iOS 26.0, macOS 26.0, *)
private func signedToken(
    material: MLDSAMaterial,
    kid: String,
    iss: String = Last1OAuthClient.issuer,
    aud: String = "last1-wallet",
    iat: Int? = nil,
    exp: Int? = nil,
    nonce: String = "nonce-1"
) throws -> String {
    let headerJSON = try encodeJSON(["alg": Last1OAuthJOSE.mlDSA65, "typ": "JWT", "kid": kid])
    let claimsJSON = try encodeJSON([
        "iss": iss,
        "aud": aud,
        "sub": "person-1",
        "nonce": nonce,
        "iat": iat ?? material.now,
        "exp": exp ?? material.now + 600,
        "token_type": "id_token",
    ])
    let signingInput = compactSigningInput(headerJSON: headerJSON, claimsJSON: claimsJSON)
    let signature = try material.signer.signature(for: Data(signingInput.utf8))
    let bytes = mldsaSignatureBytes(signature)
    XCTAssertEqual(bytes.count, Last1OAuthJOSE.mlDSA65SignatureByteCount)
    return compactJWS(headerJSON: headerJSON, claimsJSON: claimsJSON, tail: bytes)
}

private func mldsaSignatureBytes<S>(_ signature: S) -> Data {
    if let data = signature as? Data {
        return data
    }
    if let bytes = signature as? any ContiguousBytes {
        return bytes.withUnsafeBytes { Data($0) }
    }
    let mirror = Mirror(reflecting: signature)
    for child in mirror.children where child.label == "rawRepresentation" {
        if let data = child.value as? Data {
            return data
        }
    }
    return Data()
}

private func unsignedToken(alg: String, kid: String = "k") throws -> String {
    compactJWS(
        headerJSON: try encodeJSON(["alg": alg, "typ": "JWT", "kid": kid]),
        claimsJSON: try encodeJSON([
            "iss": Last1OAuthClient.issuer,
            "aud": "last1-wallet",
            "sub": "person-1",
            "nonce": "nonce-1",
            "iat": 1_700_000_000,
            "exp": 1_700_000_600,
        ]),
        tail: Data([0xAA])
    )
}

private func compactJWS(headerJSON: String, claimsJSON: String, tail: Data) -> String {
    [
        Data(headerJSON.utf8).base64URLEncodedString(),
        Data(claimsJSON.utf8).base64URLEncodedString(),
        tail.base64URLEncodedString(),
    ].joined(separator: ".")
}

private func compactSigningInput(headerJSON: String, claimsJSON: String) -> String {
    [
        Data(headerJSON.utf8).base64URLEncodedString(),
        Data(claimsJSON.utf8).base64URLEncodedString(),
    ].joined(separator: ".")
}

private func encodeJSON(_ object: [String: Any]) throws -> String {
    let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    return try XCTUnwrap(String(data: data, encoding: .utf8))
}

private func dataFromHex(_ hex: String) throws -> Data {
    XCTAssertEqual(hex.count % 2, 0)
    var data = Data(capacity: hex.count / 2)
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        data.append(try XCTUnwrap(UInt8(hex[index..<next], radix: 16)))
        index = next
    }
    return data
}
