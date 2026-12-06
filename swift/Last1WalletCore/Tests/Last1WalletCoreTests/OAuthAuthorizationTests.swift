import Security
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

    func testUnknownKidFailsClosed() throws {
        let material = try rsaMaterial(kid: "not-pinned")
        let error = try verifyFailure(material, pins: [pin(kid: "last1-prod-rs256-v1", thumbprint: material.thumbprint)])
        XCTAssertEqual(error.code, "issuer_key_unpinned")
        XCTAssertEqual(error.message, "Please update Last1 Wallet")
    }

    func testPinnedKidVerifiesIssAudExpAndNonce() throws {
        let material = try rsaMaterial(kid: "last1-prod-rs256-v1")
        let verified = try verifyIDToken(
            material.token,
            pins: [pin(kid: material.kid, thumbprint: material.thumbprint)],
            jwks: [RS256JWK(kid: material.kid, n: material.n, e: material.e)],
            issuer: Last1OAuthClient.issuer,
            audience: "last1-wallet",
            nonce: material.nonce,
            now: material.now
        )
        XCTAssertEqual(verified.subject, "person-1")
    }

    func testThumbprintMismatchIsUnpinned() throws {
        let material = try rsaMaterial(kid: "last1-prod-rs256-v1")
        let error = try verifyFailure(material, pins: [pin(kid: material.kid, thumbprint: "not-the-thumbprint")])
        XCTAssertEqual(error.code, "issuer_key_unpinned")
        XCTAssertEqual(error.message, "Please update Last1 Wallet")
    }

    func testRejectedIDTokens() throws {
        let key = try makeRSAKey()
        let kid = "last1-prod-rs256-v1"
        let now = 1_700_000_000
        let pins = [pin(kid: kid, thumbprint: key.thumbprint)]
        let jwks = [RS256JWK(kid: kid, n: key.n, e: key.e)]
        func token(iss: String = Last1OAuthClient.issuer, aud: String = "last1-wallet", iat: Int = now, exp: Int = now + 600) throws -> String {
            try signedToken(key: key, kid: kid, iss: iss, aud: aud, iat: iat, exp: exp)
        }

        XCTAssertEqual(try rejectionCode(unsignedToken(alg: "none")), "alg_invalid")
        XCTAssertEqual(try rejectionCode(unsignedToken(alg: "HS256")), "alg_invalid")
        XCTAssertEqual(try rejectionCode(token(iss: "https://example.test"), pins: pins, jwks: jwks, now: now), "iss_invalid")
        XCTAssertEqual(try rejectionCode(token(aud: "other-app"), pins: pins, jwks: jwks, now: now), "aud_invalid")
        XCTAssertEqual(try rejectionCode(token(exp: now - 120), pins: pins, jwks: jwks, now: now), "exp_invalid")
        XCTAssertEqual(try rejectionCode(token(iat: now + 120), pins: pins, jwks: jwks, now: now), "exp_invalid")
    }

    func testMalformedRSAKeysAreSkipped() throws {
        let json = """
        {"keys":[
          {"kty":"RSA","alg":"RS256","use":"sig"},
          {"kty":"RSA","alg":"RS256","use":"sig","kid":"ok","n":"abc","e":"AQAB"},
          {"kty":"EC","kid":"p256"}
        ]}
        """.data(using: .utf8)!
        let keys = try rs256JWKs(from: json)
        XCTAssertEqual(keys, [RS256JWK(kid: "ok", n: "abc", e: "AQAB")])
    }

    func testWrongNonceIsRejected() throws {
        let material = try rsaMaterial(kid: "last1-prod-rs256-v1")
        XCTAssertThrowsError(try verifyIDToken(
            material.token,
            pins: [pin(kid: material.kid, thumbprint: material.thumbprint)],
            jwks: [RS256JWK(kid: material.kid, n: material.n, e: material.e)],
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

    private func pin(kid: String, thumbprint: String) -> PinnedOAuthJWK {
        PinnedOAuthJWK(iss: Last1OAuthClient.issuer, kid: kid, thumbprint: thumbprint, kty: "RSA", alg: "RS256", use: "sig", n: "unused", e: "AQAB")
    }

    private func rejectionCode(
        _ token: String,
        pins: [PinnedOAuthJWK] = [],
        jwks: [RS256JWK] = [],
        now: Int = 1_700_000_000
    ) throws -> String {
        var caught: WalletError?
        XCTAssertThrowsError(try verifyIDToken(
            token,
            pins: pins,
            jwks: jwks,
            issuer: Last1OAuthClient.issuer,
            audience: "last1-wallet",
            nonce: "nonce-1",
            now: now
        )) { error in
            caught = error as? WalletError
        }
        return try XCTUnwrap(caught).code
    }

    private func verifyFailure(_ material: RSAMaterial, pins: [PinnedOAuthJWK]) throws -> WalletError {
        var caught: WalletError?
        XCTAssertThrowsError(try verifyIDToken(
            material.token,
            pins: pins,
            jwks: [RS256JWK(kid: material.kid, n: material.n, e: material.e)],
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

private struct RSAMaterial {
    var kid: String
    var n: String
    var e: String
    var thumbprint: String
    var nonce: String
    var now: Int
    var token: String
}

private struct RSAKeyMaterial {
    var privateKey: SecKey
    var n: String
    var e: String
    var thumbprint: String
}

private func makeRSAKey() throws -> RSAKeyMaterial {
    let attributes: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
        kSecAttrKeySizeInBits as String: 2048,
    ]
    var error: Unmanaged<CFError>?
    guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
          let publicKey = SecKeyCopyPublicKey(privateKey),
          let exported = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
        throw error!.takeRetainedValue() as Error
    }
    let numbers = try pkcs1UnsignedIntegers(exported)
    let n = numbers.n.base64URLEncodedString()
    let e = numbers.e.base64URLEncodedString()
    return RSAKeyMaterial(privateKey: privateKey, n: n, e: e, thumbprint: rsaJwkThumbprint(n: n, e: e))
}

private func signedToken(
    key: RSAKeyMaterial,
    kid: String,
    iss: String = Last1OAuthClient.issuer,
    aud: String = "last1-wallet",
    iat: Int,
    exp: Int,
    nonce: String = "nonce-1"
) throws -> String {
    let header = try json64(["alg": "RS256", "typ": "JWT", "kid": kid])
    let payload = try json64([
        "iss": iss,
        "aud": aud,
        "sub": "person-1",
        "nonce": nonce,
        "iat": iat,
        "exp": exp,
    ])
    let signingInput = "\(header).\(payload)"
    var error: Unmanaged<CFError>?
    guard let signature = SecKeyCreateSignature(
        key.privateKey,
        .rsaSignatureMessagePKCS1v15SHA256,
        Data(signingInput.utf8) as CFData,
        &error
    ) as Data? else {
        throw error!.takeRetainedValue() as Error
    }
    return "\(signingInput).\(signature.base64URLEncodedString())"
}

private func unsignedToken(alg: String) throws -> String {
    let header = try json64(["alg": alg, "typ": "JWT", "kid": "k"])
    let payload = try json64([
        "iss": Last1OAuthClient.issuer,
        "aud": "last1-wallet",
        "sub": "person-1",
        "nonce": "nonce-1",
        "iat": 1_700_000_000,
        "exp": 1_700_000_600,
    ])
    return "\(header).\(payload).aa"
}

private func rsaMaterial(
    kid: String,
    iss: String = Last1OAuthClient.issuer,
    aud: String = "last1-wallet",
    iat: Int? = nil,
    exp: Int? = nil
) throws -> RSAMaterial {
    let key = try makeRSAKey()
    let now = 1_700_000_000
    let nonce = "nonce-1"
    let token = try signedToken(
        key: key,
        kid: kid,
        iss: iss,
        aud: aud,
        iat: iat ?? now,
        exp: exp ?? now + 600,
        nonce: nonce
    )
    return RSAMaterial(kid: kid, n: key.n, e: key.e, thumbprint: key.thumbprint, nonce: nonce, now: now, token: token)
}

private func json64(_ object: [String: Any]) throws -> String {
    let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    return data.base64URLEncodedString()
}
