import XCTest
@_spi(Testing) @testable import Last1WalletCore

final class SignedVerifierRequestTests: XCTestCase {
    func testSignedRequestBindsTheVerifierAndRejectsABadSignature() throws {
        let key = SoftwareMLDSA65Key()
        var jwk = key.publicJWK
        jwk.kid = "verifier-1"
        let clientID = "https://verifier.example.test"
        let trust = VerifierTrust(keysByClient: [clientID: [jwk]])
        let token = try signedRequest(key: key, clientID: clientID, nonce: "nonce-1", expiresAt: 1_700_000_300, kid: "verifier-1")
        let resolved = try resolveVerifierRequest(token, trust: trust, now: 1_700_000_000)
        XCTAssertTrue(resolved.authenticated)
        XCTAssertNil(resolved.warning)
        XCTAssertEqual(resolved.aud, clientID)
        XCTAssertEqual(resolved.nonce, "nonce-1")
        XCTAssertEqual(resolved.request.aud, clientID)

        var parts = token.split(separator: ".").map(String.init)
        var signature = try XCTUnwrap(Data(base64URLEncoded: parts[2]))
        signature[0] ^= 0xFF
        parts[2] = signature.base64URLEncodedString()
        XCTAssertThrowsError(try resolveVerifierRequest(parts.joined(separator: "."), trust: trust, now: 1_700_000_000)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "signature_invalid")
        }

        let other = SoftwareMLDSA65Key()
        var otherJWK = other.publicJWK
        otherJWK.kid = "verifier-1"
        let wrongTrust = VerifierTrust(keysByClient: [clientID: [otherJWK]])
        XCTAssertThrowsError(try verifySignedVerifierRequest(token, trust: wrongTrust, now: 1_700_000_000)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "signature_invalid")
        }
    }

    func testUnsignedRequestWarnsAndACertificateChainIsRefused() throws {
        var book = VerifierRequestBook(aud: "https://verifier.example.test")
        let request = book.issue(now: 1_700_000_000)
        let unsigned = try resolveVerifierRequest(VerifierRequestCode.qr(request), trust: VerifierTrust(), now: 1_700_000_000)
        XCTAssertFalse(unsigned.authenticated)
        XCTAssertEqual(unsigned.warning, VerifierRequestPolicy.unsignedWarning)
        XCTAssertEqual(unsigned.aud, request.aud)
        XCTAssertEqual(unsigned.nonce, request.nonce)

        let key = SoftwareMLDSA65Key()
        let header = JSON.object([
            ("alg", .string("ML-DSA-65")),
            ("typ", .string(VerifierRequestPolicy.jarType)),
            ("x5c", .array([.string("not-a-certificate")])),
        ])
        let payload = JSON.object([
            ("client_id", .string("https://verifier.example.test")),
            ("nonce", .string("nonce-1")),
            ("exp", .number(1_700_000_300)),
        ])
        let token = try signJWT(header: header, payload: payload, signer: HolderSigner { try key.sign($0) })
        XCTAssertThrowsError(try verifySignedVerifierRequest(token, trust: VerifierTrust(), now: 1_700_000_000)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "untrusted_verifier")
        }
    }

    func testRequestAudienceIsNotThePresentationAudience() throws {
        let key = SoftwareMLDSA65Key()
        var jwk = key.publicJWK
        jwk.kid = "verifier-1"
        let clientID = "did:example:verifier"
        let trust = VerifierTrust(keysByClient: [clientID: [jwk]])
        let now = 1_700_000_000
        let token = try signedRequest(
            key: key,
            clientID: clientID,
            nonce: "nonce-1",
            issuedAt: now,
            expiresAt: now + 300,
            kid: "verifier-1",
            extra: [("aud", .string("https://self-issued.me/v2")), ("iss", .string(clientID))]
        )
        let resolved = try verifySignedVerifierRequest(token, trust: trust, now: now)
        XCTAssertEqual(resolved.aud, clientID)
        XCTAssertTrue(resolved.authenticated)
        let asArray = try signedRequest(
            key: key,
            clientID: clientID,
            nonce: "nonce-1",
            issuedAt: now,
            expiresAt: now + 300,
            kid: "verifier-1",
            extra: [("aud", .array([.string(VerifierRequestPolicy.walletAudience)]))]
        )
        XCTAssertEqual(try verifySignedVerifierRequest(asArray, trust: trust, now: now).aud, clientID)
        let foreign = try signedRequest(
            key: key,
            clientID: clientID,
            nonce: "nonce-1",
            issuedAt: now,
            expiresAt: now + 300,
            kid: "verifier-1",
            extra: [("aud", .string(clientID))]
        )
        XCTAssertThrowsError(try verifySignedVerifierRequest(foreign, trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "aud_invalid")
        }
        let mixed = try signedRequest(
            key: key,
            clientID: clientID,
            nonce: "nonce-1",
            issuedAt: now,
            expiresAt: now + 300,
            kid: "verifier-1",
            extra: [("aud", .array([.string(VerifierRequestPolicy.walletAudience), .string("https://other.example.test")]))]
        )
        XCTAssertThrowsError(try verifySignedVerifierRequest(mixed, trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "aud_invalid")
        }
        let unpinned = try signedRequest(key: key, clientID: "https://unpinned.example.test", nonce: "nonce-1", issuedAt: now, expiresAt: now + 300, kid: "verifier-1")
        XCTAssertThrowsError(try verifySignedVerifierRequest(unpinned, trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "untrusted_verifier")
        }
    }

    func testUnsignedPinnedVerifierIsRefused() throws {
        let key = SoftwareMLDSA65Key()
        var jwk = key.publicJWK
        jwk.kid = "verifier-1"
        let clientID = "https://verifier.example.test"
        let trust = VerifierTrust(keysByClient: [clientID: [jwk]])
        var book = VerifierRequestBook(aud: clientID)
        let request = book.issue(now: 1_700_000_000)
        XCTAssertThrowsError(try resolveVerifierRequest(VerifierRequestCode.qr(request), trust: trust, now: 1_700_000_000)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "untrusted_verifier")
        }
        var other = VerifierRequestBook(aud: "https://unpinned.example.test")
        let unsigned = other.issue(now: 1_700_000_000)
        let warned = try resolveVerifierRequest(VerifierRequestCode.qr(unsigned), trust: trust, now: 1_700_000_000)
        XCTAssertFalse(warned.authenticated)
        XCTAssertEqual(warned.warning, VerifierRequestPolicy.unsignedWarning)
    }

    func testSignedRequestRejectsAlgorithmTypeTimeAndResponseFields() throws {
        let key = SoftwareMLDSA65Key()
        var jwk = key.publicJWK
        jwk.kid = "verifier-1"
        let clientID = "https://verifier.example.test"
        let trust = VerifierTrust(keysByClient: [clientID: [jwk]])
        let now = 1_700_000_000
        let base: [(String, JSON)] = [
            ("client_id", JSON.string(clientID)),
            ("nonce", JSON.string("nonce-1")),
            ("iat", JSON.number(Double(now))),
            ("exp", JSON.number(Double(now + 300))),
        ]

        XCTAssertThrowsError(try verifySignedVerifierRequest(compact(header: [("alg", .string("none")), ("typ", .string(VerifierRequestPolicy.jarType))], payload: base), trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "alg_invalid")
        }
        XCTAssertThrowsError(try verifySignedVerifierRequest(compact(header: [("alg", .string("HS256")), ("typ", .string(VerifierRequestPolicy.jarType))], payload: base), trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "alg_invalid")
        }
        XCTAssertThrowsError(try verifySignedVerifierRequest(compact(header: [("alg", .string("ES256")), ("typ", .string(VerifierRequestPolicy.jarType))], payload: base), trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "alg_invalid")
        }
        XCTAssertThrowsError(try verifySignedVerifierRequest(compact(header: [("alg", .string("ML-DSA-65")), ("typ", .string("JWT"))], payload: base), trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "typ_invalid")
        }

        let missingExp = base.filter { $0.0 != "exp" }
        XCTAssertThrowsError(try signedAndVerify(key: key, headerKid: "verifier-1", payload: missingExp, trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
        let missingIat = base.filter { $0.0 != "iat" }
        XCTAssertThrowsError(try signedAndVerify(key: key, headerKid: "verifier-1", payload: missingIat, trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "iat_invalid")
        }
        let futureIat = replacing(base, "iat", .number(Double(now + VerifierRequestPolicy.clockSkewSeconds + 1)))
        XCTAssertThrowsError(try signedAndVerify(key: key, headerKid: "verifier-1", payload: futureIat, trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "iat_invalid")
        }
        let expired = replacing(replacing(base, "iat", .number(Double(now - 120))), "exp", .number(Double(now - VerifierRequestPolicy.clockSkewSeconds - 1)))
        XCTAssertThrowsError(try signedAndVerify(key: key, headerKid: "verifier-1", payload: expired, trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "request_expired")
        }
        let tooLong = replacing(base, "exp", .number(Double(now + VerifierRequestPolicy.maxLifetimeSeconds + 1)))
        XCTAssertThrowsError(try signedAndVerify(key: key, headerKid: "verifier-1", payload: tooLong, trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "request_lifetime")
        }
        let early = base + [("nbf", .number(Double(now + VerifierRequestPolicy.clockSkewSeconds + 1)))]
        XCTAssertThrowsError(try signedAndVerify(key: key, headerKid: "verifier-1", payload: early, trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "nbf_invalid")
        }
        let withinSkew = base + [("nbf", .number(Double(now + VerifierRequestPolicy.clockSkewSeconds)))]
        _ = try signedAndVerify(key: key, headerKid: "verifier-1", payload: withinSkew, trust: trust, now: now)

        let wrongIssuer = base + [("iss", .string("https://other.example.test"))]
        XCTAssertThrowsError(try signedAndVerify(key: key, headerKid: "verifier-1", payload: wrongIssuer, trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "iss_mismatch")
        }
        for name in ["response_uri", "redirect_uri", "response_mode"] {
            let rejected = base + [(name, JSON.string("https://verifier.example.test/callback"))]
            XCTAssertThrowsError(try signedAndVerify(key: key, headerKid: "verifier-1", payload: rejected, trust: trust, now: now)) { error in
                XCTAssertEqual((error as? WalletError)?.code, "response_rejected")
            }
        }

        XCTAssertThrowsError(try signedAndVerify(key: key, headerKid: "other-kid", payload: base, trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "untrusted_verifier")
        }
    }

    func testPlaceholderEntryIsSkippedAndCertificateChainIsRefusedWhenPinned() throws {
        let key = SoftwareMLDSA65Key()
        var jwk = key.publicJWK
        jwk.kid = "verifier-1"
        let placeholder = """
        {"verifiers":[
          {"client_id":"https://placeholder.example.test","placeholder":true},
          {"client_id":"https://also-placeholder.example.test","placeholder":true,"kid":"skip","pub":"\(jwk.pub)"},
          {"client_id":"https://verifier.example.test","kid":"verifier-1","pub":"\(jwk.pub)"}
        ]}
        """
        let trust = try VerifierTrust.load(Data(placeholder.utf8))
        XCTAssertNil(trust.keysByClient["https://placeholder.example.test"])
        XCTAssertNil(trust.keysByClient["https://also-placeholder.example.test"])
        XCTAssertEqual(trust.keysByClient["https://verifier.example.test"]?.count, 1)

        let now = 1_700_000_000
        let header = JSON.object([
            ("alg", .string("ML-DSA-65")),
            ("typ", .string(VerifierRequestPolicy.jarType)),
            ("kid", .string("verifier-1")),
            ("x5c", .array([.string("not-a-certificate")])),
        ])
        let payload = JSON.object([
            ("client_id", .string("https://verifier.example.test")),
            ("nonce", .string("nonce-1")),
            ("iat", .number(Double(now))),
            ("exp", .number(Double(now + 300))),
        ])
        let token = try signJWT(header: header, payload: payload, signer: HolderSigner { try key.sign($0) })
        XCTAssertThrowsError(try verifySignedVerifierRequest(token, trust: trust, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "untrusted_verifier")
        }
    }

    private func signedRequest(
        key: SoftwareMLDSA65Key,
        clientID: String,
        nonce: String,
        issuedAt: Int = 1_700_000_000,
        expiresAt: Int,
        kid: String,
        extra: [(String, JSON)] = []
    ) throws -> String {
        let header = JSON.object([
            ("alg", .string("ML-DSA-65")),
            ("typ", .string(VerifierRequestPolicy.jarType)),
            ("kid", .string(kid)),
        ])
        var pairs: [(String, JSON)] = [
            ("client_id", .string(clientID)),
            ("nonce", .string(nonce)),
            ("iat", .number(Double(issuedAt))),
            ("exp", .number(Double(expiresAt))),
            ("response_type", .string("vp_token")),
        ]
        pairs.append(contentsOf: extra)
        return try signJWT(header: header, payload: .object(pairs), signer: HolderSigner { try key.sign($0) })
    }

    private func compact(header: [(String, JSON)], payload: [(String, JSON)]) throws -> String {
        let signingInput = Data(encodeJSON(.object(header)).utf8).base64URLEncodedString()
            + "."
            + Data(encodeJSON(.object(payload)).utf8).base64URLEncodedString()
        return signingInput + "." + Data(repeating: 1, count: 64).base64URLEncodedString()
    }

    private func signedAndVerify(key: SoftwareMLDSA65Key, headerKid: String, payload: [(String, JSON)], trust: VerifierTrust, now: Int) throws -> ResolvedVerifierRequest {
        let header = JSON.object([
            ("alg", .string("ML-DSA-65")),
            ("typ", .string(VerifierRequestPolicy.jarType)),
            ("kid", .string(headerKid)),
        ])
        let token = try signJWT(header: header, payload: .object(payload), signer: HolderSigner { try key.sign($0) })
        return try verifySignedVerifierRequest(token, trust: trust, now: now)
    }

    private func replacing(_ pairs: [(String, JSON)], _ name: String, _ value: JSON) -> [(String, JSON)] {
        pairs.map { $0.0 == name ? (name, value) : $0 }
    }
}
