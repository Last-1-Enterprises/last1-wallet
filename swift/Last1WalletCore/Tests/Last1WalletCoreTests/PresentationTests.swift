import XCTest
@_spi(Testing) @testable import Last1WalletCore

final class PresentationTests: XCTestCase {
    func testNothingSelectiveIsDisclosedByDefault() async throws {
        let fixture = try issued(disclose: [], revoked: false)
        let split = try splitPresentation(fixture.presentation)
        XCTAssertTrue(split.disclosures.isEmpty)
        let offline = try await verifyPresentationOffline(fixture.presentation, options: fixture.options)
        XCTAssertTrue(offline.disclosed.isEmpty)
        XCTAssertFalse(fixture.presentation.contains("Casey Example"))
    }

    func testPresentThenVerifyRoundTrip() async throws {
        let fixture = try issued(disclose: ["age_over_18"], revoked: false)
        let verified = try await verifyPresentation(fixture.presentation, options: fixture.options)
        XCTAssertEqual(verified.status, "valid")
        XCTAssertEqual(verified.claims["age_over_18"], .bool(true))
        XCTAssertFalse(fixture.presentation.contains("Casey Example"))
        let offline = try await verifyPresentationOffline(fixture.presentation, options: fixture.options)
        XCTAssertEqual(offline.status, "valid")
        XCTAssertEqual(offline.disclosed, [DisclosedClaim(name: "age_over_18", value: "true")])
        XCTAssertFalse(offline.disclosed.contains(where: { $0.name == "name" }))
    }

    func testKbJwtMatchesLast1IdPresentationVerifier() throws {
        let fixture = try issued(disclose: ["age_over_18"], revoked: false)
        let parts = fixture.presentation.split(separator: "~", omittingEmptySubsequences: false).map(String.init)
        let kb = try XCTUnwrap(parts.last)
        let compact = parts.dropLast().joined(separator: "~") + "~"
        XCTAssertTrue(fixture.presentation.hasPrefix(compact))
        let segments = kb.split(separator: ".").map(String.init)
        XCTAssertEqual(segments.count, 3)
        let headerData = try XCTUnwrap(Data(base64URLEncoded: segments[0]))
        let payloadData = try XCTUnwrap(Data(base64URLEncoded: segments[1]))
        XCTAssertEqual(String(data: headerData, encoding: .utf8), "{\"alg\":\"ML-DSA-65\",\"typ\":\"kb+jwt\"}")
        let hash = sha256Base64URL(Data(compact.utf8))
        XCTAssertEqual(
            String(data: payloadData, encoding: .utf8),
            "{\"aud\":\"https://verifier-a.example.test\",\"nonce\":\"nonce-present\",\"iat\":1700000000,\"sd_hash\":\"\(hash)\"}"
        )
        let issuerPayload = try XCTUnwrap(fixture.issued.sdJwt.split(separator: ".").dropFirst().first)
        let issuerData = try XCTUnwrap(Data(base64URLEncoded: String(issuerPayload)))
        let issuerJSON = try XCTUnwrap(try JSONSerialization.jsonObject(with: issuerData) as? [String: Any])
        XCTAssertEqual(issuerJSON["holder_binding"] as? String, "software")
    }

    func testFreshPresentationPerVerifier() throws {
        let holder = SoftwareMLDSA65Key()
        let issuer = SoftwareMLDSA65Key()
        let now = 1_700_000_000
        let issued = try issue(holder: holder, issuer: issuer, now: now, revoked: false)
        let left = try presentCredential(
            sdJwt: issued.sdJwt,
            disclosures: issued.disclosures,
            disclose: ["age_over_18"],
            holder: signer(holder),
            aud: "https://verifier-a.example.test",
            nonce: PresentationQR.freshNonce(),
            iat: now
        )
        let right = try presentCredential(
            sdJwt: issued.sdJwt,
            disclosures: issued.disclosures,
            disclose: ["age_over_18"],
            holder: signer(holder),
            aud: "https://verifier-b.example.test",
            nonce: PresentationQR.freshNonce(),
            iat: now
        )
        XCTAssertNotEqual(left, right)
        XCTAssertEqual(left.split(separator: "~").first, right.split(separator: "~").first)
        let leftNonce = try kbNonce(left)
        let rightNonce = try kbNonce(right)
        XCTAssertNotEqual(leftNonce, rightNonce)
        XCTAssertFalse(left.contains(rightNonce))
        let payload = try XCTUnwrap(issued.sdJwt.split(separator: ".").dropFirst().first)
        let data = try XCTUnwrap(Data(base64URLEncoded: String(payload)))
        let json = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertTrue((json["sub"] as? String)?.hasPrefix("did:jwk:") == true)
    }

    func testTamperedDisclosureIsRejected() async throws {
        let fixture = try issued(disclose: ["age_over_18"], revoked: false)
        let parts = fixture.presentation.split(separator: "~", omittingEmptySubsequences: false).map(String.init)
        XCTAssertGreaterThanOrEqual(parts.count, 3)
        var decoded = try decodeDisclosure(parts[1])
        XCTAssertGreaterThanOrEqual(decoded.count, 3)
        decoded[decoded.count - 1] = .string("tampered-value")
        var tampered = parts
        tampered[1] = Data(encodeJSON(.array(decoded)).utf8).base64URLEncodedString()
        await assertCode("disclosure_mismatch") {
            try await verifyPresentation(tampered.joined(separator: "~"), options: fixture.options)
        }
    }

    func testWrongNonceAudienceAndExpiredPresentationAreRejected() async throws {
        let fixture = try issued(disclose: ["age_over_18"], revoked: false)
        var wrongNonce = fixture.options
        wrongNonce.expectedNonce = "other-nonce"
        await assertCode("nonce_mismatch") {
            try await verifyPresentation(fixture.presentation, options: wrongNonce)
        }
        var wrongAud = fixture.options
        wrongAud.expectedAud = "https://other.example.test"
        await assertCode("aud_mismatch") {
            try await verifyPresentation(fixture.presentation, options: wrongAud)
        }
        let holder = SoftwareMLDSA65Key()
        let issuer = SoftwareMLDSA65Key()
        let now = 1_700_000_000
        let issued = try issue(holder: holder, issuer: issuer, now: now, revoked: false)
        let expired = try presentCredential(
            sdJwt: issued.sdJwt,
            disclosures: issued.disclosures,
            disclose: ["age_over_18"],
            holder: signer(holder),
            aud: "https://verifier-a.example.test",
            nonce: "nonce-expired",
            iat: now - PresentationQR.lifetimeSeconds - 1
        )
        var options = try self.options(issued, now: now, nonce: "nonce-expired")
        options.kbMaxAgeSeconds = PresentationQR.lifetimeSeconds
        await assertCode("key_binding_invalid") {
            try await verifyPresentation(expired, options: options)
        }
    }

    func testRevokedStatusIsRejectedAndReported() async throws {
        let fixture = try issued(disclose: ["age_over_18"], revoked: true)
        await assertCode("status_revoked") {
            try await verifyPresentation(fixture.presentation, options: fixture.options)
        }
        let offline = try await verifyPresentationOffline(fixture.presentation, options: fixture.options)
        XCTAssertEqual(offline.status, "revoked")
        XCTAssertEqual(offline.disclosed.map(\.name), ["age_over_18"])
    }

    func testStaleCacheIsNotChecked() async throws {
        let fixture = try issued(disclose: ["age_over_18"], revoked: false)
        var options = fixture.options
        let uri = "https://issuer.example.test/statuslists/1"
        options.statusLists[uri] = StatusCacheEntry(token: fixture.issued.statusToken, fetchedAt: 1_700_000_000 - 3601, maxAge: 86_400)
        await assertCode("status_stale") {
            try await verifyPresentation(fixture.presentation, options: options)
        }
        let offline = try await verifyPresentationOffline(fixture.presentation, options: options)
        XCTAssertEqual(offline.status, "not_checked")
        XCTAssertEqual(offline.statusCacheAge, 3601)
        XCTAssertEqual(offline.disclosed.map(\.name), ["age_over_18"])
    }

    func testOfflineGraceReadsAStaleListUntilItsExp() async throws {
        let uri = "https://issuer.example.test/statuslists/1"
        let fixture = try issued(disclose: ["age_over_18"], revoked: false)
        var options = fixture.options
        options.statusLists[uri] = StatusCacheEntry(token: fixture.issued.statusToken, fetchedAt: 1_700_000_000 - 3601, maxAge: 86_400)
        options.acceptListUntilExp = true
        let offline = try await verifyPresentationOffline(fixture.presentation, options: options)
        XCTAssertEqual(offline.status, "valid_as_of")
        XCTAssertEqual(offline.statusCacheAge, 3601)
        XCTAssertEqual(offline.disclosed.map(\.name), ["age_over_18"])
        await assertCode("status_stale") {
            try await verifyPresentation(fixture.presentation, options: options)
        }

        let revoked = try issued(disclose: ["age_over_18"], revoked: true)
        var revokedOptions = revoked.options
        revokedOptions.statusLists[uri] = StatusCacheEntry(token: revoked.issued.statusToken, fetchedAt: 1_700_000_000 - 3601, maxAge: 86_400)
        revokedOptions.acceptListUntilExp = true
        let revokedOffline = try await verifyPresentationOffline(revoked.presentation, options: revokedOptions)
        XCTAssertEqual(revokedOffline.status, "revoked")
    }

    func testStatusListIndexKeepsOnlyTheIssuersLists() throws {
        let body = Data("""
        {"issuer":"https://issuer.example.test","status_lists":[
          "https://issuer.example.test/statuslists/a",
          "https://issuer.example.test/statuslists/a",
          "http://issuer.example.test/statuslists/b",
          "https://evil.example.test/statuslists/c",
          "https://issuer.example.test/other/d",
          "https://issuer.example.test/statuslists/e?x=1",
          7,
          "https://issuer.example.test/statuslists/f"
        ]}
        """.utf8)
        XCTAssertEqual(
            try statusListIndexURIs(body, issuer: "https://issuer.example.test"),
            ["https://issuer.example.test/statuslists/a", "https://issuer.example.test/statuslists/f"]
        )
        let other = Data(#"{"issuer":"https://evil.example.test","status_lists":[]}"#.utf8)
        XCTAssertThrowsError(try statusListIndexURIs(other, issuer: "https://issuer.example.test"))
        XCTAssertThrowsError(try statusListIndexURIs(Data("nope".utf8), issuer: "https://issuer.example.test"))
    }

    func testMultipartQRReassemblyAcceptsAnyOrderAndWaitsForMissingParts() throws {
        let presentation = (0..<200).map { String(format: "%04d-", $0) }.joined()
        let frames = try PresentationQR.encode(presentation, chunkBytes: 40)
        XCTAssertGreaterThan(frames.count, 1)
        var shuffled = frames
        shuffled.reverse()
        var assembler = PresentationQRAssembler()
        for frame in shuffled.dropLast() {
            try assembler.add(frame)
        }
        XCTAssertNil(try assembler.presentation())
        XCTAssertEqual(assembler.missing.count, 1)
        try assembler.add(shuffled.last!)
        XCTAssertEqual(try assembler.presentation(), presentation)
        XCTAssertTrue(assembler.missing.isEmpty)
    }

    func testBadAndConflictingFramesDoNotEraseProgress() throws {
        let presentation = String(repeating: "presentation-", count: 40)
        let frames = try PresentationQR.encode(presentation, chunkBytes: 5)
        XCTAssertGreaterThan(frames.count, 1)
        var assembler = PresentationQRAssembler()
        try assembler.add(frames[0])
        let missing = assembler.missing
        XCTAssertThrowsError(try assembler.add("not-a-frame")) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
        XCTAssertEqual(assembler.missing, missing)
        let pieces = frames[0].split(separator: ".").map(String.init)
        var chunk = try XCTUnwrap(Data(base64URLEncoded: pieces[3]))
        chunk[0] ^= 0x01
        let conflict = "L1Q1.0.\(frames.count)." + chunk.base64URLEncodedString()
        XCTAssertThrowsError(try assembler.add(conflict)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "qr_conflict")
        }
        XCTAssertEqual(assembler.missing, missing)
        for frame in frames.dropFirst() {
            try assembler.add(frame)
        }
        XCTAssertEqual(try assembler.presentation(), presentation)
    }

    func testNonZlibFramesAreRejectedWithoutKeepingTheBadPart() throws {
        let frame = "L1Q1.0.1." + Data([0, 1, 2, 3, 4, 5, 6, 7]).base64URLEncodedString()
        var assembler = PresentationQRAssembler()
        XCTAssertThrowsError(try assembler.add(frame)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "qr_invalid")
        }
        XCTAssertTrue(assembler.missing.isEmpty)
        XCTAssertNil(assembler.count)
        let presentation = String(repeating: "still-here-", count: 30)
        let good = try PresentationQR.encode(presentation, chunkBytes: 5)
        XCTAssertGreaterThan(good.count, 1)
        try assembler.add(good[0])
        XCTAssertEqual(assembler.missing, Array(1..<good.count))
    }

    func testReplayedUnknownAndExpiredRequestsAreRejected() async throws {
        var book = VerifierRequestBook(aud: "aud-install")
        let now = 1_700_000_000
        let request = book.issue(now: now)
        XCTAssertGreaterThanOrEqual(Data(base64URLEncoded: request.nonce)?.count ?? 0, 16)
        let qr = try VerifierRequestCode.qr(request)
        let typed = try VerifierRequestCode.typed(request)
        XCTAssertEqual(try VerifierRequestCode.decode(qr), request)
        XCTAssertEqual(try VerifierRequestCode.decode(typed), request)
        var sizedBook = VerifierRequestBook(aud: VerifierRequestBook.randomIdentifier())
        let sized = sizedBook.issue(now: now)
        let sizedQR = try VerifierRequestCode.qr(sized)
        let sizedTyped = try VerifierRequestCode.typed(sized)
        XCTAssertLessThan(sizedTyped.count, sizedQR.count)
        XCTAssertEqual(try VerifierRequestCode.decode(sizedTyped), sized)
        let holder = SoftwareMLDSA65Key()
        let issuer = SoftwareMLDSA65Key()
        let issued = try issue(holder: holder, issuer: issuer, now: now, revoked: false)
        let presentation = try presentCredential(
            sdJwt: issued.sdJwt,
            disclosures: issued.disclosures,
            disclose: ["age_over_18"],
            holder: signer(holder),
            aud: request.aud,
            nonce: request.nonce,
            iat: now
        )
        let binding = try unverifiedKeyBinding(presentation)
        XCTAssertEqual(binding.audience, request.aud)
        XCTAssertEqual(binding.nonce, request.nonce)
        try book.requireOpen(nonce: request.nonce, now: now)
        let options = try self.options(issued, now: now, nonce: request.nonce, aud: request.aud)
        _ = try await verifyPresentation(presentation, options: options)
        try book.consume(nonce: request.nonce, now: now)
        XCTAssertThrowsError(try book.requireOpen(nonce: request.nonce, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "nonce_replay")
        }
        var replayOptions = options
        replayOptions.nonceReplay = { _ in false }
        await assertCode("nonce_replay") {
            try await verifyPresentation(presentation, options: replayOptions)
        }
        var other = VerifierRequestBook(aud: "aud-install")
        XCTAssertThrowsError(try other.requireOpen(nonce: request.nonce, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "nonce_unknown")
        }
        var expiredBook = VerifierRequestBook(aud: "aud-install")
        let expired = expiredBook.issue(now: now - PresentationQR.lifetimeSeconds)
        XCTAssertThrowsError(try expiredBook.requireOpen(nonce: expired.nonce, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "request_expired")
        }
    }

    func testBundledTrustStorePinsOnlyTheLast1IDKey() throws {
        let store = try TrustStore.bundled()
        XCTAssertEqual(store.placeholders, [])
        let keys = try XCTUnwrap(store.keysByIssuer["https://auth.last1.id"])
        XCTAssertEqual(keys.count, 1)
        XCTAssertEqual(keys[0].kid, ["last1", "cred", "mldsa65", "v1"].joined(separator: "-"))
        XCTAssertEqual(store.keysByIssuer.count, 1)
        XCTAssertTrue(store.statusURIByIssuer.isEmpty)
    }

    func testUnknownIssuerBadSignatureAndAlgConfusionAreRejected() async throws {
        let fixture = try issued(disclose: ["age_over_18"], revoked: false)
        var unknown = fixture.options
        unknown.jwksByIssuer = [:]
        await assertCode("cache_miss") {
            try await verifyPresentation(fixture.presentation, options: unknown)
        }
        let parts = fixture.presentation.split(separator: "~", omittingEmptySubsequences: false).map(String.init)
        var jwt = parts[0].split(separator: ".").map(String.init)
        var signature = try XCTUnwrap(Data(base64URLEncoded: jwt[2]))
        signature[0] ^= 0x01
        jwt[2] = signature.base64URLEncodedString()
        var badSignature = parts
        badSignature[0] = jwt.joined(separator: ".")
        await assertCode("signature_invalid") {
            try await verifyPresentation(badSignature.joined(separator: "~"), options: fixture.options)
        }
        var none = parts
        none[0] = try rewriteAlg(parts[0], alg: "none")
        await assertCode("alg_invalid") {
            try await verifyPresentation(none.joined(separator: "~"), options: fixture.options)
        }
        var confused = parts
        confused[0] = try rewriteAlg(parts[0], alg: "HS256")
        await assertCode("alg_invalid") {
            try await verifyPresentation(confused.joined(separator: "~"), options: fixture.options)
        }
        let kb = parts.count - 1
        var kbNone = parts
        kbNone[kb] = try rewriteAlg(parts[kb], alg: "none")
        await assertCode("alg_invalid") {
            try await verifyPresentation(kbNone.joined(separator: "~"), options: fixture.options)
        }
        var kbConfused = parts
        kbConfused[kb] = try rewriteAlg(parts[kb], alg: "HS256")
        await assertCode("alg_invalid") {
            try await verifyPresentation(kbConfused.joined(separator: "~"), options: fixture.options)
        }
    }

    func testStatusListSignedByTheWrongKeyAndCacheMissAreRejected() async throws {
        let fixture = try issued(disclose: ["age_over_18"], revoked: false)
        let decoded = try decodeJWT(fixture.issued.statusToken)
        let other = SoftwareMLDSA65Key()
        let forged = try signJWT(
            header: decoded.header,
            payload: decoded.payload,
            signer: HolderSigner { try other.sign($0) }
        )
        XCTAssertThrowsError(try authenticatedStatusList(
            token: forged,
            uri: fixture.issued.statusURI,
            key: try fixture.issued.issuerJWK.cryptoKey(),
            fetchedAt: 1_700_000_000,
            maxAge: 3600
        )) { error in
            XCTAssertEqual((error as? WalletError)?.code, "signature_invalid")
        }
        _ = try authenticatedStatusList(
            token: fixture.issued.statusToken,
            uri: fixture.issued.statusURI,
            key: try fixture.issued.issuerJWK.cryptoKey(),
            fetchedAt: 1_700_000_000,
            maxAge: 3600
        )
        var options = fixture.options
        options.statusLists[fixture.issued.statusURI] = StatusCacheEntry(token: forged, fetchedAt: 1_700_000_000, maxAge: 3600)
        await assertCode("signature_invalid") {
            try await verifyPresentation(fixture.presentation, options: options)
        }
        options.statusLists = [:]
        await assertCode("cache_miss") {
            try await verifyPresentationOffline(fixture.presentation, options: options)
        }
        var otherJWK = SoftwareMLDSA65Key().publicJWK
        otherJWK.kid = "other-kid"
        let matched = try authenticatedStatusList(
            token: fixture.issued.statusToken,
            uri: fixture.issued.statusURI,
            keys: [otherJWK, fixture.issued.issuerJWK],
            fetchedAt: 1_700_000_000,
            maxAge: 3600
        )
        XCTAssertEqual(matched.token, fixture.issued.statusToken)
        XCTAssertThrowsError(try authenticatedStatusList(
            token: fixture.issued.statusToken,
            uri: fixture.issued.statusURI,
            keys: [otherJWK],
            fetchedAt: 1_700_000_000,
            maxAge: 3600
        )) { error in
            XCTAssertEqual((error as? WalletError)?.code, "cache_miss")
        }
    }

    private func issued(disclose: [String], revoked: Bool) throws -> (presentation: String, options: VerifyOptions, issued: IssuedCredential) {
        let holder = SoftwareMLDSA65Key()
        let issuer = SoftwareMLDSA65Key()
        let now = 1_700_000_000
        let issued = try issue(holder: holder, issuer: issuer, now: now, revoked: revoked)
        let presentation = try presentCredential(
            sdJwt: issued.sdJwt,
            disclosures: issued.disclosures,
            disclose: disclose,
            holder: signer(holder),
            aud: "https://verifier-a.example.test",
            nonce: "nonce-present",
            iat: now
        )
        return (presentation, try options(issued, now: now, nonce: "nonce-present"), issued)
    }

    private func issue(holder: SoftwareMLDSA65Key, issuer: SoftwareMLDSA65Key, now: Int, revoked: Bool) throws -> IssuedCredential {
        try issueSoftwareCredential(
            issuer: issuer,
            holder: holder,
            iss: "https://issuer.example.test",
            vct: "https://credentials.example.test/proof-of-age",
            statusURI: "https://issuer.example.test/statuslists/1",
            claims: [("age_over_18", .bool(true)), ("name", .string("Casey Example"))],
            now: now,
            lifetimeSeconds: 86_400,
            revoked: revoked
        )
    }

    private func options(_ issued: IssuedCredential, now: Int, nonce: String, aud: String = "https://verifier-a.example.test") throws -> VerifyOptions {
        VerifyOptions(
            expectedAud: aud,
            expectedNonce: nonce,
            expectedVct: "https://credentials.example.test/proof-of-age",
            now: now,
            jwksByIssuer: ["https://issuer.example.test": [issued.issuerJWK]],
            statusLists: [issued.statusURI: StatusCacheEntry(token: issued.statusToken, fetchedAt: now, maxAge: 3600)],
            offline: true,
            kbMaxAgeSeconds: PresentationQR.lifetimeSeconds
        )
    }

    private func rewriteAlg(_ jwt: String, alg: String) throws -> String {
        let decoded = try decodeJWT(jwt)
        guard case .object(let pairs) = decoded.header else {
            throw WalletError(code: "malformed", message: "JWT header is not an object")
        }
        var updated = pairs.filter { $0.0 != "alg" }
        updated.insert(("alg", .string(alg)), at: 0)
        let header = Data(encodeJSON(.object(updated)).utf8).base64URLEncodedString()
        let parts = jwt.split(separator: ".").map(String.init)
        return [header, parts[1], parts[2]].joined(separator: ".")
    }

    private func signer(_ key: SoftwareMLDSA65Key) -> HolderSigner {
        HolderSigner { try key.sign($0) }
    }

    private func kbNonce(_ presentation: String) throws -> String {
        let split = try splitPresentation(presentation)
        let kb = try XCTUnwrap(split.kbJwt)
        let payload = kb.split(separator: ".")[1]
        let data = try XCTUnwrap(Data(base64URLEncoded: String(payload)))
        let json = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        return try XCTUnwrap(json["nonce"] as? String)
    }

    private func assertCode(_ code: String, _ body: () async throws -> Void) async {
        do {
            try await body()
            XCTFail("expected \(code)")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, code)
        } catch {
            XCTFail("unexpected error")
        }
    }
}
