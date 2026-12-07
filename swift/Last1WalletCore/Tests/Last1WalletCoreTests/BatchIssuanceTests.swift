import XCTest
@_spi(Testing) @testable import Last1WalletCore

final class BatchIssuanceTests: XCTestCase {
    private let origin = "https://auth.last1.id"
    private let nonce = "dummyNonceValue12"
    private let now = 1_700_000_000

    func testProofIsOnePublicKeyAndRejectsPrivateMaterial() throws {
        let holder = SoftwareMLDSA65Key()
        let proof = try openID4VCIProof(
            keyId: "key-1",
            jwk: holder.publicJWK,
            audience: origin + "/",
            nonce: nonce,
            iat: now,
            signer: HolderSigner { try holder.sign($0) }
        )
        let checked = try validateHolderProof(proof.jwt, audience: origin, nonce: nonce, now: now)
        XCTAssertEqual(checked, PublicJWK(pub: holder.publicJWK.pub))
        let header = JSON.object([
            ("alg", .string("ML-DSA-65")),
            ("typ", .string("openid4vci-proof+jwt")),
            ("jwk", .object([
                ("kty", .string("AKP")),
                ("alg", .string("ML-DSA-65")),
                ("pub", .string(holder.publicJWK.pub)),
                ("priv", .string("secret")),
            ])),
        ])
        let payload = JSON.object([
            ("aud", .string(origin)),
            ("iat", .number(Double(now))),
            ("nonce", .string(nonce)),
        ])
        let leaked = try signJWT(header: header, payload: payload, signer: HolderSigner { try holder.sign($0) })
        XCTAssertThrowsError(try validateHolderProof(leaked, audience: origin, nonce: nonce, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "invalid_proof")
        }
        XCTAssertThrowsError(try openID4VCIProof(keyId: "key-1", jwk: holder.publicJWK, audience: origin, nonce: "short", iat: now, signer: HolderSigner { try holder.sign($0) })) { error in
            XCTAssertEqual((error as? WalletError)?.code, "invalid_nonce")
        }
        XCTAssertThrowsError(try validateHolderProof(proof.jwt, audience: "https://verifier.example.test", nonce: nonce, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "invalid_aud")
        }
        let arrayAud = try signJWT(
            header: JSON.object([
                ("alg", .string("ML-DSA-65")),
                ("typ", .string("openid4vci-proof+jwt")),
                ("jwk", .object([
                    ("kty", .string("AKP")),
                    ("alg", .string("ML-DSA-65")),
                    ("pub", .string(holder.publicJWK.pub)),
                ])),
            ]),
            payload: JSON.object([
                ("aud", .array([.string(origin)])),
                ("iat", .number(Double(now))),
                ("nonce", .string(nonce)),
            ]),
            signer: HolderSigner { try holder.sign($0) }
        )
        XCTAssertEqual(try validateHolderProof(arrayAud, audience: origin, nonce: nonce, now: now).pub, holder.publicJWK.pub)
        XCTAssertThrowsError(try issuerOrigin(origin + "/openid4vci"))
    }

    func testMockBatchBindsEachCopyAndPresentsPairwise() async throws {
        let issuer = SoftwareMLDSA65Key()
        let holders = (0..<4).map { _ in SoftwareMLDSA65Key() }
        let box = KeyCursor(holders: holders)
        let transport = FixtureTransport(issuer: issuer, holders: holders, origin: origin, vct: origin + "/vct/identity", now: now)
        var issuerJWK = issuer.publicJWK
        issuerJWK.kid = jwkThumbprint(issuerJWK)
        let trust = TrustStore(keysByIssuer: [origin: [issuerJWK]])
        let batch = try await issueIdentityBatch(
            origin: origin,
            bearer: "session-token",
            count: 4,
            now: now,
            vct: origin + "/vct/identity",
            transport: transport,
            trust: trust,
            advertisedBatchSize: 4,
            makeKey: {
                let key = try box.take()
                return (keyId: UUID().uuidString.lowercased(), jwk: key.publicJWK, signer: HolderSigner { try key.sign($0) })
            }
        )
        XCTAssertEqual(transport.noncePosts, 1)
        XCTAssertEqual(batch.copies.count, 4)
        XCTAssertEqual(Set(batch.copies.map(\.holderKeyId)).count, 4)
        let payload = try decodeJWT(batch.copies[0].sdJwt).payload
        XCTAssertEqual(payload["holder_binding"]?.string, "software")
        XCTAssertEqual(payload["_sd"]?.array?.count, 8)
        XCTAssertEqual(batch.copies[0].disclosures.count, 1)

        var stored = batch
        let first = try selectPairwise(batch: &stored, audience: "https://verifier-a.example.test", now: now)
        let again = try selectPairwise(batch: &stored, audience: "https://verifier-a.example.test", now: now)
        XCTAssertEqual(again.jti, first.jti)
        XCTAssertFalse(first.needsRefill)
        let second = try selectPairwise(batch: &stored, audience: "https://verifier-b.example.test", now: now)
        XCTAssertNotEqual(second.jti, first.jti)
        let third = try selectPairwise(batch: &stored, audience: "https://verifier-c.example.test", now: now)
        XCTAssertTrue(third.needsRefill)
        let roundTrip = try decodeCredentialBatches(try encodeCredentialBatches([stored]))
        XCTAssertEqual(roundTrip, [stored])

        let other = batch.copies[1]
        let compact = ([batch.copies[0].sdJwt] + batch.copies[0].disclosures + [""]).joined(separator: "~")
        let swapped = ProofKey(keyId: other.holderKeyId, jwk: try publicJWK(from: other.sdJwt))
        XCTAssertThrowsError(try acceptBatchCredential(compact: compact, holder: swapped, trust: trust, expectedIssuer: origin, expectedVct: batch.vct, now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "invalid_proof")
        }
    }

    func testPlaceholderIssuerStaysUntrusted() throws {
        let bundled = try TrustStore.bundled()
        XCTAssertEqual(bundled.placeholders, [])
        XCTAssertEqual(bundled.keysByIssuer["https://auth.last1.id"]?.first?.kid, ["last1", "cred", "mldsa65", "v1"].joined(separator: "-"))
        let issuer = SoftwareMLDSA65Key()
        let holder = SoftwareMLDSA65Key()
        let issued = try issueSoftwareCredential(
            issuer: issuer,
            holder: holder,
            iss: "https://last1.id",
            vct: "https://last1.id/vct/identity",
            statusURI: "https://last1.id/statuslists/list-1",
            claims: [],
            now: now,
            lifetimeSeconds: 86_400,
            includeHolderBinding: false
        )
        var pinned = issuer.publicJWK
        pinned.kid = jwkThumbprint(pinned)
        let trust = TrustStore(keysByIssuer: ["https://last1.id": [pinned]], placeholders: ["https://last1.id"])
        XCTAssertThrowsError(try acceptBatchCredential(
            compact: compact(issued),
            holder: ProofKey(keyId: "holder", jwk: holder.publicJWK),
            trust: trust,
            expectedIssuer: "https://last1.id",
            expectedVct: "https://last1.id/vct/identity",
            now: now
        )) { error in
            XCTAssertEqual((error as? WalletError)?.code, "untrusted_issuer")
        }
        XCTAssertThrowsError(try acceptBatchCredential(
            compact: compact(issued),
            holder: ProofKey(keyId: "holder", jwk: holder.publicJWK),
            trust: bundled,
            expectedIssuer: "https://last1.id",
            expectedVct: "https://last1.id/vct/identity",
            now: now
        )) { error in
            XCTAssertEqual((error as? WalletError)?.code, "untrusted_issuer")
        }
        XCTAssertThrowsError(try batchCredentialRequestJSON(proofs: Array(repeating: "proof", count: 21))) { error in
            XCTAssertEqual((error as? WalletError)?.code, "batch_too_large")
        }
    }

    func testIssuerMetadataBatchSizeIsCappedAtTwenty() async throws {
        XCTAssertEqual(try batchSizeFromIssuerMetadata(Data(#"{"credential_issuer":"https://auth.last1.id"}"#.utf8)), 1)
        XCTAssertEqual(try batchSizeFromIssuerMetadata(Data(#"{"batch_credential_issuance":{}}"#.utf8)), 1)
        XCTAssertEqual(try batchSizeFromIssuerMetadata(Data(#"{"batch_credential_issuance":{"batch_size":1}}"#.utf8)), 1)
        XCTAssertEqual(try batchSizeFromIssuerMetadata(Data(#"{"batch_credential_issuance":{"batch_size":10}}"#.utf8)), 10)
        XCTAssertEqual(try batchSizeFromIssuerMetadata(Data(#"{"batch_credential_issuance":{"batch_size":25}}"#.utf8)), 20)
        let issuer = SoftwareMLDSA65Key()
        let holders = [SoftwareMLDSA65Key(), SoftwareMLDSA65Key()]
        let cursor = KeyCursor(holders: holders)
        let transport = FixtureTransport(issuer: issuer, holders: holders, origin: origin, vct: origin + "/vct/identity", now: now)
        var issuerJWK = issuer.publicJWK
        issuerJWK.kid = jwkThumbprint(issuerJWK)
        let trust = TrustStore(keysByIssuer: [origin: [issuerJWK]])
        let issued = try await issueIdentityBatch(
            origin: origin,
            bearer: "session-token",
            count: 3,
            now: now,
            vct: origin + "/vct/identity",
            transport: transport,
            trust: trust,
            advertisedBatchSize: 2,
            makeKey: {
                let holder = try cursor.take()
                return (keyId: holder.publicJWK.pub, jwk: holder.publicJWK, signer: HolderSigner { try holder.sign($0) })
            }
        )
        XCTAssertEqual(issued.copies.count, 2)
        XCTAssertEqual(transport.credentialPosts, 1)
        let omitted = StatusTransport(status: 500)
        let proofs = ProofCount()
        do {
            _ = try await issueIdentityBatch(
                origin: origin,
                bearer: "session-token",
                count: 3,
                now: now,
                vct: origin + "/vct/identity",
                transport: omitted,
                trust: TrustStore(),
                makeKey: {
                    proofs.add()
                    let holder = SoftwareMLDSA65Key()
                    return (keyId: holder.publicJWK.pub, jwk: holder.publicJWK, signer: HolderSigner { try holder.sign($0) })
                }
            )
            XCTFail("expected the issuer error")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "server_error")
        }
        XCTAssertEqual(proofs.value, 1)
    }

    func testStatusCacheAndBatchRevocation() async throws {
        let issuer = SoftwareMLDSA65Key()
        let holder = SoftwareMLDSA65Key()
        let other = SoftwareMLDSA65Key()
        let statusURI = origin + "/statuslists/list-1"
        let revokedIssue = try issueSoftwareCredential(
            issuer: issuer,
            holder: holder,
            iss: origin,
            vct: origin + "/vct/identity",
            statusURI: statusURI,
            claims: [("age_over_18", .bool(true))],
            now: now,
            lifetimeSeconds: 86_400,
            statusIndex: 1,
            revoked: true
        )
        let validIssue = try issueSoftwareCredential(
            issuer: issuer,
            holder: other,
            iss: origin,
            vct: origin + "/vct/identity",
            statusURI: statusURI,
            claims: [("age_over_18", .bool(true))],
            now: now,
            lifetimeSeconds: 86_400,
            statusIndex: 0
        )
        var issuerJWK = issuer.publicJWK
        issuerJWK.kid = jwkThumbprint(issuerJWK)
        let trust = TrustStore(keysByIssuer: [origin: [issuerJWK]])
        let first = try acceptBatchCredential(compact: compact(revokedIssue), holder: ProofKey(keyId: "holder", jwk: holder.publicJWK), trust: trust, expectedIssuer: origin, expectedVct: origin + "/vct/identity", now: now)
        let second = try acceptBatchCredential(compact: compact(validIssue), holder: ProofKey(keyId: "other", jwk: other.publicJWK), trust: trust, expectedIssuer: origin, expectedVct: origin + "/vct/identity", now: now)
        var batch = CredentialBatch(batchId: UUID().uuidString.lowercased(), issuer: origin, vct: origin + "/vct/identity", copies: [first, second])
        let cache = [statusURI: StatusCacheEntry(token: revokedIssue.statusToken, fetchedAt: now, maxAge: 300)]
        try applyCachedStatus(&batch, cache: cache, keys: [issuerJWK], now: now)
        XCTAssertTrue(batch.copies[0].revoked)
        XCTAssertFalse(batch.copies[1].revoked)
        var fresh = CredentialBatch(batchId: batch.batchId, issuer: origin, vct: batch.vct, copies: [first, second])
        let stale = [statusURI: StatusCacheEntry(token: revokedIssue.statusToken, fetchedAt: now - 301, maxAge: 300)]
        try applyCachedStatus(&fresh, cache: stale, keys: [issuerJWK], now: now)
        XCTAssertFalse(fresh.copies[0].revoked)
        let selected = try selectPairwise(batch: &batch, audience: "https://verifier-a.example.test", now: now)
        XCTAssertEqual(selected.jti, second.jti)
        let transport = RevokeTransport(batchId: batch.batchId)
        try await postBatchRevocation(origin: origin, batchId: batch.batchId, bearer: "session-token", transport: transport)
        XCTAssertEqual(transport.path, try batchRevokePath(batchId: batch.batchId))
        try markBatchRevoked(&batch)
        XCTAssertTrue(batch.revoked)
        XCTAssertTrue(batch.copies.allSatisfy(\.revoked))
        XCTAssertThrowsError(try selectPairwise(batch: &batch, audience: "https://verifier-a.example.test", now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "revoked")
        }
    }

    func testHolderKeysAreDeletedWhenIssuanceFailsOrACopyCannotBePresented() async throws {
        let bin = RecordingKeys()
        let box = KeyCursor(holders: [SoftwareMLDSA65Key(), SoftwareMLDSA65Key()])
        let failing = StatusTransport(status: 500)
        do {
            _ = try await issueIdentityBatch(
                origin: origin,
                bearer: "session-token",
                count: 2,
                now: now,
                vct: origin + "/vct/identity",
                transport: failing,
                trust: TrustStore(),
                advertisedBatchSize: 2,
                deleteKeys: bin,
                makeKey: {
                    let key = try box.take()
                    return (keyId: UUID().uuidString.lowercased(), jwk: key.publicJWK, signer: HolderSigner { try key.sign($0) })
                }
            )
            XCTFail("expected the issuer error")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "server_error")
            XCTAssertEqual(Set(bin.deleted).count, 2)
        }

        let issuer = SoftwareMLDSA65Key()
        let holder = SoftwareMLDSA65Key()
        var issuerJWK = issuer.publicJWK
        issuerJWK.kid = jwkThumbprint(issuerJWK)
        let trust = TrustStore(keysByIssuer: [origin: [issuerJWK]])
        let unbound = try issueSoftwareCredential(
            issuer: issuer,
            holder: holder,
            iss: origin,
            vct: origin + "/vct/identity",
            statusURI: origin + "/statuslists/list-1",
            claims: [],
            now: now,
            lifetimeSeconds: 86_400,
            includeHolderBinding: false
        )
        let bad = StatusTransport(status: 200, body: try JSONSerialization.data(withJSONObject: [
            "batch_id": UUID().uuidString.lowercased(),
            "credentials": [["credential": compact(unbound)]],
        ]))
        let acceptBin = RecordingKeys()
        do {
            _ = try await issueIdentityBatch(
                origin: origin,
                bearer: "session-token",
                count: 1,
                now: now,
                vct: origin + "/vct/identity",
                transport: bad,
                trust: trust,
                deleteKeys: acceptBin,
                makeKey: { (keyId: "created-key", jwk: holder.publicJWK, signer: HolderSigner { try holder.sign($0) }) }
            )
            XCTFail("expected bad_holder_binding")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "bad_holder_binding")
            XCTAssertEqual(acceptBin.deleted, ["created-key"])
        }

        let kept = try issueSoftwareCredential(
            issuer: issuer,
            holder: holder,
            iss: origin,
            vct: origin + "/vct/identity",
            statusURI: origin + "/statuslists/list-1",
            claims: [],
            now: now,
            lifetimeSeconds: 86_400,
            statusIndex: 4
        )
        let expired = try acceptBatchCredential(compact: compact(kept), holder: ProofKey(keyId: "expired-key", jwk: holder.publicJWK), trust: trust, expectedIssuer: origin, expectedVct: origin + "/vct/identity", now: now)
        var aging = expired
        aging.exp = now
        var batch = CredentialBatch(batchId: UUID().uuidString.lowercased(), issuer: origin, vct: origin + "/vct/identity", copies: [aging])
        let expiryBin = RecordingKeys()
        XCTAssertTrue(needsRefill(batch, now: now))
        XCTAssertThrowsError(try selectPairwise(batch: &batch, audience: "https://verifier-a.example.test", now: now, deleteKeys: expiryBin)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "batch_exhausted")
        }
        XCTAssertTrue(expiryBin.deleted.contains("expired-key"))
        XCTAssertTrue(batch.assignedJtis.contains(aging.jti))
        XCTAssertFalse(batch.copies.contains(where: { $0.jti == aging.jti }))

        var stillThere = CredentialBatch(batchId: batch.batchId, issuer: origin, vct: origin + "/vct/identity", copies: [aging])
        let revokeBin = RecordingKeys()
        try markBatchRevoked(&stillThere, keys: revokeBin)
        XCTAssertTrue(revokeBin.deleted.contains("expired-key"))
        XCTAssertTrue(stillThere.assignedJtis.contains(aging.jti))
    }

    func testACopyOnAnotherStatusListIsRevokedWithoutBlockingTheRest() throws {
        let issuer = SoftwareMLDSA65Key()
        let holder = SoftwareMLDSA65Key()
        let other = SoftwareMLDSA65Key()
        var issuerJWK = issuer.publicJWK
        issuerJWK.kid = jwkThumbprint(issuerJWK)
        let trust = TrustStore(keysByIssuer: [origin: [issuerJWK]])
        let firstURI = origin + "/statuslists/list-1"
        let secondURI = origin + "/statuslists/list-2"
        let revokedIssue = try issueSoftwareCredential(issuer: issuer, holder: holder, iss: origin, vct: origin + "/vct/identity", statusURI: firstURI, claims: [], now: now, lifetimeSeconds: 86_400, statusIndex: 0, revoked: true)
        let liveIssue = try issueSoftwareCredential(issuer: issuer, holder: other, iss: origin, vct: origin + "/vct/identity", statusURI: secondURI, claims: [], now: now, lifetimeSeconds: 86_400, statusIndex: 0)
        let first = try acceptBatchCredential(compact: compact(revokedIssue), holder: ProofKey(keyId: "one", jwk: holder.publicJWK), trust: trust, expectedIssuer: origin, expectedVct: origin + "/vct/identity", now: now)
        let second = try acceptBatchCredential(compact: compact(liveIssue), holder: ProofKey(keyId: "two", jwk: other.publicJWK), trust: trust, expectedIssuer: origin, expectedVct: origin + "/vct/identity", now: now)
        var batch = CredentialBatch(batchId: UUID().uuidString.lowercased(), issuer: origin, vct: origin + "/vct/identity", copies: [first, second])
        let lists = statusListsForBatches([batch], trust: trust).map(\.uri)
        XCTAssertEqual(Set(lists), [firstURI, secondURI])
        let bin = RecordingKeys()
        try applyCachedStatus(&batch, cache: [firstURI: StatusCacheEntry(token: revokedIssue.statusToken, fetchedAt: now, maxAge: 300)], keys: [issuerJWK], now: now, deleteKeys: bin)
        XCTAssertTrue(batch.copies[0].revoked)
        XCTAssertFalse(batch.copies[1].revoked)
        XCTAssertEqual(bin.deleted, ["one"])
        let selected = try selectPairwise(batch: &batch, audience: "https://verifier-a.example.test", now: now)
        XCTAssertEqual(selected.jti, second.jti)
        XCTAssertThrowsError(try acceptBatchCredential(
            compact: compact(try issueSoftwareCredential(issuer: issuer, holder: holder, iss: origin, vct: origin + "/vct/identity", statusURI: "https://evil.example/statuslists/list-1", claims: [], now: now, lifetimeSeconds: 86_400)),
            holder: ProofKey(keyId: "foreign", jwk: holder.publicJWK),
            trust: trust,
            expectedIssuer: origin,
            expectedVct: origin + "/vct/identity",
            now: now
        )) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
    }

    func testDuplicateIdsRateLimitAndABadStatusToken() throws {
        let issuer = SoftwareMLDSA65Key()
        let holder = SoftwareMLDSA65Key()
        var issuerJWK = issuer.publicJWK
        issuerJWK.kid = jwkThumbprint(issuerJWK)
        let trust = TrustStore(keysByIssuer: [origin: [issuerJWK]])
        let issued = try issueSoftwareCredential(issuer: issuer, holder: holder, iss: origin, vct: origin + "/vct/identity", statusURI: origin + "/statuslists/list-1", claims: [], now: now, lifetimeSeconds: 86_400, statusIndex: 3)
        let copy = try acceptBatchCredential(compact: compact(issued), holder: ProofKey(keyId: "holder", jwk: holder.publicJWK), trust: trust, expectedIssuer: origin, expectedVct: origin + "/vct/identity", now: now)
        var twin = copy
        twin.holderKeyId = "other"
        let batch = CredentialBatch(batchId: UUID().uuidString.lowercased(), issuer: origin, vct: origin + "/vct/identity", copies: [copy, twin])
        XCTAssertThrowsError(try rejectStoredCopies([batch])) { error in
            XCTAssertEqual((error as? WalletError)?.code, "duplicate_jti")
        }
        twin.jti = UUID().uuidString.lowercased()
        XCTAssertThrowsError(try rejectStoredCopies([CredentialBatch(batchId: batch.batchId, issuer: origin, vct: batch.vct, copies: [copy, twin])])) { error in
            XCTAssertEqual((error as? WalletError)?.code, "duplicate_status")
        }
        var second = copy
        second.jti = UUID().uuidString.lowercased()
        second.statusIndex = 4
        second.holderKeyId = "second"
        var spaced = CredentialBatch(batchId: batch.batchId, issuer: origin, vct: batch.vct, copies: [copy, second])
        _ = try selectPairwise(batch: &spaced, audience: "https://verifier-a.example.test", now: now, newAudienceInterval: batchNewAudienceInterval)
        XCTAssertThrowsError(try selectPairwise(batch: &spaced, audience: "https://verifier-b.example.test", now: now + 10, newAudienceInterval: batchNewAudienceInterval)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "audience_rate_limited")
        }
        var damaged = spaced
        try applyCachedStatus(&damaged, cache: [copy.statusURI: StatusCacheEntry(token: "not-a-jwt", fetchedAt: now, maxAge: 300)], keys: [issuerJWK], now: now)
        XCTAssertTrue(damaged.copies.allSatisfy(\.statusUnreadable))
        XCTAssertFalse(damaged.copies.contains(where: \.revoked))
        let slash = try TrustStore.load(Data(#"{"issuers":[{"iss":"https://auth.last1.id/","placeholder":true,"kid":"","x":"","y":"","statusURI":""}]}"#.utf8))
        XCTAssertEqual(slash.placeholders, ["https://auth.last1.id"])
        XCTAssertThrowsError(try TrustStore.load(Data(#"{"issuers":[{"iss":"https://auth.last1.id","placeholder":false,"kid":"kid","x":"","y":"","statusURI":""}]}"#.utf8))) { error in
            XCTAssertEqual((error as? WalletError)?.code, "untrusted_issuer")
        }
    }

    func testUnreadableStatusDoesNotMoveACopyAndAFailedDeleteStaysBurned() throws {
        let live = sampleCopy(jti: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1", keyId: "live", index: 0)
        var unread = sampleCopy(jti: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2", keyId: "blur", index: 1)
        unread.statusUnreadable = true
        var batch = CredentialBatch(batchId: UUID().uuidString.lowercased(), issuer: origin, vct: origin + "/vct/identity", copies: [unread, live])
        let bin = RecordingKeys()
        let selected = try selectPairwise(batch: &batch, audience: "https://verifier-a.example.test", now: now, deleteKeys: bin)
        XCTAssertEqual(selected.jti, live.jti)
        XCTAssertEqual(bin.deleted, [])
        XCTAssertTrue(batch.copies.contains(where: { $0.holderKeyId == "blur" }))
        if let index = batch.copies.firstIndex(where: { $0.jti == live.jti }) {
            batch.copies[index].statusUnreadable = true
        }
        XCTAssertThrowsError(try selectPairwise(batch: &batch, audience: "https://verifier-a.example.test", now: now, deleteKeys: bin)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "status_unreadable")
        }
        XCTAssertEqual(batch.assignedAudience["https://verifier-a.example.test"], live.jti)
        XCTAssertEqual(bin.deleted, [])

        var burned = live
        burned.revoked = true
        let replacement = sampleCopy(jti: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3", keyId: "other", index: 2)
        let spare = sampleCopy(jti: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa6", keyId: "spare", index: 5)
        var revokedBatch = CredentialBatch(
            batchId: batch.batchId,
            issuer: origin,
            vct: origin + "/vct/identity",
            copies: [burned, replacement, spare],
            assignedAudience: ["https://verifier-a.example.test": burned.jti],
            assignedJtis: [burned.jti]
        )
        XCTAssertThrowsError(try selectPairwise(batch: &revokedBatch, audience: "https://verifier-b.example.test", now: now, deleteKeys: FailingKeys())) { error in
            XCTAssertEqual((error as? WalletError)?.code, "keychain")
        }
        XCTAssertTrue(revokedBatch.assignedJtis.contains(burned.jti))
        XCTAssertFalse(revokedBatch.copies.contains(where: { $0.jti == burned.jti }))
        XCTAssertEqual(revokedBatch.assignedAudience["https://verifier-b.example.test"], replacement.jti)
        let again = try selectPairwise(batch: &revokedBatch, audience: "https://verifier-c.example.test", now: now)
        XCTAssertEqual(again.jti, spare.jti)
        XCTAssertNotEqual(again.jti, burned.jti)

        var superseded = sampleCopy(jti: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa4", keyId: "old", index: 3)
        var current = sampleCopy(jti: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa5", keyId: "current", index: 4)
        var swept = CredentialBatch(
            batchId: batch.batchId,
            issuer: origin,
            vct: origin + "/vct/identity",
            copies: [superseded, current],
            assignedAudience: ["https://verifier-a.example.test": current.jti],
            assignedJtis: [superseded.jti, current.jti]
        )
        let sweepBin = RecordingKeys()
        XCTAssertNil(sweepUnusableCopies(&swept, now: now, deleteKeys: sweepBin))
        XCTAssertEqual(sweepBin.deleted, ["old"])
        XCTAssertEqual(swept.copies.map(\.holderKeyId), ["current"])
        let encoded = try encodeCredentialBatches([swept])
        XCTAssertEqual(try decodeCredentialBatches(encoded).first?.assignedJtis, swept.assignedJtis)
        let legacy = try JSONSerialization.data(withJSONObject: [[
            "batchId": swept.batchId,
            "issuer": swept.issuer,
            "vct": swept.vct,
            "revoked": false,
            "assignedAudience": ["https://verifier-a.example.test": current.jti],
            "copies": [[
                "jti": current.jti,
                "holderKeyId": current.holderKeyId,
                "sdJwt": current.sdJwt,
                "disclosures": [],
                "statusURI": current.statusURI,
                "statusIndex": current.statusIndex,
                "revoked": false,
                "exp": current.exp,
            ]],
        ]])
        XCTAssertEqual(try decodeCredentialBatches(legacy).first?.assignedJtis, [current.jti])
        XCTAssertEqual(try cachedCopyStatus(copy: current, cache: [:], keys: [], now: now), .notChecked)
        let stale = [current.statusURI: StatusCacheEntry(token: "stale", fetchedAt: now - 50, maxAge: 10)]
        XCTAssertEqual(try cachedCopyStatus(copy: current, cache: stale, keys: [], now: now), .notChecked)
    }

    private func sampleCopy(jti: String, keyId: String, index: Int) -> BatchCopy {
        BatchCopy(
            jti: jti,
            holderKeyId: keyId,
            sdJwt: "header.payload.sig",
            disclosures: [],
            statusURI: origin + "/statuslists/list-1",
            statusIndex: index,
            revoked: false,
            exp: now + 3_600
        )
    }

    func testACopyStaysAssignedAfterItsStatusCanBeReadAgain() throws {
        let live = sampleCopy(jti: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa11", keyId: "live", index: 0)
        let spare = sampleCopy(jti: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa12", keyId: "spare", index: 1)
        var batch = CredentialBatch(batchId: UUID().uuidString.lowercased(), issuer: origin, vct: origin + "/vct/identity", copies: [live, spare])
        let first = try selectPairwise(batch: &batch, audience: "https://verifier-a.example.test", now: now)
        XCTAssertEqual(first.jti, live.jti)
        batch.copies[0].statusUnreadable = true
        XCTAssertThrowsError(try selectPairwise(batch: &batch, audience: "https://verifier-a.example.test", now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "status_unreadable")
        }
        batch.copies[0].statusUnreadable = false
        let other = try selectPairwise(batch: &batch, audience: "https://verifier-b.example.test", now: now)
        XCTAssertEqual(other.jti, spare.jti)
        let again = try selectPairwise(batch: &batch, audience: "https://verifier-a.example.test", now: now)
        XCTAssertEqual(again.jti, live.jti)
    }

    func testDuplicateKeyDoesNotAskForCredentials() async throws {
        let holder = SoftwareMLDSA65Key()
        let transport = CountingTransport()
        do {
            _ = try await issueIdentityBatch(
                origin: origin,
                bearer: "session-token",
                count: 2,
                now: now,
                vct: origin + "/vct/identity",
                transport: transport,
                trust: TrustStore(),
                advertisedBatchSize: 2,
                makeKey: { (keyId: "same", jwk: holder.publicJWK, signer: HolderSigner { try holder.sign($0) }) }
            )
            XCTFail("duplicate holder key was accepted")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "duplicate_key")
        }
        XCTAssertEqual(transport.noncePosts, 1)
        XCTAssertEqual(transport.credentialPosts, 0)
    }
}

private func compact(_ issued: IssuedCredential) -> String {
    ([issued.sdJwt] + issued.disclosures.map(\.disclosure) + [""]).joined(separator: "~")
}

private func publicJWK(from sdJwt: String) throws -> PublicJWK {
    let payload = try decodeJWT(sdJwt).payload
    guard let pub = payload["cnf"]?["jwk"]?["pub"]?.string else {
        throw WalletError(code: "malformed", message: "cnf.jwk is missing")
    }
    return PublicJWK(pub: pub)
}

private final class ProofCount: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    var value: Int { lock.lock(); defer { lock.unlock() }; return count }
    func add() { lock.lock(); count += 1; lock.unlock() }
}

private final class KeyCursor: @unchecked Sendable {
    let holders: [SoftwareMLDSA65Key]
    private let lock = NSLock()
    private var index = 0

    init(holders: [SoftwareMLDSA65Key]) {
        self.holders = holders
    }

    func take() throws -> SoftwareMLDSA65Key {
        lock.lock()
        defer { lock.unlock() }
        guard index < holders.count else { throw WalletError(code: "malformed", message: "no holder key left") }
        let key = holders[index]
        index += 1
        return key
    }
}

private final class FixtureTransport: OpenID4VCITransport, @unchecked Sendable {
    let issuer: SoftwareMLDSA65Key
    let holders: [SoftwareMLDSA65Key]
    let origin: String
    let vct: String
    let now: Int
    private let lock = NSLock()
    private var nonceCount = 0
    private var credentialCount = 0

    var noncePosts: Int {
        lock.lock()
        defer { lock.unlock() }
        return nonceCount
    }

    var credentialPosts: Int {
        lock.lock()
        defer { lock.unlock() }
        return credentialCount
    }

    init(issuer: SoftwareMLDSA65Key, holders: [SoftwareMLDSA65Key], origin: String, vct: String, now: Int) {
        self.issuer = issuer
        self.holders = holders
        self.origin = origin
        self.vct = vct
        self.now = now
    }

    func post(path: String, body: Data?, bearer: String) async throws -> OpenID4VCIResponse {
        if bearer != "session-token" { throw WalletError(code: "invalid_token", message: "bearer") }
        if path == "/openid4vci/nonce" {
            recordNonce()
            let json = #"{"c_nonce":"dummyNonceValue12","nonce":"dummyNonceValue12","c_nonce_expires_in":300}"#
            return OpenID4VCIResponse(status: 200, body: Data(json.utf8))
        }
        recordCredential()
        guard let object = try JSONSerialization.jsonObject(with: body ?? Data()) as? [String: Any],
              object["credential_configuration_id"] as? String == identityCredentialConfiguration,
              let proofs = (object["proofs"] as? [String: Any])?["jwt"] as? [String] else {
            throw WalletError(code: "malformed", message: "credential request is invalid")
        }
        var credentials: [[String: String]] = []
        for (index, jwt) in proofs.enumerated() {
            let jwk = try validateHolderProof(jwt, audience: origin, nonce: "dummyNonceValue12", now: now)
            guard let holder = holders.first(where: { $0.publicJWK.pub == jwk.pub }) else {
                throw WalletError(code: "invalid_proof", message: "unknown holder")
            }
            let issued = try issueSoftwareCredential(
                issuer: issuer,
                holder: holder,
                iss: origin,
                vct: vct,
                statusURI: origin + "/statuslists/list-1",
                claims: [("age_over_18", .bool(true))],
                now: now - 120,
                lifetimeSeconds: 86_400,
                statusIndex: index,
                decoyCount: 7
            )
            credentials.append(["credential": compact(issued)])
        }
        let response: [String: Any] = ["batch_id": UUID().uuidString.lowercased(), "credentials": credentials]
        return OpenID4VCIResponse(status: 200, body: try JSONSerialization.data(withJSONObject: response))
    }

    private func recordNonce() {
        lock.lock()
        nonceCount += 1
        lock.unlock()
    }

    private func recordCredential() {
        lock.lock()
        credentialCount += 1
        lock.unlock()
    }
}

private final class CountingTransport: OpenID4VCITransport, @unchecked Sendable {
    private let lock = NSLock()
    private var nonceCount = 0
    private var credentialCount = 0
    var noncePosts: Int { lock.lock(); defer { lock.unlock() }; return nonceCount }
    var credentialPosts: Int { lock.lock(); defer { lock.unlock() }; return credentialCount }

    func post(path: String, body: Data?, bearer: String) async throws -> OpenID4VCIResponse {
        record(path)
        let json = #"{"c_nonce":"dummyNonceValue12","nonce":"dummyNonceValue12","c_nonce_expires_in":300}"#
        return OpenID4VCIResponse(status: 200, body: Data(json.utf8))
    }

    private func record(_ path: String) {
        lock.lock()
        if path == "/openid4vci/credential" { credentialCount += 1 }
        if path == "/openid4vci/nonce" { nonceCount += 1 }
        lock.unlock()
    }
}

private final class RevokeTransport: OpenID4VCITransport, @unchecked Sendable {
    let batchId: String
    private let lock = NSLock()
    private var seenPath = ""
    var path: String { lock.lock(); defer { lock.unlock() }; return seenPath }

    init(batchId: String) { self.batchId = batchId }

    func post(path: String, body: Data?, bearer: String) async throws -> OpenID4VCIResponse {
        if bearer != "session-token" { throw WalletError(code: "invalid_token", message: "bearer") }
        remember(path)
        let json = #"{"batch_id":"\#(batchId)","status":"revoked"}"#
        return OpenID4VCIResponse(status: 200, body: Data(json.utf8))
    }

    private func remember(_ path: String) {
        lock.lock()
        seenPath = path
        lock.unlock()
    }
}

private final class RecordingKeys: HolderKeyDeleting, @unchecked Sendable {
    private let lock = NSLock()
    private var ids: [String] = []
    var deleted: [String] { lock.lock(); defer { lock.unlock() }; return ids }
    func deleteHolderKey(_ keyId: String) throws {
        lock.lock()
        ids.append(keyId)
        lock.unlock()
    }
}

private final class FailingKeys: HolderKeyDeleting, @unchecked Sendable {
    func deleteHolderKey(_ keyId: String) throws {
        throw WalletError(code: "keychain", message: "could not delete the holder key")
    }
}

private final class StatusTransport: OpenID4VCITransport, @unchecked Sendable {
    let status: Int
    let body: Data
    init(status: Int, body: Data = Data()) {
        self.status = status
        self.body = body
    }
    func post(path: String, body: Data?, bearer: String) async throws -> OpenID4VCIResponse {
        if path == "/openid4vci/nonce" {
            return OpenID4VCIResponse(status: 200, body: Data(#"{"c_nonce":"dummyNonceValue12","nonce":"dummyNonceValue12"}"#.utf8))
        }
        return OpenID4VCIResponse(status: status, body: self.body)
    }
}

private final class SilentTransport: OpenID4VCITransport, @unchecked Sendable {
    private let lock = NSLock()
    private var postCount = 0
    var posts: Int { lock.lock(); defer { lock.unlock() }; return postCount }

    func post(path: String, body: Data?, bearer: String) async throws -> OpenID4VCIResponse {
        record()
        return OpenID4VCIResponse(status: 500, body: Data())
    }

    private func record() {
        lock.lock()
        postCount += 1
        lock.unlock()
    }
}
