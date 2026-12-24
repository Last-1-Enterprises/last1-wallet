import XCTest
import Security
@_spi(Testing) import Last1WalletCore
@testable import Last1Wallet

@MainActor
final class BatchIssuanceAppTests: XCTestCase {
    private var environment: WalletEnvironment!

    override func setUpWithError() throws {
        let base = try XCTUnwrap(FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first)
        environment = WalletEnvironment(
            root: base.appendingPathComponent("last1-wallet-tests/\(UUID().uuidString)", isDirectory: true),
            holderService: "last1.wallet.test.holder.\(UUID().uuidString)",
            storeService: "last1.wallet.test.store.\(UUID().uuidString)",
            backupService: "last1.wallet.test.backup.\(UUID().uuidString)"
        )
    }

    override func tearDownWithError() throws {
        if let environment {
            WalletFiles.reset(environment)
        }
        environment = nil
    }

    func testHolderProofsComeFromTheKeyStore() throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        let keys = SecureEnclaveKeyStore(service: environment.holderService)
        let origin = "https://auth.last1.id"
        let nonce = "dummyNonceValue12"
        let now = Int(Date().timeIntervalSince1970)
        var proofs: [HolderProof] = []
        for _ in 0..<2 {
            let created = try keys.generateSigningKey(requireUserPresence: true)
            let proof = try openID4VCIProof(
                keyId: created.id,
                jwk: created.jwk,
                audience: origin,
                nonce: nonce,
                iat: now,
                signer: HolderSigner { try keys.sign(keyId: created.id, data: $0) }
            )
            proofs.append(proof)
        }
        XCTAssertNotEqual(proofs[0].jwk.pub, proofs[1].jwk.pub)
        for proof in proofs {
            let checked = try validateHolderProof(proof.jwt, audience: origin, nonce: nonce, now: now)
            XCTAssertEqual(checked.pub, proof.jwk.pub)
            XCTAssertEqual(try keys.sign(keyId: proof.keyId, data: Data("ping".utf8)).count, Last1OAuthJOSE.mlDSA65SignatureByteCount)
            try keys.delete(keyId: proof.keyId)
            XCTAssertThrowsError(try keys.publicJWK(keyId: proof.keyId))
        }
        #if targetEnvironment(simulator)
        XCTAssertEqual(SecureEnclaveKeyStore.backend, .simulatorSoftwareFallback)
        #else
        XCTAssertEqual(SecureEnclaveKeyStore.backend, .secureEnclave)
        #endif
        XCTAssertEqual(model.identityBatches, [])
    }

    func testGetLast1IDCredentialStoresAndPresentsTheBatch() async throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        let origin = "https://auth.last1.id"
        let issuer = SoftwareMLDSA65Key()
        var issuerJWK = issuer.publicJWK
        issuerJWK.kid = jwkThumbprint(issuerJWK)

        let placeholder = TrustStore(placeholders: [origin])
        await model.downloadIdentityCredential(bearer: "session-token", trust: placeholder, transport: IssuingTransport(issuer: issuer, origin: origin))
        XCTAssertNil(model.activeIdentityBatch)
        XCTAssertTrue(model.issuanceMessage?.contains("cannot check") == true)
        XCTAssertFalse(model.issuanceInFlight)
        XCTAssertNil(model.issuanceSuccessMessage)

        let trust = TrustStore(keysByIssuer: [origin: [issuerJWK]])
        await model.downloadIdentityCredential(bearer: "session-token", trust: trust, transport: IssuingTransport(issuer: issuer, origin: origin))
        XCTAssertNil(model.issuanceMessage)
        let batch = try XCTUnwrap(model.activeIdentityBatch)
        XCTAssertEqual(model.issuanceSuccessMessage, WalletModel.issuanceSuccessText(copies: batch.copies.count))
        XCTAssertEqual(model.identityCopiesUnused, batch.copies.count)
        XCTAssertEqual(
            model.identityClaims,
            walletIdentityClaims(decodeDisclosureClaims(batch.copies[0].disclosures))
        )

        let now = Int(Date().timeIntervalSince1970)
        let request = VerifierRequest(nonce: "verifier-nonce-get", aud: "https://verifier-get.example.test", expiresAt: now + 300)
        let held = try await model.presentIdentity(disclose: [], request: request, trust: trust)
        XCTAssertFalse(held.frames.isEmpty)
        XCTAssertEqual(held.audience, request.aud)
        XCTAssertEqual(model.identityCopiesUnused, batch.copies.count - 1)
    }

    func testSignInDownloadsTheCredentialOnlyWhenTheAccountHasNone() async throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        XCTAssertTrue(model.shouldDownloadCredential(requested: false, identityId: "account-a"))
        XCTAssertFalse(model.shouldDownloadCredential(requested: false, identityId: nil))
        XCTAssertTrue(model.shouldDownloadCredential(requested: true, identityId: nil))

        let origin = "https://auth.last1.id"
        let issuer = SoftwareMLDSA65Key()
        var issuerJWK = issuer.publicJWK
        issuerJWK.kid = jwkThumbprint(issuerJWK)
        await model.downloadIdentityCredential(
            bearer: "session-token",
            owner: IdentityBatchOwner(identityId: "account-a", label: "a@example.test"),
            trust: TrustStore(keysByIssuer: [origin: [issuerJWK]]),
            transport: IssuingTransport(issuer: issuer, origin: origin)
        )
        XCTAssertNotNil(model.activeIdentityBatch)
        XCTAssertFalse(model.shouldDownloadCredential(requested: false, identityId: "account-a"))
        XCTAssertTrue(model.shouldDownloadCredential(requested: false, identityId: "account-b"))
        XCTAssertTrue(model.shouldDownloadCredential(requested: true, identityId: "account-a"))
    }

    func testSignInDoesNotDuplicateACredentialSavedBeforeAccounts() async throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        let origin = "https://auth.last1.id"
        let issuer = SoftwareMLDSA65Key()
        var issuerJWK = issuer.publicJWK
        issuerJWK.kid = jwkThumbprint(issuerJWK)
        await model.downloadIdentityCredential(
            bearer: "session-token",
            trust: TrustStore(keysByIssuer: [origin: [issuerJWK]]),
            transport: IssuingTransport(issuer: issuer, origin: origin)
        )
        XCTAssertNotNil(model.activeIdentityBatch)
        XCTAssertFalse(model.shouldDownloadCredential(requested: false, identityId: "account-a"))
    }

    func testOnlyMultipleAccountsUseAPrivateSignInWindow() {
        let model = WalletModel(environment: environment)
        func account(_ id: String) -> Last1Account {
            Last1Account(identityId: id, email: nil, name: nil, rpID: "auth.last1.id", credentialID: Data(id.utf8), linkedAt: Date())
        }
        XCTAssertFalse(model.usesPrivateSignInWindow(addingAccount: true))
        XCTAssertFalse(model.usesPrivateSignInWindow(addingAccount: false))
        model.last1Accounts = [account("a")]
        XCTAssertTrue(model.usesPrivateSignInWindow(addingAccount: true))
        XCTAssertFalse(model.usesPrivateSignInWindow(addingAccount: false))
        model.last1Accounts = [account("a"), account("b")]
        XCTAssertTrue(model.usesPrivateSignInWindow(addingAccount: false))
    }

    func testIdentityClaimsOmitPaidDigitalContent() async throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        let origin = "https://auth.last1.id"
        let issuer = SoftwareMLDSA65Key()
        var issuerJWK = issuer.publicJWK
        issuerJWK.kid = jwkThumbprint(issuerJWK)
        let trust = TrustStore(keysByIssuer: [origin: [issuerJWK]])
        let transport = IssuingTransport(issuer: issuer, origin: origin)
        transport.extraClaims = [
            ("email_verified", .bool(true)),
            ("human_verified", .bool(true)),
            ("identity_proofed", .bool(true)),
            ("last1_verified", .bool(true)),
            ("plan", .string("verified")),
            ("tier", .string("growth")),
            ("veteran_status", .bool(true)),
        ]
        await model.downloadIdentityCredential(bearer: "session-token", trust: trust, transport: transport)
        let batch = try XCTUnwrap(model.activeIdentityBatch)
        let stored = Set(decodeDisclosureClaims(batch.copies[0].disclosures).map(\.name))
        XCTAssertTrue(stored.isSuperset(of: ["email_verified", "human_verified", "identity_proofed", "veteran_status"]))
        XCTAssertEqual(Set(model.identityClaims.map(\.name)), ["email_verified", "veteran_status"])
        let presented = try await model.presentFromBatch(
            request: VerifierRequest(
                nonce: "verifier-nonce-paid",
                aud: "https://verifier-paid.example.test",
                expiresAt: Int(Date().timeIntervalSince1970) + 300
            ),
            disclose: ["email_verified", "human_verified", "identity_proofed", "last1_verified", "plan", "veteran_status"],
            trust: trust
        )
        let parts = presented.presentation.split(separator: "~", omittingEmptySubsequences: false).map(String.init)
        XCTAssertGreaterThanOrEqual(parts.count, 2)
        let disclosed = Set(decodeDisclosureClaims(Array(parts.dropFirst().dropLast())).map(\.name))
        XCTAssertEqual(disclosed, ["email_verified", "veteran_status"])
    }

    func testIdentityIssuanceMessagesExplainServerDenials() {
        let denied = identityIssuanceMessage(WalletError(code: "credential_request_denied", message: "x"))
        XCTAssertTrue(denied.contains("nothing to put"))
        XCTAssertTrue(denied.contains("Confirm your email or phone"))
        XCTAssertFalse(denied.lowercased().contains("last1.id"))
        XCTAssertFalse(denied.contains("or ID"))
        XCTAssertTrue(identityIssuanceMessage(WalletError(code: "untrusted_issuer", message: "x")).contains("Update the app"))
        XCTAssertEqual(identityIssuanceMessage(URLError(.notConnectedToInternet)), "Your Last1 ID credential could not be downloaded.")
    }

    func testIssuePresentAndRevokeDeleteHolderKeys() async throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        let baseline = keychainCount(service: environment.holderService)
        let origin = "https://auth.last1.id"
        let issuer = SoftwareMLDSA65Key()
        var issuerJWK = issuer.publicJWK
        issuerJWK.kid = jwkThumbprint(issuerJWK)
        let trust = TrustStore(keysByIssuer: [origin: [issuerJWK]])
        let failing = StatusTransport(status: 500)
        do {
            _ = try await model.issueIdentityBatch(origin: origin, bearer: "session-token", count: 1, trust: trust, transport: failing)
            XCTFail("expected the issuer error")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "server_error")
        }
        XCTAssertEqual(model.identityBatches, [])
        XCTAssertEqual(keychainCount(service: environment.holderService), baseline)

        let issuing = IssuingTransport(issuer: issuer, origin: origin)
        let batch = try await model.issueIdentityBatch(origin: origin, bearer: "session-token", count: 2, advertisedBatchSize: 2, trust: trust, transport: issuing)
        issuing.forcedJti = batch.copies[0].jti
        do {
            _ = try await model.issueIdentityBatch(origin: origin, bearer: "session-token", count: 1, trust: trust, transport: issuing)
            XCTFail("expected the stored batch to reject the duplicate")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "duplicate_jti")
        }
        issuing.forcedJti = nil
        XCTAssertEqual(keychainCount(service: environment.holderService), baseline + 2)
        XCTAssertEqual(batch.copies.count, 2)
        XCTAssertEqual(keychainCount(service: environment.holderService), baseline + 2)
        let relaunch = WalletModel(environment: environment)
        relaunch.bootstrap()
        XCTAssertEqual(relaunch.identityBatches.map(\.batchId), [batch.batchId])

        let now = Int(Date().timeIntervalSince1970)
        let first = VerifierRequest(nonce: "verifier-nonce-1", aud: "https://verifier-a.example.test", expiresAt: now + 300)
        let presented = try await model.presentFromBatch(request: first, disclose: [], trust: trust)
        let binding = try unverifiedKeyBinding(presented.presentation)
        XCTAssertEqual(binding.audience, first.aud)
        XCTAssertEqual(binding.nonce, first.nonce)
        let again = try await model.presentFromBatch(request: first, disclose: [], trust: trust)
        XCTAssertEqual(again.jti, presented.jti)
        let second = VerifierRequest(nonce: "verifier-nonce-2", aud: "https://verifier-b.example.test", expiresAt: now + 300)
        do {
            _ = try await model.presentFromBatch(request: second, disclose: [], trust: trust)
            XCTFail("expected the audience limit")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "audience_rate_limited")
        }
        XCTAssertEqual(keychainCount(service: environment.holderService), baseline + 2)
        let expired = VerifierRequest(nonce: "verifier-nonce-3", aud: "https://verifier-c.example.test", expiresAt: now - 1)
        do {
            _ = try await model.presentFromBatch(request: expired, disclose: [], trust: trust)
            XCTFail("expected an expired request")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "request_expired")
        }

        let revoking = StatusTransport(status: 200, body: try JSONSerialization.data(withJSONObject: [
            "batch_id": batch.batchId,
            "status": "revoked",
        ]))
        try await model.revokeIdentityBatch(id: batch.batchId, origin: origin, bearer: "session-token", transport: revoking)
        XCTAssertEqual(model.identityBatches.first?.revoked, true)
        XCTAssertEqual(keychainCount(service: environment.holderService), baseline)
    }

    func testPresentIsBlockedWhileRevokeIsInFlight() async throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        let baseline = keychainCount(service: environment.holderService)
        let origin = "https://auth.last1.id"
        let issuer = SoftwareMLDSA65Key()
        var issuerJWK = issuer.publicJWK
        issuerJWK.kid = jwkThumbprint(issuerJWK)
        let trust = TrustStore(keysByIssuer: [origin: [issuerJWK]])
        let batch = try await model.issueIdentityBatch(
            origin: origin,
            bearer: "session-token",
            count: 2,
            advertisedBatchSize: 2,
            trust: trust,
            transport: IssuingTransport(issuer: issuer, origin: origin)
        )
        let gate = HoldingRevoke(batchId: batch.batchId)
        let revoke = Task { try await model.revokeIdentityBatch(id: batch.batchId, origin: origin, bearer: "session-token", transport: gate) }
        for _ in 0..<50 where !gate.isWaiting {
            await Task.yield()
        }
        XCTAssertTrue(gate.isWaiting)
        let now = Int(Date().timeIntervalSince1970)
        let request = VerifierRequest(nonce: "verifier-nonce-1", aud: "https://verifier-a.example.test", expiresAt: now + 300)
        do {
            _ = try await model.presentFromBatch(request: request, disclose: [], trust: trust)
            XCTFail("expected the in-flight revoke to block presentation")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "batch_exhausted")
        }
        gate.release()
        try await revoke.value
        XCTAssertEqual(model.identityBatches.first?.revoked, true)
        XCTAssertEqual(keychainCount(service: environment.holderService), baseline)
    }

    func testLaunchSweepRemovesExpiredCopiesAndUnreferencedHolderKeys() async throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        let baseline = keychainCount(service: environment.holderService)
        let origin = "https://auth.last1.id"
        let issuer = SoftwareMLDSA65Key()
        var issuerJWK = issuer.publicJWK
        issuerJWK.kid = jwkThumbprint(issuerJWK)
        let trust = TrustStore(keysByIssuer: [origin: [issuerJWK]])
        _ = try await model.issueIdentityBatch(
            origin: origin,
            bearer: "session-token",
            count: 2,
            advertisedBatchSize: 2,
            trust: trust,
            transport: IssuingTransport(issuer: issuer, origin: origin)
        )
        let store = try CredentialRecordStore(environment: environment)
        var stored = try store.loadBatches()
        let expiredJti = stored[0].copies[0].jti
        let expiredKey = stored[0].copies[0].holderKeyId
        let keptKey = stored[0].copies[1].holderKeyId
        stored[0].copies[0].exp = 1
        try store.saveBatches(stored)
        let keys = SecureEnclaveKeyStore(service: environment.holderService)
        let orphan = try keys.generateSigningKey(requireUserPresence: true)
        let relaunch = WalletModel(environment: environment)
        relaunch.bootstrap()
        XCTAssertEqual(relaunch.stage, .ready)
        let copies = try XCTUnwrap(relaunch.identityBatches.first).copies
        XCTAssertFalse(copies.contains(where: { $0.holderKeyId == expiredKey }))
        XCTAssertTrue(copies.contains(where: { $0.holderKeyId == keptKey }))
        XCTAssertTrue(try XCTUnwrap(relaunch.identityBatches.first).assignedJtis.contains(expiredJti))
        XCTAssertThrowsError(try keys.publicJWK(keyId: orphan.id))
        XCTAssertThrowsError(try keys.publicJWK(keyId: expiredKey))
        XCTAssertNoThrow(try keys.publicJWK(keyId: keptKey))
        XCTAssertEqual(keychainCount(service: environment.holderService), baseline + 1)
    }

    func testBootstrapDoesNotSweepAnOpenWalletOrAnIssuanceInFlight() throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        let keys = SecureEnclaveKeyStore(service: environment.holderService)
        let pending = try keys.generateSigningKey(requireUserPresence: true)
        model.bootstrap()
        XCTAssertEqual(model.stage, .ready)
        XCTAssertNoThrow(try keys.publicJWK(keyId: pending.id))

        WalletModel.beginBatchIssuance(service: environment.holderService)
        defer { WalletModel.endBatchIssuance(service: environment.holderService) }
        let other = WalletModel(environment: environment)
        other.bootstrap()
        XCTAssertEqual(other.stage, .ready)
        XCTAssertNoThrow(try keys.publicJWK(keyId: pending.id))
        try keys.delete(keyId: pending.id)
    }

    func testPresentationPrefersTheBatchAlreadyAssignedToTheVerifier() async throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        let origin = "https://auth.last1.id"
        let issuer = SoftwareMLDSA65Key()
        var issuerJWK = issuer.publicJWK
        issuerJWK.kid = jwkThumbprint(issuerJWK)
        let trust = TrustStore(keysByIssuer: [origin: [issuerJWK]])
        let transport = IssuingTransport(issuer: issuer, origin: origin)
        let first = try await model.issueIdentityBatch(origin: origin, bearer: "session-token", count: 1, trust: trust, transport: transport)
        let second = try await model.issueIdentityBatch(origin: origin, bearer: "session-token", count: 1, trust: trust, transport: transport)
        let store = try CredentialRecordStore(environment: environment)
        var stored = try store.loadBatches()
        let audience = "https://verifier-a.example.test"
        stored[1].assignedAudience[audience] = stored[1].copies[0].jti
        stored[1].assignedJtis = [stored[1].copies[0].jti]
        try store.saveBatches(stored)
        let relaunch = WalletModel(environment: environment)
        relaunch.bootstrap()
        let now = Int(Date().timeIntervalSince1970)
        let request = VerifierRequest(nonce: "verifier-nonce-assigned", aud: audience, expiresAt: now + 300)
        let presented = try await relaunch.presentFromBatch(request: request, disclose: [], trust: trust)
        XCTAssertEqual(presented.jti, second.copies[0].jti)
        XCTAssertNotEqual(presented.jti, first.copies[0].jti)
        XCTAssertNil(relaunch.identityBatches[0].assignedAudience[audience])
        XCTAssertEqual(relaunch.identityBatches[1].assignedAudience[audience], second.copies[0].jti)
    }

    func testEachAccountKeepsAndPresentsItsOwnCredential() async throws {
        let model = WalletModel(environment: environment)
        try model.completeRecovery(phrase: try generateRecoveryPhrase())
        let origin = "https://auth.last1.id"
        let issuer = SoftwareMLDSA65Key()
        var issuerJWK = issuer.publicJWK
        issuerJWK.kid = jwkThumbprint(issuerJWK)
        let trust = TrustStore(keysByIssuer: [origin: [issuerJWK]])
        let transport = IssuingTransport(issuer: issuer, origin: origin)
        let personal = IdentityBatchOwner(identityId: "id-personal", label: "pat@example.com")
        let work = IdentityBatchOwner(identityId: "id-work", label: "pat@work.example")
        let first = try await model.issueIdentityBatch(origin: origin, bearer: "session-token", owner: personal, count: 1, trust: trust, transport: transport)
        let second = try await model.issueIdentityBatch(origin: origin, bearer: "session-token", owner: work, count: 1, trust: trust, transport: transport)

        // A second account's credential no longer replaces the first one's.
        let relaunch = WalletModel(environment: environment)
        relaunch.bootstrap()
        XCTAssertEqual(relaunch.identityCards.map(\.label), ["pat@work.example", "pat@example.com"])
        XCTAssertEqual(Set(relaunch.identityCards.compactMap { $0.batch?.batchId }), [first.batchId, second.batchId])
        XCTAssertTrue(relaunch.identityCards.allSatisfy { !$0.signedIn })

        relaunch.selectedIdentityAccount = "id-personal"
        XCTAssertEqual(relaunch.activeIdentityBatch?.batchId, first.batchId)
        let now = Int(Date().timeIntervalSince1970)
        let request = VerifierRequest(nonce: "verifier-nonce-personal", aud: "https://verifier-a.example.test", expiresAt: now + 300)
        let presented = try await relaunch.presentFromBatch(request: request, disclose: [], trust: trust)
        XCTAssertEqual(presented.jti, first.copies[0].jti)

        relaunch.selectedIdentityAccount = "id-work"
        XCTAssertEqual(relaunch.activeIdentityBatch?.batchId, second.batchId)
        let other = VerifierRequest(nonce: "verifier-nonce-work", aud: "https://verifier-b.example.test", expiresAt: now + 300)
        let fromWork = try await relaunch.presentFromBatch(request: other, disclose: [], trust: trust)
        XCTAssertEqual(fromWork.jti, second.copies[0].jti)
    }
}

private func keychainCount(service: String) -> Int {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecUseDataProtectionKeychain as String: true,
        kSecMatchLimit as String: kSecMatchLimitAll,
        kSecReturnAttributes as String: true,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return 0 }
    return (item as? [Any])?.count ?? 0
}

private func compact(_ issued: IssuedCredential) -> String {
    ([issued.sdJwt] + issued.disclosures.map(\.disclosure)).joined(separator: "~") + "~"
}

private final class IssuingTransport: OpenID4VCITransport, @unchecked Sendable {
    let issuer: SoftwareMLDSA65Key
    let origin: String
    var forcedJti: String?
    var nextStatusIndex = 0
    var extraClaims: [(String, JSON)] = []
    init(issuer: SoftwareMLDSA65Key, origin: String) {
        self.issuer = issuer
        self.origin = origin
    }

    func post(path: String, body: Data?, bearer: String) async throws -> OpenID4VCIResponse {
        if path == "/openid4vci/nonce" {
            return OpenID4VCIResponse(status: 200, body: Data(#"{"c_nonce":"dummyNonceValue12","nonce":"dummyNonceValue12"}"#.utf8))
        }
        let issued = try credentials(body)
        return OpenID4VCIResponse(status: 200, body: try JSONSerialization.data(withJSONObject: [
            "batch_id": UUID().uuidString.lowercased(),
            "credentials": issued,
        ]))
    }

    private func credentials(_ body: Data?) throws -> [[String: String]] {
        let object = try JSONSerialization.jsonObject(with: body ?? Data()) as? [String: Any]
        let proofs = (object?["proofs"] as? [String: Any])?["jwt"] as? [String] ?? []
        let now = Int(Date().timeIntervalSince1970)
        var credentials: [[String: String]] = []
        for (index, jwt) in proofs.enumerated() {
            let jwk = try validateHolderProof(jwt, audience: origin, nonce: "dummyNonceValue12", now: now)
            let issued = try issueSoftwareCredential(
                issuer: issuer,
                holder: SoftwareMLDSA65Key(),
                iss: origin,
                vct: origin + "/vct/identity",
                statusURI: origin + "/statuslists/list-1",
                claims: extraClaims,
                now: now,
                lifetimeSeconds: 86_400,
                statusIndex: forcedJti == nil ? nextStatusIndex + index : 9,
                holderPublicJWK: jwk,
                credentialId: forcedJti
            )
            credentials.append(["credential": compact(issued)])
        }
        if forcedJti == nil { nextStatusIndex += proofs.count }
        return credentials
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

private final class HoldingRevoke: OpenID4VCITransport, @unchecked Sendable {
    let batchId: String
    private let lock = NSLock()
    private var waiter: CheckedContinuation<Void, Never>?
    private var waiting = false

    init(batchId: String) {
        self.batchId = batchId
    }

    var isWaiting: Bool {
        lock.lock()
        defer { lock.unlock() }
        return waiting
    }

    func post(path: String, body: Data?, bearer: String) async throws -> OpenID4VCIResponse {
        await waitUntilReleased()
        return OpenID4VCIResponse(status: 200, body: try JSONSerialization.data(withJSONObject: [
            "batch_id": batchId,
            "status": "revoked",
        ]))
    }

    func release() {
        lock.lock()
        let continuation = waiter
        waiter = nil
        lock.unlock()
        continuation?.resume()
    }

    private func waitUntilReleased() async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            store(continuation)
        }
    }

    private func store(_ continuation: CheckedContinuation<Void, Never>) {
        lock.lock()
        waiting = true
        waiter = continuation
        lock.unlock()
    }
}
