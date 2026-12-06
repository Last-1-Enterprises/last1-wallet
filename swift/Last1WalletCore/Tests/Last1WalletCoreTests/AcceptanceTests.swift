import Foundation
import XCTest
@_spi(Testing) @testable import Last1WalletCore

final class AcceptanceTests: XCTestCase {
    private let iss = "https://issuer.example.test"
    private let statusURI = "https://issuer.example.test/statuslists/1"
    private let vct = "https://credentials.example.test/proof-of-age"
    private let verifierA = "https://verifier-a.example.test"
    private let verifierB = "https://verifier-b.example.test"
    private let now = 1_700_000_000
    private let hidden = ["Casey Example", "1900-01-01", "casey.example@example.test", "Example City"]

    func testAcceptance2PresentsAgeOver18Only() async throws {
        let holder = SoftwareHolder(iss: iss, statusURI: statusURI)
        let record = try holder.issue(vct: vct, now: now, lifetimeSeconds: 86_400, claims: claims())
        BlockingProtocol.reset(body: nil, status: 500)
        let presentation = try holder.present(credentialId: record.credentialId, verifierId: verifierA, nonce: "nonce-disclosure", disclose: ["age_over_18"], now: now)
        let verified = try await verifyPresentation(presentation, options: self.options(record, aud: verifierA, nonce: "nonce-disclosure"))
        XCTAssertEqual(verified.disclosureCount, 1)
        XCTAssertEqual(verified.claims["age_over_18"]?.bool, true)
        for name in ["name", "birth_date", "email", "locality"] {
            XCTAssertNil(verified.claims[name])
        }
        for value in hidden {
            XCTAssertFalse(presentation.contains(value))
            XCTAssertFalse(encodeJSON(verified.claims).contains(value))
        }
        XCTAssertEqual(BlockingProtocol.hits, 0)
    }

    func testAcceptance3GivesTwoVerifiersNoSharedIdentifiers() async throws {
        let holder = SoftwareHolder(iss: iss, statusURI: statusURI)
        let first = try holder.issue(vct: vct, now: now, lifetimeSeconds: 86_400, claims: claims())
        let second = try holder.issue(vct: vct, now: now, lifetimeSeconds: 86_400, claims: claims())
        BlockingProtocol.reset(body: nil, status: 500)
        let left = try holder.present(credentialId: first.credentialId, verifierId: verifierA, nonce: "nonce-a", disclose: ["age_over_18"], now: now)
        let right = try holder.present(credentialId: second.credentialId, verifierId: verifierB, nonce: "nonce-b", disclose: ["age_over_18"], now: now)
        XCTAssertThrowsError(try holder.present(credentialId: first.credentialId, verifierId: verifierB, nonce: "nonce-b2", disclose: ["age_over_18"], now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "credential_reused")
        }
        let a = try await verifyPresentation(left, options: options(first, aud: verifierA, nonce: "nonce-a"))
        let b = try await verifyPresentation(right, options: options(second, aud: verifierB, nonce: "nonce-b"))
        XCTAssertNotEqual(a.claims["sub"]?.string, b.claims["sub"]?.string)
        XCTAssertNotEqual(a.claims["jti"]?.string, b.claims["jti"]?.string)
        XCTAssertNotEqual(a.claims["cnf"]?["jwk"]?["pub"]?.string, b.claims["cnf"]?["jwk"]?["pub"]?.string)
        XCTAssertNotEqual(first.statusIndex, second.statusIndex)
        let salts = Set(first.salts + second.salts)
        XCTAssertEqual(salts.count, first.salts.count + second.salts.count)
        XCTAssertEqual(BlockingProtocol.hits, 0)
    }

    func testAcceptance5ServerDumpCannotSignTheHolderKeyBinding() async throws {
        let holder = SoftwareHolder(iss: iss, statusURI: statusURI)
        let record = try holder.issue(vct: vct, now: now, lifetimeSeconds: 86_400, claims: [("age_over_18", .bool(true))])
        let holderKey = try XCTUnwrap(holder.holderPrivateKey(record.credentialId))
        BlockingProtocol.reset(body: nil, status: 500)
        let presentation = try holder.present(credentialId: record.credentialId, verifierId: verifierA, nonce: "nonce-dump", disclose: ["age_over_18"], now: now)
        let dump = holder.serverDump()
        let dumpText = try XCTUnwrap(String(data: try JSONSerialization.data(withJSONObject: dump), encoding: .utf8))
        XCTAssertFalse(dumpText.contains("holderPrivateKey"))
        XCTAssertTrue(decodedDumpContains(dump, key: holder.issuerKey.seedRepresentation))
        XCTAssertFalse(decodedDumpContains(dump, key: holderKey))
        let parts = presentation.split(separator: "~", omittingEmptySubsequences: false).map(String.init)
        let kb = try XCTUnwrap(parts.last)
        let sdPart = parts.dropLast().joined(separator: "~") + "~"
        let issuer = holder.issuerKey
        let forged = try signJWT(
            header: .object([("alg", .string("ML-DSA-65")), ("typ", .string("kb+jwt"))]),
            payload: .object([
                ("iat", .number(Double(now))),
                ("aud", .string(verifierA)),
                ("nonce", .string("nonce-dump")),
                ("sd_hash", .string(sha256Base64URL(sdPart))),
            ]),
            signer: HolderSigner { try issuer.sign($0) }
        )
        XCTAssertThrowsError(try verifyJWT(forged, key: try record.boundPublicJwk.cryptoKey(), typ: "kb+jwt")) { error in
            XCTAssertEqual((error as? WalletError)?.code, "signature_invalid")
        }
        XCTAssertNoThrow(try verifyJWT(forged, key: try record.issuerJWK.cryptoKey(), typ: "kb+jwt"))
        let forgedPresentation = sdPart + forged
        do {
            _ = try await verifyPresentation(forgedPresentation, options: options(record, aud: verifierA, nonce: "nonce-dump"))
            XCTFail("issuer key must not satisfy cnf")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "signature_invalid")
        }
        let verified = try await verifyPresentation(presentation, options: options(record, aud: verifierA, nonce: "nonce-dump"))
        XCTAssertEqual(verified.status, "valid")
        XCTAssertFalse(kb.isEmpty)
        XCTAssertEqual(BlockingProtocol.hits, 0)
    }

    func testAcceptance7RestoresWithAPhraseAndPrfAndRefusesPresent() throws {
        BlockingProtocol.reset(body: nil, status: 500)
        let holder = SoftwareHolder(iss: iss, statusURI: statusURI)
        let record = try holder.issue(vct: vct, now: now, lifetimeSeconds: 86_400, claims: claims())
        let phrase = try fixtureString("phrase")
        let prf = try XCTUnwrap(Data(base64URLEncoded: fixtureString("prfBase64Url")))
        let phraseBundle = try holder.exportBackup(exportedAt: now, key: .bip39(phrase: phrase))
        let prfBundle = try holder.exportBackup(exportedAt: now, key: .prf(prf))
        let oldPub = record.devicePublicJwk.pub
        holder.wipe()
        let fromPhrase = try holder.restoreBackup(bundle: phraseBundle, key: .bip39(phrase: phrase))
        XCTAssertEqual(fromPhrase.count, 1)
        XCTAssertEqual(fromPhrase[0].needsReissue, true)
        XCTAssertEqual(fromPhrase[0].sdJwt, record.sdJwt)
        XCTAssertNotEqual(fromPhrase[0].devicePublicJwk.pub, oldPub)
        XCTAssertThrowsError(try holder.present(credentialId: record.credentialId, verifierId: verifierA, nonce: "n", disclose: ["age_over_18"], now: now)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "needs_reissue")
        }
        holder.wipe()
        let fromPrf = try holder.restoreBackup(bundle: prfBundle, key: .prf(prf))
        XCTAssertEqual(fromPrf[0].needsReissue, true)
        XCTAssertEqual(fromPrf[0].credentialId, record.credentialId)
        XCTAssertNotEqual(fromPrf[0].devicePublicJwk.pub, fromPhrase[0].devicePublicJwk.pub)
        XCTAssertNotEqual(fromPrf[0].devicePublicJwk.pub, record.boundPublicJwk.pub)
        XCTAssertEqual(BlockingProtocol.hits, 0)
    }

    func testLast1CredentialIsRejectedByTheSdJwtProfile() async throws {
        let holder = SoftwareHolder(iss: iss, statusURI: statusURI)
        let record = try holder.issue(vct: vct, now: now, lifetimeSeconds: 86_400, claims: [("age_over_18", .bool(true))])
        let presentation = try holder.present(credentialId: record.credentialId, verifierId: verifierA, nonce: "nonce-profile", disclose: ["age_over_18"], now: now)
        var rejected = options(record, aud: verifierA, nonce: "nonce-profile")
        rejected.profile = .sdJwt
        do {
            _ = try await verifyPresentation(presentation, options: rejected)
            XCTFail("sd-jwt profile should reject a Last1 credential")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "profile_mismatch")
        }
        let omitted = SoftwareHolder(iss: iss, statusURI: statusURI)
        let missingKid = try omitted.issue(vct: vct, now: now, lifetimeSeconds: 86_400, claims: [("age_over_18", .bool(true))], omitKid: true)
        let bare = try omitted.present(credentialId: missingKid.credentialId, verifierId: verifierA, nonce: "nonce-kid", disclose: ["age_over_18"], now: now)
        var last1 = options(missingKid, aud: verifierA, nonce: "nonce-kid")
        do {
            _ = try await verifyPresentation(bare, options: last1)
            XCTFail("missing kid should fail")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "malformed")
        }
        last1.profile = .sdJwt
        do {
            _ = try await verifyPresentation(bare, options: last1)
            XCTFail("sd-jwt profile should still reject the Last1 credential")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "profile_mismatch")
        }
    }

    private func claims() -> [(String, JSON)] {
        [
            ("age_over_18", .bool(true)),
            ("name", .string("Casey Example")),
            ("birth_date", .string("1900-01-01")),
            ("email", .string("casey.example@example.test")),
            ("locality", .string("Example City")),
        ]
    }

    private func options(_ record: SoftwareHolder.Record, aud: String, nonce: String) -> VerifyOptions {
        VerifyOptions(
            expectedAud: aud,
            expectedNonce: nonce,
            expectedVct: vct,
            now: now,
            jwksByIssuer: [iss: [record.issuerJWK]],
            statusLists: [statusURI: StatusCacheEntry(token: record.statusToken, fetchedAt: now, maxAge: 3600)],
            offline: true,
            session: blockedSession()
        )
    }

}

private func decodedDumpContains(_ value: Any, key: Data) -> Bool {
    if let text = value as? String {
        if let decoded = Data(base64URLEncoded: text), dataContains(decoded, key) { return true }
        return false
    }
    if let data = value as? Data { return dataContains(data, key) }
    if let list = value as? [Any] { return list.contains { decodedDumpContains($0, key: key) } }
    if let object = value as? [String: Any] { return object.values.contains { decodedDumpContains($0, key: key) } }
    return false
}

private func dataContains(_ haystack: Data, _ needle: Data) -> Bool {
    guard !needle.isEmpty, haystack.count >= needle.count else { return false }
    let limit = haystack.count - needle.count
    for index in 0...limit {
        if haystack[index..<(index + needle.count)] == needle { return true }
    }
    return false
}

func blockedSession() -> URLSession {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.protocolClasses = [BlockingProtocol.self]
    return URLSession(configuration: configuration)
}

func fixtureString(_ key: String) throws -> String {
    let parsed = try fixtureObject()
    return try XCTUnwrap(parsed[key] as? String)
}

func fixtureObject() throws -> [String: Any] {
    let file = try vectorsRoot().appendingPathComponent("backup/roundtrip.json")
    let data = try Data(contentsOf: file)
    return try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
}
