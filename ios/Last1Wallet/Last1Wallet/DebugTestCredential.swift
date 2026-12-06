#if DEBUG
@_spi(Testing) import Last1WalletCore
import Foundation

enum DebugTestIssuer {
    static let iss = "https://example.test"
    /// Fixed 32-byte ML-DSA-65 seed for simulator debug credentials. This is not a Last1 issuer key.
    private static let seed = Data(repeating: 0x11, count: 32)

    static func key() throws -> SoftwareMLDSA65Key {
        try SoftwareMLDSA65Key(seedRepresentation: seed)
    }

    static func jwk() throws -> PublicJWK {
        var jwk = try key().publicJWK
        jwk.kid = jwkThumbprint(jwk)
        return jwk
    }
}

enum DebugTestCredential {
    static func issue(holderService: String = "last1.wallet.holder") throws -> StoredCredential {
        guard SecureEnclaveKeyStore.backend == .simulatorSoftwareFallback else {
            throw WalletError(
                code: "export_forbidden",
                message: "The test issuer cannot use a Secure Enclave signing key. Test credentials are available in the simulator."
            )
        }
        let keys = SecureEnclaveKeyStore(service: holderService)
        let holder = try keys.generateSigningKey(requireUserPresence: true)
        let raw = try keys.simulatorFallbackKeyBytes(keyId: holder.id)
        let softwareHolder = try SoftwareMLDSA65Key(seedRepresentation: raw)
        let issuer = try DebugTestIssuer.key()
        let now = Int(Date().timeIntervalSince1970)
        let issued = try issueSoftwareCredential(
            issuer: issuer,
            holder: softwareHolder,
            iss: DebugTestIssuer.iss,
            vct: "https://example.test/vct/last1",
            statusURI: "https://example.test/status",
            claims: [
                ("given_name", .string("Example")),
                ("proof_of_age", .string("example")),
            ],
            now: now,
            lifetimeSeconds: 86_400 * 365
        )
        let disclosures = issued.disclosures.map(\.disclosure)
        let claims = decodeDisclosureClaims(disclosures)
        var record = StoredCredential(
            credentialId: issued.credentialId,
            sdJwt: issued.sdJwt,
            disclosures: disclosures,
            holderKeyId: holder.id,
            holderBinding: "software",
            status: "valid",
            statusIndex: issued.statusIndex,
            statusURI: issued.statusURI,
            vct: "https://example.test/vct/last1",
            iss: DebugTestIssuer.iss,
            claims: claims,
            issuerPub: issued.issuerJWK.pub,
            issuerKid: issued.issuerJWK.kid,
            statusToken: issued.statusToken,
            statusFetchedAt: now,
            statusMaxAge: 3600
        )
        record.holderBinding = visibleHolderBinding(record)
        return record
    }
}
#endif
