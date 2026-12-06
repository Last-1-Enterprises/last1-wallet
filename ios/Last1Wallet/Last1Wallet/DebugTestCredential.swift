#if DEBUG
@_spi(Testing) import Last1WalletCore
import Foundation

enum DebugTestIssuer {
    static let iss = "https://example.test"
    /// RFC 6979 section A.2.5 P-256 test vector. This is not a Last1 issuer key.
    private static let scalar: [UInt8] = [
        0xC9, 0xAF, 0xA9, 0xD8, 0x45, 0xBA, 0x75, 0x16,
        0x6B, 0x5C, 0x21, 0x57, 0x67, 0xB1, 0xD6, 0x93,
        0x4E, 0x50, 0xC3, 0xDB, 0x36, 0xE8, 0x9B, 0x12,
        0x7B, 0x8A, 0x62, 0x2B, 0x12, 0x0F, 0x67, 0x21,
    ]

    static func key() throws -> SoftwareP256Key {
        try SoftwareP256Key(rawRepresentation: Data(scalar))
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
        let softwareHolder = try SoftwareP256Key(rawRepresentation: raw)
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
            issuerX: issued.issuerJWK.x,
            issuerY: issued.issuerJWK.y,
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
