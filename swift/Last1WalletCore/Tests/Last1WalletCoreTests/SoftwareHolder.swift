import Foundation
@_spi(Testing) @testable import Last1WalletCore

/// In-memory holder used by the acceptance tests.
/// Device keys stay in `SecureEnclaveKeyStore`. This type is not the app holder.
final class SoftwareHolder {
    struct Record: Equatable, Sendable {
        var credentialId: String
        var sdJwt: String
        var disclosures: [DisclosureRecord]
        var salts: [String]
        var devicePublicJwk: PublicJWK
        var boundPublicJwk: PublicJWK
        var holderDid: String
        var statusIndex: Int
        var statusURI: String
        var vct: String
        var iss: String
        var used: Bool
        var needsReissue: Bool
        var issuerJWK: PublicJWK
        var statusToken: String
    }

    let iss: String
    let statusURI: String
    let issuerKey: SoftwareP256Key
    private var records: [Record] = []
    private var keys: [String: SoftwareP256Key] = [:]
    private var nextStatus = 0

    init(iss: String, statusURI: String) {
        self.iss = iss
        self.statusURI = statusURI
        self.issuerKey = SoftwareP256Key()
    }

    var issuerJWK: PublicJWK {
        var jwk = issuerKey.publicJWK
        jwk.kid = jwkThumbprint(jwk)
        return jwk
    }

    func issue(vct: String, now: Int, lifetimeSeconds: Int, claims: [(String, JSON)], omitKid: Bool = false) throws -> Record {
        let holder = SoftwareP256Key()
        let issued = try issueSoftwareCredential(
            issuer: issuerKey,
            holder: holder,
            iss: iss,
            vct: vct,
            statusURI: statusURI,
            claims: claims,
            now: now,
            lifetimeSeconds: lifetimeSeconds,
            statusIndex: nextStatus,
            omitKid: omitKid
        )
        nextStatus += 1
        let salts = try issued.disclosures.map { try disclosureSalt($0.disclosure) }
        let record = Record(
            credentialId: issued.credentialId,
            sdJwt: issued.sdJwt,
            disclosures: issued.disclosures,
            salts: salts,
            devicePublicJwk: holder.publicJWK,
            boundPublicJwk: issued.holderJWK,
            holderDid: didJWK(holder.publicJWK),
            statusIndex: issued.statusIndex,
            statusURI: issued.statusURI,
            vct: vct,
            iss: iss,
            used: false,
            needsReissue: false,
            issuerJWK: issued.issuerJWK,
            statusToken: issued.statusToken
        )
        try assertUnlinkable(record)
        records.append(record)
        keys[record.credentialId] = holder
        return record
    }

    func present(credentialId: String, verifierId: String, nonce: String, disclose: [String], now: Int) throws -> String {
        guard let index = records.firstIndex(where: { $0.credentialId == credentialId }) else {
            throw WalletError(code: "not_found", message: "credential is not in the holder")
        }
        let record = records[index]
        if record.needsReissue {
            throw WalletError(code: "needs_reissue", message: "credential needs a new device key and re-issue")
        }
        if record.used {
            throw WalletError(code: "credential_reused", message: "credential was already presented")
        }
        if record.devicePublicJwk.x != record.boundPublicJwk.x || record.devicePublicJwk.y != record.boundPublicJwk.y {
            throw WalletError(code: "needs_reissue", message: "device key does not match cnf.jwk")
        }
        guard let key = keys[credentialId] else {
            throw WalletError(code: "needs_reissue", message: "credential needs a new device key and re-issue")
        }
        let presentation = try presentCredential(
            sdJwt: record.sdJwt,
            disclosures: record.disclosures,
            disclose: disclose,
            holder: HolderSigner { try key.sign($0) },
            aud: verifierId,
            nonce: nonce,
            iat: now
        )
        records[index].used = true
        return presentation
    }

    func exportBackup(exportedAt: Int, key: BackupKey) throws -> BackupBundle {
        try Last1WalletCore.exportBackup(credentials: records.map { backupCredential($0) }, exportedAt: exportedAt, key: key)
    }

    func restoreBackup(bundle: BackupBundle, key: BackupKey) throws -> [Record] {
        var created: [SoftwareP256Key] = []
        let restored = try Last1WalletCore.restoreBackup(bundle: bundle, key: key) {
            let key = SoftwareP256Key()
            created.append(key)
            return key.publicJWK
        }
        records = []
        keys = [:]
        var out: [Record] = []
        for (offset, item) in restored.enumerated() {
            let credential = item.credential
            let deviceKey = created[offset]
            let record = Record(
                credentialId: credential.credentialId,
                sdJwt: credential.sdJwt,
                disclosures: credential.disclosures.map { DisclosureRecord(name: $0.name, disclosure: $0.disclosure) },
                salts: credential.disclosures.map(\.salt),
                devicePublicJwk: item.devicePublicJwk,
                boundPublicJwk: credential.boundPublicJwk,
                holderDid: credential.holderDid,
                statusIndex: credential.statusIndex,
                statusURI: credential.statusURI,
                vct: credential.vct,
                iss: credential.iss,
                used: credential.used,
                needsReissue: true,
                issuerJWK: issuerJWK,
                statusToken: ""
            )
            if didJWK(deviceKey.publicJWK) != didJWK(item.devicePublicJwk) {
                throw WalletError(code: "malformed", message: "restored device key does not match")
            }
            records.append(record)
            keys[record.credentialId] = deviceKey
            out.append(record)
        }
        return out
    }

    func wipe() {
        records = []
        keys = [:]
    }

    func holderPrivateKey(_ credentialId: String) -> Data? {
        keys[credentialId]?.rawRepresentation
    }

    func serverDump() -> [String: Any] {
        [
            "issuerPrivateKey": issuerKey.rawRepresentation.base64URLEncodedString(),
            "env": [
                "NODE_ENV": "test",
                "DATABASE_URL": "postgres://fixture.example.test/wallet",
            ],
        ]
    }

    private func backupCredential(_ record: Record) -> BackupCredential {
        BackupCredential(
            credentialId: record.credentialId,
            sdJwt: record.sdJwt,
            disclosures: zip(record.disclosures, record.salts).map { pair in
                BackupDisclosure(name: pair.0.name, salt: pair.1, disclosure: pair.0.disclosure, digest: digestDisclosure(pair.0.disclosure))
            },
            boundPublicJwk: record.boundPublicJwk,
            holderDid: record.holderDid,
            holderBinding: "software",
            statusIndex: record.statusIndex,
            statusURI: record.statusURI,
            vct: record.vct,
            iss: record.iss,
            used: record.used
        )
    }

    private func assertUnlinkable(_ record: Record) throws {
        for existing in records {
            if existing.credentialId == record.credentialId || existing.holderDid == record.holderDid {
                throw WalletError(code: "holder_key_reused", message: "holder key reused across credentials")
            }
            if existing.statusURI == record.statusURI && existing.statusIndex == record.statusIndex {
                throw WalletError(code: "holder_key_reused", message: "status index reused")
            }
            if record.salts.contains(where: { existing.salts.contains($0) }) {
                throw WalletError(code: "holder_key_reused", message: "salt reused")
            }
        }
    }
}

func disclosureSalt(_ disclosure: String) throws -> String {
    let decoded = try decodeDisclosure(disclosure)
    guard let salt = decoded.first?.string else {
        throw WalletError(code: "malformed", message: "disclosure salt must be a string")
    }
    return salt
}
