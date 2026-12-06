import Foundation
@_spi(Testing) import Last1WalletCore

let arguments = Array(CommandLine.arguments.dropFirst())

await MainRun.run()

enum MainRun {
    static func run() async {
        guard let command = arguments.first else {
            fail("malformed", "usage: CrossCheck keygen|present|issue|verify|zlib-deflate|zlib-inflate|backup-export|backup-restore|vault-seal|vault-open|batch-proof|batch-verify-proof|batch-issue|batch-accept|batch-select")
        }
        do {
            try await execute(command)
        } catch let error as WalletError {
            fail(error.code, error.message)
        } catch {
            fail("malformed", "cross check failed")
        }
    }
}

func execute(_ command: String) async throws {
    switch command {
    case "keygen":
        let out = try flag("--out")
        let key = SoftwareP256Key()
        try writeKey(key, to: out)
        emit(["ok": true, "x": key.publicJWK.x, "y": key.publicJWK.y])
    case "present":
        let input = try readObject()
        let key = try readKey(flag("--key"))
        let sdJwt = try string(input, "sdJwt")
        let disclosures = try disclosureRecords(input["disclosures"])
        let disclose = try stringList(input["disclose"])
        let jwks = try parseJWKS(input["jwksByIssuer"])
        let claims = try verifyIssuedSdJwt(
            sdJwt: sdJwt,
            disclosures: disclosures.map(\.disclosure),
            jwksByIssuer: jwks,
            expectedVct: try string(input, "expectedVct"),
            now: try integer(input, "now")
        )
        let presentation = try presentCredential(
            sdJwt: sdJwt,
            disclosures: disclosures,
            disclose: disclose,
            holder: HolderSigner { try key.sign($0) },
            aud: try string(input, "aud"),
            nonce: try string(input, "nonce"),
            iat: try integer(input, "iat")
        )
        emit([
            "ok": true,
            "presentation": presentation,
            "age_over_18": claims["age_over_18"]?.bool ?? false,
        ])
    case "issue":
        let issuer = SoftwareP256Key()
        let holder = SoftwareP256Key()
        let now = 1_700_000_000
        let issued = try issueSoftwareCredential(
            issuer: issuer,
            holder: holder,
            iss: "https://issuer.example.test",
            vct: "https://credentials.example.test/proof-of-age",
            statusURI: "https://issuer.example.test/statuslists/1",
            claims: [("age_over_18", .bool(true)), ("name", .string("Casey Example"))],
            now: now,
            lifetimeSeconds: 86_400
        )
        try writeKey(holder, to: flag("--key-out"))
        emit([
            "ok": true,
            "sdJwt": issued.sdJwt,
            "disclosures": issued.disclosures.map { ["name": $0.name, "disclosure": $0.disclosure] },
            "issuer": ["x": issued.issuerJWK.x, "y": issued.issuerJWK.y, "kid": issued.issuerJWK.kid ?? ""],
            "holderPublic": ["x": issued.holderJWK.x, "y": issued.holderJWK.y],
            "statusToken": issued.statusToken,
            "statusURI": issued.statusURI,
            "credentialId": issued.credentialId,
            "now": now,
        ])
    case "zlib-deflate":
        let input = try readObject()
        guard let raw = Data(base64URLEncoded: try string(input, "b64")) else {
            throw WalletError(code: "malformed", message: "zlib input is invalid")
        }
        emit(["ok": true, "b64": try deflateZlib(raw).base64URLEncodedString()])
    case "zlib-inflate":
        let input = try readObject()
        guard let raw = Data(base64URLEncoded: try string(input, "b64")) else {
            throw WalletError(code: "malformed", message: "zlib input is invalid")
        }
        emit(["ok": true, "b64": try inflateZlib(raw, maxBytes: maxInflatedStatusBytes).base64URLEncodedString()])
    case "backup-export":
        let input = try readObject()
        let credentials = try backupCredentials(input["credentials"])
        let bundle = try exportBackup(credentials: credentials, exportedAt: try integer(input, "exportedAt"), key: try backupKey(input))
        emit(["ok": true, "bundle": backupBundleObject(bundle)])
    case "backup-restore":
        let input = try readObject()
        guard let bundleObject = input["bundle"] as? [String: Any] else {
            throw WalletError(code: "malformed", message: "bundle is required")
        }
        let restored = try restoreBackup(bundle: try parseBackupBundle(bundleObject), key: try backupKey(input)) {
            SoftwareP256Key().publicJWK
        }
        guard let first = restored.first else {
            throw WalletError(code: "malformed", message: "backup payload is invalid")
        }
        emit([
            "ok": true,
            "credentialId": first.credential.credentialId,
            "sdJwt": first.credential.sdJwt,
            "vct": first.credential.vct,
            "iss": first.credential.iss,
            "used": first.credential.used,
            "needsReissue": first.needsReissue,
            "deviceX": first.devicePublicJwk.x,
            "holderBinding": first.credential.holderBinding,
        ])
    case "vault-seal":
        let input = try readObject()
        let store = MemoryVaultStore()
        if let existing = input["existing"] as? String {
            try store.write(existing)
        }
        let records = input["records"] as? [Any] ?? []
        let replace = input["replace"] as? Bool ?? false
        let vault: EncryptedVault
        if let passphrase = input["passphrase"] as? String {
            vault = try replace ? EncryptedVault.replaceWithPassphrase(store, passphrase: passphrase) : EncryptedVault.createWithPassphrase(store, passphrase: passphrase)
        } else if let encoded = input["prfBase64Url"] as? String, let prf = Data(base64URLEncoded: encoded) {
            vault = try replace ? EncryptedVault.replaceWithPrf(store, prf: prf) : EncryptedVault.createWithPrf(store, prf: prf)
        } else {
            throw WalletError(code: "malformed", message: "vault key is required")
        }
        if !records.isEmpty || replace {
            try vault.save(records: records)
        }
        emit(["ok": true, "blob": try store.read() ?? ""])
    case "vault-open":
        let input = try readObject()
        let store = MemoryVaultStore()
        try store.write(try string(input, "blob"))
        let records: [Any]
        if let passphrase = input["passphrase"] as? String {
            let vault = try EncryptedVault.openWithPassphrase(store, passphrase: passphrase)
            records = try vault.load()
        } else if let encoded = input["prfBase64Url"] as? String, let prf = Data(base64URLEncoded: encoded) {
            let vault = try EncryptedVault.openWithPrf(store, prf: prf)
            records = try vault.load()
        } else {
            throw WalletError(code: "malformed", message: "vault key is required")
        }
        emit(["ok": true, "records": records])
    case "verify":
        let input = try readObject()
        let verified = try await verifyPresentation(try string(input, "presentation"), options: try verifyOptions(input))
        emit([
            "ok": true,
            "status": verified.status,
            "disclosureCount": verified.disclosureCount,
            "age_over_18": verified.claims["age_over_18"]?.bool ?? false,
        ])
    case "batch-proof":
        let input = try readObject()
        let key = try readKey(flag("--key"))
        let proof = try openID4VCIProof(
            keyId: "holder",
            jwk: key.publicJWK,
            audience: try string(input, "aud"),
            nonce: try string(input, "nonce"),
            iat: try integer(input, "iat"),
            signer: HolderSigner { try key.sign($0) }
        )
        emit(["ok": true, "proof": proof.jwt, "x": proof.jwk.x, "y": proof.jwk.y])
    case "batch-verify-proof":
        let input = try readObject()
        let jwk = try validateHolderProof(
            try string(input, "proof"),
            audience: try string(input, "aud"),
            nonce: try string(input, "nonce"),
            now: try integer(input, "now")
        )
        emit(["ok": true, "x": jwk.x, "y": jwk.y])
    case "batch-issue":
        let input = try readObject()
        let issuer = SoftwareP256Key()
        let holder = SoftwareP256Key()
        let now = try integer(input, "now")
        let issued = try issueSoftwareCredential(
            issuer: issuer,
            holder: holder,
            iss: try string(input, "iss"),
            vct: try string(input, "vct"),
            statusURI: try string(input, "statusURI"),
            claims: [("age_over_18", .bool(true))],
            now: now,
            lifetimeSeconds: try integer(input, "lifetimeSeconds"),
            includeHolderBinding: jsonBool(input["includeHolderBinding"]) ?? true,
            decoyCount: try integer(input, "decoyCount")
        )
        let compact = ([issued.sdJwt] + issued.disclosures.map(\.disclosure) + [""]).joined(separator: "~")
        emit([
            "ok": true,
            "compact": compact,
            "jti": issued.credentialId,
            "holderX": issued.holderJWK.x,
            "holderY": issued.holderJWK.y,
            "issuerX": issued.issuerJWK.x,
            "issuerY": issued.issuerJWK.y,
            "issuerKid": issued.issuerJWK.kid ?? "",
            "statusIndex": issued.statusIndex,
        ])
    case "batch-accept":
        let input = try readObject()
        let issuer = try string(input, "iss")
        let placeholder = jsonBool(input["placeholder"]) ?? false
        var trust = TrustStore()
        if placeholder {
            trust.placeholders = [issuer]
        } else {
            trust.keysByIssuer[issuer] = [PublicJWK(x: try string(input, "issuerX"), y: try string(input, "issuerY"), kid: try string(input, "issuerKid"))]
        }
        let copy = try acceptBatchCredential(
            compact: try string(input, "compact"),
            holder: ProofKey(keyId: try string(input, "keyId"), jwk: PublicJWK(x: try string(input, "x"), y: try string(input, "y"))),
            trust: trust,
            expectedIssuer: issuer,
            expectedVct: try string(input, "vct"),
            now: try integer(input, "now")
        )
        emit([
            "ok": true,
            "jti": copy.jti,
            "statusIndex": copy.statusIndex,
            "disclosureCount": copy.disclosures.count,
            "holderKeyId": copy.holderKeyId,
        ])
    case "batch-select":
        let input = try readObject()
        guard let rows = input["copies"] as? [[String: Any]] else {
            throw WalletError(code: "malformed", message: "copies are required")
        }
        var copies: [BatchCopy] = []
        for row in rows {
            copies.append(BatchCopy(
                jti: try string(row, "jti"),
                holderKeyId: "k",
                sdJwt: "header.payload.sig",
                disclosures: [],
                statusURI: "https://issuer.example.test/statuslists/1",
                statusIndex: 0,
                revoked: jsonBool(row["revoked"]) ?? false
            ))
        }
        var assigned: [String: String] = [:]
        if let raw = input["assigned"] as? [String: Any] {
            for (key, value) in raw {
                guard let value = value as? String else {
                    throw WalletError(code: "malformed", message: "assigned audience is invalid")
                }
                assigned[key] = value
            }
        }
        var batch = CredentialBatch(
            batchId: "00000000-0000-4000-8000-000000000001",
            issuer: "https://issuer.example.test",
            vct: "https://issuer.example.test/vct/identity",
            copies: copies,
            assignedAudience: assigned,
            revoked: jsonBool(input["revoked"]) ?? false
        )
        let now = input["now"] as? Int ?? 0
        let selection = try selectPairwise(batch: &batch, audience: try string(input, "audience"), now: now)
        emit([
            "ok": true,
            "jti": selection.jti,
            "needsRefill": selection.needsRefill,
            "assigned": batch.assignedAudience,
        ])
    default:
        fail("malformed", "unknown command")
    }
}

func jsonBool(_ value: Any?) -> Bool? {
    if let value = value as? Bool { return value }
    if let number = value as? NSNumber { return number.boolValue }
    return nil
}

func backupKey(_ input: [String: Any]) throws -> BackupKey {
    if let phrase = input["phrase"] as? String, !phrase.isEmpty { return .bip39(phrase: phrase) }
    if let encoded = input["prfBase64Url"] as? String, let prf = Data(base64URLEncoded: encoded) { return .prf(prf) }
    throw WalletError(code: "malformed", message: "backup key is required")
}

func backupCredentials(_ value: Any?) throws -> [BackupCredential] {
    guard let rows = value as? [[String: Any]] else { throw WalletError(code: "malformed", message: "credentials are required") }
    return try rows.map { row in
        guard let credentialId = row["credentialId"] as? String,
              let sdJwt = row["sdJwt"] as? String,
              let disclosures = row["disclosures"] as? [[String: Any]],
              let bound = row["boundPublicJwk"] as? [String: Any],
              let x = bound["x"] as? String,
              let y = bound["y"] as? String,
              let holderDid = row["holderDid"] as? String,
              let holderBinding = row["holderBinding"] as? String,
              let status = row["status"] as? [String: Any],
              let statusURI = status["uri"] as? String,
              let vct = row["vct"] as? String,
              let iss = row["iss"] as? String,
              let used = jsonBool(row["used"]) else {
            throw WalletError(code: "malformed", message: "backup credential is invalid")
        }
        return BackupCredential(
            credentialId: credentialId,
            sdJwt: sdJwt,
            disclosures: try disclosures.map { item in
                guard let name = item["name"] as? String,
                      let salt = item["salt"] as? String,
                      let disclosure = item["disclosure"] as? String,
                      let digest = item["digest"] as? String else {
                    throw WalletError(code: "malformed", message: "backup disclosure is invalid")
                }
                return BackupDisclosure(name: name, salt: salt, disclosure: disclosure, digest: digest)
            },
            boundPublicJwk: PublicJWK(x: x, y: y),
            holderDid: holderDid,
            holderBinding: holderBinding,
            statusIndex: try integer(status, "idx"),
            statusURI: statusURI,
            vct: vct,
            iss: iss,
            used: used
        )
    }
}

func flag(_ name: String) throws -> String {
    guard let index = arguments.firstIndex(of: name), arguments.indices.contains(index + 1) else {
        throw WalletError(code: "malformed", message: "\(name) is required")
    }
    return arguments[index + 1]
}

func writeKey(_ key: SoftwareP256Key, to path: String) throws {
    let jwk = key.publicJWK
    let object: [String: String] = ["d": key.rawRepresentation.base64URLEncodedString(), "x": jwk.x, "y": jwk.y]
    let data = try JSONSerialization.data(withJSONObject: object)
    let url = URL(fileURLWithPath: path)
    try data.write(to: url, options: .atomic)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
}

func readKey(_ path: String) throws -> SoftwareP256Key {
    let data = try Data(contentsOf: URL(fileURLWithPath: path))
    let object = try JSONSerialization.jsonObject(with: data) as? [String: String]
    guard let encoded = object?["d"], let raw = Data(base64URLEncoded: encoded) else {
        throw WalletError(code: "malformed", message: "holder key file is invalid")
    }
    return try SoftwareP256Key(rawRepresentation: raw)
}

func readObject() throws -> [String: Any] {
    let data = FileHandle.standardInput.readDataToEndOfFile()
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        throw WalletError(code: "malformed", message: "stdin must be a JSON object")
    }
    return object
}

func string(_ object: [String: Any], _ key: String) throws -> String {
    guard let value = object[key] as? String, !value.isEmpty else {
        throw WalletError(code: "malformed", message: "\(key) must be a string")
    }
    return value
}

func integer(_ object: [String: Any], _ key: String) throws -> Int {
    if let value = object[key] as? Int { return value }
    if let value = object[key] as? NSNumber { return value.intValue }
    throw WalletError(code: "malformed", message: "\(key) must be a number")
}

func stringList(_ value: Any?) throws -> [String] {
    guard let list = value as? [String] else { throw WalletError(code: "malformed", message: "disclose must be a string list") }
    return list
}

func disclosureRecords(_ value: Any?) throws -> [DisclosureRecord] {
    guard let list = value as? [[String: Any]] else { throw WalletError(code: "malformed", message: "disclosures are invalid") }
    return try list.map { item in
        DisclosureRecord(name: try string(item, "name"), disclosure: try string(item, "disclosure"))
    }
}

func parseJWKS(_ value: Any?) throws -> [String: [PublicJWK]] {
    guard let issuers = value as? [String: Any] else { throw WalletError(code: "malformed", message: "jwksByIssuer is invalid") }
    var out: [String: [PublicJWK]] = [:]
    for (issuer, body) in issuers {
        guard let record = body as? [String: Any], let keys = record["keys"] as? [[String: Any]] else {
            throw WalletError(code: "malformed", message: "jwksByIssuer is invalid")
        }
        out[issuer] = try keys.map { key in
            guard let x = key["x"] as? String, let y = key["y"] as? String else {
                throw WalletError(code: "malformed", message: "jwk is invalid")
            }
            return PublicJWK(x: x, y: y, kid: key["kid"] as? String)
        }
    }
    return out
}

func verifyOptions(_ input: [String: Any]) throws -> VerifyOptions {
    let status = input["status"] as? [String: Any]
    var lists: [String: StatusCacheEntry] = [:]
    if let status, let uri = status["uri"] as? String, let token = status["token"] as? String {
        lists[uri] = StatusCacheEntry(token: token, fetchedAt: try integer(status, "fetchedAt"), maxAge: try integer(status, "maxAge"))
    }
    return VerifyOptions(
        expectedAud: try string(input, "aud"),
        expectedNonce: try string(input, "nonce"),
        expectedVct: try string(input, "expectedVct"),
        now: try integer(input, "now"),
        jwksByIssuer: try parseJWKS(input["jwksByIssuer"]),
        statusLists: lists,
        offline: true,
        profile: .last1
    )
}

func emit(_ object: [String: Any]) -> Never {
    let data = try! JSONSerialization.data(withJSONObject: object)
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data("\n".utf8))
    exit(0)
}

func fail(_ code: String, _ message: String) -> Never {
    let data = try! JSONSerialization.data(withJSONObject: ["ok": false, "code": code])
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data("\n".utf8))
    FileHandle.standardError.write(Data("\(code)\n".utf8))
    exit(1)
}
