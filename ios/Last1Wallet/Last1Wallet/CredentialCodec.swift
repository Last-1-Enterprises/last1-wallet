import CryptoKit
import Foundation
import Last1WalletCore

struct StoredClaim: Codable, Equatable, Identifiable {
    var name: String
    var value: String

    var id: String { name }
}

struct StoredCredential: Codable, Equatable, Identifiable {
    var credentialId: String
    var sdJwt: String
    var disclosures: [String]
    var holderKeyId: String
    var holderBinding: String
    var status: String
    var statusIndex: Int
    var statusURI: String
    var vct: String
    var iss: String
    var claims: [StoredClaim]
    var issuerPub: String? = nil
    var issuerKid: String? = nil
    var statusToken: String? = nil
    var statusFetchedAt: Int? = nil
    var statusMaxAge: Int? = nil
    /// Set when a backup restore has the record but not the Secure Enclave key.
    var needsReissue: Bool = false

    var id: String { credentialId }

    init(
        credentialId: String,
        sdJwt: String,
        disclosures: [String],
        holderKeyId: String,
        holderBinding: String,
        status: String,
        statusIndex: Int,
        statusURI: String,
        vct: String,
        iss: String,
        claims: [StoredClaim],
        issuerPub: String? = nil,
        issuerKid: String? = nil,
        statusToken: String? = nil,
        statusFetchedAt: Int? = nil,
        statusMaxAge: Int? = nil,
        needsReissue: Bool = false
    ) {
        self.credentialId = credentialId
        self.sdJwt = sdJwt
        self.disclosures = disclosures
        self.holderKeyId = holderKeyId
        self.holderBinding = holderBinding
        self.status = status
        self.statusIndex = statusIndex
        self.statusURI = statusURI
        self.vct = vct
        self.iss = iss
        self.claims = claims
        self.issuerPub = issuerPub
        self.issuerKid = issuerKid
        self.statusToken = statusToken
        self.statusFetchedAt = statusFetchedAt
        self.statusMaxAge = statusMaxAge
        self.needsReissue = needsReissue
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        credentialId = try container.decode(String.self, forKey: .credentialId)
        sdJwt = try container.decode(String.self, forKey: .sdJwt)
        disclosures = try container.decode([String].self, forKey: .disclosures)
        holderKeyId = try container.decode(String.self, forKey: .holderKeyId)
        holderBinding = try container.decode(String.self, forKey: .holderBinding)
        status = try container.decode(String.self, forKey: .status)
        statusIndex = try container.decode(Int.self, forKey: .statusIndex)
        statusURI = try container.decode(String.self, forKey: .statusURI)
        vct = try container.decode(String.self, forKey: .vct)
        iss = try container.decode(String.self, forKey: .iss)
        claims = try container.decode([StoredClaim].self, forKey: .claims)
        issuerPub = try container.decodeIfPresent(String.self, forKey: .issuerPub)
        issuerKid = try container.decodeIfPresent(String.self, forKey: .issuerKid)
        statusToken = try container.decodeIfPresent(String.self, forKey: .statusToken)
        statusFetchedAt = try container.decodeIfPresent(Int.self, forKey: .statusFetchedAt)
        statusMaxAge = try container.decodeIfPresent(Int.self, forKey: .statusMaxAge)
        needsReissue = try container.decodeIfPresent(Bool.self, forKey: .needsReissue) ?? false
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(credentialId, forKey: .credentialId)
        try container.encode(sdJwt, forKey: .sdJwt)
        try container.encode(disclosures, forKey: .disclosures)
        try container.encode(holderKeyId, forKey: .holderKeyId)
        try container.encode(holderBinding, forKey: .holderBinding)
        try container.encode(status, forKey: .status)
        try container.encode(statusIndex, forKey: .statusIndex)
        try container.encode(statusURI, forKey: .statusURI)
        try container.encode(vct, forKey: .vct)
        try container.encode(iss, forKey: .iss)
        try container.encode(claims, forKey: .claims)
        try container.encodeIfPresent(issuerPub, forKey: .issuerPub)
        try container.encodeIfPresent(issuerKid, forKey: .issuerKid)
        try container.encodeIfPresent(statusToken, forKey: .statusToken)
        try container.encodeIfPresent(statusFetchedAt, forKey: .statusFetchedAt)
        try container.encodeIfPresent(statusMaxAge, forKey: .statusMaxAge)
        try container.encode(needsReissue, forKey: .needsReissue)
    }

    private enum CodingKeys: String, CodingKey {
        case credentialId, sdJwt, disclosures, holderKeyId, holderBinding, status, statusIndex, statusURI, vct, iss, claims
        case issuerPub, issuerKid, statusToken, statusFetchedAt, statusMaxAge, needsReissue
    }
}

/// Presentation is blocked by the restore flag or a missing holder key. The status string is display text.
func presentationBlockedForReissue(_ credential: StoredCredential) -> Bool {
    credential.needsReissue || credential.holderKeyId.isEmpty
}

func disclosureRecords(_ disclosures: [String]) throws -> [DisclosureRecord] {
    try disclosures.map { token in
        guard let data = decodeBase64URL(token),
              let array = try JSONSerialization.jsonObject(with: data) as? [Any],
              array.count >= 2,
              let name = array[1] as? String else {
            throw WalletError(code: "malformed", message: "A disclosure could not be read.")
        }
        return DisclosureRecord(name: name, disclosure: token)
    }
}

func displayStatus(_ status: String) -> String {
    switch status {
    case "not_checked", "unchecked":
        return "not checked"
    default:
        return status
    }
}

func backupCredential(from credential: StoredCredential) throws -> BackupCredential {
    let disclosures = try credential.disclosures.map { token -> BackupDisclosure in
        guard let data = decodeBase64URL(token),
              let array = try JSONSerialization.jsonObject(with: data) as? [Any],
              array.count >= 2,
              let salt = array[0] as? String,
              let name = array[1] as? String else {
            throw WalletError(code: "malformed", message: "A disclosure could not be backed up.")
        }
        return BackupDisclosure(
            name: name,
            salt: salt,
            disclosure: token,
            digest: sha256Base64URL(token)
        )
    }
    guard let payload = jwtPayload(credential.sdJwt),
          let holderDid = payload["sub"] as? String,
          let confirmation = payload["cnf"] as? [String: Any],
          let jwk = confirmation["jwk"] as? [String: Any],
          let pub = jwk["pub"] as? String else {
        throw WalletError(code: "malformed", message: "The credential could not be backed up.")
    }
    return BackupCredential(
        credentialId: credential.credentialId,
        sdJwt: credential.sdJwt,
        disclosures: disclosures,
        boundPublicJwk: PublicJWK(pub: pub),
        holderDid: holderDid,
        holderBinding: payload["holder_binding"] as? String ?? credential.holderBinding,
        statusIndex: visibleStatusIndex(credential),
        statusURI: visibleStatusURI(credential),
        vct: credential.vct,
        iss: credential.iss,
        used: false
    )
}

func visibleClaims(_ credential: StoredCredential) -> [StoredClaim] {
    let decoded = decodeDisclosureClaims(credential.disclosures)
    let claims = decoded.isEmpty ? credential.claims : decoded
    return freeIdentityClaims(claims)
}

/// Claims the Last1 ID credential may show or present. Anything else, including
/// paid web-only fields, stays off screen and out of presentations so every
/// account works the same (App Store guideline 3.1.3(f)).
func walletShowsIdentityClaim(_ name: String) -> Bool {
    switch name {
    case "email_verified", "phone_verified", "profile_completed", "veteran_status",
         "self_reported_name", "veteran_verified_by", "veteran_verified_on":
        return true
    default:
        return false
    }
}

/// Names a reviewer could read as paid status. Applied to every stored
/// credential, not only Last1 ID.
func walletWithholdsPaidClaim(_ name: String) -> Bool {
    let key = name.lowercased()
    switch key {
    case "identity_proofed", "human_verified", "last1_verified", "last1_verified_at",
         "plan", "tier", "subscription", "subscription_status", "premium", "billing":
        return true
    default:
        let parts = Set(key.split(separator: "_").map(String.init))
        return !parts.isDisjoint(with: ["plan", "plans", "tier", "billing", "subscription", "premium", "paid"])
    }
}

func walletIdentityClaims(_ claims: [StoredClaim]) -> [StoredClaim] {
    claims.filter { walletShowsIdentityClaim($0.name) }
}

func walletIdentityDisclose(_ names: [String]) -> [String] {
    names.filter { walletShowsIdentityClaim($0) }
}

func freeIdentityClaims(_ claims: [StoredClaim]) -> [StoredClaim] {
    claims.filter { !walletWithholdsPaidClaim($0.name) }
}

func freeIdentityDisclose(_ names: [String]) -> [String] {
    names.filter { !walletWithholdsPaidClaim($0) }
}

func visibleHolderBinding(_ credential: StoredCredential) -> String {
    jwtPayload(credential.sdJwt)?["holder_binding"] as? String ?? credential.holderBinding
}

func visibleStatusURI(_ credential: StoredCredential) -> String {
    statusList(credential.sdJwt)?["uri"] as? String ?? credential.statusURI
}

func visibleStatusIndex(_ credential: StoredCredential) -> Int {
    if let number = statusList(credential.sdJwt)?["idx"] as? NSNumber {
        return number.intValue
    }
    return credential.statusIndex
}

func decodeDisclosureClaims(_ disclosures: [String]) -> [StoredClaim] {
    disclosures.compactMap { disclosure in
        guard let data = decodeBase64URL(disclosure),
              let array = try? JSONSerialization.jsonObject(with: data) as? [Any],
              array.count >= 3,
              let name = array[1] as? String else {
            return nil
        }
        return StoredClaim(name: name, value: jsonDisplay(array[2]))
    }
}

private func jwtPayload(_ jwt: String) -> [String: Any]? {
    let parts = jwt.split(separator: ".")
    guard parts.count >= 2, let data = decodeBase64URL(String(parts[1])) else { return nil }
    return try? JSONSerialization.jsonObject(with: data) as? [String: Any]
}

private func statusList(_ jwt: String) -> [String: Any]? {
    guard let status = jwtPayload(jwt)?["status"] as? [String: Any] else { return nil }
    return status["status_list"] as? [String: Any]
}

private func jsonDisplay(_ value: Any) -> String {
    if let text = value as? String { return text }
    if let number = value as? NSNumber {
        if CFGetTypeID(number) == CFBooleanGetTypeID() {
            return number.boolValue ? "true" : "false"
        }
        return number.stringValue
    }
    guard JSONSerialization.isValidJSONObject(value),
          let data = try? JSONSerialization.data(withJSONObject: value),
          let text = String(data: data, encoding: .utf8) else {
        return ""
    }
    return text
}

private func sha256Base64URL(_ string: String) -> String {
    Data(SHA256.hash(data: Data(string.utf8))).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

private func decodeBase64URL(_ string: String) -> Data? {
    let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".unicodeScalars)
    guard string.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { return nil }
    var padded = string.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    let remainder = padded.count % 4
    if remainder > 0 {
        padded += String(repeating: "=", count: 4 - remainder)
    }
    return Data(base64Encoded: padded)
}
