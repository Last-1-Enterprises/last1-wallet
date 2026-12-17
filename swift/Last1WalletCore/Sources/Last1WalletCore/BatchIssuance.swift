import Foundation

/// OpenID4VCI batch issuance for the last1.id SD-JWT VC contract.
/// The issuer is not deployed. Callers pass a transport. Tests use fixtures and a mock.
public let openID4VCIBatchMax = 20
public let openID4VCIBatchDefault = 10
public let batchRefillThreshold = 2
public let batchNewAudienceInterval = 60
public let identityCredentialConfiguration = "identity"

/// Deletes a holder key the wallet will not present again. A failure is reported. The copy is still burned.
public protocol HolderKeyDeleting: Sendable {
    func deleteHolderKey(_ keyId: String) throws
}

extension SecureEnclaveKeyStore: HolderKeyDeleting {
    public func deleteHolderKey(_ keyId: String) throws {
        try delete(keyId: keyId)
    }
}

public struct OpenID4VCIResponse: Sendable {
    public var status: Int
    public var body: Data

    public init(status: Int, body: Data) {
        self.status = status
        self.body = body
    }
}

public protocol OpenID4VCITransport: Sendable {
    func post(path: String, body: Data?, bearer: String) async throws -> OpenID4VCIResponse
}

public struct URLSessionOpenID4VCI: OpenID4VCITransport, Sendable {
    public var origin: String

    public init(origin: String) {
        self.origin = origin
    }

    public func post(path: String, body: Data?, bearer: String) async throws -> OpenID4VCIResponse {
        let origin = try issuerOrigin(self.origin)
        guard path.hasPrefix("/"), !path.contains(" "), !path.contains("?") else {
            throw WalletError(code: "malformed", message: "issuer path is invalid")
        }
        guard let url = URL(string: origin + path) else {
            throw WalletError(code: "malformed", message: "issuer URL is invalid")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = body
        }
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch {
            throw WalletError(code: "server_error", message: "The issuer could not be reached.")
        }
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        return OpenID4VCIResponse(status: status, body: data)
    }

    /// GET `/.well-known/openid-credential-issuer` and read `batch_credential_issuance.batch_size`.
    /// A missing field means 1. A larger size is capped at 20.
    public func identityBatchSize() async throws -> Int {
        let origin = try issuerOrigin(self.origin)
        guard let url = URL(string: origin + "/.well-known/openid-credential-issuer") else {
            throw WalletError(code: "malformed", message: "issuer URL is invalid")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch {
            throw WalletError(code: "server_error", message: "The issuer could not be reached.")
        }
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            throw WalletError(code: "server_error", message: "issuer metadata request failed")
        }
        return try batchSizeFromIssuerMetadata(data)
    }
}

public struct HolderProof: Equatable, Sendable {
    public var keyId: String
    public var jwk: PublicJWK
    public var jwt: String

    public init(keyId: String, jwk: PublicJWK, jwt: String) {
        self.keyId = keyId
        self.jwk = jwk
        self.jwt = jwt
    }
}

public struct ProofKey: Equatable, Sendable {
    public var keyId: String
    public var jwk: PublicJWK

    public init(keyId: String, jwk: PublicJWK) {
        self.keyId = keyId
        self.jwk = jwk
    }
}

public struct BatchCopy: Equatable, Sendable {
    public var jti: String
    public var holderKeyId: String
    public var sdJwt: String
    public var disclosures: [String]
    public var statusURI: String
    public var statusIndex: Int
    public var revoked: Bool
    public var exp: Int
    /// Set when this copy's cached status token cannot be checked. Not stored. The next check tries again.
    public var statusUnreadable: Bool

    public init(jti: String, holderKeyId: String, sdJwt: String, disclosures: [String], statusURI: String, statusIndex: Int, revoked: Bool, exp: Int = Int.max, statusUnreadable: Bool = false) {
        self.jti = jti
        self.holderKeyId = holderKeyId
        self.sdJwt = sdJwt
        self.disclosures = disclosures
        self.statusURI = statusURI
        self.statusIndex = statusIndex
        self.revoked = revoked
        self.exp = exp
        self.statusUnreadable = statusUnreadable
    }
}

public struct CredentialBatch: Equatable, Sendable {
    public var batchId: String
    public var issuer: String
    public var vct: String
    public var copies: [BatchCopy]
    public var assignedAudience: [String: String]
    /// Every `jti` ever assigned to an audience. A revoked or failed presentation does not make one available again.
    public var assignedJtis: [String]
    public var revoked: Bool
    /// Unix time of the last new verifier audience. Zero means none yet.
    public var lastNewAudienceAt: Int

    public init(batchId: String, issuer: String, vct: String, copies: [BatchCopy], assignedAudience: [String: String] = [:], assignedJtis: [String] = [], revoked: Bool = false, lastNewAudienceAt: Int = 0) {
        self.batchId = batchId
        self.issuer = issuer
        self.vct = vct
        self.copies = copies
        self.assignedAudience = assignedAudience
        self.assignedJtis = assignedJtis
        self.revoked = revoked
        self.lastNewAudienceAt = lastNewAudienceAt
    }
}

public struct PairwiseSelection: Equatable, Sendable {
    public var jti: String
    public var needsRefill: Bool

    public init(jti: String, needsRefill: Bool) {
        self.jti = jti
        self.needsRefill = needsRefill
    }
}

public enum CachedCopyStatus: String, Sendable {
    case valid
    case revoked
    case notChecked = "not_checked"
}

public func issuerOrigin(_ origin: String) throws -> String {
    let trimmed = origin.hasSuffix("/") ? String(origin.dropLast()) : origin
    guard let url = URL(string: trimmed), url.scheme == "https", let host = url.host, !host.isEmpty else {
        throw WalletError(code: "malformed", message: "issuer origin must be an https origin")
    }
    if url.user != nil || url.password != nil || url.query != nil || url.fragment != nil {
        throw WalletError(code: "malformed", message: "issuer origin must be an https origin")
    }
    if !url.path.isEmpty && url.path != "/" {
        throw WalletError(code: "malformed", message: "issuer origin must not include a path")
    }
    if let port = url.port {
        return "https://\(host):\(port)"
    }
    return "https://\(host)"
}

public func batchRevokePath(batchId: String) throws -> String {
    guard isBatchUUID(batchId) else {
        throw WalletError(code: "malformed", message: "batch id must be a UUID")
    }
    return "/openid4vci/batches/\(batchId)/revoke"
}

public func openID4VCIProof(keyId: String, jwk: PublicJWK, audience: String, nonce: String, iat: Int, signer: HolderSigner) throws -> HolderProof {
    let audience = try issuerOrigin(audience)
    try requireNonce(nonce)
    guard iat > 0 else { throw WalletError(code: "invalid_proof", message: "proof iat is invalid") }
    let header = JSON.object([
        ("alg", .string("ML-DSA-65")),
        ("typ", .string("openid4vci-proof+jwt")),
        ("jwk", .object([
            ("kty", .string("AKP")),
            ("alg", .string("ML-DSA-65")),
            ("pub", .string(jwk.pub)),
        ])),
    ])
    let payload = JSON.object([
        ("aud", .string(audience)),
        ("iat", .number(Double(iat))),
        ("nonce", .string(nonce)),
    ])
    let jwt = try signJWT(header: header, payload: payload, signer: signer)
    _ = try validateHolderProof(jwt, audience: audience, nonce: nonce, now: iat)
    return HolderProof(keyId: keyId, jwk: PublicJWK(pub: jwk.pub), jwt: jwt)
}

public func validateHolderProof(_ jwt: String, audience: String, nonce: String, now: Int) throws -> PublicJWK {
    let audience = try issuerOrigin(audience)
    try requireNonce(nonce)
    let decoded = try decodeJWT(jwt)
    guard decoded.header["alg"]?.string == Last1OAuthJOSE.mlDSA65 else {
        throw WalletError(code: "invalid_alg", message: "proof alg must be ML-DSA-65")
    }
    guard decoded.header["typ"]?.string == "openid4vci-proof+jwt" else {
        throw WalletError(code: "invalid_proof", message: "proof typ must be openid4vci-proof+jwt")
    }
    let jwk = try proofJWK(decoded.header["jwk"])
    if let aud = decoded.payload["aud"]?.string {
        guard aud == audience else { throw WalletError(code: "invalid_aud", message: "proof aud must be the issuer origin") }
    } else if let values = decoded.payload["aud"]?.array, values.count == 1, values[0].string == audience {
        // The issuer also accepts a one-element array. Proofs this wallet builds use a string.
    } else {
        throw WalletError(code: "invalid_aud", message: "proof aud must be the issuer origin")
    }
    guard decoded.payload["nonce"]?.string == nonce else {
        throw WalletError(code: "invalid_nonce", message: "proof nonce does not match")
    }
    guard let iat = try decoded.payload["iat"]?.int() else {
        throw WalletError(code: "invalid_proof", message: "proof iat must be a number")
    }
    if iat < now - 300 || iat > now + 60 {
        throw WalletError(code: "invalid_proof", message: "proof iat is outside the allowed window")
    }
    let key = try jwk.cryptoKey()
    do {
        _ = try verifyJWT(jwt, key: key, typ: "openid4vci-proof+jwt")
    } catch let error as WalletError where error.code == "signature_invalid" {
        throw WalletError(code: "invalid_proof", message: "proof signature did not verify")
    }
    return jwk
}

public func batchCredentialRequestJSON(proofs: [String]) throws -> Data {
    try requireBatchCount(proofs.count)
    let body: [String: Any] = [
        "credential_configuration_id": identityCredentialConfiguration,
        "proofs": ["jwt": proofs],
    ]
    return try JSONSerialization.data(withJSONObject: body)
}

public func readIssuerNonce(_ data: Data) throws -> String {
    let object = try jsonObject(data)
    guard let nonce = object["c_nonce"] as? String else {
        throw WalletError(code: "invalid_nonce", message: "c_nonce is missing")
    }
    try requireNonce(nonce)
    if let twin = object["nonce"] as? String, twin != nonce {
        throw WalletError(code: "invalid_nonce", message: "nonce and c_nonce disagree")
    }
    return nonce
}

public func acceptBatchResponse(body: Data, holders: [ProofKey], trust: TrustStore, expectedIssuer: String, expectedVct: String, now: Int) throws -> CredentialBatch {
    let issuer = try issuerOrigin(expectedIssuer)
    try requireBatchCount(holders.count)
    try rejectDuplicateKeys(holders.map(\.jwk))
    let object = try jsonObject(body)
    guard let batchId = object["batch_id"] as? String, isBatchUUID(batchId) else {
        throw WalletError(code: "malformed", message: "batch_id must be a UUID")
    }
    guard let rows = object["credentials"] as? [[String: Any]] else {
        throw WalletError(code: "malformed", message: "credentials must be a list")
    }
    guard rows.count == holders.count else {
        throw WalletError(code: "malformed", message: "credential count does not match the proofs")
    }
    var copies: [BatchCopy] = []
    for (holder, row) in zip(holders, rows) {
        guard let compact = row["credential"] as? String else {
            throw WalletError(code: "malformed", message: "credential is missing")
        }
        copies.append(try acceptBatchCredential(compact: compact, holder: holder, trust: trust, expectedIssuer: issuer, expectedVct: expectedVct, now: now))
    }
    let batch = CredentialBatch(batchId: batchId, issuer: issuer, vct: expectedVct, copies: copies)
    try rejectStoredCopies([batch])
    return batch
}

public func acceptBatchCredential(compact: String, holder: ProofKey, trust: TrustStore, expectedIssuer: String, expectedVct: String, now: Int) throws -> BatchCopy {
    let issuer = try issuerOrigin(expectedIssuer)
    if placeholderIssuers(trust).contains(issuer) {
        throw WalletError(code: "untrusted_issuer", message: "The issuer key is still a placeholder.")
    }
    guard let keys = trust.keysByIssuer[issuer], !keys.isEmpty, keys.allSatisfy(hasPublicMLDSA65) else {
        throw WalletError(code: "untrusted_issuer", message: "The issuer key is not pinned.")
    }
    guard compact.hasSuffix("~"), !compact.contains(" ") else {
        throw WalletError(code: "malformed", message: "credential must be a compact SD-JWT ending in ~")
    }
    let parts = try splitPresentation(compact)
    guard parts.kbJwt == nil else {
        throw WalletError(code: "malformed", message: "a batch credential does not include a key-binding JWT")
    }
    let unverified = try decodeJWT(parts.issuerJwt)
    guard unverified.payload["iss"]?.string == issuer else {
        throw WalletError(code: "untrusted_issuer", message: "The credential issuer is not the requested origin.")
    }
    let claims = try verifyIssuedSdJwt(
        sdJwt: parts.issuerJwt,
        disclosures: parts.disclosures,
        jwksByIssuer: [issuer: keys],
        expectedVct: expectedVct,
        now: now
    )
    guard let cnf = claims["cnf"]?["jwk"] else {
        throw WalletError(code: "invalid_proof", message: "cnf.jwk is missing")
    }
    if cnf["d"] != nil || cnf["p"] != nil || cnf["q"] != nil {
        throw WalletError(code: "invalid_proof", message: "cnf.jwk must be a public key")
    }
    guard cnf["pub"]?.string == holder.jwk.pub else {
        throw WalletError(code: "invalid_proof", message: "cnf.jwk does not match the proof key")
    }
    guard claims["sub"]?.string == didJWK(holder.jwk) else {
        throw WalletError(code: "invalid_proof", message: "sub does not match the holder key")
    }
    guard let binding = claims["holder_binding"]?.string, binding == "hardware" || binding == "software" else {
        throw WalletError(code: "bad_holder_binding", message: "holder_binding must be hardware or software")
    }
    guard let exp = try claims["exp"]?.int(), exp > now else {
        throw WalletError(code: "expired", message: "credential is expired")
    }
    guard let jti = claims["jti"]?.string, isBatchUUID(jti) else {
        throw WalletError(code: "malformed", message: "jti must be a UUID")
    }
    guard let status = claims["status"]?["status_list"],
          let statusURI = status["uri"]?.string, !statusURI.isEmpty else {
        throw WalletError(code: "malformed", message: "status list uri is missing")
    }
    guard let statusIndex = try status["idx"]?.int() else {
        throw WalletError(code: "malformed", message: "status index is missing")
    }
    guard statusIndex >= 0 else { throw WalletError(code: "malformed", message: "status index is invalid") }
    guard statusListOrigin(statusURI) == issuer else {
        throw WalletError(code: "malformed", message: "status list uri must use the issuer origin")
    }
    return BatchCopy(
        jti: jti,
        holderKeyId: holder.keyId,
        sdJwt: parts.issuerJwt,
        disclosures: parts.disclosures,
        statusURI: statusURI,
        statusIndex: statusIndex,
        revoked: false,
        exp: exp
    )
}

public func disclosureRecord(from disclosure: String) throws -> DisclosureRecord {
    let decoded = try decodeDisclosure(disclosure)
    guard decoded.count == 3, let name = decoded[1].string, !name.isEmpty else {
        throw WalletError(code: "malformed", message: "disclosure claim name is missing")
    }
    return DisclosureRecord(name: name, disclosure: disclosure)
}

public func unusedCopyCount(_ batch: CredentialBatch, now: Int) -> Int {
    let taken = takenJtis(batch)
    return batch.copies.filter { copyIsPresentable($0, now: now) && !taken.contains($0.jti) }.count
}

public func needsRefill(_ batch: CredentialBatch, now: Int) -> Bool {
    batch.revoked || batch.copies.contains(where: { now >= $0.exp }) || unusedCopyCount(batch, now: now) <= batchRefillThreshold
}

public func selectPairwise(batch: inout CredentialBatch, audience: String, now: Int, newAudienceInterval: Int = 0, deleteKeys: (any HolderKeyDeleting)? = nil) throws -> PairwiseSelection {
    if batch.revoked {
        throw WalletError(code: "revoked", message: "The batch is revoked.")
    }
    let audience = try verifierAudience(audience)
    let deletionFailure = sweepUnusableCopies(&batch, now: now, deleteKeys: deleteKeys)
    if let jti = batch.assignedAudience[audience], let copy = batch.copies.first(where: { $0.jti == jti }) {
        if copy.statusUnreadable && !copy.revoked && now < copy.exp {
            if let deletionFailure { throw deletionFailure }
            throw WalletError(code: "status_unreadable", message: "The status list for this credential could not be checked.")
        }
        if copyIsPresentable(copy, now: now) {
            if let deletionFailure { throw deletionFailure }
            return PairwiseSelection(jti: jti, needsRefill: needsRefill(batch, now: now))
        }
    }
    let newAudience = batch.assignedAudience[audience] == nil
    if newAudience, newAudienceInterval > 0, batch.lastNewAudienceAt > 0, now - batch.lastNewAudienceAt < newAudienceInterval {
        if let deletionFailure { throw deletionFailure }
        throw WalletError(code: "audience_rate_limited", message: "A new verifier can be added after a short wait.")
    }
    let taken = takenJtis(batch)
    guard let next = batch.copies.first(where: { copyIsPresentable($0, now: now) && !taken.contains($0.jti) }) else {
        if let deletionFailure { throw deletionFailure }
        throw WalletError(code: "batch_exhausted", message: "The identity batch needs a refill.")
    }
    batch.assignedAudience[audience] = next.jti
    rememberAssignedJti(&batch, next.jti)
    if newAudience {
        batch.lastNewAudienceAt = now
    }
    if let deletionFailure { throw deletionFailure }
    return PairwiseSelection(jti: next.jti, needsRefill: needsRefill(batch, now: now))
}

public func markBatchRevoked(_ batch: inout CredentialBatch, keys: (any HolderKeyDeleting)? = nil) throws {
    batch.revoked = true
    var failure: WalletError?
    for index in batch.copies.indices {
        batch.copies[index].revoked = true
        rememberAssignedJti(&batch, batch.copies[index].jti)
        if let error = deleteHolderKeyReporting(batch.copies[index].holderKeyId, keys) {
            failure = failure ?? error
        }
    }
    if let failure { throw failure }
}

/// Removes expired copies, revoked copies, and copies that were assigned and then replaced.
/// A missing or unreadable status list is left in place. Key deletion failures are reported, and those copies stay burned.
@discardableResult
public func sweepUnusableCopies(_ batch: inout CredentialBatch, now: Int, deleteKeys: (any HolderKeyDeleting)? = nil) -> WalletError? {
    var failure: WalletError?
    var kept: [BatchCopy] = []
    let current = Set(batch.assignedAudience.values)
    for copy in batch.copies {
        let expired = now >= copy.exp
        let superseded = !current.contains(copy.jti) && takenJtis(batch).contains(copy.jti)
        if copy.revoked || expired || superseded {
            rememberAssignedJti(&batch, copy.jti)
            if let error = deleteHolderKeyReporting(copy.holderKeyId, deleteKeys) {
                failure = failure ?? error
            }
            continue
        }
        kept.append(copy)
    }
    batch.copies = kept
    return failure
}

/// A missing entry or a list older than its max age is `notChecked`. That copy stays presentable.
/// A token that fails verification throws, and the caller marks that copy unreadable until the next check.
public func cachedCopyStatus(copy: BatchCopy, cache: [String: StatusCacheEntry], keys: [PublicJWK], now: Int) throws -> CachedCopyStatus {
    guard let entry = cache[copy.statusURI] else { return .notChecked }
    if now - entry.fetchedAt > entry.maxAge { return .notChecked }
    if keys.isEmpty { return .notChecked }
    let checked = try authenticatedStatusList(token: entry.token, uri: copy.statusURI, keys: keys, fetchedAt: entry.fetchedAt, maxAge: entry.maxAge)
    let payload = try decodeJWT(checked.token).payload
    let bits = try payload["status_list"]?["bits"]?.int()
    guard bits == 1 else {
        throw WalletError(code: "status_invalid", message: "status list bits must be 1")
    }
    guard let lst = payload["status_list"]?["lst"]?.string else {
        throw WalletError(code: "malformed", message: "status list lst is missing")
    }
    let bit = try statusBit(lst: lst, index: copy.statusIndex)
    return bit == 1 ? .revoked : .valid
}

public func applyCachedStatus(_ batch: inout CredentialBatch, cache: [String: StatusCacheEntry], keys: [PublicJWK], now: Int, deleteKeys: (any HolderKeyDeleting)? = nil) throws {
    var failure: WalletError?
    for index in batch.copies.indices {
        do {
            let status = try cachedCopyStatus(copy: batch.copies[index], cache: cache, keys: keys, now: now)
            batch.copies[index].statusUnreadable = false
            if status == .revoked {
                batch.copies[index].revoked = true
                rememberAssignedJti(&batch, batch.copies[index].jti)
                if let error = deleteHolderKeyReporting(batch.copies[index].holderKeyId, deleteKeys) {
                    failure = failure ?? error
                }
            }
        } catch {
            batch.copies[index].statusUnreadable = true
        }
    }
    if let failure { throw failure }
}

public struct StatusListFetch: Equatable, Sendable {
    public var uri: String
    public var issuer: String

    public init(uri: String, issuer: String) {
        self.uri = uri
        self.issuer = issuer
    }
}

/// Distinct status-list URLs on stored copies whose origin is that copy's pinned issuer.
/// A URL on any other origin is left out.
public func statusListsForBatches(
    _ batches: [CredentialBatch],
    trust: TrustStore,
    credentialURIs: [(uri: String, issuer: String)] = [],
    indexedURIs: [(uri: String, issuer: String)] = []
) -> [StatusListFetch] {
    let placeholders = placeholderIssuers(trust)
    var seen = Set<String>()
    var fetches: [StatusListFetch] = []
    func add(uri: String, issuer: String) {
        guard let origin = try? issuerOrigin(issuer), !placeholders.contains(origin) else { return }
        guard trust.keysByIssuer[origin]?.isEmpty == false else { return }
        guard seen.insert(uri).inserted, statusListOrigin(uri) == origin else { return }
        fetches.append(StatusListFetch(uri: uri, issuer: origin))
    }
    for (issuer, uri) in trust.statusURIByIssuer {
        add(uri: uri, issuer: issuer)
    }
    for batch in batches {
        for copy in batch.copies {
            add(uri: copy.statusURI, issuer: batch.issuer)
        }
    }
    for item in credentialURIs {
        add(uri: item.uri, issuer: item.issuer)
    }
    for item in indexedURIs {
        add(uri: item.uri, issuer: item.issuer)
    }
    return fetches
}

/// Most status lists read from one index. The issuer opens a new list only when
/// the last one is 80% full, so a real index is far shorter.
public let statusListIndexMaxEntries = 256

/// Parses `GET /statuslists` (`{"issuer", "status_lists": [uri]}`). The index
/// is not signed; every list it names is verified when fetched. Entries that
/// are not https on the issuer's origin, under `/statuslists/`, are dropped.
public func statusListIndexURIs(_ data: Data, issuer: String) throws -> [String] {
    guard let origin = try? issuerOrigin(issuer),
          let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let lists = root["status_lists"] as? [Any] else {
        throw WalletError(code: "malformed", message: "status list index could not be read")
    }
    if let named = root["issuer"] as? String, (try? issuerOrigin(named)) != origin {
        throw WalletError(code: "malformed", message: "status list index names another issuer")
    }
    var seen = Set<String>()
    var uris: [String] = []
    for item in lists {
        guard uris.count < statusListIndexMaxEntries else { break }
        guard let uri = item as? String,
              statusListOrigin(uri) == origin,
              let url = URL(string: uri), url.path.hasPrefix("/statuslists/"),
              url.query == nil, url.fragment == nil,
              seen.insert(uri).inserted else { continue }
        uris.append(uri)
    }
    return uris
}

public func rejectStoredCopies(_ batches: [CredentialBatch]) throws {
    var jtis = Set<String>()
    var slots = Set<String>()
    for batch in batches {
        for copy in batch.copies {
            if !jtis.insert(copy.jti).inserted {
                throw WalletError(code: "duplicate_jti", message: "a credential id is already stored")
            }
            if !slots.insert(copy.statusURI + "\n" + String(copy.statusIndex)).inserted {
                throw WalletError(code: "duplicate_status", message: "a status index is already stored")
            }
        }
    }
}

public func issueIdentityBatch(
    origin: String,
    bearer: String,
    count: Int,
    now: Int,
    vct: String,
    transport: any OpenID4VCITransport,
    trust: TrustStore,
    advertisedBatchSize: Int? = nil,
    deleteKeys: (any HolderKeyDeleting)? = nil,
    makeKey: @Sendable () throws -> (keyId: String, jwk: PublicJWK, signer: HolderSigner)
) async throws -> CredentialBatch {
    let origin = try issuerOrigin(origin)
    let advertised = advertisedBatchSize ?? 1
    let issueCount = min(count, min(advertised, openID4VCIBatchMax))
    try requireBatchCount(issueCount)
    guard !bearer.isEmpty else { throw WalletError(code: "invalid_token", message: "A bearer token is required.") }
    var created: [String] = []
    do {
        let nonceResponse = try await transport.post(path: "/openid4vci/nonce", body: nil, bearer: bearer)
        guard (200..<300).contains(nonceResponse.status) else { throw issuerError(nonceResponse) }
        let nonce = try readIssuerNonce(nonceResponse.body)
        var proofs: [HolderProof] = []
        var seen = Set<String>()
        for _ in 0..<issueCount {
            let made = try makeKey()
            created.append(made.keyId)
            let marker = made.jwk.pub
            if !seen.insert(marker).inserted {
                throw WalletError(code: "duplicate_key", message: "each credential needs its own holder key")
            }
            proofs.append(try openID4VCIProof(keyId: made.keyId, jwk: made.jwk, audience: origin, nonce: nonce, iat: now, signer: made.signer))
        }
        let request = try batchCredentialRequestJSON(proofs: proofs.map(\.jwt))
        let issued = try await transport.post(path: "/openid4vci/credential", body: request, bearer: bearer)
        guard (200..<300).contains(issued.status) else { throw issuerError(issued) }
        return try acceptBatchResponse(
            body: issued.body,
            holders: proofs.map { ProofKey(keyId: $0.keyId, jwk: $0.jwk) },
            trust: trust,
            expectedIssuer: origin,
            expectedVct: vct,
            now: now
        )
    } catch {
        for keyId in created {
            try? deleteKeys?.deleteHolderKey(keyId)
        }
        throw error
    }
}

public func postBatchRevocation(origin: String, batchId: String, bearer: String, transport: any OpenID4VCITransport) async throws {
    _ = try issuerOrigin(origin)
    guard !bearer.isEmpty else { throw WalletError(code: "invalid_token", message: "A bearer token is required.") }
    let path = try batchRevokePath(batchId: batchId)
    let response = try await transport.post(path: path, body: Data("{}".utf8), bearer: bearer)
    guard (200..<300).contains(response.status) else { throw issuerError(response) }
    let object = try jsonObject(response.body)
    guard object["batch_id"] as? String == batchId, object["status"] as? String == "revoked" else {
        throw WalletError(code: "malformed", message: "revocation response is invalid")
    }
}

public func encodeCredentialBatches(_ batches: [CredentialBatch]) throws -> Data {
    let rows: [[String: Any]] = batches.map { batch in
        [
            "batchId": batch.batchId,
            "issuer": batch.issuer,
            "vct": batch.vct,
            "revoked": batch.revoked,
            "lastNewAudienceAt": batch.lastNewAudienceAt,
            "assignedAudience": batch.assignedAudience,
            "assignedJtis": batch.assignedJtis,
            "copies": batch.copies.map { copy in
                [
                    "jti": copy.jti,
                    "holderKeyId": copy.holderKeyId,
                    "sdJwt": copy.sdJwt,
                    "disclosures": copy.disclosures,
                    "statusURI": copy.statusURI,
                    "statusIndex": copy.statusIndex,
                    "revoked": copy.revoked,
                    "exp": copy.exp,
                ] as [String: Any]
            },
        ]
    }
    return try JSONSerialization.data(withJSONObject: rows)
}

public func decodeCredentialBatches(_ data: Data) throws -> [CredentialBatch] {
    guard let rows = try JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
        throw WalletError(code: "malformed", message: "stored batches could not be read")
    }
    return try rows.map { row in
        guard let batchId = row["batchId"] as? String,
              let issuer = row["issuer"] as? String,
              let vct = row["vct"] as? String,
              let revoked = row["revoked"] as? Bool,
              let assigned = row["assignedAudience"] as? [String: String],
              let copies = row["copies"] as? [[String: Any]] else {
            throw WalletError(code: "malformed", message: "stored batch is invalid")
        }
        return CredentialBatch(
            batchId: batchId,
            issuer: issuer,
            vct: vct,
            copies: try copies.map { copy in
                guard let jti = copy["jti"] as? String,
                      let holderKeyId = copy["holderKeyId"] as? String,
                      let sdJwt = copy["sdJwt"] as? String,
                      let disclosures = copy["disclosures"] as? [String],
                      let statusURI = copy["statusURI"] as? String,
                      let statusIndex = copy["statusIndex"] as? Int,
                      let copyRevoked = copy["revoked"] as? Bool else {
                    throw WalletError(code: "malformed", message: "stored credential copy is invalid")
                }
                let exp = copy["exp"] as? Int ?? 0
                return BatchCopy(
                    jti: jti,
                    holderKeyId: holderKeyId,
                    sdJwt: sdJwt,
                    disclosures: disclosures,
                    statusURI: statusURI,
                    statusIndex: statusIndex,
                    revoked: copyRevoked,
                    exp: exp
                )
            },
            assignedAudience: assigned,
            assignedJtis: storedAssignedJtis(row["assignedJtis"] as? [String], assigned: assigned),
            revoked: revoked,
            lastNewAudienceAt: row["lastNewAudienceAt"] as? Int ?? 0
        )
    }
}

/// Reads `batch_credential_issuance.batch_size`. A missing object or field means 1. Above 20 is capped.
public func batchSizeFromIssuerMetadata(_ data: Data) throws -> Int {
    let json = try parseJSON(data)
    guard case .object = json else {
        throw WalletError(code: "malformed", message: "issuer metadata is not an object")
    }
    guard let batch = json["batch_credential_issuance"] else { return 1 }
    guard case .object = batch else {
        throw WalletError(code: "malformed", message: "batch_credential_issuance is not an object")
    }
    guard let size = batch["batch_size"] else { return 1 }
    let value = try size.int()
    if value < 1 {
        throw WalletError(code: "malformed", message: "batch_size must be at least 1")
    }
    return min(value, openID4VCIBatchMax)
}

private func requireBatchCount(_ count: Int) throws {
    if count > openID4VCIBatchMax {
        throw WalletError(code: "batch_too_large", message: "a batch can contain at most \(openID4VCIBatchMax) credentials")
    }
    if count < 1 {
        throw WalletError(code: "malformed", message: "a batch needs at least one credential")
    }
}

private func requireNonce(_ nonce: String) throws {
    guard (16...128).contains(nonce.count), !nonce.contains(" ") else {
        throw WalletError(code: "invalid_nonce", message: "nonce length must be 16 to 128")
    }
}

private func rejectDuplicateKeys(_ keys: [PublicJWK]) throws {
    var seen = Set<String>()
    for key in keys {
        if !seen.insert(key.pub).inserted {
            throw WalletError(code: "duplicate_key", message: "each credential needs its own holder key")
        }
    }
}

private func copyIsPresentable(_ copy: BatchCopy, now: Int) -> Bool {
    !copy.revoked && !copy.statusUnreadable && now < copy.exp
}

private func takenJtis(_ batch: CredentialBatch) -> Set<String> {
    Set(batch.assignedJtis).union(batch.assignedAudience.values)
}

private func rememberAssignedJti(_ batch: inout CredentialBatch, _ jti: String) {
    if !batch.assignedJtis.contains(jti) {
        batch.assignedJtis.append(jti)
        batch.assignedJtis.sort()
    }
}

private func storedAssignedJtis(_ stored: [String]?, assigned: [String: String]) -> [String] {
    var seen = Set(stored ?? [])
    for jti in assigned.values {
        seen.insert(jti)
    }
    return seen.sorted()
}

private func deleteHolderKeyReporting(_ keyId: String, _ deleteKeys: (any HolderKeyDeleting)?) -> WalletError? {
    do {
        try deleteKeys?.deleteHolderKey(keyId)
        return nil
    } catch let error as WalletError {
        return error
    } catch {
        return WalletError(code: "keychain", message: "could not delete the holder key")
    }
}

private func hasPublicMLDSA65(_ key: PublicJWK) -> Bool {
    guard let pub = Data(base64URLEncoded: key.pub) else { return false }
    return pub.count == Last1OAuthJOSE.mlDSA65PublicKeyByteCount
}

private func placeholderIssuers(_ trust: TrustStore) -> Set<String> {
    Set(trust.placeholders.compactMap { try? issuerOrigin($0) })
}

public func statusListOrigin(_ uri: String) -> String? {
    guard let url = URL(string: uri), url.scheme == "https", let host = url.host, !host.isEmpty else { return nil }
    if url.user != nil || url.password != nil { return nil }
    if let port = url.port { return "https://\(host):\(port)" }
    return "https://\(host)"
}

private func verifierAudience(_ audience: String) throws -> String {
    guard !audience.isEmpty, audience.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else {
        throw WalletError(code: "malformed", message: "verifier audience is invalid")
    }
    return audience
}

private func proofJWK(_ value: JSON?) throws -> PublicJWK {
    guard let value, case .object(let pairs) = value else {
        throw WalletError(code: "invalid_proof", message: "proof jwk is missing")
    }
    let privateMembers: Set<String> = ["d", "p", "q", "dp", "dq", "qi", "k", "priv"]
    let names = pairs.map(\.0)
    if names.contains(where: { privateMembers.contains($0) }) {
        throw WalletError(code: "invalid_proof", message: "proof jwk must be a public key")
    }
    let allowed: Set<String> = ["kty", "alg", "pub"]
    guard names.allSatisfy({ allowed.contains($0) }), Set(names) == allowed else {
        throw WalletError(code: "invalid_proof", message: "proof jwk must be an ML-DSA-65 AKP public key")
    }
    guard value["kty"]?.string == "AKP", value["alg"]?.string == Last1OAuthJOSE.mlDSA65,
          let pub = value["pub"]?.string else {
        throw WalletError(code: "invalid_proof", message: "proof jwk must be an ML-DSA-65 AKP public key")
    }
    guard let pubBytes = Data(base64URLEncoded: pub), pubBytes.count == Last1OAuthJOSE.mlDSA65PublicKeyByteCount else {
        throw WalletError(code: "invalid_proof", message: "proof jwk pub must be 1952 bytes")
    }
    return PublicJWK(pub: pub)
}

private func isBatchUUID(_ value: String) -> Bool {
    UUID(uuidString: value) != nil
}

private func jsonObject(_ data: Data) throws -> [String: Any] {
    guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        throw WalletError(code: "malformed", message: "issuer response must be a JSON object")
    }
    return object
}

private func issuerError(_ response: OpenID4VCIResponse) -> WalletError {
    if let object = try? JSONSerialization.jsonObject(with: response.body) as? [String: Any],
       let code = object["code"] as? String, !code.isEmpty {
        let message = (object["error_description"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? code
        return WalletError(code: code, message: message)
    }
    return WalletError(code: "server_error", message: "issuer returned \(response.status)")
}
