import CryptoKit
import Foundation

public let maxInflatedStatusBytes = 1_048_576

/// Public AKP JWK for ML-DSA-65.
/// RFC 9964 (formerly draft-ietf-cose-dilithium-11) §3 and §5.
/// Member order for did:jwk is kty, alg, pub. Thumbprint members are alg, kty, pub.
public struct PublicJWK: Equatable, Sendable {
    public var pub: String
    public var kid: String?

    public init(pub: String, kid: String? = nil) {
        self.pub = pub
        self.kid = kid
    }

    /// Raw 1952-byte ML-DSA-65 public key. Callers verify with CryptoKit `MLDSA65.PublicKey`.
    public func cryptoKey() throws -> Data {
        guard let pubBytes = Data(base64URLEncoded: pub), pubBytes.count == Last1OAuthJOSE.mlDSA65PublicKeyByteCount else {
            throw WalletError(code: "alg_invalid", message: "only ML-DSA-65 AKP public JWKs are accepted")
        }
        return pubBytes
    }
}

public func publicJWK(_ key: MLDSA65.PublicKey) -> PublicJWK {
    publicJWK(raw: Data(key.rawRepresentation))
}

public func jwkThumbprint(_ jwk: PublicJWK) -> String {
    akpJwkThumbprint(alg: Last1OAuthJOSE.mlDSA65, pub: jwk.pub)
}

/// RFC 7638 thumbprint for an AKP JWK (RFC 9964). Member order is `alg`, `kty`, `pub`.
public func akpJwkThumbprint(alg: String, pub: String) -> String {
    sha256Base64URL(#"{"alg":"\#(alg)","kty":"AKP","pub":"\#(pub)"}"#)
}

public func didJWK(_ jwk: PublicJWK) -> String {
    let json = #"{"kty":"AKP","alg":"ML-DSA-65","pub":"\#(jwk.pub)"}"#
    return "did:jwk:" + Data(json.utf8).base64URLEncodedString()
}

/// Software ML-DSA-65 key for tests, the simulator, and the cross-language check.
/// Device holder keys are `SecureEnclaveKeyStore`, not this type.
@_spi(Testing)
public struct SoftwareMLDSA65Key: Sendable {
    let key: MLDSA65.PrivateKey

    public init() {
        self.key = try! MLDSA65.PrivateKey()
    }

    public init(seedRepresentation: Data) throws {
        guard seedRepresentation.count == 32 else {
            throw WalletError(code: "malformed", message: "ML-DSA-65 priv must be a 32-byte seed")
        }
        do {
            self.key = try MLDSA65.PrivateKey(seedRepresentation: seedRepresentation, publicKey: nil)
        } catch {
            throw WalletError(code: "malformed", message: "ML-DSA-65 private key is invalid")
        }
    }

    public var seedRepresentation: Data { Data(key.seedRepresentation) }
    public var publicJWK: PublicJWK { Last1WalletCore.publicJWK(key.publicKey) }

    public func sign(_ data: Data) throws -> Data {
        do {
            let signature = try key.signature(for: data)
            let bytes = mldsaSignatureBytes(signature)
            guard bytes.count == Last1OAuthJOSE.mlDSA65SignatureByteCount else {
                throw WalletError(code: "signature_invalid", message: "ML-DSA-65 signatures are \(Last1OAuthJOSE.mlDSA65SignatureByteCount) bytes")
            }
            return bytes
        } catch let error as WalletError {
            throw error
        } catch {
            throw WalletError(code: "signature_invalid", message: "could not sign")
        }
    }
}

/// `last1` checks holder_binding and the Token Status List.
/// `sd-jwt` is the RFC 9901 interoperability profile used by the Appendix A.3 vector.
/// It skips those Last1 checks. A credential that carries `holder_binding` or `status`
/// is rejected with `profile_mismatch`. Do not use it for a Last1 credential.
/// Last1 issuer JWTs must include `kid`. That appendix has no `kid`, so the `sd-jwt`
/// profile accepts a missing `kid` only when the issuer JWKS contains exactly one key.
public enum PresentationProfile: String, Sendable {
    case last1
    case sdJwt = "sd-jwt"
}

/// Signs the KB-JWT bytes. A device passes a closure over `SecureEnclaveKeyStore.sign`.
public struct HolderSigner: Sendable {
    private let signData: @Sendable (Data) throws -> Data

    public init(sign: @escaping @Sendable (Data) throws -> Data) {
        self.signData = sign
    }

    func sign(_ data: Data) throws -> Data {
        try signData(data)
    }
}

public struct StatusCacheEntry: Equatable, Sendable {
    public var token: String
    public var fetchedAt: Int
    public var maxAge: Int

    public init(token: String, fetchedAt: Int, maxAge: Int) {
        self.token = token
        self.fetchedAt = fetchedAt
        self.maxAge = maxAge
    }
}

public struct VerifyOptions: Sendable {
    public var expectedAud: String
    public var expectedNonce: String
    public var expectedVct: String
    public var now: Int
    public var jwksByIssuer: [String: [PublicJWK]]
    public var statusLists: [String: StatusCacheEntry]
    public var offline: Bool
    public var profile: PresentationProfile
    public var session: URLSession
    public var kbMaxAgeSeconds: Int
    public var kbFutureSkewSeconds: Int
    public var nonceReplay: (@Sendable (String) -> Bool)?
    /// Offline only. A cached list past its `ttl` but before its signed `exp`
    /// is still read: a set bit is `revoked`, a clear bit is `valid_as_of`
    /// with the list's age. Without it, such a list is `not_checked`.
    public var acceptListUntilExp: Bool
    /// Test-only. Allows `http://127.0.0.1` and `http://localhost` for a status fetch.
    var allowInsecureLocalhost: Bool

    public init(
        expectedAud: String,
        expectedNonce: String,
        expectedVct: String,
        now: Int,
        jwksByIssuer: [String: [PublicJWK]],
        statusLists: [String: StatusCacheEntry] = [:],
        offline: Bool,
        profile: PresentationProfile = .last1,
        session: URLSession = .shared,
        kbMaxAgeSeconds: Int = 600,
        kbFutureSkewSeconds: Int = 60,
        nonceReplay: (@Sendable (String) -> Bool)? = nil,
        acceptListUntilExp: Bool = false
    ) {
        self.acceptListUntilExp = acceptListUntilExp
        self.expectedAud = expectedAud
        self.expectedNonce = expectedNonce
        self.expectedVct = expectedVct
        self.now = now
        self.jwksByIssuer = jwksByIssuer
        self.statusLists = statusLists
        self.offline = offline
        self.profile = profile
        self.session = session
        self.kbMaxAgeSeconds = kbMaxAgeSeconds
        self.kbFutureSkewSeconds = kbFutureSkewSeconds
        self.nonceReplay = nonceReplay
        self.allowInsecureLocalhost = false
    }
}

public struct VerifyResult: Sendable {
    public var claims: JSON
    public var disclosureCount: Int
    public var holderBinding: String?
    public var status: String
}

public struct DisclosedClaim: Sendable, Equatable {
    public var name: String
    public var value: String

    public init(name: String, value: String) {
        self.name = name
        self.value = value
    }
}

/// Offline verification. `status` is `valid`, `revoked`, `valid_as_of`, or `not_checked`.
/// A stale status list is `not_checked` and still returns the disclosed claims.
/// With `acceptListUntilExp`, a list past `ttl` but before its `exp` gives
/// `valid_as_of` (bit clear, `statusCacheAge` says how old) or `revoked`.
/// This function does not fetch a status list.
public struct OfflinePresentationResult: Sendable {
    public var disclosed: [DisclosedClaim]
    public var holderBinding: String?
    public var status: String
    public var statusCacheAge: Int?
}

struct DecodedJWT {
    var header: JSON
    var payload: JSON
    var signingInput: String
    var signature: Data
}

func decodeJWT(_ token: String) throws -> DecodedJWT {
    let parts = token.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty }) else {
        throw WalletError(code: "malformed", message: "JWT must have three non-empty segments")
    }
    guard let headerData = Data(base64URLEncoded: parts[0]),
          let payloadData = Data(base64URLEncoded: parts[1]),
          let signature = Data(base64URLEncoded: parts[2]) else {
        throw WalletError(code: "malformed", message: "JWT segments are not base64url JSON")
    }
    let header = try parseJSON(headerData)
    let payload = try parseJSON(payloadData)
    guard case .object = header, case .object = payload else {
        throw WalletError(code: "malformed", message: "JWT header and payload must be objects")
    }
    guard let alg = header["alg"]?.string, !alg.isEmpty else {
        throw WalletError(code: "alg_invalid", message: "JWT alg is missing")
    }
    if alg == "none" { throw WalletError(code: "alg_invalid", message: "alg none is rejected") }
    return DecodedJWT(header: header, payload: payload, signingInput: "\(parts[0]).\(parts[1])", signature: signature)
}

func requireCredentialAlg(_ alg: String) throws {
    if alg == "none" { throw WalletError(code: "alg_invalid", message: "alg none is rejected") }
    if alg != Last1OAuthJOSE.mlDSA65 {
        throw WalletError(code: "alg_invalid", message: "only ML-DSA-65 is accepted")
    }
}

func verifyJWT(_ token: String, key: Data, typ: String) throws -> DecodedJWT {
    let decoded = try decodeJWT(token)
    try requireCredentialAlg(decoded.header["alg"]?.string ?? "")
    if decoded.header["typ"]?.string != typ {
        throw WalletError(code: "typ_invalid", message: "expected typ \(typ)")
    }
    guard decoded.signature.count == Last1OAuthJOSE.mlDSA65SignatureByteCount else {
        throw WalletError(code: "signature_invalid", message: "ML-DSA-65 signatures are \(Last1OAuthJOSE.mlDSA65SignatureByteCount) bytes")
    }
    guard key.count == Last1OAuthJOSE.mlDSA65PublicKeyByteCount else {
        throw WalletError(code: "alg_invalid", message: "ML-DSA-65 public keys are \(Last1OAuthJOSE.mlDSA65PublicKeyByteCount) bytes")
    }
    let ok: Bool
    do {
        ok = try verifyPinnedMLDSA(
            alg: Last1OAuthJOSE.mlDSA65,
            publicKey: key,
            signature: decoded.signature,
            message: Data(decoded.signingInput.utf8)
        )
    } catch let error as WalletError {
        throw error
    } catch {
        throw WalletError(code: "signature_invalid", message: "ML-DSA-65 signature did not verify")
    }
    guard ok else {
        throw WalletError(code: "signature_invalid", message: "ML-DSA-65 signature did not verify")
    }
    return decoded
}

func signJWT(header: JSON, payload: JSON, signer: HolderSigner) throws -> String {
    let signingInput = Data(encodeJSON(header).utf8).base64URLEncodedString() + "." + Data(encodeJSON(payload).utf8).base64URLEncodedString()
    let signature = try signer.sign(Data(signingInput.utf8))
    guard signature.count == Last1OAuthJOSE.mlDSA65SignatureByteCount else {
        throw WalletError(code: "signature_invalid", message: "ML-DSA-65 signatures are \(Last1OAuthJOSE.mlDSA65SignatureByteCount) bytes")
    }
    return signingInput + "." + signature.base64URLEncodedString()
}

public func splitPresentation(_ presentation: String) throws -> (issuerJwt: String, disclosures: [String], kbJwt: String?) {
    if presentation.contains(" ") { throw WalletError(code: "malformed", message: "presentation contains whitespace") }
    var parts = presentation.split(separator: "~", omittingEmptySubsequences: false).map(String.init)
    guard parts.count >= 2, parts[0].split(separator: ".").count == 3 else {
        throw WalletError(code: "malformed", message: "presentation is not an SD-JWT")
    }
    let issuer = parts.removeFirst()
    var kb: String?
    if let last = parts.last {
        if last.isEmpty {
            parts.removeLast()
        } else if last.split(separator: ".").count == 3 {
            kb = parts.removeLast()
        }
    }
    if parts.contains(where: { $0.isEmpty || $0.contains(".") }) {
        throw WalletError(code: "malformed", message: "presentation has an empty or invalid disclosure")
    }
    return (issuer, parts, kb)
}

/// Audience and nonce from the key-binding JWT, before its signature is checked.
public func unverifiedKeyBinding(_ presentation: String) throws -> (audience: String, nonce: String) {
    let split = try splitPresentation(presentation)
    guard let kbJwt = split.kbJwt else {
        throw WalletError(code: "malformed", message: "presentation has no key binding")
    }
    let kb = try decodeJWT(kbJwt)
    guard let audience = kb.payload["aud"]?.string, let nonce = kb.payload["nonce"]?.string, !audience.isEmpty, !nonce.isEmpty else {
        throw WalletError(code: "malformed", message: "KB-JWT aud and nonce are required")
    }
    return (audience, nonce)
}

func digestDisclosure(_ disclosure: String) -> String {
    sha256Base64URL(disclosure)
}

func decodeDisclosure(_ disclosure: String) throws -> [JSON] {
    guard let data = Data(base64URLEncoded: disclosure) else {
        throw WalletError(code: "malformed", message: "disclosure is not base64url JSON")
    }
    let parsed = try parseJSON(data)
    guard let array = parsed.array else {
        throw WalletError(code: "malformed", message: "disclosure must be a JSON array")
    }
    return array
}

func sdHashInput(issuerJwt: String, disclosures: [String]) -> String {
    ([issuerJwt] + disclosures + [""]).joined(separator: "~")
}

func reconstructClaims(payload: JSON, disclosures: [String]) throws -> JSON {
    guard case .object = payload else {
        throw WalletError(code: "malformed", message: "SD-JWT payload must be an object")
    }
    var byDigest: [String: [JSON]] = [:]
    for disclosure in disclosures {
        let digest = digestDisclosure(disclosure)
        if byDigest[digest] != nil { throw WalletError(code: "disclosure_mismatch", message: "duplicate disclosure") }
        byDigest[digest] = try decodeDisclosure(disclosure)
    }
    var seen: [String] = []
    try walkDigests(payload, into: &seen)
    for decoded in byDigest.values {
        guard let last = decoded.last else { throw WalletError(code: "malformed", message: "disclosure is empty") }
        try walkDigests(last, into: &seen)
    }
    if Set(seen).count != seen.count { throw WalletError(code: "disclosure_mismatch", message: "digest value is repeated") }
    var used = Set<String>()
    let processed = try processNode(payload, byDigest: byDigest, used: &used)
    if used.count != byDigest.count {
        throw WalletError(code: "disclosure_mismatch", message: "a disclosure was not referenced by any digest")
    }
    guard case .object(let pairs) = processed else {
        throw WalletError(code: "malformed", message: "processed payload must be an object")
    }
    return .object(pairs.filter { $0.0 != "_sd_alg" })
}

private func walkDigests(_ node: JSON, into found: inout [String]) throws {
    switch node {
    case .array(let entries):
        for entry in entries {
            if let digest = ellipsisDigest(entry) {
                found.append(digest)
            } else {
                try walkDigests(entry, into: &found)
            }
        }
    case .object(let pairs):
        if let sd = pairs.first(where: { $0.0 == "_sd" })?.1 {
            guard let values = sd.array else { throw WalletError(code: "malformed", message: "_sd entries must be strings") }
            for value in values {
                guard let digest = value.string else { throw WalletError(code: "malformed", message: "_sd entries must be strings") }
                found.append(digest)
            }
        }
        for (key, value) in pairs where key != "_sd" {
            try walkDigests(value, into: &found)
        }
    default:
        return
    }
}

private func processNode(_ node: JSON, byDigest: [String: [JSON]], used: inout Set<String>) throws -> JSON {
    switch node {
    case .array(let entries):
        var out: [JSON] = []
        for entry in entries {
            if let digest = ellipsisDigest(entry) {
                guard let decoded = try takeDisclosure(digest, byDigest: byDigest, used: &used, expectedLength: 2) else { continue }
                out.append(try processNode(decoded[1], byDigest: byDigest, used: &used))
            } else {
                out.append(try processNode(entry, byDigest: byDigest, used: &used))
            }
        }
        return .array(out)
    case .object(let pairs):
        var out: [(String, JSON)] = []
        for (key, value) in pairs where key != "_sd" && key != "_sd_alg" {
            out.append((key, try processNode(value, byDigest: byDigest, used: &used)))
        }
        if let sd = pairs.first(where: { $0.0 == "_sd" })?.1 {
            guard let digests = sd.array else { throw WalletError(code: "malformed", message: "_sd entries must be strings") }
            for digestValue in digests {
                guard let digest = digestValue.string else { throw WalletError(code: "malformed", message: "_sd entries must be strings") }
                guard let decoded = try takeDisclosure(digest, byDigest: byDigest, used: &used, expectedLength: 3) else { continue }
                guard let name = decoded[1].string, name != "_sd", name != "..." else {
                    throw WalletError(code: "disclosure_mismatch", message: "disclosure claim name is reserved")
                }
                guard case .string = decoded[0] else { throw WalletError(code: "malformed", message: "disclosure salt must be a string") }
                if out.contains(where: { $0.0 == name }) {
                    throw WalletError(code: "disclosure_mismatch", message: "disclosure collides with an existing claim")
                }
                out.append((name, try processNode(decoded[2], byDigest: byDigest, used: &used)))
            }
        }
        return .object(out)
    default:
        return node
    }
}

private func takeDisclosure(_ digest: String, byDigest: [String: [JSON]], used: inout Set<String>, expectedLength: Int) throws -> [JSON]? {
    guard let decoded = byDigest[digest] else { return nil }
    guard decoded.count == expectedLength else {
        throw WalletError(code: "disclosure_mismatch", message: "disclosure has the wrong number of elements")
    }
    used.insert(digest)
    return decoded
}

private func ellipsisDigest(_ json: JSON) -> String? {
    guard case .object(let pairs) = json, pairs.count == 1, pairs[0].0 == "...", let digest = pairs[0].1.string else { return nil }
    return digest
}

public func verifyIssuedSdJwt(sdJwt: String, disclosures: [String], jwksByIssuer: [String: [PublicJWK]], expectedVct: String, now: Int) throws -> JSON {
    let issuerKey = try issuerKey(for: sdJwt, jwksByIssuer: jwksByIssuer, profile: .last1)
    let jwt = try verifyJWT(sdJwt, key: issuerKey.key, typ: "dc+sd-jwt")
    guard jwt.payload["_sd_alg"]?.string == "sha-256" else {
        throw WalletError(code: "alg_invalid", message: "_sd_alg must be sha-256")
    }
    guard jwt.payload["iss"]?.string == issuerKey.issuer else {
        throw WalletError(code: "signature_invalid", message: "iss does not match the JWKS entry")
    }
    guard jwt.payload["cnf"]?["jwk"] != nil else {
        throw WalletError(code: "malformed", message: "cnf.jwk must be in the issuer payload")
    }
    let claims = try reconstructClaims(payload: jwt.payload, disclosures: disclosures)
    guard claims["vct"]?.string == expectedVct else {
        throw WalletError(code: "vct_mismatch", message: "vct does not match the expected credential type")
    }
    try checkTime(claims, now: now)
    return claims
}

public func verifyPresentation(_ presentation: String, options: VerifyOptions) async throws -> VerifyResult {
    let checked = try checkPresentation(presentation, options: options)
    let status = options.profile == .last1 ? try await checkStatus(claims: checked.claims, options: options, issuer: checked.issuerKey) : "not_checked"
    if let nonceReplay = options.nonceReplay, nonceReplay(options.expectedNonce) == false {
        throw WalletError(code: "nonce_replay", message: "nonce was already used")
    }
    return VerifyResult(
        claims: checked.claims,
        disclosureCount: checked.disclosures.count,
        holderBinding: checked.holderBinding,
        status: status
    )
}

public func verifyPresentationOffline(_ presentation: String, options: VerifyOptions) async throws -> OfflinePresentationResult {
    var options = options
    options.offline = true
    let checked = try checkPresentation(presentation, options: options)
    let decision = options.profile == .last1 ? try await readStatus(claims: checked.claims, options: options, issuer: checked.issuerKey) : StatusDecision.notChecked(age: 0)
    if let nonceReplay = options.nonceReplay, nonceReplay(options.expectedNonce) == false {
        throw WalletError(code: "nonce_replay", message: "nonce was already used")
    }
    let status: String
    let age: Int?
    switch decision {
    case .valid(let cacheAge):
        status = "valid"
        age = cacheAge
    case .revoked(let cacheAge):
        status = "revoked"
        age = cacheAge
    case .validAsOf(let cacheAge):
        status = "valid_as_of"
        age = cacheAge
    case .notChecked(let cacheAge):
        status = "not_checked"
        age = cacheAge
    }
    return OfflinePresentationResult(
        disclosed: try disclosedClaims(checked.disclosures),
        holderBinding: checked.holderBinding,
        status: status,
        statusCacheAge: options.profile == .last1 ? age : nil
    )
}

private struct CheckedPresentation {
    var claims: JSON
    var disclosures: [String]
    var issuerKey: Data
    var holderBinding: String?
}

private func checkPresentation(_ presentation: String, options: VerifyOptions) throws -> CheckedPresentation {
    let split = try splitPresentation(presentation)
    guard let kbJwt = split.kbJwt else {
        throw WalletError(code: "key_binding_invalid", message: "key binding JWT is required")
    }
    try rejectSelectiveCnf(split.disclosures)
    let issuerKey = try issuerKey(for: split.issuerJwt, jwksByIssuer: options.jwksByIssuer, profile: options.profile)
    let issuerJwt = try verifyJWT(split.issuerJwt, key: issuerKey.key, typ: "dc+sd-jwt")
    guard issuerJwt.payload["_sd_alg"]?.string == "sha-256" else {
        throw WalletError(code: "alg_invalid", message: "_sd_alg must be sha-256")
    }
    guard issuerJwt.payload["iss"]?.string == issuerKey.issuer else {
        throw WalletError(code: "signature_invalid", message: "iss does not match the JWKS entry")
    }
    guard issuerJwt.payload["cnf"]?["jwk"] != nil else {
        throw WalletError(code: "malformed", message: "cnf.jwk must be in the issuer payload")
    }
    let claims = try reconstructClaims(payload: issuerJwt.payload, disclosures: split.disclosures)
    guard claims["vct"]?.string == options.expectedVct else {
        throw WalletError(code: "vct_mismatch", message: "vct does not match the expected credential type")
    }
    try checkTime(claims, now: options.now)
    let holder = try holderKey(from: claims)
    try verifyKeyBinding(kbJwt: kbJwt, holder: holder, issuerJwt: split.issuerJwt, disclosures: split.disclosures, options: options)
    if options.profile == .sdJwt && (claims["holder_binding"] != nil || claims["status"] != nil) {
        throw WalletError(code: "profile_mismatch", message: "sd-jwt profile cannot verify a Last1 credential")
    }
    let binding = claims["holder_binding"]?.string
    if options.profile == .last1 && binding != "hardware" && binding != "software" {
        throw WalletError(code: "malformed", message: "holder_binding must be hardware or software")
    }
    if options.profile == .last1 {
        guard claims["jti"]?.string?.isEmpty == false else { throw WalletError(code: "malformed", message: "jti must be a string") }
        guard claims["sub"]?.string?.isEmpty == false else { throw WalletError(code: "malformed", message: "sub must be a string") }
    }
    let holderBinding = (binding == "hardware" || binding == "software") ? binding : nil
    return CheckedPresentation(claims: claims, disclosures: split.disclosures, issuerKey: issuerKey.key, holderBinding: holderBinding)
}

private func disclosedClaims(_ disclosures: [String]) throws -> [DisclosedClaim] {
    try disclosures.map { token in
        let decoded = try decodeDisclosure(token)
        guard decoded.count >= 3, let name = decoded[1].string else {
            throw WalletError(code: "malformed", message: "disclosure could not be read")
        }
        return DisclosedClaim(name: name, value: jsonText(decoded[2]))
    }
}

private func jsonText(_ json: JSON) -> String {
    switch json {
    case .string(let value):
        return value
    case .bool(let value):
        return value ? "true" : "false"
    case .number(let value):
        if value.rounded() == value, abs(value) <= Double(Int.max) {
            return String(Int(value))
        }
        return String(value)
    default:
        return encodeJSON(json)
    }
}

private func rejectSelectiveCnf(_ disclosures: [String]) throws {
    for disclosure in disclosures {
        let decoded = try decodeDisclosure(disclosure)
        if decoded.count >= 2, decoded[1].string == "cnf" {
            throw WalletError(code: "malformed", message: "cnf cannot be selectively disclosed")
        }
    }
}

private func issuerKey(for token: String, jwksByIssuer: [String: [PublicJWK]], profile: PresentationProfile) throws -> (key: Data, issuer: String) {
    let unverified = try decodeJWT(token)
    guard let iss = unverified.payload["iss"]?.string, !iss.isEmpty else {
        throw WalletError(code: "malformed", message: "iss must be a string")
    }
    guard let keys = jwksByIssuer[iss], !keys.isEmpty else {
        throw WalletError(code: "cache_miss", message: "issuer JWKS does not contain the credential kid")
    }
    let jwk: PublicJWK
    if let kid = unverified.header["kid"]?.string, !kid.isEmpty {
        guard let found = keys.first(where: { $0.kid == kid }) else {
            throw WalletError(code: "cache_miss", message: "issuer JWKS does not contain the credential kid")
        }
        jwk = found
    } else if profile == .sdJwt, keys.count == 1 {
        jwk = keys[0]
    } else {
        throw WalletError(code: "malformed", message: "issuer JWT kid is required")
    }
    return (try jwk.cryptoKey(), iss)
}

private func holderKey(from claims: JSON) throws -> Data {
    guard let jwk = claims["cnf"]?["jwk"], let pub = jwk["pub"]?.string else {
        throw WalletError(code: "malformed", message: "cnf.jwk is required")
    }
    if jwk["d"] != nil || jwk["priv"] != nil || jwk["kty"]?.string != "AKP" || jwk["alg"]?.string != Last1OAuthJOSE.mlDSA65 {
        throw WalletError(code: "alg_invalid", message: "only ML-DSA-65 AKP public JWKs are accepted")
    }
    return try PublicJWK(pub: pub).cryptoKey()
}

private func checkTime(_ claims: JSON, now: Int) throws {
    let iat = try requiredInt(claims["iat"], name: "iat")
    let exp = try requiredInt(claims["exp"], name: "exp")
    if iat > now + 60 { throw WalletError(code: "iat_in_future", message: "credential iat is in the future") }
    if now >= exp { throw WalletError(code: "expired", message: "credential is expired") }
    if let nbf = claims["nbf"]?.number, Double(now) < nbf {
        throw WalletError(code: "not_yet_valid", message: "credential nbf is in the future")
    }
}

private func verifyKeyBinding(kbJwt: String, holder: Data, issuerJwt: String, disclosures: [String], options: VerifyOptions) throws {
    let kb = try verifyJWT(kbJwt, key: holder, typ: "kb+jwt")
    guard let aud = kb.payload["aud"]?.string else {
        throw WalletError(code: "aud_mismatch", message: "KB-JWT aud must be a single string")
    }
    if aud != options.expectedAud { throw WalletError(code: "aud_mismatch", message: "KB-JWT aud does not match") }
    guard let nonce = kb.payload["nonce"]?.string, nonce == options.expectedNonce else {
        throw WalletError(code: "nonce_mismatch", message: "KB-JWT nonce does not match")
    }
    let iat = try requiredInt(kb.payload["iat"], name: "kb iat")
    if iat > options.now + options.kbFutureSkewSeconds {
        throw WalletError(code: "iat_in_future", message: "KB-JWT iat is in the future")
    }
    if options.now - iat > options.kbMaxAgeSeconds {
        throw WalletError(code: "key_binding_invalid", message: "KB-JWT iat is outside the allowed window")
    }
    let expected = sha256Base64URL(sdHashInput(issuerJwt: issuerJwt, disclosures: disclosures))
    guard let sdHash = kb.payload["sd_hash"]?.string, timingSafeEqual(sdHash, expected) else {
        throw WalletError(code: "sd_hash_mismatch", message: "KB-JWT sd_hash does not match the presentation")
    }
}

private enum StatusDecision {
    case valid(age: Int)
    case revoked(age: Int)
    case validAsOf(age: Int)
    case notChecked(age: Int)
}

private func checkStatus(claims: JSON, options: VerifyOptions, issuer: Data) async throws -> String {
    switch try await readStatus(claims: claims, options: options, issuer: issuer) {
    case .valid:
        return "valid"
    case .revoked:
        throw WalletError(code: "status_revoked", message: "credential status index is invalid")
    case .notChecked, .validAsOf:
        throw WalletError(code: "status_stale", message: "status list is older than its max-age")
    }
}

private func readStatus(claims: JSON, options: VerifyOptions, issuer: Data) async throws -> StatusDecision {
    guard let idx = claims["status"]?["status_list"]?["idx"], let uri = claims["status"]?["status_list"]?["uri"]?.string, !uri.isEmpty else {
        throw WalletError(code: "malformed", message: "status.status_list is required")
    }
    let index = try idx.int()
    guard index >= 0 else { throw WalletError(code: "status_invalid", message: "status index is invalid") }
    var entry = options.statusLists[uri]
    var loadedFromNetwork = false
    if entry == nil {
        if options.offline { throw WalletError(code: "cache_miss", message: "status list is not in the offline cache") }
        entry = try await fetchStatus(uri: uri, session: options.session, now: options.now, allowInsecureLocalhost: options.allowInsecureLocalhost)
        loadedFromNetwork = true
    }
    guard var current = entry else { throw WalletError(code: "cache_miss", message: "status list is not in the offline cache") }
    for _ in 0..<2 {
        let statusJwt = try verifyJWT(current.token, key: issuer, typ: "statuslist+jwt")
        guard statusJwt.payload["sub"]?.string == uri else {
            throw WalletError(code: "status_invalid", message: "status list sub does not match the credential uri")
        }
        let bits = try statusJwt.payload["status_list"]?["bits"]?.int()
        guard bits == 1 else {
            throw WalletError(code: "status_invalid", message: "only 1-bit status lists are accepted")
        }
        guard let lst = statusJwt.payload["status_list"]?["lst"]?.string else {
            throw WalletError(code: "malformed", message: "status list lst is missing")
        }
        let freshness = try signedTTL(statusJwt.payload["ttl"]) ?? current.maxAge
        let stale = options.now - current.fetchedAt > freshness
        let expired = try statusExpired(statusJwt.payload["exp"], now: options.now)
        if (stale || expired) && !options.offline && !loadedFromNetwork {
            current = try await fetchStatus(uri: uri, session: options.session, now: options.now, allowInsecureLocalhost: options.allowInsecureLocalhost)
            loadedFromNetwork = true
            continue
        }
        let age = max(0, options.now - current.fetchedAt)
        if stale && !expired && options.offline && options.acceptListUntilExp {
            let bit = try statusBit(lst: lst, index: index)
            return bit == 1 ? .revoked(age: age) : .validAsOf(age: age)
        }
        if stale || expired { return .notChecked(age: age) }
        let bit = try statusBit(lst: lst, index: index)
        if bit == 1 { return .revoked(age: age) }
        return .valid(age: age)
    }
    throw WalletError(code: "status_stale", message: "status list is older than its max-age")
}

private func statusFetchURL(_ uri: String, allowInsecureLocalhost: Bool) throws -> URL {
    guard let url = URL(string: uri), let scheme = url.scheme?.lowercased(), let host = url.host?.lowercased() else {
        throw WalletError(code: "malformed", message: "status uri is invalid")
    }
    if scheme == "https" { return url }
    let local = host == "localhost" || host == "127.0.0.1"
    if allowInsecureLocalhost && scheme == "http" && local { return url }
    throw WalletError(code: "malformed", message: "status list fetches require https")
}

/// Fetches a status list and checks it against the pinned issuer keys. Call this outside verification.
/// The token's `kid` selects the key. Every matching key is tried. The first key in the list is not assumed.
public func refreshStatusList(uri: String, keys: [PublicJWK], now: Int, session: URLSession = .shared) async throws -> StatusCacheEntry {
    let fetched = try await fetchStatus(uri: uri, session: session, now: now, allowInsecureLocalhost: false)
    return try authenticatedStatusList(token: fetched.token, uri: uri, keys: keys, fetchedAt: fetched.fetchedAt, maxAge: fetched.maxAge)
}

/// Checks a status-list JWT against every pinned key whose `kid` matches the token. A token that fails this check is not a cache entry.
public func authenticatedStatusList(token: String, uri: String, keys: [PublicJWK], fetchedAt: Int, maxAge: Int) throws -> StatusCacheEntry {
    let kid = try decodeJWT(token).header["kid"]?.string
    let matches: [PublicJWK]
    if let kid, !kid.isEmpty {
        matches = keys.filter { $0.kid == kid }
    } else {
        matches = keys
    }
    guard !matches.isEmpty else {
        throw WalletError(code: "cache_miss", message: "issuer JWKS does not contain the status list kid")
    }
    var last: Error?
    for jwk in matches {
        do {
            return try authenticatedStatusList(token: token, uri: uri, key: try jwk.cryptoKey(), fetchedAt: fetchedAt, maxAge: maxAge)
        } catch {
            last = error
        }
    }
    throw last ?? WalletError(code: "signature_invalid", message: "ML-DSA-65 signature did not verify")
}

/// Checks a status-list JWT against one pinned key. A token that fails this check is not a cache entry.
public func authenticatedStatusList(token: String, uri: String, key: Data, fetchedAt: Int, maxAge: Int) throws -> StatusCacheEntry {
    let statusJwt = try verifyJWT(token, key: key, typ: "statuslist+jwt")
    guard statusJwt.payload["sub"]?.string == uri else {
        throw WalletError(code: "status_invalid", message: "status list sub does not match the credential uri")
    }
    return StatusCacheEntry(token: token, fetchedAt: fetchedAt, maxAge: maxAge)
}

private func fetchStatus(uri: String, session: URLSession, now: Int, allowInsecureLocalhost: Bool) async throws -> StatusCacheEntry {
    let url = try statusFetchURL(uri, allowInsecureLocalhost: allowInsecureLocalhost)
    let data: Data
    let response: URLResponse
    do {
        (data, response) = try await session.data(from: url)
    } catch {
        throw WalletError(code: "status_invalid", message: "status list fetch failed")
    }
    guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
        throw WalletError(code: "status_invalid", message: "status list fetch failed")
    }
    guard let token = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines), !token.isEmpty else {
        throw WalletError(code: "malformed", message: "status list response was empty")
    }
    return StatusCacheEntry(token: token, fetchedAt: now, maxAge: maxAge(http.value(forHTTPHeaderField: "Cache-Control")))
}

private func maxAge(_ header: String?) -> Int {
    guard let header else { return 0 }
    for part in header.split(separator: ",") {
        let item = part.trimmingCharacters(in: .whitespaces).lowercased()
        if item.hasPrefix("max-age="), let value = Int(item.dropFirst("max-age=".count)) { return value }
    }
    return 0
}

private func statusExpired(_ value: JSON?, now: Int) throws -> Bool {
    guard let value else { return false }
    return now >= (try value.int())
}

private func signedTTL(_ value: JSON?) throws -> Int? {
    guard let value else { return nil }
    guard let number = value.number, number.isFinite, number > 0, number.rounded() == number else {
        throw WalletError(code: "malformed", message: "status list ttl must be a positive number")
    }
    return Int(number)
}

func statusBit(lst: String, index: Int, maxBytes: Int = maxInflatedStatusBytes) throws -> Int {
    guard let compressed = Data(base64URLEncoded: lst) else {
        throw WalletError(code: "malformed", message: "status list lst is not base64url")
    }
    let inflated = try inflateZlib(compressed, maxBytes: maxBytes)
    let byteIndex = index / 8
    guard index >= 0, byteIndex < inflated.count else {
        throw WalletError(code: "status_invalid", message: "status index is outside the list")
    }
    return Int((inflated[byteIndex] >> (index % 8)) & 1)
}

private func requiredInt(_ value: JSON?, name: String) throws -> Int {
    guard let value else { throw WalletError(code: "malformed", message: "\(name) must be a number") }
    do { return try value.int() } catch {
        throw WalletError(code: "malformed", message: "\(name) must be a number")
    }
}

public struct DisclosureRecord: Equatable, Sendable {
    public var name: String
    public var disclosure: String
    public init(name: String, disclosure: String) {
        self.name = name
        self.disclosure = disclosure
    }
}

public func presentCredential(sdJwt: String, disclosures: [DisclosureRecord], disclose: [String], holder: HolderSigner, aud: String, nonce: String, iat: Int) throws -> String {
    if Set(disclose).count != disclose.count { throw WalletError(code: "malformed", message: "disclose list has a duplicate name") }
    var selected: [String] = []
    for name in disclose {
        guard let found = disclosures.first(where: { $0.name == name }) else {
            throw WalletError(code: "unknown_claim", message: "no disclosure for \(name)")
        }
        selected.append(found.disclosure)
    }
    let hashed = sdHashInput(issuerJwt: sdJwt, disclosures: selected)
    // Claim order is aud, nonce, iat, sd_hash so Last1 ID presentation checks accept the KB-JWT.
    let kb = try signJWT(
        header: .object([("alg", .string("ML-DSA-65")), ("typ", .string("kb+jwt"))]),
        payload: .object([
            ("aud", .string(aud)),
            ("nonce", .string(nonce)),
            ("iat", .number(Double(iat))),
            ("sd_hash", .string(sha256Base64URL(hashed))),
        ]),
        signer: holder
    )
    return hashed + kb
}

public struct IssuedCredential: Sendable {
    public var sdJwt: String
    public var disclosures: [DisclosureRecord]
    public var issuerJWK: PublicJWK
    public var holderJWK: PublicJWK
    public var statusToken: String
    public var statusURI: String
    public var statusIndex: Int
    public var credentialId: String
}

/// Issues one Last1 SD-JWT VC with a software holder key. Used by tests and the cross-language check.
/// Device credentials are created through `SecureEnclaveKeyStore`, not this function.
@_spi(Testing)
public func issueSoftwareCredential(issuer: SoftwareMLDSA65Key, holder: SoftwareMLDSA65Key, iss: String, vct: String, statusURI: String, claims: [(String, JSON)], now: Int, lifetimeSeconds: Int, statusIndex: Int = 0, omitKid: Bool = false, nbf: Int? = nil, revoked: Bool = false, includeHolderBinding: Bool = true, decoyCount: Int = 0, holderPublicJWK: PublicJWK? = nil, credentialId: String? = nil) throws -> IssuedCredential {
    guard statusIndex >= 0 else { throw WalletError(code: "malformed", message: "status index is invalid") }
    let reserved: Set<String> = ["_sd", "_sd_alg", "...", "cnf", "status", "vct", "iss", "iat", "exp", "sub", "jti", "holder_binding"]
    var disclosures: [DisclosureRecord] = []
    var digests: [String] = []
    for (name, value) in claims {
        if reserved.contains(name) { throw WalletError(code: "malformed", message: "claim \(name) cannot be selectively disclosed here") }
        let salt = randomBytes(16).base64URLEncodedString()
        let encoded = encodeJSON(.array([.string(salt), .string(name), value]))
        let disclosure = Data(encoded.utf8).base64URLEncodedString()
        disclosures.append(DisclosureRecord(name: name, disclosure: disclosure))
        digests.append(digestDisclosure(disclosure))
    }
    if decoyCount < 0 { throw WalletError(code: "malformed", message: "decoy count is invalid") }
    for _ in 0..<decoyCount {
        digests.append(randomBytes(32).base64URLEncodedString())
    }
    digests.sort()
    let holderJWK = holderPublicJWK ?? holder.publicJWK
    var issuerJWK = issuer.publicJWK
    issuerJWK.kid = jwkThumbprint(issuerJWK)
    let issuedId = credentialId ?? UUID().uuidString.lowercased()
    var pairs: [(String, JSON)] = [
        ("vct", .string(vct)),
        ("iss", .string(iss)),
        ("sub", .string(didJWK(holderJWK))),
        ("iat", .number(Double(now))),
    ]
    if let nbf {
        pairs.append(("nbf", .number(Double(nbf))))
    }
    pairs.append(contentsOf: [
        ("exp", .number(Double(now + lifetimeSeconds))),
        ("jti", .string(issuedId)),
        ("cnf", .object([("jwk", .object([
            ("kty", .string("AKP")),
            ("alg", .string("ML-DSA-65")),
            ("pub", .string(holderJWK.pub)),
        ]))])),
        ("status", .object([("status_list", .object([
            ("idx", .number(Double(statusIndex))),
            ("uri", .string(statusURI)),
        ]))])),
    ])
    if includeHolderBinding {
        pairs.append(("holder_binding", .string("software")))
    }
    pairs.append(contentsOf: [
        ("_sd_alg", .string("sha-256")),
        ("_sd", .array(digests.map { .string($0) })),
    ])
    let payload = JSON.object(pairs)
    var headerPairs: [(String, JSON)] = [("alg", .string("ML-DSA-65")), ("typ", .string("dc+sd-jwt"))]
    if !omitKid {
        headerPairs.append(("kid", .string(issuerJWK.kid ?? "")))
    }
    let sdJwt = try signJWT(
        header: .object(headerPairs),
        payload: payload,
        signer: HolderSigner { try issuer.sign($0) }
    )
    var packed = Data(repeating: 0, count: (statusIndex / 8) + 1)
    if revoked {
        let byteIndex = statusIndex / 8
        packed[byteIndex] |= UInt8(1 << (statusIndex % 8))
    }
    let lst = try deflateZlib(packed).base64URLEncodedString()
    let ttl = 3600
    let statusToken = try signJWT(
        header: .object([("alg", .string("ML-DSA-65")), ("typ", .string("statuslist+jwt")), ("kid", .string(issuerJWK.kid ?? ""))]),
        payload: .object([
            ("iss", .string(iss)),
            ("sub", .string(statusURI)),
            ("iat", .number(Double(now))),
            ("exp", .number(Double(now + ttl + 86_400))),
            ("ttl", .number(Double(ttl))),
            ("status_list", .object([("bits", .number(1)), ("lst", .string(lst))])),
        ]),
        signer: HolderSigner { try issuer.sign($0) }
    )
    return IssuedCredential(sdJwt: sdJwt, disclosures: disclosures, issuerJWK: issuerJWK, holderJWK: holderJWK, statusToken: statusToken, statusURI: statusURI, statusIndex: statusIndex, credentialId: issuedId)
}
