import Foundation

/// A challenge the verifier creates. The holder binds the key-binding JWT to `nonce` and `aud`.
/// A signed request authenticates `aud`. An unsigned request does not. See `resolveVerifierRequest`.
public struct VerifierRequest: Equatable, Sendable {
    public var nonce: String
    public var aud: String
    public var expiresAt: Int

    public init(nonce: String, aud: String, expiresAt: Int) {
        self.nonce = nonce
        self.aud = aud
        self.expiresAt = expiresAt
    }
}

/// In-memory record of nonces this verifier issued. A nonce can be consumed once, and only before it expires.
public struct VerifierRequestBook: Sendable {
    public let aud: String
    private var expiryByNonce: [String: Int] = [:]
    private var used: Set<String> = []

    public init(aud: String) {
        self.aud = aud
    }

    /// 16 bytes, base64url. Callers that need a stable per-install audience can store one of these.
    public static func randomIdentifier() -> String {
        PresentationQR.freshNonce()
    }

    public mutating func issue(now: Int, lifetimeSeconds: Int = PresentationQR.lifetimeSeconds) -> VerifierRequest {
        let nonce = PresentationQR.freshNonce()
        let expiresAt = now + lifetimeSeconds
        expiryByNonce[nonce] = expiresAt
        return VerifierRequest(nonce: nonce, aud: aud, expiresAt: expiresAt)
    }

    /// The nonce was issued, is unused, and `now` is still inside its window. Does not mark it used.
    public func requireOpen(nonce: String, now: Int) throws {
        if used.contains(nonce) {
            throw WalletError(code: "nonce_replay", message: "This nonce was already used.")
        }
        guard let expiresAt = expiryByNonce[nonce] else {
            throw WalletError(code: "nonce_unknown", message: "This verifier did not issue that nonce.")
        }
        if now >= expiresAt {
            throw WalletError(code: "request_expired", message: "The verifier request has expired.")
        }
    }

    /// Marks an open nonce used. A second call for the same nonce is a replay.
    public mutating func consume(nonce: String, now: Int) throws {
        try requireOpen(nonce: nonce, now: now)
        used.insert(nonce)
        expiryByNonce[nonce] = nil
    }
}

public enum VerifierRequestCode {
    /// One QR frame: `L1R1.` plus the base64url JSON request.
    public static func qr(_ request: VerifierRequest) throws -> String {
        "L1R1." + (try payload(request))
    }

    /// Groups of four for typing when the camera is unavailable.
    /// A 16-byte nonce and verifier ID use a short binary form. Anything else uses the QR JSON.
    public static func typed(_ request: VerifierRequest) throws -> String {
        groups(try compact(request) ?? payload(request))
    }

    public static func decode(_ text: String) throws -> VerifierRequest {
        let compact = text.unicodeScalars.filter { !CharacterSet.whitespacesAndNewlines.contains($0) }.map(Character.init)
        var raw = String(compact)
        if raw.hasPrefix("L1R1.") {
            raw.removeFirst("L1R1.".count)
        }
        if let request = decodeCompact(raw) {
            return request
        }
        guard let data = Data(base64URLEncoded: raw),
              let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let nonce = object["nonce"] as? String,
              let aud = object["aud"] as? String,
              let expiresAt = jsonInt(object["exp"]),
              !nonce.isEmpty,
              !aud.isEmpty,
              !aud.contains(" "),
              !nonce.contains(" ") else {
            throw WalletError(code: "malformed", message: "The verifier request could not be read.")
        }
        return VerifierRequest(nonce: nonce, aud: aud, expiresAt: expiresAt)
    }

    /// Version byte, 16-byte nonce, 4-byte expiry, 16-byte verifier ID.
    private static func compact(_ request: VerifierRequest) throws -> String? {
        guard let nonce = Data(base64URLEncoded: request.nonce), nonce.count == 16,
              let aud = Data(base64URLEncoded: request.aud), aud.count == 16,
              request.expiresAt >= 0, request.expiresAt <= Int(UInt32.max) else {
            return nil
        }
        var data = Data([1])
        data.append(nonce)
        var exp = UInt32(request.expiresAt).bigEndian
        withUnsafeBytes(of: &exp) { data.append(contentsOf: $0) }
        data.append(aud)
        return data.base64URLEncodedString()
    }

    private static func decodeCompact(_ raw: String) -> VerifierRequest? {
        guard let data = Data(base64URLEncoded: raw), data.count == 37, data[0] == 1 else { return nil }
        let nonce = data.subdata(in: 1..<17).base64URLEncodedString()
        let exp = data.subdata(in: 17..<21).reduce(0) { ($0 << 8) | Int($1) }
        let aud = data.subdata(in: 21..<37).base64URLEncodedString()
        guard !nonce.isEmpty, !aud.isEmpty else { return nil }
        return VerifierRequest(nonce: nonce, aud: aud, expiresAt: exp)
    }

    private static func payload(_ request: VerifierRequest) throws -> String {
        let object: [String: Any] = [
            "aud": request.aud,
            "exp": request.expiresAt,
            "nonce": request.nonce,
        ]
        let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        return data.base64URLEncodedString()
    }

    private static func groups(_ payload: String) -> String {
        var parts: [String] = []
        var index = payload.startIndex
        while index < payload.endIndex {
            let end = payload.index(index, offsetBy: 4, limitedBy: payload.endIndex) ?? payload.endIndex
            parts.append(String(payload[index..<end]))
            index = end
        }
        return parts.joined(separator: " ")
    }

    private static func jsonInt(_ value: Any?) -> Int? {
        if let number = value as? Int { return number }
        if let number = value as? NSNumber, number.doubleValue.rounded() == number.doubleValue {
            return number.intValue
        }
        return nil
    }
}

/// Pinned verifier keys, keyed by the exact `client_id`. A placeholder is not trusted.
/// A `did:` client id matches only that exact string. This type does not resolve DIDs.
public struct VerifierTrust: Equatable, Sendable {
    public var keysByClient: [String: [PublicJWK]]

    public init(keysByClient: [String: [PublicJWK]] = [:]) {
        self.keysByClient = keysByClient
    }

    public static func bundled() throws -> VerifierTrust {
        let url = Bundle.module.url(forResource: "verifiers", withExtension: "json")
            ?? Bundle.module.url(forResource: "verifiers", withExtension: "json", subdirectory: "Trust")
        guard let url else {
            throw WalletError(code: "malformed", message: "The verifier trust store is missing.")
        }
        return try load(Data(contentsOf: url))
    }

    public static func load(_ data: Data) throws -> VerifierTrust {
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let rows = root["verifiers"] as? [[String: Any]] else {
            throw WalletError(code: "malformed", message: "The verifier trust store could not be read.")
        }
        var trust = VerifierTrust()
        for row in rows {
            guard let clientID = row["client_id"] as? String, !clientID.isEmpty else {
                throw WalletError(code: "malformed", message: "A verifier entry has no client_id.")
            }
            if row["placeholder"] as? Bool == true { continue }
            guard let x = row["x"] as? String, let y = row["y"] as? String, !x.isEmpty, !y.isEmpty else {
                throw WalletError(code: "untrusted_verifier", message: "A verifier entry is missing its key.")
            }
            let kid = (row["kid"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            let jwk = PublicJWK(x: x, y: y, kid: kid)
            _ = try jwk.cryptoKey()
            trust.keysByClient[clientID, default: []].append(jwk)
        }
        return trust
    }
}

/// Unsigned requests stay usable unless `aud` is a pinned `client_id`. A pinned verifier
/// cannot be downgraded to an unsigned request. The holder shows `unsignedWarning` before presenting.
/// A signed request that fails verification is refused. The presentation `aud` is the
/// authenticated `client_id`, and the nonce is the signed nonce. That is the pair
/// Last1 ID puts on the key-binding JWT and checks on verify.
/// The request object's own `aud` is accepted only when it is absent or `walletAudience`
/// (one string, or an array whose only value is that string). Any other audience is refused.
/// `response_uri`, `redirect_uri`, and `response_mode` are refused. This wallet shows a QR
/// and does not post the presentation.
public enum VerifierRequestPolicy {
    public static let unsignedWarning = "Unverified verifier. This request is not signed, so the verifier ID is not authenticated."
    public static let jarType = "oauth-authz-req+jwt"
    public static let walletAudience = "https://self-issued.me/v2"
    public static let clockSkewSeconds = 60
    public static let maxLifetimeSeconds = 10 * 60
}

public struct ResolvedVerifierRequest: Equatable, Sendable {
    public var nonce: String
    public var aud: String
    public var expiresAt: Int
    public var authenticated: Bool
    public var warning: String?

    public init(nonce: String, aud: String, expiresAt: Int, authenticated: Bool, warning: String?) {
        self.nonce = nonce
        self.aud = aud
        self.expiresAt = expiresAt
        self.authenticated = authenticated
        self.warning = warning
    }

    public var request: VerifierRequest {
        VerifierRequest(nonce: nonce, aud: aud, expiresAt: expiresAt)
    }
}

/// A compact JWT is a signed OpenID4VP request object. Anything else is the unsigned `L1R1` code.
public func resolveVerifierRequest(_ text: String, trust: VerifierTrust, now: Int) throws -> ResolvedVerifierRequest {
    let compact = text.unicodeScalars.filter { !CharacterSet.whitespacesAndNewlines.contains($0) }.map(Character.init)
    var raw = String(compact)
    if raw.hasPrefix("L1R1.") {
        raw.removeFirst("L1R1.".count)
    }
    if raw.split(separator: ".").count == 3 {
        return try verifySignedVerifierRequest(raw, trust: trust, now: now)
    }
    let request = try VerifierRequestCode.decode(text)
    if let keys = trust.keysByClient[request.aud], !keys.isEmpty {
        throw WalletError(code: "untrusted_verifier", message: "This verifier is pinned. The request must be signed.")
    }
    return ResolvedVerifierRequest(
        nonce: request.nonce,
        aud: request.aud,
        expiresAt: request.expiresAt,
        authenticated: false,
        warning: VerifierRequestPolicy.unsignedWarning
    )
}

public func verifySignedVerifierRequest(_ token: String, trust: VerifierTrust, now: Int) throws -> ResolvedVerifierRequest {
    let decoded = try decodeJWT(token)
    if decoded.header["x5c"] != nil {
        throw WalletError(code: "untrusted_verifier", message: "This wallet does not accept an x5c certificate chain. Pin the verifier's ES256 key.")
    }
    guard decoded.header["alg"]?.string == "ES256" else {
        throw WalletError(code: "alg_invalid", message: "only ES256 is accepted")
    }
    guard decoded.header["typ"]?.string == VerifierRequestPolicy.jarType else {
        throw WalletError(code: "typ_invalid", message: "expected typ \(VerifierRequestPolicy.jarType)")
    }
    guard let clientID = decoded.payload["client_id"]?.string, !clientID.isEmpty, !clientID.contains(" "),
          let nonce = decoded.payload["nonce"]?.string, !nonce.isEmpty, !nonce.contains(" ") else {
        throw WalletError(code: "malformed", message: "The signed verifier request is missing client_id or nonce.")
    }
    if let issuer = decoded.payload["iss"]?.string, issuer != clientID {
        throw WalletError(code: "iss_mismatch", message: "The signed request iss does not match the verifier.")
    }
    if decoded.payload["iss"] != nil, decoded.payload["iss"]?.string == nil {
        throw WalletError(code: "iss_mismatch", message: "The signed request iss does not match the verifier.")
    }
    try acceptRequestAudience(decoded.payload["aud"])
    for name in ["response_uri", "redirect_uri", "response_mode"] where decoded.payload[name] != nil {
        throw WalletError(code: "response_rejected", message: "This wallet does not use \(name). It shows a presentation QR.")
    }
    if let responseType = decoded.payload["response_type"]?.string, responseType != "vp_token" {
        throw WalletError(code: "malformed", message: "The signed request is not a presentation request.")
    }
    guard let issuedAt = try decoded.payload["iat"]?.int() else {
        throw WalletError(code: "iat_invalid", message: "The signed verifier request has no iat.")
    }
    if issuedAt > now + VerifierRequestPolicy.clockSkewSeconds {
        throw WalletError(code: "iat_invalid", message: "The signed verifier request is issued in the future.")
    }
    if let notBefore = try decoded.payload["nbf"]?.int(), notBefore > now + VerifierRequestPolicy.clockSkewSeconds {
        throw WalletError(code: "nbf_invalid", message: "The signed verifier request is not valid yet.")
    }
    guard let expiresAt = try decoded.payload["exp"]?.int() else {
        throw WalletError(code: "malformed", message: "The signed verifier request has no exp.")
    }
    if now > expiresAt + VerifierRequestPolicy.clockSkewSeconds {
        throw WalletError(code: "request_expired", message: "The verifier request has expired.")
    }
    if expiresAt < issuedAt || expiresAt - issuedAt > VerifierRequestPolicy.maxLifetimeSeconds {
        throw WalletError(code: "request_lifetime", message: "The signed verifier request lifetime is too long.")
    }
    let kid = decoded.header["kid"]?.string
    var keys = trust.keysByClient[clientID] ?? []
    if let kid, !kid.isEmpty {
        keys = keys.filter { $0.kid == kid }
    }
    guard !keys.isEmpty else {
        throw WalletError(code: "untrusted_verifier", message: "This verifier key is not pinned.")
    }
    var verified = false
    for jwk in keys {
        do {
            _ = try verifyJWT(token, key: try jwk.cryptoKey(), typ: VerifierRequestPolicy.jarType)
            verified = true
            break
        } catch {
            continue
        }
    }
    guard verified else {
        throw WalletError(code: "signature_invalid", message: "The verifier request signature did not verify.")
    }
    return ResolvedVerifierRequest(nonce: nonce, aud: clientID, expiresAt: expiresAt, authenticated: true, warning: nil)
}

/// The request object audience is the wallet, when the verifier sets one. It is not the presentation audience.
private func acceptRequestAudience(_ value: JSON?) throws {
    guard let value else { return }
    if let audience = value.string, audience == VerifierRequestPolicy.walletAudience {
        return
    }
    if let values = value.array, values.count == 1, values[0].string == VerifierRequestPolicy.walletAudience {
        return
    }
    throw WalletError(code: "aud_invalid", message: "The signed request audience must be the wallet.")
}
