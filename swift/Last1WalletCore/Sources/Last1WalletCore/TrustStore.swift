import Foundation

/// Pinned OAuth issuer JWK from discovery. `kid` and `thumbprint` are both recorded.
/// For RSA they are not the same string. `thumbprint` is the RFC 7638 SHA-256 of
/// `{"e","kty","n"}` with no whitespace.
public struct PinnedOAuthJWK: Equatable, Sendable {
    public var iss: String
    public var kid: String
    public var thumbprint: String
    public var kty: String
    public var alg: String
    public var use: String
    public var n: String
    public var e: String

    public init(iss: String, kid: String, thumbprint: String, kty: String, alg: String, use: String, n: String, e: String) {
        self.iss = iss
        self.kid = kid
        self.thumbprint = thumbprint
        self.kty = kty
        self.alg = alg
        self.use = use
        self.n = n
        self.e = e
    }
}

/// Pinned issuer keys. A `placeholder` entry is not trusted.
/// Credential keys are P-256 in `issuers`. OAuth signing keys from discovery are `oauth_jwks`.
/// `verifyIDToken` accepts a live JWKS key only when its kid and thumbprint are in `oauth_jwks`.
/// Rotation is documented in `docs/CLIENT_REGISTRATION.md`.
public struct TrustStore: Equatable, Sendable {
    public var keysByIssuer: [String: [PublicJWK]]
    public var statusURIByIssuer: [String: String]
    public var placeholders: [String]
    public var oauthKeys: [PinnedOAuthJWK]

    public init(keysByIssuer: [String: [PublicJWK]] = [:], statusURIByIssuer: [String: String] = [:], placeholders: [String] = [], oauthKeys: [PinnedOAuthJWK] = []) {
        self.keysByIssuer = keysByIssuer
        self.statusURIByIssuer = statusURIByIssuer
        self.placeholders = placeholders
        self.oauthKeys = oauthKeys
    }

    public static func bundled() throws -> TrustStore {
        let url = Bundle.module.url(forResource: "issuers", withExtension: "json")
            ?? Bundle.module.url(forResource: "issuers", withExtension: "json", subdirectory: "Trust")
        guard let url else {
            throw WalletError(code: "malformed", message: "The issuer trust store is missing.")
        }
        return try load(Data(contentsOf: url))
    }

    public static func load(_ data: Data) throws -> TrustStore {
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let rows = root["issuers"] as? [[String: Any]] else {
            throw WalletError(code: "malformed", message: "The issuer trust store could not be read.")
        }
        var store = TrustStore()
        for row in rows {
            guard let iss = row["iss"] as? String, !iss.isEmpty else {
                throw WalletError(code: "malformed", message: "An issuer entry has no iss.")
            }
            let normalized = (try? issuerOrigin(iss)) ?? iss
            if row["placeholder"] as? Bool == true {
                store.placeholders.append(normalized)
                continue
            }
            guard let x = row["x"] as? String, let y = row["y"] as? String, !x.isEmpty, !y.isEmpty else {
                throw WalletError(code: "untrusted_issuer", message: "An issuer entry is missing its key.")
            }
            let kid = (row["kid"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            let jwk = PublicJWK(x: x, y: y, kid: kid)
            _ = try jwk.cryptoKey()
            let thumbprint = (row["thumbprint"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard !thumbprint.isEmpty else {
                throw WalletError(code: "malformed", message: "An issuer key is missing its thumbprint.")
            }
            guard thumbprint == jwkThumbprint(jwk) else {
                throw WalletError(code: "malformed", message: "An issuer key thumbprint does not match the pinned x and y.")
            }
            var keys = store.keysByIssuer[normalized] ?? []
            keys.append(jwk)
            store.keysByIssuer[normalized] = keys
            if let uri = row["statusURI"] as? String, !uri.isEmpty {
                store.statusURIByIssuer[normalized] = uri
            }
        }
        if let oauthRows = root["oauth_jwks"] as? [[String: Any]] {
            var seen = Set<String>()
            for row in oauthRows {
                let pinned = try pinnedOAuthJWK(row)
                let identity = pinned.iss + "\n" + pinned.kid
                guard seen.insert(identity).inserted else {
                    throw WalletError(code: "malformed", message: "An OAuth issuer kid is pinned twice.")
                }
                store.oauthKeys.append(pinned)
            }
        } else if root["oauth_jwks"] != nil {
            throw WalletError(code: "malformed", message: "oauth_jwks must be a list.")
        }
        return store
    }
}

private func pinnedOAuthJWK(_ row: [String: Any]) throws -> PinnedOAuthJWK {
    guard let iss = row["iss"] as? String, !iss.isEmpty else {
        throw WalletError(code: "malformed", message: "An OAuth issuer key has no iss.")
    }
    let normalized = try issuerOrigin(iss)
    guard row["kty"] as? String == "RSA", row["alg"] as? String == "RS256", row["use"] as? String == "sig" else {
        throw WalletError(code: "malformed", message: "An OAuth issuer key must be RSA RS256 with use sig.")
    }
    guard let kid = row["kid"] as? String, !kid.isEmpty, !kid.contains(" "),
          let n = row["n"] as? String, !n.isEmpty,
          let e = row["e"] as? String, !e.isEmpty,
          let thumbprint = row["thumbprint"] as? String, !thumbprint.isEmpty else {
        throw WalletError(code: "malformed", message: "An OAuth issuer key is missing kid, n, e, or thumbprint.")
    }
    guard let modulus = Data(base64URLEncoded: n), modulus.count >= 256,
          let exponent = Data(base64URLEncoded: e), !exponent.isEmpty, exponent.count <= 8 else {
        throw WalletError(code: "malformed", message: "An OAuth issuer modulus or exponent is not a public RSA key.")
    }
    guard thumbprint == rsaJwkThumbprint(n: n, e: e) else {
        throw WalletError(code: "malformed", message: "An OAuth issuer thumbprint does not match the pinned modulus.")
    }
    return PinnedOAuthJWK(iss: normalized, kid: kid, thumbprint: thumbprint, kty: "RSA", alg: "RS256", use: "sig", n: n, e: e)
}
