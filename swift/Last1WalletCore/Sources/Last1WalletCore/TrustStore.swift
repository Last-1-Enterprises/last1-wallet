import Foundation

/// Pinned OAuth issuer JWK from discovery. `kid` and `thumbprint` are both recorded.
/// For AKP they are not the same string. `thumbprint` is the RFC 7638 SHA-256 of
/// `{"alg","kty","pub"}` with no whitespace. `pub` is the raw ML-DSA public key.
public struct PinnedOAuthJWK: Equatable, Sendable {
    public var iss: String
    public var kid: String
    public var thumbprint: String
    public var kty: String
    public var alg: String
    public var use: String
    public var pub: String

    public init(iss: String, kid: String, thumbprint: String, kty: String, alg: String, use: String, pub: String) {
        self.iss = iss
        self.kid = kid
        self.thumbprint = thumbprint
        self.kty = kty
        self.alg = alg
        self.use = use
        self.pub = pub
    }
}

/// Pinned issuer keys. A `placeholder` entry is not trusted.
/// Credential keys are ML-DSA-65 AKP in `issuers`. OAuth signing keys are `oauth_jwks`.
/// `verifyIDToken` uses the pinned raw ML-DSA public key. It does not fetch JWKS.
/// An `unpublished: true` OAuth row is recorded but not trusted. Production
/// last1.id OAuth is pinned by `pub` and RFC 7638 thumbprint with
/// `unpublished: false`. The noble TEST key is not in this store.
/// Rotation is documented in `docs/CLIENT_REGISTRATION.md`.
public struct TrustStore: Equatable, Sendable {
    public var keysByIssuer: [String: [PublicJWK]]
    public var statusURIByIssuer: [String: String]
    /// The issuer's status list index (`GET /statuslists`), so a verifier can
    /// download every list while online.
    public var statusIndexURIByIssuer: [String: String]
    public var placeholders: [String]
    public var oauthKeys: [PinnedOAuthJWK]
    public var unpublishedOAuthKeys: [PinnedOAuthJWK]

    public init(
        keysByIssuer: [String: [PublicJWK]] = [:],
        statusURIByIssuer: [String: String] = [:],
        statusIndexURIByIssuer: [String: String] = [:],
        placeholders: [String] = [],
        oauthKeys: [PinnedOAuthJWK] = [],
        unpublishedOAuthKeys: [PinnedOAuthJWK] = []
    ) {
        self.keysByIssuer = keysByIssuer
        self.statusURIByIssuer = statusURIByIssuer
        self.statusIndexURIByIssuer = statusIndexURIByIssuer
        self.placeholders = placeholders
        self.oauthKeys = oauthKeys
        self.unpublishedOAuthKeys = unpublishedOAuthKeys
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
            guard let pub = row["pub"] as? String, !pub.isEmpty else {
                throw WalletError(code: "untrusted_issuer", message: "An issuer entry is missing its key.")
            }
            let kid = (row["kid"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            let jwk = PublicJWK(pub: pub, kid: kid)
            _ = try jwk.cryptoKey()
            let thumbprint = (row["thumbprint"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard !thumbprint.isEmpty else {
                throw WalletError(code: "malformed", message: "An issuer key is missing its thumbprint.")
            }
            guard thumbprint == jwkThumbprint(jwk) else {
                throw WalletError(code: "malformed", message: "An issuer key thumbprint does not match the pinned public key.")
            }
            var keys = store.keysByIssuer[normalized] ?? []
            keys.append(jwk)
            store.keysByIssuer[normalized] = keys
            if let uri = row["statusURI"] as? String, !uri.isEmpty {
                store.statusURIByIssuer[normalized] = uri
            }
            if let uri = row["statusIndex"] as? String, !uri.isEmpty {
                guard statusListOrigin(uri) == normalized else {
                    throw WalletError(code: "malformed", message: "A status list index must be https on the issuer's origin.")
                }
                store.statusIndexURIByIssuer[normalized] = uri
            }
        }
        if let oauthRows = root["oauth_jwks"] as? [[String: Any]] {
            var seen = Set<String>()
            for row in oauthRows {
                let unpublished = row["unpublished"] as? Bool == true
                let pinned = try pinnedOAuthJWK(row, unpublished: unpublished)
                let identity = pinned.iss + "\n" + pinned.kid
                guard seen.insert(identity).inserted else {
                    throw WalletError(code: "malformed", message: "An OAuth issuer kid is pinned twice.")
                }
                if unpublished {
                    store.unpublishedOAuthKeys.append(pinned)
                } else {
                    store.oauthKeys.append(pinned)
                }
            }
        } else if root["oauth_jwks"] != nil {
            throw WalletError(code: "malformed", message: "oauth_jwks must be a list.")
        }
        return store
    }
}

private func pinnedOAuthJWK(_ row: [String: Any], unpublished: Bool) throws -> PinnedOAuthJWK {
    guard let iss = row["iss"] as? String, !iss.isEmpty else {
        throw WalletError(code: "malformed", message: "An OAuth issuer key has no iss.")
    }
    let normalized = try issuerOrigin(iss)
    let alg = row["alg"] as? String ?? ""
    guard row["kty"] as? String == Last1OAuthJOSE.akp,
          Last1OAuthJOSE.allowedAlgs.contains(alg),
          row["use"] as? String == "sig" else {
        throw WalletError(code: "malformed", message: "An OAuth issuer key must be AKP with ML-DSA-65 or ML-DSA-87 and use sig.")
    }
    guard let kid = row["kid"] as? String, !kid.isEmpty, !kid.contains(" ") else {
        throw WalletError(code: "malformed", message: "An OAuth issuer key is missing kid, pub, or thumbprint.")
    }
    if unpublished {
        let pub = row["pub"] as? String ?? ""
        let thumbprint = row["thumbprint"] as? String ?? ""
        return PinnedOAuthJWK(
            iss: normalized,
            kid: kid,
            thumbprint: thumbprint,
            kty: Last1OAuthJOSE.akp,
            alg: alg,
            use: "sig",
            pub: pub
        )
    }
    guard let pub = row["pub"] as? String, !pub.isEmpty,
          let thumbprint = row["thumbprint"] as? String, !thumbprint.isEmpty else {
        throw WalletError(code: "malformed", message: "An OAuth issuer key is missing kid, pub, or thumbprint.")
    }
    guard let bytes = Data(base64URLEncoded: pub),
          bytes.count == Last1OAuthJOSE.publicKeyByteCount(alg: alg) else {
        throw WalletError(code: "malformed", message: "An OAuth issuer pub is not a public ML-DSA key.")
    }
    guard thumbprint == akpJwkThumbprint(alg: alg, pub: pub) else {
        throw WalletError(code: "malformed", message: "An OAuth issuer thumbprint does not match the pinned public key.")
    }
    return PinnedOAuthJWK(
        iss: normalized,
        kid: kid,
        thumbprint: thumbprint,
        kty: Last1OAuthJOSE.akp,
        alg: alg,
        use: "sig",
        pub: pub
    )
}
