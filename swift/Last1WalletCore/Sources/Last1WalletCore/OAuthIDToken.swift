import CryptoKit
import Foundation

public struct OAuthPending: Equatable, Sendable {
    public var state: String
    public var verifier: String
    public var nonce: String
    public var redirectURI: String
    public var clientID: String
    public var authorizeURL: URL
}

public enum OAuthCallbackResult: Equatable, Sendable {
    case ignored
    case providerError(String)
    case rejected(String)
    case code(String, OAuthPending)
}

/// One in-flight authorization. The pending record is single-use.
/// A callback with nothing pending is ignored. `state` is compared by SHA-256,
/// so the compare does not stop early when the lengths differ.
public struct OAuthAuthorization {
    public private(set) var pending: OAuthPending?
    var random: (Int) -> Data

    public init(random: ((Int) -> Data)? = nil) {
        self.random = random ?? randomBytes
    }

    public mutating func clear() {
        pending = nil
    }

    public mutating func begin(clientID: String, redirectURI: String = Last1OAuthClient.redirectURI) -> OAuthPending {
        let state = random(32).base64URLEncodedString()
        let verifier = random(32).base64URLEncodedString()
        let nonce = random(32).base64URLEncodedString()
        let challenge = sha256Base64URL(verifier)
        var components = URLComponents(string: Last1OAuthClient.issuer + "/oauth/authorize")!
        components.queryItems = [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: clientID),
            URLQueryItem(name: "redirect_uri", value: redirectURI),
            URLQueryItem(name: "scope", value: Last1OAuthClient.scopeString),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "nonce", value: nonce),
            URLQueryItem(name: "code_challenge", value: challenge),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
        ]
        let started = OAuthPending(
            state: state,
            verifier: verifier,
            nonce: nonce,
            redirectURI: redirectURI,
            clientID: clientID,
            authorizeURL: components.url!
        )
        pending = started
        return started
    }

    public mutating func consume(_ url: URL) -> OAuthCallbackResult {
        guard let pending else { return .ignored }
        guard Last1OAuthClient.isCallback(url) else { return .ignored }
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return .rejected("Sign-in could not be completed.")
        }
        let items = components.queryItems ?? []
        func item(_ name: String) -> String? {
            let value = items.first { $0.name == name }?.value ?? ""
            return value.isEmpty ? nil : value
        }
        let returned = item("state") ?? ""
        guard oauthConstantTimeEqual(returned, pending.state) else {
            return .rejected("Sign-in could not be completed.")
        }
        self.pending = nil
        if let error = item("error") {
            return .providerError(error)
        }
        guard let code = item("code") else {
            return .rejected("Sign-in could not be completed.")
        }
        return .code(code, pending)
    }
}

func oauthConstantTimeEqual(_ left: String, _ right: String) -> Bool {
    timingSafeEqual(sha256Base64URL(left), sha256Base64URL(right))
}

/// Last1 ID OIDC tokens: compact JWS, `alg` `ML-DSA-65`, JWK `kty` `AKP`.
public enum Last1OAuthJOSE {
    public static let mlDSA65 = "ML-DSA-65"
    public static let mlDSA87 = "ML-DSA-87"
    public static let akp = "AKP"
    public static let productionKid = "last1-mldsa65"
    /// RFC 7638 SHA-256 thumbprint of the production AKP JWK (`alg`, `kty`, `pub`).
    public static let productionThumbprint = "jvtvJTxjUefN5iVa5503I61MxuNAtKy7aU5Ahox7ZgU"
    public static let mlDSA65PublicKeyByteCount = 1952
    public static let mlDSA65SignatureByteCount = 3309
    public static let mlDSA87PublicKeyByteCount = 2592
    public static let mlDSA87SignatureByteCount = 4627

    public static let allowedAlgs: Set<String> = [mlDSA65, mlDSA87]

    public static func publicKeyByteCount(alg: String) -> Int? {
        switch alg {
        case mlDSA65: return mlDSA65PublicKeyByteCount
        case mlDSA87: return mlDSA87PublicKeyByteCount
        default: return nil
        }
    }

    public static func signatureByteCount(alg: String) -> Int? {
        switch alg {
        case mlDSA65: return mlDSA65SignatureByteCount
        case mlDSA87: return mlDSA87SignatureByteCount
        default: return nil
        }
    }
}

/// Pinned last1.id OAuth signing key. `pub` is the raw ML-DSA public key, base64url.
/// Verification uses this pin, not a live JWKS fetch.
public struct AKPJWK: Equatable, Sendable {
    public var kid: String
    public var alg: String
    public var pub: String

    public init(kid: String, alg: String, pub: String) {
        self.kid = kid
        self.alg = alg
        self.pub = pub
    }
}

public struct VerifiedIDToken: Equatable, Sendable {
    public var subject: String
    /// Shown so the person can tell which Last1 ID the wallet is signed in as.
    public var email: String?
    public var name: String?

    public init(subject: String, email: String? = nil, name: String? = nil) {
        self.subject = subject
        self.email = email
        self.name = name
    }
}

public let issuerKeyUnpinnedMessage = "Please update Last1 Wallet"

/// ML-DSA id_token check against pinned raw public keys.
/// `alg` must be `ML-DSA-65` or `ML-DSA-87`. The `kid` must be pinned for this
/// issuer, and the pin's raw `pub` is what verifies the signature. RS256, ES256,
/// EdDSA, HS*, and `alg=none` fail closed. An unknown kid fails with `issuer_key_unpinned`.
public func verifyIDToken(
    _ token: String,
    pins: [PinnedOAuthJWK],
    issuer: String,
    audience: String,
    nonce: String,
    now: Int
) throws -> VerifiedIDToken {
    let decoded = try decodeJWT(token)
    if decoded.header["crit"] != nil {
        throw WalletError(code: "alg_invalid", message: "Sign-in could not be completed.")
    }
    guard let alg = decoded.header["alg"]?.string, Last1OAuthJOSE.allowedAlgs.contains(alg) else {
        throw WalletError(code: "alg_invalid", message: "Sign-in could not be completed.")
    }
    guard let kid = decoded.header["kid"]?.string, !kid.isEmpty else {
        throw WalletError(code: "issuer_key_unpinned", message: issuerKeyUnpinnedMessage)
    }
    let pinned = pins.filter { $0.iss == issuer && $0.kid == kid }
    guard !pinned.isEmpty else {
        throw WalletError(code: "issuer_key_unpinned", message: issuerKeyUnpinnedMessage)
    }
    guard let pin = pinned.first(where: { $0.alg == alg && $0.kty == Last1OAuthJOSE.akp }) else {
        throw WalletError(code: "alg_invalid", message: "Sign-in could not be completed.")
    }
    guard let expectedSig = Last1OAuthJOSE.signatureByteCount(alg: alg),
          decoded.signature.count == expectedSig else {
        throw WalletError(code: "signature_invalid", message: "Sign-in could not be completed.")
    }
    guard let pub = Data(base64URLEncoded: pin.pub),
          pub.count == Last1OAuthJOSE.publicKeyByteCount(alg: alg),
          pin.thumbprint == akpJwkThumbprint(alg: pin.alg, pub: pin.pub) else {
        throw WalletError(code: "issuer_key_unpinned", message: issuerKeyUnpinnedMessage)
    }
    do {
        guard try verifyPinnedMLDSA(
            alg: alg,
            publicKey: pub,
            signature: decoded.signature,
            message: Data(decoded.signingInput.utf8)
        ) else {
            throw WalletError(code: "signature_invalid", message: "Sign-in could not be completed.")
        }
    } catch let error as WalletError {
        throw error
    } catch {
        throw WalletError(code: "signature_invalid", message: "Sign-in could not be completed.")
    }
    guard decoded.payload["iss"]?.string == issuer else {
        throw WalletError(code: "iss_invalid", message: "Sign-in could not be completed.")
    }
    guard audienceMatches(decoded.payload["aud"], audience) else {
        throw WalletError(code: "aud_invalid", message: "Sign-in could not be completed.")
    }
    if let tokenType = decoded.payload["token_type"]?.string, tokenType != "id_token" {
        throw WalletError(code: "token_invalid", message: "Sign-in could not be completed.")
    }
    let exp = try claimUnixTime(decoded.payload["exp"])
    let iat = try claimUnixTime(decoded.payload["iat"])
    guard exp > now - 60, iat <= now + 60, iat <= exp else {
        throw WalletError(code: "exp_invalid", message: "Sign-in could not be completed.")
    }
    guard let tokenNonce = decoded.payload["nonce"]?.string, oauthConstantTimeEqual(tokenNonce, nonce) else {
        throw WalletError(code: "nonce_invalid", message: "Sign-in could not be completed.")
    }
    guard let subject = decoded.payload["sub"]?.string, !subject.isEmpty else {
        throw WalletError(code: "malformed", message: "Sign-in could not be completed.")
    }
    let email = decoded.payload["email"]?.string.flatMap { $0.isEmpty ? nil : $0 }
    let name = decoded.payload["name"]?.string.flatMap { $0.isEmpty ? nil : $0 }
    return VerifiedIDToken(subject: subject, email: email, name: name)
}

public func issuerJWKSURL(issuer: String = Last1OAuthClient.issuer) throws -> URL {
    guard let url = URL(string: issuer),
          url.scheme == "https",
          url.host == "auth.last1.id",
          url.path.isEmpty || url.path == "/",
          url.port == nil,
          let jwks = URL(string: "https://auth.last1.id/.well-known/jwks.json") else {
        throw WalletError(code: "issuer_key_unavailable", message: "Sign-in could not be completed.")
    }
    return jwks
}

public func akpJWKs(from data: Data) throws -> [AKPJWK] {
    guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
          let keys = root["keys"] as? [[String: Any]] else {
        throw WalletError(code: "issuer_key_unavailable", message: "Sign-in could not be completed.")
    }
    return keys.compactMap { row in
        let kty = row["kty"] as? String ?? ""
        guard kty == Last1OAuthJOSE.akp else { return nil }
        if let use = row["use"] as? String, use != "sig" { return nil }
        let alg = row["alg"] as? String ?? ""
        guard Last1OAuthJOSE.allowedAlgs.contains(alg) else { return nil }
        guard let kid = row["kid"] as? String, !kid.isEmpty,
              let pub = row["pub"] as? String, !pub.isEmpty,
              let bytes = Data(base64URLEncoded: pub),
              bytes.count == Last1OAuthJOSE.publicKeyByteCount(alg: alg) else {
            return nil
        }
        return AKPJWK(kid: kid, alg: alg, pub: pub)
    }
}

/// Tokens from the authorization-code exchange. The access token is the OpenID4VCI bearer.
/// Neither value is written to disk.
public struct OAuthTokens: Equatable, Sendable {
    public var idToken: String
    public var accessToken: String

    public init(idToken: String, accessToken: String) {
        self.idToken = idToken
        self.accessToken = accessToken
    }
}

public func fetchIDToken(
    tokenEndpoint: URL,
    clientID: String,
    code: String,
    redirectURI: String,
    verifier: String,
    session: URLSession = .shared
) async throws -> String {
    let root = try await exchangeAuthorizationCode(
        tokenEndpoint: tokenEndpoint, clientID: clientID, code: code,
        redirectURI: redirectURI, verifier: verifier, session: session
    )
    guard let idToken = root["id_token"] as? String, !idToken.isEmpty else {
        throw WalletError(code: "token_invalid", message: "Sign-in could not be completed.")
    }
    return idToken
}

/// Same exchange as `fetchIDToken`, and also returns the access token for the credential endpoint.
public func fetchOAuthTokens(
    tokenEndpoint: URL,
    clientID: String,
    code: String,
    redirectURI: String,
    verifier: String,
    session: URLSession = .shared
) async throws -> OAuthTokens {
    let root = try await exchangeAuthorizationCode(
        tokenEndpoint: tokenEndpoint, clientID: clientID, code: code,
        redirectURI: redirectURI, verifier: verifier, session: session
    )
    guard let idToken = root["id_token"] as? String, !idToken.isEmpty,
          let accessToken = root["access_token"] as? String, !accessToken.isEmpty else {
        throw WalletError(code: "token_invalid", message: "Sign-in could not be completed.")
    }
    if let type = root["token_type"] as? String, type.lowercased() != "bearer" {
        throw WalletError(code: "token_invalid", message: "Sign-in could not be completed.")
    }
    return OAuthTokens(idToken: idToken, accessToken: accessToken)
}

private func exchangeAuthorizationCode(
    tokenEndpoint: URL,
    clientID: String,
    code: String,
    redirectURI: String,
    verifier: String,
    session: URLSession
) async throws -> [String: Any] {
    guard tokenEndpoint.scheme == "https", tokenEndpoint.host == "auth.last1.id" else {
        throw WalletError(code: "malformed", message: "Sign-in could not be completed.")
    }
    var request = URLRequest(url: tokenEndpoint)
    request.httpMethod = "POST"
    request.httpShouldHandleCookies = false
    request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    var body = URLComponents()
    body.queryItems = [
        URLQueryItem(name: "grant_type", value: "authorization_code"),
        URLQueryItem(name: "code", value: code),
        URLQueryItem(name: "redirect_uri", value: redirectURI),
        URLQueryItem(name: "client_id", value: clientID),
        URLQueryItem(name: "code_verifier", value: verifier),
    ]
    request.httpBody = body.percentEncodedQuery?.data(using: .utf8)
    let (data, response) = try await session.data(for: request)
    guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode),
          let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        throw WalletError(code: "token_invalid", message: "Sign-in could not be completed.")
    }
    return root
}

func verifyPinnedMLDSA(alg: String, publicKey: Data, signature: Data, message: Data) throws -> Bool {
    guard #available(iOS 26.0, macOS 26.0, *) else {
        throw WalletError(code: "os", message: "Sign-in could not be completed.")
    }
    switch alg {
    case Last1OAuthJOSE.mlDSA65:
        let key = try MLDSA65.PublicKey(rawRepresentation: publicKey)
        return key.isValidSignature(signature, for: message)
    case Last1OAuthJOSE.mlDSA87:
        let key = try MLDSA87.PublicKey(rawRepresentation: publicKey)
        return key.isValidSignature(signature, for: message)
    default:
        return false
    }
}

private func claimUnixTime(_ value: JSON?) throws -> Int {
    do {
        guard let value else {
            throw WalletError(code: "exp_invalid", message: "Sign-in could not be completed.")
        }
        return try value.int()
    } catch {
        throw WalletError(code: "exp_invalid", message: "Sign-in could not be completed.")
    }
}

private func audienceMatches(_ aud: JSON?, _ audience: String) -> Bool {
    if aud?.string == audience { return true }
    if let values = aud?.array, values.contains(where: { $0.string == audience }) { return true }
    return false
}
