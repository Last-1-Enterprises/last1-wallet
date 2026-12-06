import Foundation
import Security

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

public struct RS256JWK: Equatable, Sendable {
    public var kid: String
    public var n: String
    public var e: String

    public init(kid: String, n: String, e: String) {
        self.kid = kid
        self.n = n
        self.e = e
    }
}

public struct VerifiedIDToken: Equatable, Sendable {
    public var subject: String
}

public let issuerKeyUnpinnedMessage = "Please update Last1 Wallet"

/// RS256 id_token check. The signature is verified with the live JWKS key.
/// The `kid` must be pinned for this issuer, and that live key's RFC 7638
/// thumbprint must equal the pin. An unknown kid, or a known kid whose live
/// key does not match the pin, fails closed with `issuer_key_unpinned`.
public func verifyIDToken(
    _ token: String,
    pins: [PinnedOAuthJWK],
    jwks: [RS256JWK],
    issuer: String,
    audience: String,
    nonce: String,
    now: Int
) throws -> VerifiedIDToken {
    let decoded = try decodeJWT(token)
    guard decoded.header["alg"]?.string == "RS256" else {
        throw WalletError(code: "alg_invalid", message: "Sign-in could not be completed.")
    }
    guard let kid = decoded.header["kid"]?.string, !kid.isEmpty else {
        throw WalletError(code: "issuer_key_unpinned", message: issuerKeyUnpinnedMessage)
    }
    let pinned = pins.filter { $0.iss == issuer && $0.kid == kid }
    guard !pinned.isEmpty else {
        throw WalletError(code: "issuer_key_unpinned", message: issuerKeyUnpinnedMessage)
    }
    guard let jwk = jwks.first(where: { $0.kid == kid }) else {
        throw WalletError(code: "issuer_key_unavailable", message: "Sign-in could not be completed.")
    }
    let thumbprint = rsaJwkThumbprint(n: jwk.n, e: jwk.e)
    guard pinned.contains(where: { $0.thumbprint == thumbprint }) else {
        throw WalletError(code: "issuer_key_unpinned", message: issuerKeyUnpinnedMessage)
    }
    guard let key = rs256PublicKey(n: jwk.n, e: jwk.e),
          SecKeyVerifySignature(
            key,
            .rsaSignatureMessagePKCS1v15SHA256,
            Data(decoded.signingInput.utf8) as CFData,
            decoded.signature as CFData,
            nil
          ) else {
        throw WalletError(code: "signature_invalid", message: "Sign-in could not be completed.")
    }
    guard decoded.payload["iss"]?.string == issuer else {
        throw WalletError(code: "iss_invalid", message: "Sign-in could not be completed.")
    }
    guard audienceMatches(decoded.payload["aud"], audience) else {
        throw WalletError(code: "aud_invalid", message: "Sign-in could not be completed.")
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
    return VerifiedIDToken(subject: subject)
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

public func rs256JWKs(from data: Data) throws -> [RS256JWK] {
    guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
          let keys = root["keys"] as? [[String: Any]] else {
        throw WalletError(code: "issuer_key_unavailable", message: "Sign-in could not be completed.")
    }
    return keys.compactMap { row in
        let kty = row["kty"] as? String ?? ""
        guard kty == "RSA" else { return nil }
        if let use = row["use"] as? String, use != "sig" { return nil }
        if let alg = row["alg"] as? String, alg != "RS256" { return nil }
        guard let kid = row["kid"] as? String, !kid.isEmpty,
              let n = row["n"] as? String, !n.isEmpty,
              let e = row["e"] as? String, !e.isEmpty else {
            return nil
        }
        return RS256JWK(kid: kid, n: n, e: e)
    }
}

public func fetchRS256JWKS(issuer: String = Last1OAuthClient.issuer, session: URLSession = .shared) async throws -> [RS256JWK] {
    let url = try issuerJWKSURL(issuer: issuer)
    var request = URLRequest(url: url)
    request.httpShouldHandleCookies = false
    let (data, response) = try await session.data(for: request)
    guard let http = response as? HTTPURLResponse, http.statusCode == 200,
          response.url?.scheme == "https",
          response.url?.host == "auth.last1.id" else {
        throw WalletError(code: "issuer_key_unavailable", message: "Sign-in could not be completed.")
    }
    return try rs256JWKs(from: data)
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

func rs256PublicKey(n: String, e: String) -> SecKey? {
    guard let modulus = Data(base64URLEncoded: n), modulus.count >= 256,
          let exponent = Data(base64URLEncoded: e), !exponent.isEmpty, exponent.count <= 8 else {
        return nil
    }
    let pkcs1 = pkcs1RSAPublicKey(modulus: modulus, exponent: exponent)
    let attributes = [
        kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
        kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
    ] as CFDictionary
    return SecKeyCreateWithData(pkcs1 as CFData, attributes, nil)
}

func pkcs1RSAPublicKey(modulus: Data, exponent: Data) -> Data {
    let body = derInteger(modulus) + derInteger(exponent)
    var out = Data([0x30])
    out.append(derLength(body.count))
    out.append(body)
    return out
}

private func derLength(_ count: Int) -> Data {
    if count < 0x80 { return Data([UInt8(count)]) }
    var rest = count
    var bytes = [UInt8]()
    while rest > 0 {
        bytes.insert(UInt8(rest & 0xff), at: 0)
        rest >>= 8
    }
    return Data([0x80 | UInt8(bytes.count)]) + bytes
}

private func derInteger(_ unsigned: Data) -> Data {
    var body = unsigned
    while body.count > 1, body[body.startIndex] == 0 {
        body.removeFirst()
    }
    if body.isEmpty { body = Data([0]) }
    if body[body.startIndex] >= 0x80 {
        body.insert(0, at: body.startIndex)
    }
    var out = Data([0x02])
    out.append(derLength(body.count))
    out.append(body)
    return out
}

@_spi(Testing)
public func pkcs1UnsignedIntegers(_ data: Data) throws -> (n: Data, e: Data) {
    var index = data.startIndex
    func readByte() throws -> UInt8 {
        guard index < data.endIndex else {
            throw WalletError(code: "malformed", message: "DER ended early")
        }
        let byte = data[index]
        index = data.index(after: index)
        return byte
    }
    func readLength() throws -> Int {
        let first = try readByte()
        if first < 0x80 { return Int(first) }
        let count = Int(first & 0x7f)
        guard count > 0, count <= 4 else {
            throw WalletError(code: "malformed", message: "DER length is invalid")
        }
        var length = 0
        for _ in 0..<count {
            length = (length << 8) | Int(try readByte())
        }
        return length
    }
    func readValue(_ tag: UInt8) throws -> Data {
        let actual = try readByte()
        guard actual == tag else {
            throw WalletError(code: "malformed", message: "DER tag is unexpected")
        }
        let length = try readLength()
        let end = data.index(index, offsetBy: length, limitedBy: data.endIndex)
        guard let end else {
            throw WalletError(code: "malformed", message: "DER value is truncated")
        }
        let slice = data[index..<end]
        index = end
        return Data(slice)
    }
    func unsigned(_ raw: Data) -> Data {
        var body = raw
        while body.first == 0, body.count > 1 { body.removeFirst() }
        return body
    }
    guard try readByte() == 0x30 else {
        throw WalletError(code: "malformed", message: "DER tag is unexpected")
    }
    let sequenceLength = try readLength()
    let sequenceEnd = data.index(index, offsetBy: sequenceLength, limitedBy: data.endIndex)
    guard sequenceEnd == data.endIndex else {
        throw WalletError(code: "malformed", message: "DER value is truncated")
    }
    let modulus = unsigned(try readValue(0x02))
    let exponent = unsigned(try readValue(0x02))
    guard index == data.endIndex else {
        throw WalletError(code: "malformed", message: "DER value is truncated")
    }
    return (modulus, exponent)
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
