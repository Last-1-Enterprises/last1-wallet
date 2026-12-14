import Foundation

/// Last1 ID wallet-approval QR and binding. The iOS app signs the binding
/// with the ML-DSA-65 passkey it linked to the person's Last1 ID.
public let walletApprovalTyp = "last1id-wallet-approval-v1"
public let walletApprovalScheme = "last1id"
public let walletApprovalHost = "wallet-approval"
public let walletApprovalCoseAlg = -49
/// Universal link last1.id offers on a phone, which cannot scan its own screen.
public let walletApprovalAppLinkHost = "wallet.last1.id"
public let walletApprovalAppLinkPath = "/approve"
public let walletPasskeyLinkTyp = "last1id-wallet-passkey-link-v1"
public let walletApprovalPurposes: Set<String> = ["sign_in", "re_enroll_passkey", "sensitive_action"]

public struct WalletApprovalScan: Equatable, Sendable {
    public var url: URL
    public var issuer: String?
    public var session: String?
    public var challenge: String?
    public var purpose: String?
    public var alg: String?
    public var coseAlg: Int?
    public var expiresAt: String?

    public init(url: URL) {
        let items = walletApprovalQueryItems(url.absoluteString)
        self.url = url
        self.issuer = firstWalletApprovalQuery(items, names: ["issuer"])
        self.session = firstWalletApprovalQuery(items, names: ["session", "session_id"])
        self.challenge = firstWalletApprovalQuery(items, names: ["challenge"])
        self.purpose = firstWalletApprovalQuery(items, names: ["purpose"])
        self.alg = firstWalletApprovalQuery(items, names: ["alg"])
        if let raw = firstWalletApprovalQuery(items, names: ["cose_alg"]), let value = Int(raw) {
            self.coseAlg = value
        } else {
            self.coseAlg = nil
        }
        self.expiresAt = firstWalletApprovalQuery(items, names: ["expires_at"])
    }
}

/// UTF-8 binding last1.id verifies. Four newline-separated fields after the
/// type line. No trailing newline after `purpose`.
public func walletApprovalBinding(issuer: String, session: String, challenge: String, purpose: String) -> String {
    [
        walletApprovalTyp,
        "issuer=\(issuer)",
        "session=\(session)",
        "challenge=\(challenge)",
        "purpose=\(purpose)",
    ].joined(separator: "\n")
}

public func isWalletApprovalURL(_ url: URL) -> Bool {
    if isWalletApprovalAppLink(url) { return true }
    guard url.scheme?.lowercased() == walletApprovalScheme else { return false }
    if url.host?.lowercased() == walletApprovalHost { return true }
    return url.path.lowercased().contains("wallet-approval")
}

/// `https://wallet.last1.id/approve?...`, the same query as the QR.
public func isWalletApprovalAppLink(_ url: URL) -> Bool {
    url.scheme?.lowercased() == "https"
        && url.host?.lowercased() == walletApprovalAppLinkHost
        && url.path == walletApprovalAppLinkPath
}

/// A scanned approval the wallet is willing to sign.
public struct WalletApprovalRequest: Equatable, Sendable {
    public var issuer: String
    public var session: String
    public var challenge: String
    public var purpose: String
    public var expiresAt: Date?

    /// The text the person sees before approving.
    public var title: String {
        switch purpose {
        case "sign_in": return "Sign in to Last1 ID?"
        case "re_enroll_passkey": return "Sign in to Last1 ID and update your passkey?"
        default: return "Approve this Last1 ID action?"
        }
    }

    public var binding: String {
        walletApprovalBinding(issuer: issuer, session: session, challenge: challenge, purpose: purpose)
    }
}

extension WalletApprovalScan {
    /// Checks the code is for auth.last1.id, ML-DSA-65, a known purpose,
    /// and not expired. Anything else is refused before Face ID is asked.
    public func request(now: Date = Date()) throws -> WalletApprovalRequest {
        guard let issuer, try issuerOrigin(issuer) == Last1OAuthClient.issuer else {
            throw WalletError(code: "issuer", message: "This code is not from Last1 ID.")
        }
        guard let session, !session.isEmpty, session.allSatisfy({ $0.isHexDigit || $0 == "-" }),
              let challenge, !challenge.isEmpty,
              let purpose, walletApprovalPurposes.contains(purpose) else {
            throw WalletError(code: "malformed", message: "This Last1 ID code is incomplete.")
        }
        if let alg, alg != Last1OAuthJOSE.mlDSA65 {
            throw WalletError(code: "alg", message: "This Last1 ID code asks for a key this wallet does not use.")
        }
        if let coseAlg, coseAlg != walletApprovalCoseAlg {
            throw WalletError(code: "alg", message: "This Last1 ID code asks for a key this wallet does not use.")
        }
        var expires: Date?
        if let expiresAt {
            let formatter = ISO8601DateFormatter()
            formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            expires = formatter.date(from: expiresAt) ?? ISO8601DateFormatter().date(from: expiresAt)
            if let expires, expires <= now {
                throw WalletError(code: "expired", message: "This code expired. Start again on the website.")
            }
        }
        return WalletApprovalRequest(
            issuer: Last1OAuthClient.issuer,
            session: session,
            challenge: challenge,
            purpose: purpose,
            expiresAt: expires
        )
    }
}

/// What the wallet signs to link its passkey to the Last1 ID it is signed in as.
public func walletPasskeyLinkBinding(issuer: String, identityId: String, credentialId: String) -> String {
    [
        walletPasskeyLinkTyp,
        "issuer=\(issuer)",
        "identity=\(identityId)",
        "credential_id=\(credentialId)",
    ].joined(separator: "\n")
}

public func walletPasskeyConfigURL(issuer: String = Last1OAuthClient.issuer) throws -> URL {
    let origin = try issuerOrigin(issuer)
    guard origin == Last1OAuthClient.issuer,
          let url = URL(string: origin + "/api/wallet-approval/passkey-config") else {
        throw WalletError(code: "malformed", message: "Last1 ID address is invalid.")
    }
    return url
}

public func walletPasskeyLinkURL(issuer: String = Last1OAuthClient.issuer) throws -> URL {
    let origin = try issuerOrigin(issuer)
    guard origin == Last1OAuthClient.issuer,
          let url = URL(string: origin + "/api/wallet-approval/passkeys") else {
        throw WalletError(code: "malformed", message: "Last1 ID address is invalid.")
    }
    return url
}

/// `GET /api/wallet-approval/passkey-config`, with the wallet's bearer.
public struct WalletPasskeyConfig: Equatable, Sendable {
    public var rpID: String
    public var identityId: String?

    public init(json: Data) throws {
        guard let object = try JSONSerialization.jsonObject(with: json) as? [String: Any],
              let rpID = object["rp_id"] as? String, !rpID.isEmpty,
              (object["cose_alg"] as? Int) == walletApprovalCoseAlg else {
            throw WalletError(code: "malformed", message: "Last1 ID passkey settings could not be read.")
        }
        self.rpID = rpID
        let identity = object["identity_id"] as? String
        self.identityId = (identity?.isEmpty ?? true) ? nil : identity
    }
}

public func walletPasskeyLinkJSON(credentialId: String, publicKey: String, signature: String, deviceName: String) throws -> Data {
    try JSONSerialization.data(withJSONObject: [
        "credential_id": credentialId,
        "public_key": publicKey,
        "signature": signature,
        "device_name": deviceName,
    ], options: [.sortedKeys])
}

public struct WalletApprovalCompleteBody: Equatable, Sendable {
    public var publicKey: String
    public var signature: String
    public var coseAlg: Int
    public var identityId: String?
    public var deviceName: String

    public init(
        publicKey: String,
        signature: String,
        coseAlg: Int = walletApprovalCoseAlg,
        identityId: String? = nil,
        deviceName: String = "Last1 app"
    ) {
        self.publicKey = publicKey
        self.signature = signature
        self.coseAlg = coseAlg
        self.identityId = identityId
        self.deviceName = deviceName
    }
}

public func walletApprovalCompleteURL(issuer: String = Last1OAuthClient.issuer, session: String) throws -> URL {
    let origin = try issuerOrigin(issuer)
    guard origin == Last1OAuthClient.issuer,
          !session.isEmpty,
          session.allSatisfy({ $0.isHexDigit || $0 == "-" }),
          let url = URL(string: origin + "/api/wallet-approval/sessions/\(session)/complete") else {
        throw WalletError(code: "malformed", message: "Wallet approval session is invalid.")
    }
    return url
}

public func walletApprovalCompleteJSON(_ body: WalletApprovalCompleteBody) throws -> Data {
    let object: [String: Any] = [
        "public_key": body.publicKey,
        "signature": body.signature,
        "cose_alg": body.coseAlg,
        "device_name": body.deviceName,
    ]
    // identity_id is never sent: last1.id takes the account from the
    // wallet's linked passkey or its sign-in token, never from the body.
    return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
}

func walletApprovalQueryItems(_ text: String) -> [URLQueryItem] {
    let withoutFragment: Substring
    if let hash = text.firstIndex(of: "#") {
        withoutFragment = text[..<hash]
    } else {
        withoutFragment = text[...]
    }
    guard let queryStart = withoutFragment.firstIndex(of: "?") else { return [] }
    let query = withoutFragment[withoutFragment.index(after: queryStart)...]
    var items: [URLQueryItem] = []
    for pair in query.split(separator: "&", omittingEmptySubsequences: false) {
        let pieces = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        let name = (String(pieces[0]).removingPercentEncoding ?? String(pieces[0]))
        let value = pieces.count == 2 ? (String(pieces[1]).removingPercentEncoding ?? String(pieces[1])) : ""
        items.append(URLQueryItem(name: name, value: value))
    }
    return items
}

func firstWalletApprovalQuery(_ items: [URLQueryItem], names: [String]) -> String? {
    let wanted = Set(names.map { $0.lowercased() })
    for item in items {
        if wanted.contains(item.name.lowercased()), let value = item.value, !value.isEmpty {
            return value
        }
    }
    return nil
}
