import Foundation

/// Last1 ID wallet-approval QR and binding. Completing a session
/// still needs a Secure Enclave ML-DSA-65 signature in the iOS app.
public let walletApprovalTyp = "last1id-wallet-approval-v1"
public let walletApprovalScheme = "last1id"
public let walletApprovalHost = "wallet-approval"
public let walletApprovalCoseAlg = -49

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
    guard url.scheme?.lowercased() == walletApprovalScheme else { return false }
    if url.host?.lowercased() == walletApprovalHost { return true }
    return url.path.lowercased().contains("wallet-approval")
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
    var object: [String: Any] = [
        "public_key": body.publicKey,
        "signature": body.signature,
        "cose_alg": body.coseAlg,
        "device_name": body.deviceName,
    ]
    if let identityId = body.identityId, !identityId.isEmpty {
        object["identity_id"] = identityId
    }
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
