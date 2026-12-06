import Foundation

/// A QR payload the wallet can classify. Unknown text is `.unrecognized`, never discarded.
public enum ScannedQRPayload: Equatable, Sendable {
    case verifierRequest(String)
    case presentationFrame(String)
    case openID4VP(OpenID4VPParameters)
    case credentialOffer(CredentialOfferParameters)
    case haip(HAIPParameters)
    case last1SignInApproval(Last1SignInParameters)
    case walletApproval(WalletApprovalScan)
    case unrecognized(String)

    public static func parse(_ text: String) -> ScannedQRPayload {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .unrecognized(text) }

        if trimmed.hasPrefix("L1Q1.") {
            return .presentationFrame(trimmed)
        }

        let lower = trimmed.lowercased()
        if lower.hasPrefix("openid4vp:") {
            return .openID4VP(OpenID4VPParameters(urlText: trimmed))
        }
        if lower.hasPrefix("openid-credential-offer:") {
            return .credentialOffer(CredentialOfferParameters(urlText: trimmed))
        }
        if lower.hasPrefix("haip:") {
            return .haip(HAIPParameters(urlText: trimmed))
        }
        if let url = URL(string: trimmed), isWalletApprovalURL(url) {
            return .walletApproval(WalletApprovalScan(url: url))
        }
        if let url = URL(string: trimmed), isLast1SignInApproval(url) {
            return .last1SignInApproval(Last1SignInParameters(url: url))
        }
        if trimmed.hasPrefix("L1R1.") {
            return .verifierRequest(trimmed)
        }
        if isCompactJWT(trimmed) {
            return .verifierRequest(trimmed)
        }
        if (try? VerifierRequestCode.decode(trimmed)) != nil {
            return .verifierRequest(trimmed)
        }
        return .unrecognized(trimmed)
    }
}

public struct OpenID4VPParameters: Equatable, Sendable {
    public var urlText: String
    public var clientID: String?
    public var requestURI: String?
    public var requestJWT: String?

    public init(urlText: String) {
        let items = queryItems(urlText)
        self.urlText = urlText
        self.clientID = firstQuery(items, names: ["client_id"])
        self.requestURI = firstQuery(items, names: ["request_uri"])
        self.requestJWT = jwtQuery(items)
    }

    /// Compact request object for `resolveVerifierRequest`, when the QR carries one.
    public var verifierRequestText: String? {
        guard let requestJWT, isCompactJWT(requestJWT) else { return nil }
        return requestJWT
    }
}

public struct CredentialOfferParameters: Equatable, Sendable {
    public var urlText: String
    public var credentialIssuer: String?
    public var credentialConfigurationIDs: [String]
    public var offerURI: String?

    public init(urlText: String) {
        let items = queryItems(urlText)
        self.urlText = urlText
        self.offerURI = firstQuery(items, names: ["credential_offer_uri"])
        if let offer = firstQuery(items, names: ["credential_offer"]),
           let parsed = parseCredentialOfferJSON(offer) {
            self.credentialIssuer = parsed.issuer
            self.credentialConfigurationIDs = parsed.ids
        } else {
            self.credentialIssuer = nil
            self.credentialConfigurationIDs = []
        }
    }
}

public struct HAIPParameters: Equatable, Sendable {
    public var urlText: String
    public var presentation: OpenID4VPParameters?
    public var offer: CredentialOfferParameters?

    public init(urlText: String) {
        self.urlText = urlText
        let items = queryItems(urlText)
        if firstQuery(items, names: ["credential_offer", "credential_offer_uri"]) != nil {
            self.presentation = nil
            self.offer = CredentialOfferParameters(urlText: urlText)
        } else {
            self.presentation = OpenID4VPParameters(urlText: urlText)
            self.offer = nil
        }
    }
}

public struct Last1SignInParameters: Equatable, Sendable {
    public var url: URL
    public var clientID: String?
    public var verifierRequestText: String?

    public init(url: URL) {
        let items = queryItems(url.absoluteString)
        self.url = url
        self.clientID = firstQuery(items, names: ["client_id"])
        self.verifierRequestText = jwtQuery(items)
    }
}

private let last1Hosts: Set<String> = [
    "last1.id",
    "www.last1.id",
    "auth.last1.id",
    "wallet.last1.id",
    "verifier.last1.id",
]

private let last1ApprovalPathParts = ["approve", "signin", "sign-in", "login", "/q/", "/qr", "device"]
private let last1ApprovalQueryKeys: Set<String> = [
    "approval",
    "approval_id",
    "login_challenge",
    "user_code",
    "device_code",
    "request",
    "request_uri",
    "client_id",
    "sid",
    "session",
    "session_id",
]

private func isLast1SignInApproval(_ url: URL) -> Bool {
    guard let host = url.host?.lowercased(), last1Hosts.contains(host) || host.hasSuffix(".last1.id") else {
        return false
    }
    if Last1OAuthClient.isCallback(url) {
        return false
    }
    let path = url.path.lowercased()
    if last1ApprovalPathParts.contains(where: { path.contains($0) }) {
        return true
    }
    let keys = Set(queryItems(url.absoluteString).compactMap { $0.name.lowercased() })
    return !keys.isDisjoint(with: last1ApprovalQueryKeys)
}

private func queryItems(_ text: String) -> [URLQueryItem] {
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
        let name = decodeQueryComponent(String(pieces[0]))
        let value = pieces.count == 2 ? decodeQueryComponent(String(pieces[1])) : ""
        items.append(URLQueryItem(name: name, value: value))
    }
    return items
}

private func decodeQueryComponent(_ raw: String) -> String {
    raw.removingPercentEncoding ?? raw
}

private func firstQuery(_ items: [URLQueryItem], names: [String]) -> String? {
    let wanted = Set(names.map { $0.lowercased() })
    for item in items {
        if wanted.contains(item.name.lowercased()), let value = item.value, !value.isEmpty {
            return value
        }
    }
    return nil
}

private func jwtQuery(_ items: [URLQueryItem]) -> String? {
    guard let value = firstQuery(items, names: ["request"]) else { return nil }
    return isCompactJWT(value) ? value : nil
}

private func isCompactJWT(_ text: String) -> Bool {
    let parts = text.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty }) else { return false }
    let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".unicodeScalars)
    return parts.allSatisfy { part in
        part.unicodeScalars.allSatisfy { allowed.contains($0) }
    }
}

private func parseCredentialOfferJSON(_ raw: String) -> (issuer: String?, ids: [String])? {
    guard let data = raw.data(using: .utf8),
          let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        return nil
    }
    let issuer = object["credential_issuer"] as? String
    let ids = object["credential_configuration_ids"] as? [String] ?? []
    return (issuer, ids)
}
