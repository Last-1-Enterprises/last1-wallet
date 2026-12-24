import Foundation

/// A relay address with the Last1 ID account it belongs to.
struct OwnedRelayAlias: Equatable, Sendable {
    var alias: RelayAlias
    /// Last1 ID identity id ("" for addresses saved before accounts were kept apart).
    var accountId: String
}

/// Everything this wallet knows about one site: saved logins and the relay
/// addresses made for it. The Accounts tab lists these.
struct SiteAccount: Equatable, Identifiable, Sendable {
    var site: String
    var logins: [LoginRecord]
    var aliases: [OwnedRelayAlias]

    var id: String { site }

    /// The newest time the person used or changed anything for this site.
    var lastActivity: Date? {
        let dates = logins.flatMap { [$0.lastUsedAt, $0.updatedAt] } + aliases.flatMap { [$0.alias.lastForwardedAt, $0.alias.createdAt] }
        return dates.compactMap { $0 }.max()
    }

    /// The relay address to write from: the first one still on.
    var activeAlias: OwnedRelayAlias? {
        aliases.first { $0.alias.enabled } ?? aliases.first
    }

    /// The email the site has for the person, as far as the wallet knows.
    var accountEmail: String? {
        if let alias = activeAlias { return alias.alias.address }
        return logins.map(\.username).first { $0.contains("@") }
    }

    /// Groups logins and relay addresses by site. Relay addresses made with
    /// no site are left out: the wallet can't tell which account they belong to.
    static func build(logins: [LoginRecord], aliases: [OwnedRelayAlias]) -> [SiteAccount] {
        var bySite: [String: SiteAccount] = [:]
        for login in logins {
            let site = PasswordVault.host(from: login.site) ?? login.site.lowercased()
            bySite[site, default: SiteAccount(site: site, logins: [], aliases: [])].logins.append(login)
        }
        for owned in aliases {
            guard let raw = owned.alias.site, let site = PasswordVault.host(from: raw) else { continue }
            // A login saved for the parent site (shop.com) also covers an
            // address made on a subdomain (accounts.shop.com).
            let key = bySite.keys.first { PasswordVault.matches(site: $0, host: site) } ?? site
            bySite[key, default: SiteAccount(site: key, logins: [], aliases: [])].aliases.append(owned)
        }
        return bySite.values.sorted { $0.site < $1.site }
    }
}

/// A deletion request the person sent, so the Accounts tab can say when
/// the site's answer is due.
struct SentDeletionRequest: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var site: String
    var law: String
    var sentFrom: String
    var to: String
    var sentAt: Date
    var dueAt: Date
}

/// Sent requests, kept in the app's own documents (not the app group: the
/// AutoFill extension doesn't need them).
struct DeletionRequestLog: Sendable {
    var url: URL

    static var live: DeletionRequestLog {
        let base = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return DeletionRequestLog(url: base.appendingPathComponent("deletion-requests.json"))
    }

    func all() -> [SentDeletionRequest] {
        guard let data = try? Data(contentsOf: url) else { return [] }
        return (try? Self.decoder.decode([SentDeletionRequest].self, from: data)) ?? []
    }

    func latest(for site: String) -> SentDeletionRequest? {
        all().filter { $0.site == site }.max { $0.sentAt < $1.sentAt }
    }

    func add(_ request: SentDeletionRequest) throws {
        try write(all() + [request])
    }

    func remove(site: String) throws {
        try write(all().filter { $0.site != site })
    }

    func removeAll() {
        try? FileManager.default.removeItem(at: url)
    }

    private func write(_ requests: [SentDeletionRequest]) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Self.encoder.encode(requests).write(to: url, options: [.atomic, .completeFileProtection])
    }

    private static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }()

    private static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }()
}
