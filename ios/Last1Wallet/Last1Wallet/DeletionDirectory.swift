import Foundation

/// One site's delete instructions, from the JustDeleteMe list (MIT) that
/// auth.last1.id serves at /api/relay/deletion-directory.
struct DeletionSite: Codable, Equatable, Sendable {
    enum Difficulty: String, Codable, Sendable {
        case easy, medium, hard, impossible, limited

        /// Plain words for the Accounts screen.
        var summary: String {
            switch self {
            case .easy: return "Easy: you can delete it yourself in a few taps."
            case .medium: return "Takes a few steps on the site."
            case .hard: return "Hard: you have to contact the site."
            case .impossible: return "The site doesn't let you delete your account."
            case .limited: return "Only some accounts or regions can be deleted."
            }
        }
    }

    var name: String
    var domains: [String]
    var difficulty: Difficulty
    var url: URL?

    /// The delete page, only when it is https. The list comes from a third
    /// party through Last1, so other schemes are never opened.
    var safeURL: URL? {
        guard let url, url.scheme?.lowercased() == "https", url.host?.isEmpty == false else { return nil }
        return url
    }
    var notes: String?
    var email: String?
}

/// The whole list, downloaded once a week and kept on this iPhone, so Last1
/// never learns which site a person looks up.
struct DeletionDirectory: Codable, Equatable, Sendable {
    var source: String
    var updated: String
    var sites: [DeletionSite]

    /// The entry for a site, matching its subdomains too ("accounts.shop.com"
    /// finds "shop.com").
    func site(for domain: String) -> DeletionSite? {
        var host = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if host.hasPrefix("www.") { host.removeFirst(4) }
        while host.hasSuffix(".") { host.removeLast() }
        while host.contains(".") {
            if let hit = sites.first(where: { $0.domains.contains(host) }) { return hit }
            guard let dot = host.firstIndex(of: ".") else { break }
            host = String(host[host.index(after: dot)...])
        }
        return nil
    }
}

/// The cached copy and its refresh.
struct DeletionDirectoryStore: Sendable {
    static let path = "/api/relay/deletion-directory"
    static let maxAge: TimeInterval = 7 * 24 * 60 * 60

    var fileURL: URL

    static var live: DeletionDirectoryStore {
        let base = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        return DeletionDirectoryStore(fileURL: base.appendingPathComponent("deletion-directory.json"))
    }

    func cached() -> DeletionDirectory? {
        guard let data = try? Data(contentsOf: fileURL) else { return nil }
        return try? JSONDecoder().decode(DeletionDirectory.self, from: data)
    }

    func isStale(now: Date = Date()) -> Bool {
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: fileURL.path),
              let modified = attributes[.modificationDate] as? Date else { return true }
        return now.timeIntervalSince(modified) > Self.maxAge
    }

    /// The cached list, refreshed from `issuer` when it is a week old. A
    /// failed download keeps the old copy.
    func load(issuer: String, session: URLSession = .shared) async -> DeletionDirectory? {
        let current = cached()
        guard current == nil || isStale(), let url = URL(string: issuer + Self.path) else { return current }
        do {
            let (data, response) = try await session.data(from: url)
            guard (response as? HTTPURLResponse)?.statusCode == 200 else { return current }
            let fresh = try JSONDecoder().decode(DeletionDirectory.self, from: data)
            try data.write(to: fileURL, options: .atomic)
            return fresh
        } catch {
            return current
        }
    }
}
