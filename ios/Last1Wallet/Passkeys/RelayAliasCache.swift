import Foundation

/// A relay email address ("hide my email"), such as k7f2q9x3bc@last1mail.com.
/// Mail to it is forwarded to the person's Last1 ID email. Last1 ID keeps
/// the list; this iPhone keeps a copy so AutoFill can insert one offline.
struct RelayAlias: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var address: String
    var site: String?
    var label: String?
    var enabled: Bool
    var createdAt: Date?
    var lastForwardedAt: Date?
    var forwardedCount: Int

    enum CodingKeys: String, CodingKey {
        case id, address, site, label, enabled
        case createdAt = "created_at"
        case lastForwardedAt = "last_forwarded_at"
        case forwardedCount = "forwarded_count"
    }

    /// What the address is for, in a few words.
    var title: String {
        if let label, !label.isEmpty { return label }
        if let site, !site.isEmpty { return site }
        return "Relay address"
    }
}

enum RelayAliasJSON {
    static func decoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { container in
            let text = try container.singleValueContainer().decode(String.self)
            let withFraction = ISO8601DateFormatter()
            withFraction.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let date = withFraction.date(from: text) ?? ISO8601DateFormatter().date(from: text) {
                return date
            }
            throw DecodingError.dataCorrupted(.init(codingPath: container.codingPath, debugDescription: "Bad date \(text)"))
        }
        return decoder
    }

    static func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .custom { date, container in
            let formatter = ISO8601DateFormatter()
            formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            var single = container.singleValueContainer()
            try single.encode(formatter.string(from: date))
        }
        return encoder
    }
}

/// One Last1 ID account's relay addresses, as last seen on this iPhone.
struct RelayAccountAliases: Codable, Equatable, Sendable {
    /// Email or name of the account, so AutoFill can say whose address it is.
    var label: String
    var aliases: [RelayAlias]
}

/// The copy on this iPhone, in the app group so the AutoFill extension can
/// read it. Each Last1 ID account's addresses are kept apart, so looking at
/// one account never hides another account's addresses from AutoFill.
struct RelayAliasCache: Sendable {
    let directory: URL

    static var live: RelayAliasCache {
        RelayAliasCache(directory: PasskeyEnvironment.live.directory)
    }

    static let fileName = "relay-aliases.json"
    /// Addresses saved before they were kept per account.
    static let unassignedAccount = ""

    var url: URL { directory.appendingPathComponent(Self.fileName) }

    private struct File: Codable {
        var accounts: [String: RelayAccountAliases]
    }

    /// Every account's addresses, keyed by Last1 ID identity id.
    func loadAccounts() -> [String: RelayAccountAliases] {
        guard let data = try? Data(contentsOf: url) else { return [:] }
        let decoder = RelayAliasJSON.decoder()
        if let file = try? decoder.decode(File.self, from: data) {
            return file.accounts
        }
        // Wallet 1.1 before accounts: one list for whoever was shown last.
        if let aliases = try? decoder.decode([RelayAlias].self, from: data) {
            return [Self.unassignedAccount: RelayAccountAliases(label: "", aliases: aliases)]
        }
        return [:]
    }

    /// One account's addresses. With no account, every address.
    func load(account: String? = nil) -> [RelayAlias] {
        let accounts = loadAccounts()
        if let account {
            return accounts[account]?.aliases ?? []
        }
        return accounts.keys.sorted().flatMap { accounts[$0]?.aliases ?? [] }
    }

    func save(_ aliases: [RelayAlias], account: String = RelayAliasCache.unassignedAccount, label: String = "") {
        var accounts = loadAccounts()
        accounts[account] = RelayAccountAliases(label: label, aliases: aliases)
        // Once an account's list is saved, the old unassigned copy is stale.
        if account != Self.unassignedAccount {
            accounts.removeValue(forKey: Self.unassignedAccount)
        }
        write(accounts)
    }

    /// Drops an account's addresses, for example after signing out of it.
    func remove(account: String) {
        var accounts = loadAccounts()
        guard accounts.removeValue(forKey: account) != nil else { return }
        write(accounts)
    }

    private func write(_ accounts: [String: RelayAccountAliases]) {
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let data = try RelayAliasJSON.encoder().encode(File(accounts: accounts))
            try data.write(to: url, options: [.atomic, .completeFileProtection])
        } catch {
            // The cache is only a convenience for AutoFill.
        }
    }

    func delete() {
        try? FileManager.default.removeItem(at: url)
    }

    /// Lines for the AutoFill text picker: addresses that still accept mail,
    /// from every account. With more than one account, each line names it.
    func autofillEntries() -> [AutofillEntry] {
        let accounts = loadAccounts()
        let named = accounts.values.filter { !$0.aliases.isEmpty }.count > 1
        return accounts.keys.sorted().flatMap { key -> [AutofillEntry] in
            guard let group = accounts[key] else { return [] }
            return group.aliases.filter(\.enabled).map { alias in
                let owner = named && !group.label.isEmpty ? " (\(group.label))" : ""
                return AutofillEntry(
                    id: "relay:\(alias.id)",
                    label: "Relay address · \(alias.title)\(owner)",
                    text: alias.address,
                    fromLast1: false,
                    needsUserVerification: false
                )
            }
        }
    }
}
