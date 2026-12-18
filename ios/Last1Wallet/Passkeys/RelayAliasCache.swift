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

/// The copy on this iPhone, in the app group so the AutoFill extension can
/// read it.
struct RelayAliasCache: Sendable {
    let directory: URL

    static var live: RelayAliasCache {
        RelayAliasCache(directory: PasskeyEnvironment.live.directory)
    }

    static let fileName = "relay-aliases.json"

    var url: URL { directory.appendingPathComponent(Self.fileName) }

    func load() -> [RelayAlias] {
        guard let data = try? Data(contentsOf: url),
              let aliases = try? RelayAliasJSON.decoder().decode([RelayAlias].self, from: data) else {
            return []
        }
        return aliases
    }

    func save(_ aliases: [RelayAlias]) {
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let data = try RelayAliasJSON.encoder().encode(aliases)
            try data.write(to: url, options: [.atomic, .completeFileProtection])
        } catch {
            // The cache is only a convenience for AutoFill.
        }
    }

    func delete() {
        try? FileManager.default.removeItem(at: url)
    }

    /// Lines for the AutoFill text picker: addresses that still accept mail.
    func autofillEntries() -> [AutofillEntry] {
        load().filter(\.enabled).map { alias in
            AutofillEntry(
                id: "relay:\(alias.id)",
                label: "Relay address · \(alias.title)",
                text: alias.address,
                fromLast1: false,
                needsUserVerification: false
            )
        }
    }
}
