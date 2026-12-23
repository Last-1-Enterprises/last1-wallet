import Foundation
import Last1WalletCore
import LocalAuthentication

/// One trust event another app reported about the person, such as positive
/// peer feedback. Last1 ID confirms it; this wallet only shows it. It never
/// says who the other person was.
struct ReceivedEvent: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var appId: String
    var appName: String
    var label: String
    /// "peer" for feedback from another person, "activity" for the rest.
    var kind: String
    var occurredAt: Date

    var isPeer: Bool { kind == "peer" }

    enum CodingKeys: String, CodingKey {
        case id, label, kind
        case appId = "app_id"
        case appName = "app_name"
        case occurredAt = "occurred_at"
    }
}

/// The answer from Last1 ID: newest first, and whether older ones were left off.
struct ReceivedEventListing: Decodable, Equatable, Sendable {
    var events: [ReceivedEvent]
    var truncated: Bool
}

/// One Last1 ID's list as last fetched. Kept in the encrypted wallet store so
/// it opens with no internet.
struct SavedReceivedEvents: Codable, Equatable, Sendable {
    var events: [ReceivedEvent]
    var truncated: Bool
    var fetchedAt: Date

    struct AppGroup: Identifiable, Equatable {
        var id: String
        var name: String
        var events: [ReceivedEvent]
    }

    /// Grouped by app, the app with the newest event first.
    var groups: [AppGroup] {
        var order: [String] = []
        var byApp: [String: AppGroup] = [:]
        for event in events.sorted(by: { $0.occurredAt > $1.occurredAt }) {
            if byApp[event.appId] == nil {
                order.append(event.appId)
                byApp[event.appId] = AppGroup(id: event.appId, name: event.appName, events: [])
            }
            byApp[event.appId]?.events.append(event)
        }
        return order.compactMap { byApp[$0] }
    }
}

/// Asks Last1 ID for the list. There is only a read: this wallet cannot
/// create, change or send a trust event.
@MainActor
struct ReceivedEventsClient {
    nonisolated static let path = "/api/wallet/received-events"

    let account: Last1Account
    let store: PasskeyStore
    let context: LAContext

    func list() async throws -> ReceivedEventListing {
        let signed = WalletSignedRequest(account: account, store: store, context: context)
        let (data, status) = try await signed.send("GET", Self.path, json: nil, allowedPath: "^/api/wallet/received-events$")
        guard status == 200 else { throw WalletSignedRequest.failure(data, status: status) }
        return try Self.decode(data)
    }

    nonisolated static func decode(_ data: Data) throws -> ReceivedEventListing {
        do {
            return try RelayAliasJSON.decoder().decode(ReceivedEventListing.self, from: data)
        } catch {
            throw WalletError(code: "malformed", message: "Last1 ID sent an answer the wallet could not read.")
        }
    }
}
