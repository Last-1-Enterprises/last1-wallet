import CryptoKit
import Foundation
import Last1WalletCore
import LocalAuthentication

/// Talks to Last1 ID about relay addresses. The wallet keeps no access
/// token: each request is signed with the post-quantum passkey this wallet
/// linked to the account, after Face ID. last1.id checks the key is linked
/// to that account and takes each signature once, within two minutes.
@MainActor
struct RelayClient {
    nonisolated static let requestTyp = "last1-wallet-request-v1"
    nonisolated static let path = "/api/relay/aliases"

    let account: Last1Account
    let store: PasskeyStore
    let context: LAContext
    var issuer = Last1OAuthClient.issuer
    var session: URLSession = .shared

    /// Same lines, in the same order, as walletRequestBinding on last1.id.
    nonisolated static func binding(issuer: String, identityId: String, method: String, path: String, time: Int, body: Data) -> String {
        let bodyHash = Data(SHA256.hash(data: body)).base64URL
        return [
            requestTyp,
            "issuer=\(issuer)",
            "identity=\(identityId)",
            "method=\(method.uppercased())",
            "path=\(path)",
            "time=\(time)",
            "body=\(bodyHash)",
        ].joined(separator: "\n")
    }

    func list() async throws -> [RelayAlias] {
        let data = try await send("GET", Self.path, json: nil)
        struct Listing: Decodable { var aliases: [RelayAlias] }
        return try decode(Listing.self, data).aliases
    }

    func create(site: String?, label: String?) async throws -> RelayAlias {
        var body: [String: Any] = [:]
        if let site, !site.isEmpty { body["site"] = site }
        if let label, !label.isEmpty { body["label"] = label }
        return try decode(RelayAlias.self, try await send("POST", Self.path, json: body))
    }

    func setEnabled(id: String, _ enabled: Bool) async throws -> RelayAlias {
        try decode(RelayAlias.self, try await send("PATCH", "\(Self.path)/\(id)", json: ["enabled": enabled]))
    }

    func delete(id: String) async throws {
        _ = try await send("DELETE", "\(Self.path)/\(id)", json: nil)
    }

    /// The address to write to so a new email to `to` goes out from the
    /// relay address `id` (for example a deletion request to a site).
    func compose(id: String, to recipient: String) async throws -> RelayComposeAddress {
        try decode(RelayComposeAddress.self, try await send("POST", "\(Self.path)/\(id)/compose", json: ["to": recipient]))
    }

    private func decode<T: Decodable>(_ type: T.Type, _ data: Data) throws -> T {
        do {
            return try RelayAliasJSON.decoder().decode(type, from: data)
        } catch {
            throw WalletError(code: "malformed", message: "Last1 ID sent an answer the wallet could not read.")
        }
    }

    private func send(_ method: String, _ path: String, json: [String: Any]?) async throws -> Data {
        let signed = WalletSignedRequest(account: account, store: store, context: context, issuer: issuer, session: session)
        let (data, status) = try await signed.send(
            method, path, json: json,
            allowedPath: "^/api/relay/aliases(/[0-9a-fA-F-]{36}(/compose)?)?$"
        )
        guard (200..<300).contains(status) else { throw WalletSignedRequest.failure(data, status: status) }
        return data
    }
}

/// Where to send a new email so it goes out from a relay address. Mail sent
/// there must come from the Last1 ID account's own email.
struct RelayComposeAddress: Decodable, Equatable, Sendable {
    /// The re-… address to put in the To field.
    var address: String
    /// Who it reaches.
    var to: String
    /// The relay address it is sent from.
    var from: String
}
