import Foundation
import LocalAuthentication

/// What the Safari extension may ask the wallet. Safari's background script
/// adds `host` from the tab's own address (https only), so a page cannot ask
/// for another site's logins by naming it.
///
/// Rules:
/// - Logins are listed and filled only for the page's own site (or a parent
///   site, as AutoFill does). There is no "fill another site's login" here.
/// - A password leaves the vault only after Face ID or the passcode.
/// - Profile details ask for Face ID too, because one tap fills them all.
/// - Saving a new login needs no Face ID; replacing a saved password does.
struct SafariBridge: Sendable {
    let vault: PasswordVault
    let profiles: AutofillProfileStore
    let aliases: RelayAliasCache
    /// Face ID or passcode. The string says what it is for.
    let verify: @Sendable (String) async throws -> Void
    /// Puts a saved login in the QuickType bar too.
    let didSave: @Sendable (LoginRecord) -> Void

    static var live: SafariBridge {
        SafariBridge(
            vault: PasswordVault(),
            profiles: .live,
            aliases: .live,
            verify: { reason in try await SafariUserVerification.evaluate(reason: reason) },
            didSave: { LoginIdentitySync.save($0) }
        )
    }

    static let maxUsernameLength = 256
    static let maxPasswordLength = 1024

    func handle(_ message: [String: Any]) async -> [String: Any] {
        guard let action = message["action"] as? String else {
            return Self.failure("action", "Unknown request.")
        }
        guard let rawHost = message["host"] as? String, let host = PasswordVault.host(from: rawHost) else {
            return Self.failure("host", "Last1 works only on https pages.")
        }
        do {
            switch action {
            case "logins":
                return ["ok": true, "logins": logins(host: host).map { ["id": $0.id, "username": $0.username, "site": $0.site] }]
            case "password":
                return try await password(id: message["id"] as? String ?? "", host: host)
            case "profile":
                return try await profile(host: host)
            case "aliases":
                return ["ok": true, "aliases": relayAddresses()]
            case "generate":
                return ["ok": true, "password": PasswordGenerator.make()]
            case "exists":
                return ["ok": true, "state": existing(host: host, username: message["username"] as? String ?? "", password: message["password"] as? String ?? "")]
            case "save":
                return try await save(host: host, username: message["username"] as? String ?? "", password: message["password"] as? String ?? "")
            default:
                return Self.failure("action", "Unknown request.")
            }
        } catch let error as PasskeyError {
            return Self.failure(error.code, error.message)
        } catch {
            return Self.failure("error", "Last1 Wallet couldn't do that.")
        }
    }

    // MARK: Actions

    func logins(host: String) -> [LoginRecord] {
        vault.list()
            .filter { PasswordVault.matches(site: $0.site, host: host) }
            .sorted { ($0.lastUsedAt ?? $0.updatedAt) > ($1.lastUsedAt ?? $1.updatedAt) }
    }

    private func password(id: String, host: String) async throws -> [String: Any] {
        guard let record = vault.record(id: id), PasswordVault.matches(site: record.site, host: host) else {
            throw PasskeyError(code: "site", message: "That login isn't saved for this site.")
        }
        try await verify("use your password for \(record.site)")
        let password = try vault.password(id: record.id)
        vault.markUsed(id: record.id)
        return ["ok": true, "username": record.username, "password": password]
    }

    private func profile(host: String) async throws -> [String: Any] {
        let book = profiles.loadBook()
        let filled = book.profiles.filter { !$0.profile.isEmpty }
        guard !filled.isEmpty else {
            throw PasskeyError(code: "empty", message: "Add your details in Last1 Wallet first: Me, AutoFill profile.")
        }
        try await verify("fill your details on \(host)")
        let list: [[String: Any]] = filled.map { item in
            var fields: [String: String] = [:]
            for field in AutofillField.allCases {
                let value = item.profile.filled(field)
                if !value.isEmpty { fields[field.rawValue] = value }
            }
            return ["id": item.id, "name": item.title, "fields": fields]
        }
        return ["ok": true, "profiles": list]
    }

    func relayAddresses() -> [[String: String]] {
        aliases.load().filter(\.enabled).map { ["address": $0.address, "title": $0.title] }
    }

    /// "new", "same" (already saved, nothing to do) or "changed" (saved with
    /// a different password). The password itself is never returned.
    func existing(host: String, username rawUser: String, password: String) -> String {
        let username = rawUser.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let record = vault.list().first(where: { $0.site == host && $0.username == username }) else {
            return "new"
        }
        let saved = (try? vault.password(id: record.id)) ?? ""
        return saved == password ? "same" : "changed"
    }

    private func save(host: String, username rawUser: String, password: String) async throws -> [String: Any] {
        let username = rawUser.trimmingCharacters(in: .whitespacesAndNewlines)
        guard username.count <= Self.maxUsernameLength, password.count <= Self.maxPasswordLength else {
            throw PasskeyError(code: "size", message: "That login is too long to save.")
        }
        switch existing(host: host, username: username, password: password) {
        case "same":
            return ["ok": true, "state": "same"]
        case "changed":
            try await verify("replace your saved password for \(host)")
        default:
            break
        }
        let record = try vault.save(site: host, username: username, password: password)
        didSave(record)
        return ["ok": true, "state": "saved"]
    }

    static func failure(_ code: String, _ message: String) -> [String: Any] {
        ["ok": false, "code": code, "message": message]
    }
}

/// Face ID or the passcode for the Safari extension. iOS 16.1 and later let a
/// Safari web extension's native handler show the system prompt.
enum SafariUserVerification {
    static func evaluate(reason: String) async throws {
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        let policy = LAPolicy.deviceOwnerAuthentication
        var error: NSError?
        guard context.canEvaluatePolicy(policy, error: &error) else {
            throw PasskeyError(code: "uv", message: "Face ID or the device passcode is required.")
        }
        do {
            let ok = try await context.evaluatePolicy(policy, localizedReason: "Confirm it is you to \(reason).")
            guard ok else { throw PasskeyError(code: "uv", message: "Cancelled.") }
        } catch let error as PasskeyError {
            throw error
        } catch {
            throw PasskeyError(code: "uv", message: "Face ID was cancelled or isn't available here. Open Last1 Wallet and try again.")
        }
    }
}
