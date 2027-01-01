import CryptoKit
import Foundation
import Last1WalletCore
import LocalAuthentication
import UIKit

/// "Trust this computer": off until the person turns it on for one paired
/// computer with Face ID. The wallet then sends that computer its list of
/// accounts when it changes, and adds new logins saved there without asking.
/// Filling, codes, details and changing a saved password always ask.
/// Protocol: docs/DESKTOP_APPROVAL.md in last1.id.

/// A login a trusted computer left at Last1 ID, opened with its key.
struct DesktopSavedLogin: Identifiable, Equatable, Sendable {
    /// The waiting login's id at Last1 ID.
    var id: String
    var sid: String
    var pairingID: String
    var computer: String
    var host: String
    var username: String
    var password: String

    /// Last1 ID keeps them for 30 days.
    static let maxAge: TimeInterval = 31 * 24 * 60 * 60

    /// Nil when it can't be trusted.
    static func open(id: String, sealed: String, pairing: DesktopPairing, now: Date = Date()) -> DesktopSavedLogin? {
        guard let key = pairing.symmetricKey,
              let body = try? DesktopCrypto.open(sealed, key: key, purpose: "save"),
              (body["v"] as? Int) == 1,
              let sid = body["sid"] as? String, !sid.isEmpty, sid.count <= 64,
              let at = body["at"] as? Double, abs(now.timeIntervalSince1970 - at / 1000) <= maxAge,
              let rawHost = body["host"] as? String, let host = PasswordVault.host(from: rawHost),
              let password = body["password"] as? String, !password.isEmpty, password.count <= SafariBridge.maxPasswordLength else {
            return nil
        }
        let username = (body["username"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return DesktopSavedLogin(
            id: id, sid: sid, pairingID: pairing.id, computer: pairing.label, host: host,
            username: String(username.prefix(SafariBridge.maxUsernameLength)), password: password
        )
    }
}

/// Calls made with a computer's trust token instead of a signature, so they
/// work without Face ID. The token reaches only that computer's sealed list
/// and waiting logins.
@MainActor
struct DesktopTrustClient: Sendable {
    var issuer = Last1OAuthClient.issuer
    var session: URLSession = .shared

    struct Waiting: Decodable, Sendable {
        var id: String
        var sealedSave: String

        enum CodingKeys: String, CodingKey {
            case id
            case sealedSave = "sealed_save"
        }
    }

    enum ListResult: Sendable { case sent, removedThere, notTrusted }

    private func call(_ method: String, _ path: String, token: String, body: Data? = nil) async throws -> (Data, Int) {
        guard let url = URL(string: issuer + path) else {
            throw WalletError(code: "malformed", message: "That could not be found.")
        }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = body
        }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw WalletError(code: "network", message: "Last1 ID could not be reached.")
        }
        return (data, http.statusCode)
    }

    /// Nil when the computer isn't trusted any more.
    func waiting(token: String) async throws -> [Waiting]? {
        let (data, status) = try await call("GET", "/api/desktop/trust/saves", token: token)
        if status == 401 { return nil }
        struct Listing: Decodable { var saves: [Waiting] }
        guard status == 200, let listing = try? JSONDecoder().decode(Listing.self, from: data) else {
            throw WalletSignedRequest.failure(data, status: status)
        }
        return listing.saves
    }

    func done(ids: [String], token: String) async throws {
        let body = try JSONEncoder().encode(["ids": ids])
        let (data, status) = try await call("POST", "/api/desktop/trust/saves/done", token: token, body: body)
        guard status == 204 else { throw WalletSignedRequest.failure(data, status: status) }
    }

    func send(sealedList: String, token: String) async throws -> ListResult {
        let body = try JSONEncoder().encode(["sealed_list": sealedList])
        let (data, status) = try await call("PUT", "/api/desktop/trust/list", token: token, body: body)
        switch status {
        case 204: return .sent
        case 401: return .notTrusted
        case 409: return .removedThere
        default: throw WalletSignedRequest.failure(data, status: status)
        }
    }

    func stop(token: String) async throws {
        let (data, status) = try await call("DELETE", "/api/desktop/trust", token: token)
        guard status == 204 else { throw WalletSignedRequest.failure(data, status: status) }
    }
}

/// Keeps trusted computers and the wallet in step.
@MainActor
struct DesktopTrust {
    var client = DesktopTrustClient()
    var pairings = DesktopPairingStore.live
    var vault = PasswordVault()
    var aliases = RelayAliasCache.live

    /// An unchanged list is sent again after a day, in case it got lost.
    static let resendAfter: TimeInterval = 24 * 60 * 60
    private static let rememberedSaves = 200
    private static var last: Task<Void, Never>?

    /// Runs when the wallet opens, when it leaves the screen, and when iOS
    /// gives it background time. Runs follow one another, so two never add
    /// the same login.
    static func sync(_ accounts: [Last1Account]) async {
        #if DEBUG
        if DebugDemoData.isOn { return }
        #endif
        let before = last
        let run = Task { @MainActor in
            await before?.value
            // Passwords and the lists can't be read while the iPhone is locked.
            guard UIApplication.shared.isProtectedDataAvailable else { return }
            let trust = DesktopTrust()
            let changed = await trust.sync(identityIDs: Set(accounts.map(\.identityId)))
            // One the person answered or put off while this ran isn't asked again.
            DesktopCenter.shared.changedLogins = changed.filter {
                !DesktopCenter.shared.putOffLogins.contains($0.sid) && !trust.wasHandled($0)
            }
        }
        last = run
        await run.value
    }

    /// Returns logins that would change a saved password. They wait for the person.
    func sync(identityIDs: Set<String>, now: Date = Date()) async -> [DesktopSavedLogin] {
        var changed: [DesktopSavedLogin] = []
        for pairing in pairings.all() where identityIDs.contains(pairing.identityId) {
            guard let token = pairing.trustToken else { continue }
            do {
                guard let held = try await addWaiting(pairing, token: token, now: now) else {
                    forgetTrust(pairing.id, token: token)
                    continue
                }
                changed += held
                try await sendList(pairing, token: token, now: now)
            } catch {
                // Tried again the next time.
            }
        }
        return changed
    }

    /// Adds the new logins waiting at Last1 ID. Nil when the computer isn't trusted any more.
    private func addWaiting(_ pairing: DesktopPairing, token: String, now: Date) async throws -> [DesktopSavedLogin]? {
        guard let waiting = try await client.waiting(token: token),
              // Erased, unpaired or turned off while this was loading.
              pairings.pairing(id: pairing.id)?.trustToken == token else { return nil }
        var held: [DesktopSavedLogin] = []
        var done: [String] = []
        for item in waiting {
            // One that can't be opened, or was handled before, is only cleared.
            guard var login = DesktopSavedLogin.open(id: item.id, sealed: item.sealedSave, pairing: pairing, now: now),
                  pairings.pairing(id: pairing.id)?.handledSaves?.contains(login.sid) != true else {
                done.append(item.id)
                continue
            }
            switch try vault.add(site: login.host, username: login.username, password: login.password) {
            case .added(let saved):
                LoginIdentitySync.save(saved)
            case .exists(let saved):
                guard (try? vault.password(id: saved.id)) == login.password else {
                    // The question names exactly the login that would change.
                    login.host = saved.site
                    login.username = saved.username
                    held.append(login)
                    continue
                }
            }
            remember(login)
            done.append(item.id)
        }
        if !done.isEmpty { try await client.done(ids: done, token: token) }
        return held
    }

    private func sendList(_ pairing: DesktopPairing, token: String, now: Date) async throws {
        guard let key = pairing.symmetricKey else { return }
        var list = DesktopReplies.list(logins: try vault.readableList(), aliases: aliases.load(account: pairing.identityId))
        let digest = Self.digest(list)
        if digest == pairing.listDigest, let sent = pairing.listSentAt, now.timeIntervalSince(sent) < Self.resendAfter { return }
        list["v"] = 1
        list["at"] = Int(now.timeIntervalSince1970 * 1000)
        switch try await client.send(sealedList: try DesktopCrypto.seal(list, key: key, purpose: "list"), token: token) {
        case .sent:
            pairings.update(id: pairing.id) {
                guard $0.trustToken == token else { return }
                $0.listDigest = digest
                $0.listSentAt = now
            }
        case .removedThere:
            // The person removed the list there. Offered again in case they ask for it back.
            break
        case .notTrusted:
            forgetTrust(pairing.id, token: token)
        }
    }

    /// The same for the same rows in any order: using a login moves it up the list.
    static func digest(_ list: [String: Any]) -> String {
        let rows = ["logins", "relays"].flatMap { name in
            ((list[name] as? [[String: Any]]) ?? []).map { row in
                name + String(decoding: (try? JSONSerialization.data(withJSONObject: row, options: [.sortedKeys])) ?? Data(), as: UTF8.self)
            }
        }
        let text = rows.sorted().joined(separator: "\n") + "\n\(list["total"] as? Int ?? 0)"
        return Data(SHA256.hash(data: Data(text.utf8))).base64URL
    }

    func wasHandled(_ login: DesktopSavedLogin) -> Bool {
        pairings.pairing(id: login.pairingID)?.handledSaves?.contains(login.sid) == true
    }

    private func remember(_ login: DesktopSavedLogin) {
        pairings.update(id: login.pairingID) {
            $0.handledSaves = Array((($0.handledSaves ?? []) + [login.sid]).suffix(Self.rememberedSaves))
        }
    }

    private func forgetTrust(_ id: String, token: String) {
        pairings.update(id: id) {
            guard $0.trustToken == token else { return }
            $0.trustToken = nil
            $0.listDigest = nil
            $0.listSentAt = nil
        }
    }

    // MARK: What the person chooses

    /// After Face ID.
    func turnOn(_ pairing: DesktopPairing, signed: DesktopClient) async throws {
        let token = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }.base64URL
        let hash = SHA256.hash(data: Data(token.utf8)).map { String(format: "%02x", $0) }.joined()
        try await signed.startTrust(id: pairing.id, tokenHash: hash)
        pairings.update(id: pairing.id) {
            $0.trustToken = token
            $0.listDigest = nil
            $0.listSentAt = nil
        }
    }

    /// Turning this off deletes the logins still waiting at Last1 ID, so they
    /// are added first. When that fails, trust stays on and nothing is lost.
    /// One that would change a saved password doesn't hold this up.
    func turnOff(_ id: String, now: Date = Date()) async throws {
        guard let pairing = pairings.pairing(id: id), let token = pairing.trustToken else { return }
        guard try await addWaiting(pairing, token: token, now: now) != nil else {
            forgetTrust(id, token: token)
            return
        }
        try await client.stop(token: token)
        forgetTrust(id, token: token)
    }

    /// Unpairing: adds what's waiting if it can, and stops trust either way, so
    /// the computer doesn't go on saying "Saved". The caller removes the pairing.
    func endForUnpairing(_ id: String) async {
        guard let token = pairings.pairing(id: id)?.trustToken else { return }
        do { try await turnOff(id) } catch { try? await client.stop(token: token) }
    }

    /// Signing out: adds what's waiting, then turns trust off, so those
    /// computers ask again instead of saving logins this wallet won't pick up.
    /// Their pairings stay. If Last1 ID can't be reached, trust stays too, and
    /// what's waiting is added after the next sign-in.
    func signOut(identityID: String) async {
        for pairing in pairings.all() where pairing.identityId == identityID && pairing.trustToken != nil {
            try? await turnOff(pairing.id)
        }
    }

    /// Erasing the wallet: forgets every pairing at once, then tells Last1 ID,
    /// so the computers stop saying "Saved". Returns when Last1 ID has been told.
    @discardableResult
    func erase() -> Task<Void, Never> {
        let tokens = pairings.all().compactMap(\.trustToken)
        pairings.removeAll()
        let client = self.client
        return Task { @MainActor in
            for token in tokens { try? await client.stop(token: token) }
        }
    }

    /// The person's answer for a login that would change a saved password. Changing it needs Face ID first.
    func resolve(_ login: DesktopSavedLogin, change: Bool) async throws {
        if change {
            LoginIdentitySync.save(try vault.save(site: login.host, username: login.username, password: login.password))
        }
        remember(login)
        if let token = pairings.pairing(id: login.pairingID)?.trustToken {
            // If this fails, the next sync clears it, because it was handled.
            try? await client.done(ids: [login.id], token: token)
        }
    }
}
