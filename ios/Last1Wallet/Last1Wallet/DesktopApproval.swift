import CryptoKit
import Foundation
import Last1WalletCore
import LocalAuthentication
import Security
import UIKit
import UserNotifications

/// Paired computers (the Last1 extension for Chrome). The phone keeps every
/// password: a computer sends a sealed request through Last1 ID, and the
/// person approves it here with Face ID. Last1 ID only passes sealed data
/// along. Protocol: docs/DESKTOP_APPROVAL.md in last1.id.

// MARK: - Pair links

/// `https://wallet.last1.id/pair?h=<handle>&n=<name>`, shown as a QR by the extension.
struct DesktopPairLink: Equatable, Identifiable, Sendable {
    static let host = "wallet.last1.id"
    static let path = "/pair"

    var handle: String
    var name: String

    var id: String { handle }

    init?(url: URL) {
        guard url.scheme?.lowercased() == "https", url.host?.lowercased() == Self.host, url.path == Self.path,
              let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems,
              let handle = items.first(where: { $0.name == "h" })?.value,
              handle.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil else {
            return nil
        }
        self.handle = handle
        self.name = Self.cleanName(items.first(where: { $0.name == "n" })?.value)
    }

    init?(text: String) {
        guard let url = URL(string: text.trimmingCharacters(in: .whitespacesAndNewlines)) else { return nil }
        self.init(url: url)
    }

    /// The computer chose this name, so it is shown as its words only.
    static func cleanName(_ raw: String?) -> String {
        let cleaned = (raw ?? "")
            .unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }
            .map(String.init).joined()
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? "Chrome" : String(cleaned.prefix(80))
    }
}

// MARK: - Local pairing keys

/// One paired computer as this phone knows it: the key shared with it.
struct DesktopPairing: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var identityId: String
    var label: String
    /// 32-byte AES key, base64url.
    var key: String
    var pairedAt: Date
    /// Set while the person trusts this computer (DesktopTrust).
    var trustToken: String?
    /// What was last sent to it as the list of accounts.
    var listDigest: String?
    var listSentAt: Date?
    /// Logins from it that were already added or answered.
    var handledSaves: [String]?

    var symmetricKey: SymmetricKey? {
        Data(base64URL: key).flatMap { $0.count == 32 ? SymmetricKey(data: $0) : nil }
    }
}

/// Keys for paired computers, in the keychain, this device only. Not in the
/// 24-word backup: a restored phone pairs again.
struct DesktopPairingStore: Sendable {
    var service = "app.last1.wallet.desktop"

    static let live = DesktopPairingStore()

    private func query(_ id: String? = nil) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ]
        if let id { q[kSecAttrAccount as String] = id }
        return q
    }

    func all() -> [DesktopPairing] {
        var q = query()
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitAll
        var items: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &items) == errSecSuccess, let list = items as? [Data] else { return [] }
        let decoder = JSONDecoder()
        return list.compactMap { try? decoder.decode(DesktopPairing.self, from: $0) }
            .sorted { $0.pairedAt > $1.pairedAt }
    }

    func pairing(id: String) -> DesktopPairing? {
        all().first { $0.id == id }
    }

    func save(_ pairing: DesktopPairing) throws {
        let data = try JSONEncoder().encode(pairing)
        SecItemDelete(query(pairing.id) as CFDictionary)
        var add = query(pairing.id)
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw WalletError(code: "keychain", message: "The computer's key could not be saved on this iPhone.")
        }
    }

    /// Changes a pairing that is still here. One unpaired in the meantime stays gone.
    func update(id: String, _ change: (inout DesktopPairing) -> Void) {
        guard var pairing = pairing(id: id) else { return }
        let before = pairing
        change(&pairing)
        if pairing != before { try? save(pairing) }
    }

    func remove(id: String) {
        SecItemDelete(query(id) as CFDictionary)
    }

    func removeAll() {
        SecItemDelete(query() as CFDictionary)
    }
}

// MARK: - Last1 ID calls

struct DesktopServerPairing: Decodable, Equatable, Identifiable, Sendable {
    var id: String
    var label: String?
}

struct DesktopPendingRequest: Decodable, Equatable, Sendable {
    var id: String
    var pairingId: String
    var label: String?
    var sealedRequest: String

    enum CodingKeys: String, CodingKey {
        case id
        case pairingId = "pairing_id"
        case label
        case sealedRequest = "sealed_request"
    }
}

@MainActor
struct DesktopClient {
    static let allowedPaths = "^/api/desktop/(offers/[A-Za-z0-9_-]{43}|pairings(/[0-9a-fA-F-]{36}(/trust)?)?|push-token|requests/pending|requests/[0-9a-fA-F-]{36}/reply)$"

    let signed: WalletSignedRequest

    init(account: Last1Account, store: PasskeyStore, context: LAContext) {
        signed = WalletSignedRequest(account: account, store: store, context: context)
    }

    private func call(_ method: String, _ path: String, json: [String: Any]? = nil) async throws -> (Data, Int) {
        try await signed.send(method, path, json: json, allowedPath: Self.allowedPaths)
    }

    private func object(_ data: Data) throws -> [String: Any] {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw WalletError(code: "malformed", message: "Last1 ID sent an answer the wallet could not read.")
        }
        return object
    }

    /// The computer's encapsulation key for the QR's handle.
    func offer(handle: String) async throws -> Data {
        let (data, status) = try await call("GET", "/api/desktop/offers/\(handle)")
        guard status == 200 else { throw WalletSignedRequest.failure(data, status: status) }
        guard let text = try object(data)["encapsulation_key"] as? String, let key = Data(base64URL: text) else {
            throw WalletError(code: "malformed", message: "Last1 ID sent an answer the wallet could not read.")
        }
        return key
    }

    func createPairing(handle: String, kemCiphertext: Data, sealedHello: String, tokenHash: String, label: String) async throws -> String {
        let (data, status) = try await call("POST", "/api/desktop/pairings", json: [
            "handle": handle,
            "kem_ciphertext": kemCiphertext.base64URL,
            "sealed_hello": sealedHello,
            "desktop_token_hash": tokenHash,
            "label": label,
        ])
        guard status == 201 else { throw WalletSignedRequest.failure(data, status: status) }
        guard let pairing = try object(data)["pairing"] as? [String: Any], let id = pairing["id"] as? String else {
            throw WalletError(code: "malformed", message: "Last1 ID sent an answer the wallet could not read.")
        }
        return id
    }

    func pairings() async throws -> [DesktopServerPairing] {
        let (data, status) = try await call("GET", "/api/desktop/pairings")
        guard status == 200 else { throw WalletSignedRequest.failure(data, status: status) }
        struct Listing: Decodable { var pairings: [DesktopServerPairing] }
        guard let listing = try? JSONDecoder().decode(Listing.self, from: data) else {
            throw WalletError(code: "malformed", message: "Last1 ID sent an answer the wallet could not read.")
        }
        return listing.pairings
    }

    func revoke(id: String) async throws {
        let (data, status) = try await call("DELETE", "/api/desktop/pairings/\(id)")
        guard status == 204 || status == 404 else { throw WalletSignedRequest.failure(data, status: status) }
    }

    func startTrust(id: String, tokenHash: String) async throws {
        let (data, status) = try await call("POST", "/api/desktop/pairings/\(id)/trust", json: ["token_hash": tokenHash])
        guard status == 204 else { throw WalletSignedRequest.failure(data, status: status) }
    }

    func pending() async throws -> [DesktopPendingRequest] {
        let (data, status) = try await call("GET", "/api/desktop/requests/pending")
        guard status == 200 else { throw WalletSignedRequest.failure(data, status: status) }
        struct Listing: Decodable { var requests: [DesktopPendingRequest] }
        guard let listing = try? JSONDecoder().decode(Listing.self, from: data) else {
            throw WalletError(code: "malformed", message: "Last1 ID sent an answer the wallet could not read.")
        }
        return listing.requests
    }

    /// False when the request expired before the answer arrived.
    func reply(id: String, sealedReply: String) async throws -> Bool {
        let (data, status) = try await call("POST", "/api/desktop/requests/\(id)/reply", json: ["sealed_reply": sealedReply])
        if status == 410 { return false }
        guard status == 204 else { throw WalletSignedRequest.failure(data, status: status) }
        return true
    }

    func setPushToken(_ token: String, environment: String) async throws {
        let (data, status) = try await call("PUT", "/api/desktop/push-token", json: ["token": token, "environment": environment])
        guard status == 200 else { throw WalletSignedRequest.failure(data, status: status) }
    }
}

// MARK: - Requests from a computer

/// A request opened with the pairing's key. Checked before it is shown.
struct DesktopRequest: Identifiable, Equatable, Sendable {
    enum Kind: Equatable, Sendable {
        case fill
        case save(username: String, password: String)
        /// The two-factor code for this site.
        case code
        /// Details from an AutoFill profile, for a form.
        case profile
        /// A new relay address for this site.
        case relay
        /// Sites, usernames and relay addresses, to show on the computer. No passwords.
        case list
    }

    var id: String
    var rid: String
    var pairing: DesktopPairing
    var computer: String
    /// Empty for a list, which isn't about one site.
    var host: String
    var kind: Kind
    /// The login the person picked on the computer, if they picked one there.
    var wantedUsername: String?

    static let maxAge: TimeInterval = 2 * 60

    /// Opens and checks a pending request. Nil when it can't be trusted.
    static func open(_ pending: DesktopPendingRequest, pairing: DesktopPairing, now: Date = Date()) -> DesktopRequest? {
        guard pending.pairingId == pairing.id, let key = pairing.symmetricKey,
              let body = try? DesktopCrypto.open(pending.sealedRequest, key: key, purpose: "request"),
              (body["v"] as? Int) == 1,
              let rid = body["rid"] as? String, !rid.isEmpty, rid.count <= 64,
              let at = body["at"] as? Double,
              abs(now.timeIntervalSince1970 * 1000 - at) <= maxAge * 1000 else {
            return nil
        }
        let type = body["type"] as? String
        if type == "list" {
            return DesktopRequest(id: pending.id, rid: rid, pairing: pairing, computer: pairing.label, host: "", kind: .list)
        }
        guard let rawHost = body["host"] as? String, let host = PasswordVault.host(from: rawHost) else { return nil }
        let kind: Kind
        switch type {
        case "code":
            kind = .code
        case "profile":
            kind = .profile
        case "relay":
            kind = .relay
        case "fill":
            kind = .fill
        case "save":
            let username = String((body["username"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).prefix(SafariBridge.maxUsernameLength))
            guard let password = body["password"] as? String, !password.isEmpty, password.count <= SafariBridge.maxPasswordLength else { return nil }
            kind = .save(username: username, password: password)
        default:
            return nil
        }
        return DesktopRequest(id: pending.id, rid: rid, pairing: pairing, computer: pairing.label, host: host, kind: kind, wantedUsername: body["username"] as? String)
    }

    /// Logins saved for this site, last used first. The one picked on the
    /// computer comes before the rest.
    func logins(in all: [LoginRecord]) -> [LoginRecord] {
        let sorted = all
            .filter { PasswordVault.matches(site: $0.site, host: host) && (kind != .code || $0.hasCode == true) }
            .sorted { ($0.lastUsedAt ?? $0.updatedAt) > ($1.lastUsedAt ?? $1.updatedAt) }
        guard let wantedUsername, case .fill = kind else { return sorted }
        return sorted.filter { $0.username == wantedUsername } + sorted.filter { $0.username != wantedUsername }
    }

    func sealReply(_ reply: [String: Any]) throws -> String {
        guard let key = pairing.symmetricKey else {
            throw WalletError(code: "pairing", message: "This computer's key is missing. Pair it again.")
        }
        var body = reply
        body["v"] = 1
        body["rid"] = rid
        return try DesktopCrypto.seal(body, key: key, purpose: "reply|\(id)")
    }
}

/// What the phone sends a computer, apart from a login itself.
enum DesktopReplies {
    /// Bytes of JSON that still fit in one sealed reply (90,000 characters).
    static let maxListBytes = 65_000
    private static let maxRelayBytes = 20_000

    /// Sites, usernames and relay addresses. Never a password or a two-factor
    /// secret: `code` only says that a login has one. When they don't all fit,
    /// the logins used most recently are sent and `total` counts them all.
    static func list(logins: [LoginRecord], aliases: [RelayAlias], maxBytes: Int = maxListBytes) -> [String: Any] {
        let relays = fitting(aliases.map { alias -> [String: Any] in
            ["address": alias.address, "title": alias.title, "site": alias.site ?? "", "on": alias.enabled]
        }, bytes: min(maxRelayBytes, maxBytes / 2))
        let recent = logins.sorted { ($0.lastUsedAt ?? $0.updatedAt) > ($1.lastUsedAt ?? $1.updatedAt) }
        let sent = fitting(recent.map { login -> [String: Any] in
            ["site": login.site, "username": login.username, "code": login.hasCode == true]
        }, bytes: maxBytes - relays.bytes)
        return ["status": "approved", "logins": sent.rows, "relays": relays.rows, "total": logins.count]
    }

    /// The first rows that fit.
    private static func fitting(_ rows: [[String: Any]], bytes limit: Int) -> (rows: [[String: Any]], bytes: Int) {
        var kept: [[String: Any]] = []
        var used = 0
        for row in rows {
            let size = ((try? JSONSerialization.data(withJSONObject: row))?.count ?? limit) + 1
            guard used + size <= limit else { break }
            kept.append(row)
            used += size
        }
        return (kept, used)
    }

    /// One AutoFill profile, the one the person picked.
    static func profile(_ item: NamedAutofillProfile) -> [String: Any] {
        var fields: [String: String] = [:]
        for field in AutofillField.allCases {
            let value = item.profile.filled(field)
            if !value.isEmpty { fields[field.rawValue] = value }
        }
        return ["status": "approved", "profiles": [["name": item.title, "fields": fields] as [String: Any]]]
    }
}

// MARK: - Shared state

/// What the app should show for paired computers: a pair link that was
/// opened, or the request list after a notification tap. Also holds the
/// push token until it can be sent with a signed request.
/// Pairing a computer (Last1 for Chrome). On in every build now that the
/// extension is published on the Chrome Web Store; set to false to hold the
/// Computers screen, pair links and pairing QRs out of a release.
enum DesktopPairingFeature {
    static let isAvailable = true
}

@MainActor
final class DesktopCenter: NSObject, ObservableObject {
    static let shared = DesktopCenter()

    @Published var pairLink: DesktopPairLink?
    @Published var showRequests = false
    /// Logins from trusted computers that would change a saved password.
    @Published var changedLogins: [DesktopSavedLogin] = []
    /// Taken off the screen until the wallet has been closed. A Face ID prompt
    /// also makes the app active again, which must not ask a second time.
    var putOffLogins: Set<String> = []

    @Published private(set) var deviceToken: String?
    private let sentTokenKey = "desktop.pushTokenSent"

    static var pushEnvironment: String {
        #if DEBUG
        "development"
        #else
        "production"
        #endif
    }

    func receive(deviceToken data: Data) {
        deviceToken = data.map { String(format: "%02x", $0) }.joined()
    }

    /// Asks for notifications (iOS shows the question once). False when they're off.
    private func askForNotifications() async -> Bool {
        let granted = await withCheckedContinuation { (done: CheckedContinuation<Bool, Never>) in
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { @Sendable granted, _ in
                done.resume(returning: granted)
            }
        }
        if granted { UIApplication.shared.registerForRemoteNotifications() }
        return granted
    }

    /// After pairing: asks for notifications, waits for iOS to hand over the
    /// push token, and sends it to Last1 ID. The token arrives a moment after
    /// the person allows notifications, so sending it straight away would find
    /// none and the phone would never be told about a login request.
    /// False when notifications are off.
    func turnOnNotifications(_ client: DesktopClient, account: Last1Account) async -> Bool {
        guard await askForNotifications() else { return false }
        await waitForDeviceToken()
        await sendPushTokenIfNeeded(client, account: account)
        return true
    }

    private func waitForDeviceToken() async {
        for _ in 0..<40 where deviceToken == nil {
            try? await Task.sleep(for: .milliseconds(250))
        }
    }

    /// Asks for notifications and returns this iPhone's push token. Nil when
    /// notifications are off, or iOS did not hand over a token.
    func pushTokenAfterAsking() async -> String? {
        guard await askForNotifications() else { return nil }
        await waitForDeviceToken()
        return deviceToken
    }

    /// Registers again on launch when notifications were allowed before.
    func registerIfAllowed() {
        UNUserNotificationCenter.current().getNotificationSettings { settings in
            guard settings.authorizationStatus == .authorized else { return }
            Task { @MainActor in UIApplication.shared.registerForRemoteNotifications() }
        }
    }

    /// What was last sent for an account. Last1 ID keeps the token on each
    /// pairing, so a newly paired computer needs it sent again.
    static func pushMarker(identityId: String, token: String, pairingIDs: [String]) -> String {
        "\(identityId):\(token):\(pushEnvironment):\(pairingIDs.sorted().joined(separator: ","))"
    }

    /// Sends the push token for this account if it, or the paired computers,
    /// changed. Needs a signed request.
    func sendPushTokenIfNeeded(_ client: DesktopClient, account: Last1Account) async {
        guard let token = deviceToken else { return }
        let paired = DesktopPairingStore.live.all().filter { $0.identityId == account.identityId }.map(\.id)
        let marker = Self.pushMarker(identityId: account.identityId, token: token, pairingIDs: paired)
        var sent = UserDefaults.standard.stringArray(forKey: sentTokenKey) ?? []
        guard !sent.contains(marker) else { return }
        do {
            try await client.setPushToken(token, environment: Self.pushEnvironment)
            sent = sent.filter { !$0.hasPrefix("\(account.identityId):") } + [marker]
            UserDefaults.standard.set(sent, forKey: sentTokenKey)
        } catch {
            // Requests still work without a push: the person opens the wallet.
        }
    }

    func forgetPushTokens() {
        UserDefaults.standard.removeObject(forKey: sentTokenKey)
    }
}

/// These use completion handlers on purpose. Swift calls the handler of an
/// `async` version from a background thread, and iOS stops the app for that
/// when the person taps a notification.
extension DesktopCenter: UNUserNotificationCenterDelegate {
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        let isRoom = RoomAlert(userInfo: notification.request.content.userInfo) != nil
        nonisolated(unsafe) let done = completionHandler
        Task { @MainActor in
            // An alert about a room shows as a banner. Tapping it opens the room.
            if !isRoom { DesktopCenter.shared.showRequests = true }
            done(isRoom ? [.banner, .sound] : [])
        }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let alert = RoomAlert(userInfo: response.notification.request.content.userInfo)
        nonisolated(unsafe) let done = completionHandler
        Task { @MainActor in
            if let alert {
                if let link = alert.link { RoomsModel.shared.link = link }
            } else {
                DesktopCenter.shared.showRequests = true
            }
            done()
        }
    }
}

/// Takes notification taps, and hands the APNs device token to DesktopCenter.
final class WalletAppDelegate: NSObject, UIApplicationDelegate {
    /// Set here and not when the first screen appears: iOS hands over the tap
    /// that opened a closed wallet right after launch, and drops it if nobody listens.
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        UNUserNotificationCenter.current().delegate = DesktopCenter.shared
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        Task { @MainActor in DesktopCenter.shared.receive(deviceToken: deviceToken) }
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        // No push: requests are still there when the wallet is opened.
    }
}

// MARK: - Pairing

@MainActor
enum DesktopPairingFlow {
    /// The phone's half of pairing, after Face ID: fetch the computer's key,
    /// check it against the QR, make the shared key and a token for the
    /// computer, and hand Last1 ID only sealed or hashed values.
    static func pair(
        link: DesktopPairLink,
        account: Last1Account,
        client: DesktopClient,
        store: DesktopPairingStore = .live
    ) async throws -> DesktopPairing {
        let encapsulationKey = try await client.offer(handle: link.handle)
        let (kemCiphertext, key) = try DesktopCrypto.encapsulate(encapsulationKey: encapsulationKey, handle: link.handle)
        let token = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }.base64URL
        let tokenHash = SHA256.hash(data: Data(token.utf8)).map { String(format: "%02x", $0) }.joined()
        let hello = try DesktopCrypto.seal(["v": 1, "token": token, "account": account.label], key: key, purpose: "hello")
        let id = try await client.createPairing(
            handle: link.handle,
            kemCiphertext: kemCiphertext,
            sealedHello: hello,
            tokenHash: tokenHash,
            label: link.name
        )
        let pairing = DesktopPairing(
            id: id,
            identityId: account.identityId,
            label: link.name,
            key: key.withUnsafeBytes { Data($0) }.base64URL,
            pairedAt: Date()
        )
        try store.save(pairing)
        return pairing
    }
}
