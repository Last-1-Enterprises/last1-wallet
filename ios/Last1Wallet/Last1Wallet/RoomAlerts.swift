import Foundation
import Last1WalletCore
import LocalAuthentication
import SwiftUI
import UIKit

/// The list of phones that get alerts, kept by Last1 ID. It needs no paired
/// computer. Alerts say that something is waiting, never what.
@MainActor
struct WalletDevicesClient {
    static let allowedPaths = "^/api/wallet-devices(/features|/[0-9a-f-]{36}(/test)?)?$"

    let signed: WalletSignedRequest

    init(account: Last1Account, store: PasskeyStore, context: LAContext) {
        signed = WalletSignedRequest(account: account, store: store, context: context)
    }

    private func call(_ method: String, _ path: String, json: [String: Any]? = nil) async throws -> Data {
        let (data, status) = try await signed.send(method, "/api/wallet-devices" + path, json: json, allowedPath: Self.allowedPaths)
        guard (200..<300).contains(status) else { throw WalletSignedRequest.failure(data, status: status) }
        return data
    }

    /// Features that aren't open to everyone and are on for this account.
    func features() async throws -> [String] {
        struct Answer: Decodable { var features: [String] }
        return try JSONDecoder().decode(Answer.self, from: try await call("GET", "/features")).features
    }

    func save(device: UUID, token: String, environment: String, name: String) async throws {
        _ = try await call("PUT", "/\(device.uuidString.lowercased())", json: ["token": token, "environment": environment, "name": name])
    }

    func remove(device: UUID) async throws {
        do {
            _ = try await call("DELETE", "/\(device.uuidString.lowercased())")
        } catch let error as WalletError where error.code == "http_404" {
            // Already gone, for example removed on the website.
        }
    }

    /// True when Apple took the alert. It isn't proof that it was shown.
    func test(device: UUID) async throws -> Bool {
        struct Answer: Decodable { var sent: Int }
        return try JSONDecoder().decode(Answer.self, from: try await call("POST", "/\(device.uuidString.lowercased())/test")).sent > 0
    }
}

/// Which accounts on this iPhone may use rooms. Last1 ID decides. The room
/// service checks again, so this only controls what the wallet shows.
@MainActor
final class RoomAccess: ObservableObject {
    static let shared = RoomAccess()
    static let feature = "rooms"

    private static let allowedKey = "rooms.allowedAccounts"
    private static let checkedKey = "rooms.checkedAt"
    private let defaults: UserDefaults

    @Published private(set) var allowed: Set<String>

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        allowed = Set(defaults.stringArray(forKey: Self.allowedKey) ?? [])
    }

    func account(in accounts: [Last1Account]) -> Last1Account? {
        accounts.first { allowed.contains($0.identityId) }
    }

    func set(_ identityId: String, allowed isAllowed: Bool) {
        if isAllowed { allowed.insert(identityId) } else { allowed.remove(identityId) }
        defaults.set(allowed.sorted(), forKey: Self.allowedKey)
    }

    /// Asks at most twice a day, and only while a screen that just used Face ID
    /// for a signed request is open, so rooms never cause an extra prompt.
    func refreshIfDue(_ account: Last1Account, store: PasskeyStore, context: LAContext, now: Date = Date()) async {
        #if DEBUG
        if DebugDemoData.isOn { return }
        #endif
        var checked = defaults.dictionary(forKey: Self.checkedKey) as? [String: Double] ?? [:]
        if let last = checked[account.identityId], now.timeIntervalSince1970 - last < 12 * 3_600 { return }
        guard let features = try? await WalletDevicesClient(account: account, store: store, context: context).features() else { return }
        set(account.identityId, allowed: features.contains(Self.feature))
        checked[account.identityId] = now.timeIntervalSince1970
        defaults.set(checked, forKey: Self.checkedKey)
    }

    func forget() {
        allowed = []
        defaults.removeObject(forKey: Self.allowedKey)
        defaults.removeObject(forKey: Self.checkedKey)
    }
}

/// Turning alerts on and off for this iPhone.
@MainActor
struct RoomAlertSetup {
    let account: Last1Account
    let store: PasskeyStore
    let rooms: RoomsModel

    /// Whether Last1 ID has this iPhone's current push token.
    static func isOn(_ book: RoomBook, token: String?) -> Bool {
        guard let token, book.alertAccount != nil else { return false }
        return book.alertToken == token
    }

    /// Asks iOS for permission, then adds this iPhone to the account's list.
    /// False when notifications are off for the wallet.
    func turnOn() async throws -> Bool {
        guard let token = await DesktopCenter.shared.pushTokenAfterAsking() else { return false }
        let context = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
        try await WalletDevicesClient(account: account, store: store, context: context).save(
            device: rooms.book.deviceID, token: token, environment: DesktopCenter.pushEnvironment, name: UIDevice.current.name
        )
        try rooms.update {
            $0.alertAccount = account.identityId
            $0.alertToken = token
        }
        return true
    }

    func turnOff() async throws {
        let context = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
        try await WalletDevicesClient(account: account, store: store, context: context).remove(device: rooms.book.deviceID)
        try rooms.update {
            $0.alertAccount = nil
            $0.alertToken = nil
        }
    }

    func sendTest() async throws -> Bool {
        let context = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
        return try await WalletDevicesClient(account: account, store: store, context: context).test(device: rooms.book.deviceID)
    }
}

struct RoomAlertsView: View {
    @ObservedObject var model: WalletModel
    let account: Last1Account
    @ObservedObject var rooms = RoomsModel.shared
    @ObservedObject private var center = DesktopCenter.shared
    @State private var working = false
    @State private var note: String?
    @Environment(\.openURL) private var openURL

    private var isOn: Bool { RoomAlertSetup.isOn(rooms.book, token: center.deviceToken) }
    private var setup: RoomAlertSetup { RoomAlertSetup(account: account, store: model.passkeyStore, rooms: rooms) }

    var body: some View {
        List {
            Section {
                Label(isOn ? "Alerts are on for this iPhone" : "Alerts are off for this iPhone",
                      systemImage: isOn ? "bell.badge.fill" : "bell.slash")
                    .labelStyle(BrandChipLabelStyle())
                    .accessibilityIdentifier("rooms.alerts.status")
                if isOn {
                    Button("Send a test alert") { run { try await setup.sendTest() ? "Sent. It should arrive in a few seconds." : "Apple did not take the alert. Turn alerts off and on again." } }
                        .accessibilityIdentifier("rooms.alerts.test")
                    Button("Turn off", role: .destructive) { run { try await setup.turnOff(); return nil } }
                } else {
                    Button("Turn on alerts") { run { try await setup.turnOn() ? nil : "Notifications are off. Turn them on for Last1 Wallet in Settings." } }
                        .accessibilityIdentifier("rooms.alerts.on")
                    Button("Open Settings") {
                        if let url = URL(string: UIApplication.openNotificationSettingsURLString) { openURL(url) }
                    }
                }
                if let note {
                    Text(note)
                        .font(BrandFont.subheadline)
                        .foregroundStyle(BrandColor.foreground)
                        .accessibilityIdentifier("rooms.alerts.note")
                }
            } footer: {
                Text("An alert says that something is waiting. It never shows a message, a name or what the room is for. You can also remove this iPhone at auth.last1.id under Active sessions.")
                    .font(BrandFont.footnote)
            }
            .brandRow()
            .disabled(working)
        }
        .brandList()
        .navigationTitle("Alerts")
        .navigationBarTitleDisplayMode(.inline)
        .overlay { if working { ProgressView() } }
        .task { rooms.load() }
    }

    private func run(_ work: @escaping @MainActor () async throws -> String?) {
        Task {
            working = true
            defer { working = false }
            do {
                note = try await work()
            } catch {
                note = passkeyFlowMessage(error, fallback: "Last1 ID could not be reached.")
            }
        }
    }
}

/// The two room keys and their fingerprints, to compare with the ones the room
/// service is set up with.
struct RoomKeysView: View {
    @ObservedObject var rooms = RoomsModel.shared

    var body: some View {
        List {
            if rooms.hasKeys {
                key(.approval, title: "Approval key", icon: "faceid",
                    text: "Needs Face ID or your passcode every time. It approves messages, and opens and extends rooms.")
                key(.reading, title: "Reading key", icon: "eye",
                    text: "Works while this iPhone is unlocked. It loads messages, refuses them, and closes rooms. It can't approve anything.")
            } else {
                Section {
                    Button("Make room keys") { rooms.makeKeys() }
                        .accessibilityIdentifier("rooms.keys.make")
                } footer: {
                    Text("Makes two keys in this iPhone's Secure Enclave. They never leave it, are in no backup, and are separate from the key that signs you in to Last1 ID.")
                        .font(BrandFont.footnote)
                }
                .brandRow()
            }
            if let message = rooms.message {
                Section { Text(message).font(BrandFont.subheadline).foregroundStyle(BrandColor.danger) }.brandRow()
            }
        }
        .brandList()
        .navigationTitle("Room keys")
        .navigationBarTitleDisplayMode(.inline)
        .task { rooms.load() }
    }

    @ViewBuilder
    private func key(_ role: RoomKeyRole, title: String, icon: String, text: String) -> some View {
        if let publicKey = rooms.publicKeys[role] {
            let fingerprint = RoomKeyStore.fingerprint(role, publicKey: publicKey)
            Section {
                Label(title, systemImage: icon)
                    .labelStyle(BrandChipLabelStyle())
                Text(fingerprint)
                    .font(.system(.body, design: .monospaced))
                    .foregroundStyle(BrandColor.foreground)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    // Read out one character at a time.
                    .accessibilityLabel(Text(fingerprint).speechSpellsOutCharacters())
                    .accessibilityIdentifier("rooms.keys.\(role.rawValue)")
                ShareLink("Share the public key", item: "\(title)\n\(fingerprint)\n\(publicKey.base64URL)")
            } footer: {
                Text(text).font(BrandFont.footnote)
            }
            .brandRow()
        }
    }
}
