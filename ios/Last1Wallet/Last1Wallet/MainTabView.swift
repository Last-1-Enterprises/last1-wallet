import SwiftUI

/// The wallet's main areas, shown in a tab bar once the wallet is open. Rooms
/// only shows for accounts that Last1 ID lets use rooms.
/// Each tab keeps its own navigation stack, so switching tabs never loses
/// where the person was.
enum WalletTab: String, Hashable {
    case id
    case logins
    case rooms
    case accounts
    case me
}

struct MainTabView: View {
    @ObservedObject var model: WalletModel
    @ObservedObject private var access = RoomAccess.shared
    @ObservedObject private var rooms = RoomsModel.shared
    @SceneStorage("wallet.tab") private var selection: WalletTab = .id
    /// Relay addresses had their own tab until 1.4. People who made some are told once.
    @AppStorage("relay.movedNoteChecked") private var movedNoteChecked = false
    @State private var showsMovedNote = false
    @Environment(\.scenePhase) private var scenePhase

    private var roomAccount: Last1Account? { access.account(in: model.last1Accounts) }

    var body: some View {
        TabView(selection: $selection) {
            Tab("ID", systemImage: "person.badge.shield.checkmark", value: WalletTab.id) {
                CredentialListView(model: model)
            }

            Tab("Logins", systemImage: "key.horizontal", value: WalletTab.logins) {
                NavigationStack {
                    LoginsView(model: model)
                }
            }

            if let roomAccount {
                Tab("Rooms", systemImage: "bubble.left.and.bubble.right", value: WalletTab.rooms) {
                    NavigationStack {
                        RoomsView(model: model, account: roomAccount)
                    }
                }
                .badge(rooms.waitingCount)
            }

            Tab("Accounts", systemImage: "rectangle.stack", value: WalletTab.accounts) {
                NavigationStack {
                    AccountsView(model: model)
                }
            }

            Tab("Me", systemImage: "person.crop.circle", value: WalletTab.me) {
                NavigationStack {
                    SecuritySettingsView(model: model)
                }
            }
        }
        // Liquid Glass tab bar: shrinks while a list scrolls down, returns on scroll up.
        .tabBarMinimizeBehavior(.onScrollDown)
        .onChange(of: roomAccount == nil) { _, hidden in
            if hidden, selection == .rooms { selection = .id }
        }
        // Keeps the number on the tab current. Reading rooms needs no Face ID.
        .task(id: roomAccount?.identityId) { await refreshRooms() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { Task { await refreshRooms() } }
        }
        .onAppear(perform: checkMovedNote)
        .alert("Relay moved to Logins", isPresented: $showsMovedNote) {
            Button("OK", role: .cancel) {}
        } message: {
            Text("Your relay addresses are in the Logins tab now, under Emails.")
        }
    }

    private func refreshRooms() async {
        guard roomAccount != nil else { return }
        await rooms.refresh()
    }

    private func checkMovedNote() {
        guard !movedNoteChecked else { return }
        movedNoteChecked = true
        #if DEBUG
        if DebugDemoData.isOn { return }
        #endif
        model.reloadLast1Accounts()
        showsMovedNote = model.last1Accounts.contains { !RelayAliasCache.live.load(account: $0.identityId).isEmpty }
    }
}

/// Logins tab: the passwords saved for other sites, the post-quantum passkeys
/// made on this iPhone and the relay email addresses, switched with a control
/// in the title bar.
struct LoginsView: View {
    enum Kind: String, CaseIterable, Identifiable {
        case passwords
        case passkeys
        case emails

        var id: String { rawValue }

        var title: String {
            switch self {
            case .passwords: "Passwords"
            case .passkeys: "Passkeys"
            case .emails: "Emails"
            }
        }
    }

    @ObservedObject var model: WalletModel
    @AppStorage("logins.kind") private var kind: Kind = .passwords
    /// Set by New email address in the + menu: opens the form on Emails.
    @State private var newEmail = false

    var body: some View {
        Group {
            switch kind {
            case .passwords:
                PasswordsView {
                    newEmail = true
                    kind = .emails
                }
            case .passkeys:
                PasskeysView(model: model)
            case .emails:
                RelayAddressesView(model: model, startNew: $newEmail)
            }
        }
        .toolbar {
            ToolbarItem(placement: .principal) {
                Picker("Show", selection: $kind) {
                    ForEach(Kind.allCases) { option in
                        Text(option.title).tag(option)
                    }
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 270)
                .accessibilityIdentifier("logins.kind")
            }
        }
    }
}
