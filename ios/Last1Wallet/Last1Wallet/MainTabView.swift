import SwiftUI

/// The wallet's five main areas, shown in a tab bar once the wallet is open.
/// Each tab keeps its own navigation stack, so switching tabs never loses
/// where the person was.
enum WalletTab: String, Hashable {
    case id
    case logins
    case relay
    case accounts
    case me
}

struct MainTabView: View {
    @ObservedObject var model: WalletModel
    @SceneStorage("wallet.tab") private var selection: WalletTab = .id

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

            Tab("Relay", systemImage: "envelope.badge.shield.half.filled", value: WalletTab.relay) {
                NavigationStack {
                    RelayAddressesView(model: model)
                }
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
    }
}

/// Logins tab: the passwords saved for other sites and the post-quantum
/// passkeys made on this iPhone, switched with a control in the title bar.
struct LoginsView: View {
    enum Kind: String, CaseIterable, Identifiable {
        case passwords
        case passkeys

        var id: String { rawValue }

        var title: String {
            switch self {
            case .passwords: "Passwords"
            case .passkeys: "Passkeys"
            }
        }
    }

    @ObservedObject var model: WalletModel
    @AppStorage("logins.kind") private var kind: Kind = .passwords

    var body: some View {
        Group {
            switch kind {
            case .passwords:
                PasswordsView()
            case .passkeys:
                PasskeysView(model: model)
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
                .frame(maxWidth: 240)
                .accessibilityIdentifier("logins.kind")
            }
        }
    }
}
