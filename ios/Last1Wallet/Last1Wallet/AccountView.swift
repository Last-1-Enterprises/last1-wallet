import SwiftUI

/// Links the App Store listing and App Review rely on. Account deletion is
/// guideline 5.1.1(v); privacy policy and support are guideline 1.5 and 5.1.1(i).
enum WalletLinks {
    /// The only web page the wallet opens. `client=last1-wallet` lets last1.id
    /// hide storefront chrome on this path. Privacy, terms, and support are
    /// shown inside the app so Safari never loads last1.id marketing pages.
    static let deleteAccount = URL(string: "https://auth.last1.id/settings/delete-account?client=last1-wallet")!
    /// App Store Connect metadata only. The wallet does not open these URLs.
    static let privacyMetadata = URL(string: "https://last1.id/privacy#wallet")!
    static let termsMetadata = URL(string: "https://last1.id/terms")!
    static let supportMetadata = URL(string: "https://last1.id/support")!
    static let supportMail = URL(string: "mailto:support@last1.id")!
    /// Last1 for Chrome on the Chrome Web Store (free). The wallet never opens
    /// it on the phone, where it can't be installed: the Computers screen
    /// shares it so the person can open it on their computer.
    static let chromeExtension = URL(string: "https://chromewebstore.google.com/detail/aecblbpmnjljhoacajkkkofenmkneapc")!

    /// Every http(s) URL the wallet opens. Keep this the source of truth for
    /// App Review: it must not include a storefront.
    static var safariPages: [URL] {
        [deleteAccount]
    }

    static var versionLabel: String {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String ?? "?"
        let build = info?["CFBundleVersion"] as? String ?? "?"
        return "\(version) (\(build))"
    }
}

/// Settings sections for the Last1 ID account, this wallet, and About.
struct AccountSections: View {
    @ObservedObject var model: WalletModel
    @State private var confirmDeleteAccount = false
    @State private var confirmErase = false
    @State private var offerEraseAfterDelete = false
    /// Set when the delete page opens, so coming back to the wallet offers to erase it.
    @State private var pendingEraseOffer = false
    @Environment(\.openURL) private var openURL
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        Last1AccountsSection(model: model)
        if DesktopPairingFeature.isAvailable {
            Section {
                NavigationLink {
                    DesktopComputersView(model: model)
                } label: {
                    Label("Computers", systemImage: "laptopcomputer.and.iphone")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.foreground)
                        .frame(minHeight: BrandSpace.tap)
                }
                .accessibilityIdentifier("me.computers")
            } footer: {
                Text("Fill logins in Chrome on your computer. Each one is approved here with Face ID.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
        }
        RoomsSection(model: model)
        Section {
            Button(role: .destructive) {
                confirmDeleteAccount = true
            } label: {
                Label("Delete Last1 ID account", systemImage: "person.crop.circle.badge.xmark")
                    .font(BrandFont.body)
                    .frame(minHeight: BrandSpace.tap)
            }
            .accessibilityIdentifier("account.delete")
        } header: {
            Text("Last1 ID account")
        } footer: {
            Text("Deleting your Last1 ID revokes every credential issued to it and every app you shared with. You confirm on auth.last1.id in Safari. When you come back, you can erase this wallet too.")
                .font(BrandFont.footnote)
        }
        .listRowBackground(BrandColor.card)
        .confirmationDialog(
            "Delete your Last1 ID account?",
            isPresented: $confirmDeleteAccount,
            titleVisibility: .visible
        ) {
            Button("Continue to delete", role: .destructive) {
                pendingEraseOffer = true
                openURL(WalletLinks.deleteAccount)
            }
            .accessibilityIdentifier("account.delete.continue")
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This opens auth.last1.id in Safari, where you sign in and type your email to confirm. Deletion cannot be undone.")
        }

        Section {
            Button(role: .destructive) {
                confirmErase = true
            } label: {
                Label("Erase this wallet", systemImage: "trash")
                    .font(BrandFont.body)
                    .frame(minHeight: BrandSpace.tap)
            }
            .accessibilityIdentifier("wallet.erase")
        } header: {
            Text("This wallet")
        } footer: {
            Text("Removes credentials, keys, and saved passkeys from this device. Backups in Files and iCloud stay there. Your Last1 ID account is not deleted.")
                .font(BrandFont.footnote)
        }
        .listRowBackground(BrandColor.card)
        .confirmationDialog(
            "Erase this wallet?",
            isPresented: $confirmErase,
            titleVisibility: .visible
        ) {
            Button("Erase wallet", role: .destructive) {
                model.eraseWallet()
            }
            .accessibilityIdentifier("wallet.erase.confirm")
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Credentials and keys on this device are deleted. Without a saved backup and its 24-word phrase they cannot come back.")
        }

        Section {
            NavigationLink {
                WalletLegalView(page: .privacy)
            } label: {
                Label("Privacy Policy", systemImage: "hand.raised")
                    .font(BrandFont.body)
                    .foregroundStyle(BrandColor.foreground)
                    .frame(minHeight: BrandSpace.tap)
            }
            .accessibilityIdentifier("about.privacy")
            NavigationLink {
                WalletLegalView(page: .terms)
            } label: {
                Label("Terms of Service", systemImage: "doc.text")
                    .font(BrandFont.body)
                    .foregroundStyle(BrandColor.foreground)
                    .frame(minHeight: BrandSpace.tap)
            }
            .accessibilityIdentifier("about.terms")
            NavigationLink {
                WalletLegalView(page: .support)
            } label: {
                Label("Help and support", systemImage: "questionmark.circle")
                    .font(BrandFont.body)
                    .foregroundStyle(BrandColor.foreground)
                    .frame(minHeight: BrandSpace.tap)
            }
            .accessibilityIdentifier("about.support")
            LabeledContent("Version") {
                Text(WalletLinks.versionLabel)
                    .font(BrandFont.body)
                    .foregroundStyle(BrandColor.mutedForeground)
            }
            .frame(minHeight: BrandSpace.tap)
            .accessibilityIdentifier("about.version")
        } header: {
            Text("About")
        }
        .listRowBackground(BrandColor.card)
        // Privacy, terms, and support stay in the app. Safari is used only
        // for Last1 ID account deletion (guideline 5.1.1(v)).
        .onChange(of: scenePhase) { _, phase in
            if phase == .active, pendingEraseOffer {
                pendingEraseOffer = false
                offerEraseAfterDelete = true
            }
        }
        .alert("Erase this wallet too?", isPresented: $offerEraseAfterDelete) {
            Button("Erase wallet", role: .destructive) {
                model.eraseWallet()
            }
            Button("Keep wallet", role: .cancel) {}
        } message: {
            Text("If you deleted your Last1 ID, its credentials are revoked. Erase removes them and their keys from this device.")
        }
    }
}

enum WalletLegalPage: String {
    case privacy
    case terms
    case support

    var title: String {
        switch self {
        case .privacy: return "Privacy Policy"
        case .terms: return "Terms of Service"
        case .support: return "Help and support"
        }
    }
}

/// Wallet-only legal copy. It does not load last1.id, so a reviewer never
/// sees marketing chrome from Settings.
struct WalletLegalView: View {
    let page: WalletLegalPage
    @Environment(\.openURL) private var openURL

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BrandSpace.md) {
                ForEach(walletLegalParagraphs(page), id: \.self) { paragraph in
                    Text(paragraph)
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.foreground)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if page == .support {
                    Button {
                        openURL(WalletLinks.supportMail)
                    } label: {
                        Label("Email support@last1.id", systemImage: "envelope")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(BrandPrimaryButtonStyle())
                    .accessibilityIdentifier("about.support.mail")
                }
            }
            .padding(BrandSpace.md)
        }
        .brandScreen()
        .navigationTitle(page.title)
        .navigationBarTitleDisplayMode(.inline)
        .accessibilityIdentifier("about.\(page.rawValue).page")
    }
}

func walletLegalParagraphs(_ page: WalletLegalPage) -> [String] {
    switch page {
    case .privacy:
        return [
            "Last1 Wallet is operated by Last 1 Enterprises, LLC, 1401 Lavaca St. Unit #140, Austin, TX 78701.",
            "Kept on this device: your credentials, the keys that sign what you share (in the Secure Enclave, which they never leave), passkeys the app creates, passwords you save for other sites (in the keychain, this device only), the AutoFill profiles you type in or copy from a contact you pick (name, contact and address details you choose to fill into forms), and your settings. Face ID is handled by iOS; the app only learns whether it succeeded. QR codes you scan are read on the device and not sent to us. The 24-word recovery phrase is shown to you once and is not sent to us.",
            "Sent to Last1 ID: when you sign in to get a credential, the app receives your Last1 ID email, name, and account identifier, and sends us the public half of a device key so the credential is bound to this device. To check whether a credential was revoked, the app downloads a public status list that carries nothing about you. We use this only to issue and check your credentials.",
            "Relay addresses: when you make one, Last1 ID stores the address, the site and note you give it, and counts of forwarded mail. Mail sent to it passes through Last1's mail service (run on Cloudflare) on its way to your Last1 ID email and is not kept. Delete an address to stop it for good.",
            "Rooms, for accounts that have them: this iPhone keeps who you invited, what each room is for and what you approved, for a year, without the messages. The keys that sign for you stay in the Secure Enclave. The room service handles the messages while a room is open. If you turn on alerts, Last1 ID stores this iPhone's name and its notification address until you turn them off. An alert never holds a message or a name.",
            "Shared with a verifier: only the claims you approve for that presentation, and only when you show a QR code or approve a request. Each verifier sees a different identifier.",
            "Not in the app: no tracking, no advertising, no analytics, and no third-party SDKs that collect data. We do not sell data. Backups are encrypted on this device before they are saved. Automatic backups go to your own iCloud Drive, and you can turn them off or delete them on the Me tab. Others are files you save where you choose. Your 24-word phrase opens them, or any two of the recovery pieces you set up. We do not get a copy. If you choose to, Last1 ID stores one recovery piece, which cannot open a backup by itself, and emails you when it is used.",
            "Deleting your data: tap Delete Last1 ID account on the Me tab to delete the account on Last1 ID. Erase this wallet removes everything the app keeps on this device; backups in iCloud and Files stay until you delete them. Questions: support@last1.id.",
        ]
    case .terms:
        return [
            "Last1 Wallet is free. It does not sell digital goods or services. Some features are being tried with a small number of accounts first. None of them can be bought.",
            "You must be 18 or older to use this app. Credentials and keys stay on this device until you choose to share them. Last1 Wallet does not guarantee that any verifier will accept a credential.",
            "Last 1 Enterprises, LLC, 1401 Lavaca St. Unit #140, Austin, TX 78701 operates this app. Questions: support@last1.id.",
        ]
    case .support:
        return [
            "Email support@last1.id. Tell us what you were doing, what you expected, and what happened. Include the version from the Me tab, under About. Never send us your 24-word recovery phrase. We will never ask for it.",
            "To delete your Last1 ID, tap Delete Last1 ID account on the Me tab. To remove the wallet from this device without deleting the account, tap Erase this wallet.",
            "A lost device comes back from your iCloud backup, or a backup file you saved, and your 24-word phrase or any two recovery pieces. Last1 does not keep a copy of your backup, so we cannot recover it for you.",
        ]
    }
}
