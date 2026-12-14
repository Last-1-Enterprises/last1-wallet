import SwiftUI

/// Links the App Store listing and App Review rely on. Account deletion is
/// guideline 5.1.1(v); privacy policy and support are guideline 1.5 and 5.1.1(i).
enum WalletLinks {
    static let deleteAccount = URL(string: "https://auth.last1.id/settings/delete-account")!
    static let privacy = URL(string: "https://last1.id/privacy#wallet")!
    static let terms = URL(string: "https://last1.id/terms")!
    static let support = URL(string: "https://last1.id/support")!

    /// Every URL the wallet opens in Safari. Keep this list the source of truth
    /// for App Review: none of these pages should sell plans.
    static var safariPages: [URL] {
        [deleteAccount, privacy, terms, support]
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
            Text("This iPhone")
        } footer: {
            Text("Removes credentials, keys, and saved passkeys from this iPhone. A backup you saved to Files stays there. Your Last1 ID account is not deleted.")
                .font(BrandFont.footnote)
        }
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
            Text("Credentials and keys on this iPhone are deleted. Without a saved backup and its 24-word phrase they cannot come back.")
        }

        Section {
            linkRow("Privacy Policy", systemImage: "hand.raised", url: WalletLinks.privacy, id: "about.privacy")
            linkRow("Terms of Service", systemImage: "doc.text", url: WalletLinks.terms, id: "about.terms")
            linkRow("Help and support", systemImage: "questionmark.circle", url: WalletLinks.support, id: "about.support")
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
        // Web pages open in Safari, not inside the wallet. The wallet sells
        // nothing and links to no purchase (App Store guideline 3.1.1).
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
            Text("If you deleted your Last1 ID, its credentials are revoked. Erase removes them and their keys from this iPhone.")
        }
    }

    private func linkRow(_ title: String, systemImage: String, url: URL, id: String) -> some View {
        Button {
            pendingEraseOffer = false
            openURL(url)
        } label: {
            Label(title, systemImage: systemImage)
                .font(BrandFont.body)
                .foregroundStyle(BrandColor.foreground)
                .frame(minHeight: BrandSpace.tap)
        }
        .accessibilityIdentifier(id)
    }
}
