import Combine
import SwiftUI

@MainActor
final class PasskeyProviderModel: ObservableObject {
    enum Mode {
        case configuration
        case register(rpID: String, userName: String, algorithm: Int)
        case assert(record: PasskeyRecord)
        case pick(records: [PasskeyRecord], serviceIdentifiers: [String])
        case error(title: String, message: String, rpID: String)
    }

    let mode: Mode
    let onCancel: () -> Void
    var onConfirm: (() -> Void)?
    var onSelect: ((PasskeyRecord) -> Void)?
    /// Saved passwords for the same site, offered under the passkeys.
    var logins: [LoginRecord]
    var onSelectLogin: ((LoginRecord) -> Void)?
    @Published var busy = false

    init(
        mode: Mode,
        onCancel: @escaping () -> Void,
        onConfirm: (() -> Void)? = nil,
        onSelect: ((PasskeyRecord) -> Void)? = nil,
        logins: [LoginRecord] = [],
        onSelectLogin: ((LoginRecord) -> Void)? = nil
    ) {
        self.mode = mode
        self.onCancel = onCancel
        self.onConfirm = onConfirm
        self.onSelect = onSelect
        self.logins = logins
        self.onSelectLogin = onSelectLogin
    }
}

struct PasskeyProviderScreen: View {
    @ObservedObject var model: PasskeyProviderModel

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: BrandSpace.md) {
                    content
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(BrandSpace.lg)
            }
            .brandScreen()
            .navigationTitle("Last1 Wallet")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { model.onCancel() }
                        .disabled(model.busy)
                }
            }
        }
        .tint(BrandColor.primaryText)
    }

    @ViewBuilder
    private var content: some View {
        switch model.mode {
        case .configuration:
            Text("Last1 Wallet saves your passkeys and passwords.")
                .font(BrandFont.title)
                .foregroundStyle(BrandColor.foreground)
            Text("When a site offers a passkey or security key, choose Last1 Wallet. Each passkey is post-quantum if the site accepts that, and the standard kind if not. It can also fill your AutoFill profile into any text field: long-press the field, tap AutoFill, then Passwords.")
                .font(BrandFont.body)
                .foregroundStyle(BrandColor.mutedForeground)
                .fixedSize(horizontal: false, vertical: true)
            Button("Done") { model.onConfirm?() }
                .buttonStyle(BrandPrimaryButtonStyle())
        case .register(let rpID, let userName, let algorithm):
            Text("Create a Last1 passkey")
                .font(BrandFont.title)
                .foregroundStyle(BrandColor.foreground)
            labeled("Site", rpID)
            labeled("Account", userName.isEmpty ? "This site did not send a user name." : userName)
            labeled("Type", PasskeyAlgorithm.label(algorithm))
            Text(PasskeyAlgorithm.isLast1(rpID)
                ? "The private key stays in the Secure Enclave on this iPhone. Face ID or the device passcode confirms it is you."
                : "Face ID or the device passcode confirms it is you each time. This passkey is saved in your encrypted backup, so you can use it on a new iPhone.")
                .font(BrandFont.footnote)
                .foregroundStyle(BrandColor.mutedForeground)
                .fixedSize(horizontal: false, vertical: true)
            Button("Create passkey") {
                model.busy = true
                model.onConfirm?()
            }
            .buttonStyle(BrandPrimaryButtonStyle())
            .disabled(model.busy)
        case .assert(let record):
            Text("Use a Last1 passkey")
                .font(BrandFont.title)
                .foregroundStyle(BrandColor.foreground)
            labeled("Site", record.relyingPartyID)
            labeled("Account", record.title)
            labeled("Type", PasskeyAlgorithm.label(record.coseAlgorithm))
            Button("Continue") {
                model.busy = true
                model.onConfirm?()
            }
            .buttonStyle(BrandPrimaryButtonStyle())
            .disabled(model.busy)
        case .pick(let records, let services):
            Text("Choose a Last1 passkey")
                .font(BrandFont.title)
                .foregroundStyle(BrandColor.foreground)
            if let first = services.first {
                labeled("Site", first)
            }
            if records.isEmpty && model.logins.isEmpty {
                Text("No passkey on this iPhone matches that site.")
                    .font(BrandFont.body)
                    .foregroundStyle(BrandColor.mutedForeground)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                ForEach(records) { record in
                    Button {
                        model.busy = true
                        model.onSelect?(record)
                    } label: {
                        VStack(alignment: .leading, spacing: BrandSpace.xs) {
                            Text(record.title)
                                .font(BrandFont.headline)
                                .foregroundStyle(BrandColor.foreground)
                            Text(record.relyingPartyID)
                                .font(BrandFont.caption)
                                .foregroundStyle(BrandColor.mutedForeground)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .buttonStyle(BrandSecondaryButtonStyle())
                    .disabled(model.busy)
                }
            }
            if !model.logins.isEmpty {
                Text("Saved passwords")
                    .font(BrandFont.caption)
                    .foregroundStyle(BrandColor.mutedForeground)
                ForEach(model.logins) { login in
                    Button {
                        model.busy = true
                        model.onSelectLogin?(login)
                    } label: {
                        VStack(alignment: .leading, spacing: BrandSpace.xs) {
                            Text(login.username.isEmpty ? "No username" : login.username)
                                .font(BrandFont.headline)
                                .foregroundStyle(BrandColor.foreground)
                            Text("Password for \(login.site)")
                                .font(BrandFont.caption)
                                .foregroundStyle(BrandColor.mutedForeground)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .buttonStyle(BrandSecondaryButtonStyle())
                    .disabled(model.busy)
                    .accessibilityIdentifier("passwords.inPasskeyPicker")
                }
            }
        case .error(let title, let message, let rpID):
            Text(title)
                .font(BrandFont.title)
                .foregroundStyle(BrandColor.foreground)
                .accessibilityIdentifier(
                    rpID == PasskeyAlgorithm.walletRelyingPartyID
                        ? "passkeys.walletRP.refused"
                        : "passkeys.error.title"
                )
            labeled("Site", rpID)
            Text(message)
                .font(BrandFont.body)
                .foregroundStyle(BrandColor.foreground)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("passkeys.error.message")
            Button("Close") { model.onCancel() }
                .buttonStyle(BrandPrimaryButtonStyle())
                .accessibilityIdentifier("passkeys.error.close")
        }
    }

    private func labeled(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: BrandSpace.xs) {
            Text(title)
                .font(BrandFont.caption)
                .foregroundStyle(BrandColor.mutedForeground)
            Text(value)
                .font(BrandFont.body)
                .foregroundStyle(BrandColor.foreground)
                .textSelection(.enabled)
        }
    }
}
