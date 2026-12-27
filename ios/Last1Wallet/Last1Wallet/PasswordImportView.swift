import AuthenticationServices
import SwiftUI

/// A Credential Exchange hand-off from another app, waiting to be shown.
struct CredentialExchangeRequest: Identifiable, Equatable {
    let token: UUID
    var id: UUID { token }
}

/// Shows what an export holds, then saves it when the person taps Import.
/// Nothing is saved before that.
struct PasswordImportSheet: View {
    enum Source {
        case batch(PasswordImportBatch)
        case exchange(UUID)
    }

    let source: Source
    var vault = PasswordVault(environment: .live)
    let onDone: () -> Void

    @State private var batch: PasswordImportBatch?
    @State private var outcome: PasswordImportOutcome?
    @State private var errorMessage: String?
    @State private var saving = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BrandSpace.md) {
                Text("Import passwords")
                    .font(BrandFont.title)
                    .foregroundStyle(BrandColor.foreground)
                    .accessibilityAddTraits(.isHeader)
                if let errorMessage {
                    message(errorMessage, color: BrandColor.danger)
                        .accessibilityIdentifier("import.error")
                    Button("Close", action: onDone)
                        .buttonStyle(BrandSecondaryButtonStyle())
                } else if let outcome, let batch {
                    finished(outcome, batch: batch)
                } else if let batch {
                    preview(batch)
                } else {
                    ProgressView("Reading passwords")
                        .frame(maxWidth: .infinity)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(BrandSpace.lg)
        }
        .brandScreen()
        .interactiveDismissDisabled(saving)
        .task { await load() }
    }

    @ViewBuilder
    private func preview(_ batch: PasswordImportBatch) -> some View {
        let count = batch.logins.count
        message(
            count == 0
                ? "\(batch.source) had no website passwords to import."
                : "\(count) \(count == 1 ? "password" : "passwords") from \(batch.source). Passwords already saved in Last1 Wallet for the same site and username are kept as they are.",
            color: BrandColor.foreground
        )
        .accessibilityIdentifier("import.summary")
        if batch.codes > 0 {
            message(
                "\(batch.codes) of them \(batch.codes == 1 ? "has a two-factor code. It comes" : "have two-factor codes. They come") too.",
                color: BrandColor.foreground
            )
            .accessibilityIdentifier("import.codes")
        }
        if batch.codesSkipped > 0 {
            message(
                "\(batch.codesSkipped) two-factor \(batch.codesSkipped == 1 ? "code was" : "codes were") left out, because \(batch.codesSkipped == 1 ? "it has" : "they have") no website password or Last1 Wallet can't make that kind. Keep the other app for \(batch.codesSkipped == 1 ? "it" : "them").",
                color: BrandColor.danger
            )
            .accessibilityIdentifier("import.codesSkipped")
        }
        if batch.passkeysSkipped > 0 {
            message(
                "\(batch.passkeysSkipped) \(batch.passkeysSkipped == 1 ? "passkey stays" : "passkeys stay") in \(batch.source). Last1 Wallet makes only post-quantum passkeys, so it does not take classical ones. Keep using \(batch.source) for those, or sign in with a password.",
                color: BrandColor.mutedForeground
            )
        }
        if batch.otherSkipped > 0 {
            message(
                "\(batch.otherSkipped) other \(batch.otherSkipped == 1 ? "item was" : "items were") left out: notes, cards, app-only logins, or entries with no website or password.",
                color: BrandColor.mutedForeground
            )
        }
        if count > 0 {
            Button(saving ? "Importing" : "Import \(count) \(count == 1 ? "password" : "passwords")") {
                save(batch)
            }
            .buttonStyle(BrandPrimaryButtonStyle())
            .disabled(saving)
            .accessibilityIdentifier("import.confirm")
        }
        Button("Cancel", action: onDone)
            .buttonStyle(BrandTextButtonStyle())
            .disabled(saving)
    }

    @ViewBuilder
    private func finished(_ outcome: PasswordImportOutcome, batch: PasswordImportBatch) -> some View {
        message(Self.resultText(outcome), color: BrandColor.foreground)
            .accessibilityIdentifier("import.result")
        if case .batch = source {
            message(
                "Delete the CSV file now, from Files and from Recently Deleted. It holds your passwords in plain text.",
                color: BrandColor.danger
            )
        }
        message(
            "Automatic backup includes these passwords the next time it runs. If you turned it off, save a fresh backup on the Me tab.",
            color: BrandColor.mutedForeground
        )
        Button("Done", action: onDone)
            .buttonStyle(BrandPrimaryButtonStyle())
            .accessibilityIdentifier("import.done")
    }

    static func resultText(_ outcome: PasswordImportOutcome) -> String {
        var lines = ["\(outcome.added) \(outcome.added == 1 ? "password" : "passwords") imported."]
        if outcome.alreadySaved > 0 {
            lines.append("\(outcome.alreadySaved) \(outcome.alreadySaved == 1 ? "was" : "were") already saved, so Last1 Wallet kept its own copy.")
        }
        if outcome.codes > 0 {
            lines.append("\(outcome.codes) two-factor \(outcome.codes == 1 ? "code" : "codes") added.")
        }
        if outcome.failed > 0 {
            lines.append("\(outcome.failed) could not be saved.")
        }
        return lines.joined(separator: " ")
    }

    private func message(_ text: String, color: Color) -> some View {
        Text(text)
            .font(BrandFont.body)
            .foregroundStyle(color)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func load() async {
        guard batch == nil, errorMessage == nil else { return }
        switch source {
        case .batch(let ready):
            batch = ready
        case .exchange(let token):
            do {
                let data = try await ASCredentialImportManager().importCredentials(token: token)
                batch = CredentialExchangeImport.batch(from: data)
            } catch {
                errorMessage = "The other app's passwords could not be read. Start the export again from that app."
            }
        }
    }

    private func save(_ batch: PasswordImportBatch) {
        saving = true
        let (result, records) = PasswordImporter.save(batch, into: vault)
        LoginIdentitySync.saveAll(records)
        outcome = result
        saving = false
    }
}
