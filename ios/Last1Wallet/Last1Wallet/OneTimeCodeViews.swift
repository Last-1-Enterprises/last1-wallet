import SwiftUI
import UIKit

/// The two-factor part of a login: adds a code, or shows the current one after
/// Face ID.
struct OneTimeCodeSection: View {
    let vault: PasswordVault
    let record: LoginRecord
    let onChange: () -> Void
    @State private var code: OneTimeCode?
    @State private var message: String?
    @State private var adding = false
    @State private var confirmRemove = false

    var body: some View {
        Section {
            if record.hasCode == true {
                if let code {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        LabeledContent("Code") {
                            VStack(alignment: .trailing, spacing: 2) {
                                Text(code.code(at: context.date))
                                    .font(.title2.monospacedDigit())
                                    .textSelection(.enabled)
                                    .accessibilityIdentifier("passwords.code.value")
                                Text("New code in \(code.secondsLeft(at: context.date)) seconds")
                                    .font(BrandFont.caption)
                                    .foregroundStyle(BrandColor.mutedForeground)
                            }
                        }
                    }
                    Button("Hide code") { self.code = nil }
                } else {
                    Button("Show code") { Task { await use { code = $0 } } }
                        .accessibilityIdentifier("passwords.code.show")
                }
                Button("Copy code") { Task { await use(copy) } }
                    .accessibilityIdentifier("passwords.code.copy")
                Button("Remove two-factor code", role: .destructive) { confirmRemove = true }
                    .accessibilityIdentifier("passwords.code.remove")
            } else {
                Button("Add two-factor code") { adding = true }
                    .accessibilityIdentifier("passwords.code.add")
            }
        } header: {
            // On the header, which stays when the rows change. On the Section
            // these would be applied to every row.
            Text("Two-factor code")
                .sheet(isPresented: $adding) {
                    NavigationStack {
                        OneTimeCodeAddView(site: record.site) { new in
                            let old = record
                            LoginIdentitySync.replace(old, with: try vault.setCode(new, id: record.id))
                            // Shown right away: the site asks for one to finish setup.
                            code = new
                            message = "Enter this code on \(record.site) to finish turning on two-factor."
                            onChange()
                        }
                    }
                }
                .confirmationDialog("Remove this two-factor code?", isPresented: $confirmRemove, titleVisibility: .visible) {
                    Button("Remove", role: .destructive) { remove() }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text("Turn off two-factor on \(record.site) first, or you could be locked out of your account there.")
                }
        } footer: {
            if let message {
                Text(message).font(BrandFont.footnote)
            } else if record.hasCode != true {
                Text("If \(record.site) asks for a code from an authenticator app, Last1 Wallet can make it.")
                    .font(BrandFont.footnote)
            }
        }
        .listRowBackground(BrandColor.card)
    }

    private func use(_ action: (OneTimeCode) -> Void) async {
        do {
            try await LoginUserVerification.evaluate(reason: "Confirm it is you to use your two-factor code for \(record.site).")
            let code = try vault.code(id: record.id)
            message = nil
            action(code)
        } catch let error as PasskeyError {
            message = error.message
        } catch {
            message = "The code could not be shown."
        }
    }

    private func copy(_ code: OneTimeCode) {
        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: code.code()]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)]
        )
        message = "Copied. It clears from the clipboard in 60 seconds."
    }

    private func remove() {
        do {
            LoginIdentitySync.replace(record, with: try vault.setCode(nil, id: record.id))
            code = nil
            message = nil
            onChange()
        } catch let error as PasskeyError {
            message = error.message
        } catch {
            message = "The code could not be removed."
        }
    }
}

/// Scan the site's QR code, or type the setup key it shows.
struct OneTimeCodeAddView: View {
    let site: String
    let save: (OneTimeCode) throws -> Void
    @State private var scanning = false
    @State private var typed = ""
    @State private var message: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Form {
            Section {
                Text("On \(site), turn on two-factor with an authenticator app. It shows a QR code and a setup key.")
                    .font(BrandFont.body)
                    .fixedSize(horizontal: false, vertical: true)
                if scanning {
                    QRScanner(onFrame: { text in
                        // Frames already queued keep arriving after the first one.
                        guard scanning else { return }
                        scanning = false
                        add(text)
                    }, onUnavailable: {
                        scanning = false
                        message = "The camera is not available. Type the setup key instead."
                    })
                    .frame(height: 280)
                    .listRowInsets(EdgeInsets())
                }
                Button(scanning ? "Stop scanning" : "Scan the QR code") {
                    message = nil
                    scanning.toggle()
                }
                .accessibilityIdentifier("passwords.code.scan")
            }
            .listRowBackground(BrandColor.card)
            Section {
                TextField("Setup key", text: $typed)
                    .font(BrandFont.mono)
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
                    .accessibilityIdentifier("passwords.code.key")
            } footer: {
                if let message {
                    Text(message)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.danger)
                        .accessibilityIdentifier("passwords.code.error")
                }
            }
            .listRowBackground(BrandColor.card)
        }
        .brandList()
        .navigationTitle("Add two-factor code")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { dismiss() }
            }
            ToolbarItem(placement: .confirmationAction) {
                Button("Add") { add(typed) }
                    .disabled(typed.trimmingCharacters(in: .whitespaces).isEmpty)
                    .accessibilityIdentifier("passwords.code.save")
            }
        }
    }

    private func add(_ text: String) {
        do {
            try save(OneTimeCode(text))
            dismiss()
        } catch let error as PasskeyError {
            message = error.message
        } catch {
            message = "The code could not be added."
        }
    }
}
