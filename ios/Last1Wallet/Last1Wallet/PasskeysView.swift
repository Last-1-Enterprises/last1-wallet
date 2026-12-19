import SwiftUI

struct PasskeysView: View {
    @ObservedObject var model: WalletModel

    var body: some View {
        List {
            Section {
                BrandTip(systemImage: "person.badge.key.fill", text: "Last1 Wallet creates ML-DSA-65 passkeys (COSE -49) only. Enable the provider under Settings, Passwords, AutoFill, then create a passkey on a site that asks for -49.")
                    .listRowBackground(Color.clear)
            }
            if model.savedPasskeys.isEmpty {
                Section {
                    Text("No passkeys on this device")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.foreground)
                        .accessibilityIdentifier("passkeys.empty")
                }
                .listRowBackground(BrandColor.card)
            } else {
                Section {
                    ForEach(model.savedPasskeys) { record in
                        NavigationLink {
                            PasskeyDetailView(model: model, recordID: record.credentialID)
                        } label: {
                            HStack(spacing: BrandSpace.sm + 4) {
                                BrandMonogram(name: record.relyingPartyID)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(record.title)
                                        .font(BrandFont.headline)
                                        .foregroundStyle(BrandColor.foreground)
                                    Text(record.relyingPartyID)
                                        .font(BrandFont.caption)
                                        .foregroundStyle(BrandColor.mutedForeground)
                                }
                            }
                            .padding(.vertical, BrandSpace.xs)
                        }
                        .accessibilityIdentifier("passkeys.row")
                    }
                } header: {
                    Text("On this iPhone")
                }
                .listRowBackground(BrandColor.card)
            }
            if let message = model.passkeyListMessage {
                Section {
                    Text(message)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.foreground)
                        .accessibilityIdentifier("passkeys.message")
                }
                .listRowBackground(BrandColor.card)
            }
            if let message = model.last1PasskeyMessage {
                Section {
                    Text(message)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.foreground)
                        .accessibilityIdentifier("passkeys.last1Link")
                } header: {
                    Text("Last1 ID")
                }
                .listRowBackground(BrandColor.card)
            }
        }
        .listStyle(.insetGrouped)
        .brandList()
        .navigationTitle("Passkeys")
        .navigationBarTitleDisplayMode(.inline)
        .accessibilityIdentifier("passkeys.list")
        .onAppear {
            model.reloadSavedPasskeys()
        }
    }
}

struct PasskeyDetailView: View {
    @ObservedObject var model: WalletModel
    let recordID: Data
    @State private var draftName = ""
    @State private var confirmDelete = false
    @Environment(\.dismiss) private var dismiss

    private var record: PasskeyRecord? {
        model.savedPasskeys.first { $0.credentialID == recordID }
    }

    var body: some View {
        List {
            if let record {
                Section {
                    LabeledContent("Site") {
                        Text(record.relyingPartyID)
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.mutedForeground)
                            .textSelection(.enabled)
                    }
                    LabeledContent("Account") {
                        Text(record.userName.isEmpty ? "None" : record.userName)
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.mutedForeground)
                    }
                    LabeledContent("Algorithm") {
                        Text("ML-DSA-65 (COSE -49)")
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.mutedForeground)
                    }
                    LabeledContent("Key") {
                        Text(record.backend == .secureEnclave ? "Secure Enclave" : "Simulator software key")
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.mutedForeground)
                    }
                }
                .listRowBackground(BrandColor.card)
                Section {
                    TextField("Name on this iPhone", text: $draftName)
                        .font(BrandFont.body)
                        .frame(minHeight: BrandSpace.tap)
                        .accessibilityIdentifier("passkeys.rename.field")
                    Button("Save name") {
                        model.renameSavedPasskey(id: record.credentialID, displayName: draftName)
                    }
                    .frame(minHeight: BrandSpace.tap)
                    .accessibilityIdentifier("passkeys.rename.save")
                } header: {
                    Text("Name")
                } footer: {
                    Text("This name is only on this iPhone. It does not change the account name the site stored.")
                        .font(BrandFont.footnote)
                }
                .listRowBackground(BrandColor.card)
                Section {
                    Button("Delete passkey", role: .destructive) {
                        confirmDelete = true
                    }
                    .frame(minHeight: BrandSpace.tap)
                    .accessibilityIdentifier("passkeys.delete")
                } footer: {
                    Text("Deletes the ML-DSA-65 key from this iPhone. The site will not be signed out by this. You can create a new Last1 passkey there.")
                        .font(BrandFont.footnote)
                }
                .listRowBackground(BrandColor.card)
            } else {
                Section {
                    Text("That passkey is not on this device.")
                        .font(BrandFont.body)
                }
                .listRowBackground(BrandColor.card)
            }
            if let message = model.passkeyListMessage {
                Section {
                    Text(message)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.foreground)
                }
                .listRowBackground(BrandColor.card)
            }
        }
        .listStyle(.insetGrouped)
        .brandList()
        .navigationTitle("Passkey")
        .navigationBarTitleDisplayMode(.inline)
        .accessibilityIdentifier("passkeys.detail")
        .onAppear {
            if draftName.isEmpty {
                draftName = record?.displayName ?? ""
            }
        }
        .confirmationDialog(
            "Delete this passkey?",
            isPresented: $confirmDelete,
            titleVisibility: .visible
        ) {
            Button("Delete passkey", role: .destructive) {
                model.deleteSavedPasskey(id: recordID)
                dismiss()
            }
            .accessibilityIdentifier("passkeys.delete.confirm")
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This removes the ML-DSA-65 key from this iPhone. It cannot be undone.")
        }
    }
}
