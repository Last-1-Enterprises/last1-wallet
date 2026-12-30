import SwiftUI

/// Me > Automatic backup.
struct AutomaticBackupView: View {
    @ObservedObject var model: WalletModel
    @State private var confirmDelete = false
    @State private var missingSites: [String] = []

    var body: some View {
        List {
            Section {
                Toggle(isOn: Binding(
                    get: { model.automaticBackupEnabled },
                    set: { on in
                        model.setAutomaticBackup(on)
                        if on { Task { await model.backUpAutomatically(force: true) } }
                    }
                )) {
                    Text("Back up to iCloud every day")
                        .font(BrandFont.body)
                }
                .frame(minHeight: BrandSpace.tap)
                .accessibilityIdentifier("backup.auto.toggle")
                if model.automaticBackupEnabled {
                    Text(automaticBackupStatusText(record: model.automaticBackup, problem: model.automaticBackupProblem))
                        .font(BrandFont.footnote)
                        .foregroundStyle(model.automaticBackupProblem == nil ? BrandColor.mutedForeground : BrandColor.danger)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("backup.auto.status")
                    if let contents = model.automaticBackup?.contents {
                        Text("In it: \(contents.summary).")
                            .font(BrandFont.footnote)
                            .foregroundStyle(BrandColor.mutedForeground)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("backup.auto.contents")
                    }
                    Button {
                        Task {
                            await model.backUpAutomatically(force: true)
                            missingSites = model.sitesWithMissingPasswords()
                        }
                    } label: {
                        Text(model.automaticBackupInFlight ? "Backing up" : "Back up now")
                            .font(BrandFont.body)
                            .frame(minHeight: BrandSpace.tap)
                    }
                    .disabled(model.automaticBackupInFlight)
                    .accessibilityIdentifier("backup.auto.now")
                }
            } footer: {
                Text("Your passwords, two-factor codes, passkeys for other sites, credentials, AutoFill profiles and list of Last1 IDs are encrypted on this iPhone, then saved to your own iCloud Drive in the Last1 Wallet folder. The last \(AutomaticBackupFiles.keep) daily copies are kept. Last1 can't see them. A backup also runs after you change something and leave the app.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
            if !missingSites.isEmpty {
                Section {
                    ForEach(Array(missingSites.enumerated()), id: \.offset) { _, site in
                        Text(site)
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.foreground)
                    }
                } header: {
                    Text("Passwords and passkeys this iPhone can't read")
                } footer: {
                    Text("These are not in new backups. iOS deletes saved passwords and passkeys when the iPhone's passcode is turned off. In the Logins tab, open each password and enter it and its two-factor code again, or delete it. Delete a passkey there and add a new one on its site. Your older backups are kept until then.")
                        .font(BrandFont.footnote)
                }
                .listRowBackground(BrandColor.card)
                .accessibilityIdentifier("backup.auto.missing")
            }
            Section {
                Text("Your 24 words open a backup on a new iPhone. So do any two recovery pieces, once you set them up.")
                    .font(BrandFont.body)
                    .foregroundStyle(BrandColor.foreground)
                    .fixedSize(horizontal: false, vertical: true)
                NavigationLink("Set up recovery") { RecoveryView(model: model) }
                    .font(BrandFont.body)
                    .frame(minHeight: BrandSpace.tap)
            }
            .listRowBackground(BrandColor.card)
            Section {
                Button(role: .destructive) {
                    confirmDelete = true
                } label: {
                    Text("Turn off and delete iCloud backups")
                        .font(BrandFont.body)
                        .frame(minHeight: BrandSpace.tap)
                }
                .disabled(model.automaticBackupInFlight)
                .accessibilityIdentifier("backup.auto.delete")
            }
            .listRowBackground(BrandColor.card)
        }
        .listStyle(.insetGrouped)
        .brandList()
        .navigationTitle("Automatic backup")
        .navigationBarTitleDisplayMode(.inline)
        .task {
            await model.backUpAutomatically()
            missingSites = model.sitesWithMissingPasswords()
        }
        .confirmationDialog("Delete iCloud backups?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Turn off and delete", role: .destructive) {
                Task { await model.deleteAutomaticBackups() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This removes this wallet's automatic backups from iCloud, including ones from your other iPhones. Backups you saved to Files yourself stay.")
        }
    }
}

func automaticBackupStatusText(record: AutomaticBackupRecord?, problem: AutomaticBackupProblem?, now: Date = Date()) -> String {
    let last = record.map { "Last backup: \($0.savedAt.formatted(date: .abbreviated, time: .shortened))." }
    switch problem {
    case .iCloudOff:
        return (["iCloud Drive is off for Last1 Wallet. Turn it on in Settings, under your name, iCloud."] + [last].compactMap { $0 }).joined(separator: " ")
    case .passwordsUnreadable:
        return (["Your saved passwords could not be read, so no new backup was made. Earlier backups are still there. Last1 Wallet will try again."] + [last].compactMap { $0 }).joined(separator: " ")
    case .failed:
        return (["The last try did not work. Last1 Wallet will try again."] + [last].compactMap { $0 }).joined(separator: " ")
    case nil:
        guard let record, let last else { return "No automatic backup yet." }
        if record.isUploaded { return last }
        if record.uploadIsStuck(now: now) {
            return last + " iCloud has not uploaded it for days. Check that your iCloud storage is not full."
        }
        return last + " Waiting for iCloud to upload it."
    }
}

/// On the welcome screen of an iPhone with no wallet: looks for automatic
/// backups in iCloud and offers the newest.
struct ICloudRestoreCard: View {
    @ObservedObject var model: WalletModel
    @State private var files: [AutomaticBackupFile] = []
    @State private var searching = true
    @State private var downloading = false
    @State private var errorText: String?
    @State private var restoreData: Data?

    var body: some View {
        VStack(alignment: .leading, spacing: BrandSpace.sm) {
            if let newest = files.first {
                VStack(alignment: .leading, spacing: BrandSpace.sm) {
                    Text("Backup found in iCloud")
                        .font(BrandFont.headline)
                        .foregroundStyle(BrandColor.foreground)
                        .accessibilityAddTraits(.isHeader)
                    Text("Saved \(dateText(newest)). Open it with your 24 words, two recovery pieces, or your old iPhone.")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .fixedSize(horizontal: false, vertical: true)
                    if newest.isPartial {
                        Text("Some passwords could not be read when this one was saved. An older backup may have them.")
                            .font(BrandFont.footnote)
                            .foregroundStyle(BrandColor.danger)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Button(downloading ? "Downloading" : "Restore this backup") {
                        open(newest)
                    }
                    .buttonStyle(BrandPrimaryButtonStyle())
                    .disabled(downloading)
                    .accessibilityIdentifier("backup.icloud.restore")
                    if files.count > 1 {
                        Menu("Choose another backup") {
                            ForEach(files.dropFirst()) { file in
                                Button(dateText(file) + (file.isPartial ? ", some passwords missing" : "")) { open(file) }
                            }
                        }
                        .font(BrandFont.body)
                        .frame(minHeight: BrandSpace.tap)
                        .disabled(downloading)
                        .accessibilityIdentifier("backup.icloud.others")
                    }
                    if let errorText {
                        Text(errorText)
                            .font(BrandFont.footnote)
                            .foregroundStyle(BrandColor.danger)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(BrandSpace.md)
                .background(BrandColor.card)
                .clipShape(RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous))
            } else if searching {
                HStack(spacing: BrandSpace.sm) {
                    ProgressView()
                    Text("Looking for a backup in your iCloud")
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.mutedForeground)
                }
                .accessibilityElement(children: .combine)
            }
        }
        .task {
            await model.backupFolder.find { files = $0 }
            searching = false
        }
        .sheet(isPresented: Binding(get: { restoreData != nil }, set: { if !$0 { restoreData = nil } })) {
            if let restoreData {
                RestoreBackupSheet(model: model, data: restoreData) { self.restoreData = nil }
            }
        }
    }

    private func dateText(_ file: AutomaticBackupFile) -> String {
        file.savedAt.formatted(date: .abbreviated, time: .shortened)
    }

    private func open(_ file: AutomaticBackupFile) {
        downloading = true
        errorText = nil
        Task {
            let url = file.url
            let data = await runOffMain { try? AutomaticBackupFiles.read(url) }
            downloading = false
            if let data {
                restoreData = data
            } else {
                errorText = "This backup could not be downloaded. Check your connection and try again."
            }
        }
    }
}
