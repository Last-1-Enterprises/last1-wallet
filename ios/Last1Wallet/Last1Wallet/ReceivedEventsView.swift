import LocalAuthentication
import SwiftUI

/// The trust events and peer feedback a Last1 ID has received, grouped by
/// app. Read only, and saved on this iPhone so it opens offline.
struct ReceivedEventsView: View {
    @ObservedObject var model: WalletModel

    @State private var accountID: String?
    @State private var context: LAContext?
    @State private var contextAccountID: String?
    @State private var loading = false
    @State private var message: String?

    private var account: Last1Account? {
        if let accountID, let chosen = model.last1Accounts.first(where: { $0.identityId == accountID }) { return chosen }
        return model.last1Accounts.first
    }

    private var saved: SavedReceivedEvents? {
        account.flatMap { model.receivedEvents[$0.identityId] }
    }

    var body: some View {
        List {
            Section {
                BrandTip(systemImage: "tray.and.arrow.down", text: "What apps you connected have confirmed about you, such as a finished conversation or positive feedback. It is saved on this iPhone, so you can open it offline. Only you can see it here.")
                    .listRowBackground(Color.clear)
            }
            if model.last1Accounts.count > 1 {
                Section {
                    Picker("Account", selection: Binding(get: { account?.identityId ?? "" }, set: { accountID = $0; message = nil })) {
                        ForEach(model.last1Accounts) { Text($0.label).tag($0.identityId) }
                    }
                    .accessibilityIdentifier("received.account")
                }
                .listRowBackground(BrandColor.card)
            }
            if let message {
                Section {
                    Text(message)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.foreground)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("received.message")
                }
                .listRowBackground(BrandColor.card)
            }
            if account != nil {
                Section {
                    Button {
                        Task { await refresh() }
                    } label: {
                        Label(saved == nil ? "Get my list" : "Update", systemImage: "faceid")
                    }
                    .disabled(loading)
                    .accessibilityIdentifier("received.refresh")
                } footer: {
                    if let saved {
                        Text("Last updated \(saved.fetchedAt.formatted(date: .abbreviated, time: .shortened)).")
                            .accessibilityIdentifier("received.updated")
                    } else {
                        Text("Face ID lets this wallet prove to Last1 ID that it's you. No password or token is stored.")
                    }
                }
                .listRowBackground(BrandColor.card)
            }
            if let saved {
                if saved.events.isEmpty {
                    Section {
                        Text("Nothing received yet. When an app you connected confirms something with Last1 ID, it shows here after you update.")
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.mutedForeground)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("received.empty")
                    }
                    .listRowBackground(BrandColor.card)
                }
                ForEach(saved.groups) { group in
                    Section {
                        ForEach(group.events) { event in
                            row(event)
                        }
                    } header: {
                        Text(group.name)
                    }
                    .listRowBackground(BrandColor.card)
                }
                if saved.truncated {
                    Section {
                        Text("Older events are not shown here. Your data export on last1.id has all of them.")
                            .font(BrandFont.footnote)
                            .foregroundStyle(BrandColor.mutedForeground)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .listRowBackground(Color.clear)
                }
            }
        }
        .overlay { if loading { ProgressView() } }
        .brandScreen()
        .navigationTitle("Received")
        .navigationBarTitleDisplayMode(.large)
        .refreshable { await refresh() }
        .onAppear { model.reloadLast1Accounts() }
    }

    private func row(_ event: ReceivedEvent) -> some View {
        HStack(spacing: BrandSpace.sm + 4) {
            BrandIconChip(systemName: event.isPeer ? "hand.thumbsup" : "checkmark.circle")
            VStack(alignment: .leading, spacing: BrandSpace.xs) {
                Text(event.label)
                    .font(BrandFont.body)
                    .foregroundStyle(BrandColor.foreground)
                    .fixedSize(horizontal: false, vertical: true)
                Text(event.occurredAt.formatted(date: .long, time: .omitted))
                    .font(BrandFont.caption)
                    .foregroundStyle(BrandColor.mutedForeground)
            }
        }
        .padding(.vertical, BrandSpace.xs)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("received.row")
    }

    private func refresh() async {
        #if DEBUG
        // Screenshot demo: the saved list stands in for Last1 ID.
        if DebugDemoData.isOn { return }
        #endif
        guard let account, !loading else { return }
        loading = true
        defer { loading = false }
        do {
            let unlocked: LAContext
            if let context, contextAccountID == account.identityId {
                unlocked = context
            } else {
                unlocked = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
                context = unlocked
                contextAccountID = account.identityId
            }
            let listing = try await ReceivedEventsClient(account: account, store: model.passkeyStore, context: unlocked).list()
            try model.saveReceivedEvents(
                SavedReceivedEvents(events: listing.events, truncated: listing.truncated, fetchedAt: Date()),
                account: account.identityId
            )
            message = nil
            await RoomAccess.shared.refreshIfDue(model.last1Accounts, store: model.passkeyStore, context: unlocked)
        } catch {
            // The saved list stays as it was. The next try asks for Face ID again.
            context = nil
            contextAccountID = nil
            message = passkeyFlowMessage(error, fallback: "Last1 ID could not be reached.")
        }
    }
}
