import Contacts
import ContactsUI
import Last1WalletCore
import SwiftUI
import UIKit

// MARK: - List

/// Rooms tab, for accounts that Last1 ID lets use rooms.
struct RoomsView: View {
    @ObservedObject var model: WalletModel
    let account: Last1Account
    @ObservedObject var rooms = RoomsModel.shared
    @State private var newRoom = false

    private var open: [RoomCopy] { mine.filter { !hasEnded($0) } }
    private var ended: [RoomCopy] { mine.filter { hasEnded($0) } }
    private func hasEnded(_ room: RoomCopy) -> Bool { room.hasEnded() || rooms.gone.contains(room.id) }
    private var mine: [RoomCopy] { rooms.book.rooms.filter { $0.accountID == account.identityId } }

    var body: some View {
        List {
            if rooms.service == nil {
                Section {
                    Text("Rooms aren't open yet. You can make this iPhone's room keys and turn on alerts now.")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .accessibilityIdentifier("rooms.notYet")
                }
                .brandRow()
            } else {
                Section {
                    Button { newRoom = true } label: { Label("New room", systemImage: "plus") }
                        .disabled(!rooms.hasKeys)
                        .accessibilityIdentifier("rooms.new")
                } footer: {
                    Text(rooms.hasKeys
                         ? "A temporary place where your assistant and a guest's assistant write to each other. You approve every message yours sends."
                         : "Make this iPhone's room keys first.")
                }
                .brandRow()
                if !open.isEmpty {
                    Section("Open") { ForEach(open) { row($0) } }.brandRow()
                }
            }
            Section {
                NavigationLink { PracticeRoomView() } label: {
                    Label("Practice room", systemImage: "graduationcap")
                }
                .accessibilityIdentifier("rooms.practice")
            } footer: {
                Text("Try a room with a made-up guest. Nothing is sent.")
            }
            .brandRow()
            Section("This iPhone") {
                NavigationLink { RoomAlertsView(model: model, account: account) } label: {
                    Label("Alerts", systemImage: "bell")
                }
                .accessibilityIdentifier("rooms.alerts")
                NavigationLink { RoomKeysView() } label: {
                    Label("Room keys", systemImage: "key")
                }
                .accessibilityIdentifier("rooms.keys")
            }
            .brandRow()
            if !ended.isEmpty {
                Section {
                    ForEach(ended) { room in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(room.terms.guestName).font(BrandFont.headline)
                            Text("\(ending(room)). \(approvals(room)) approved.")
                                .font(BrandFont.footnote)
                                .foregroundStyle(BrandColor.mutedForeground)
                        }
                    }
                } header: {
                    Text("Ended")
                } footer: {
                    Text("This iPhone keeps the guest, the purpose and what you approved for a year, without the messages.")
                        .font(BrandFont.footnote)
                }
                .brandRow()
            }
            RoomProblem(rooms: rooms)
        }
        .brandList()
        .navigationTitle("Rooms")
        .navigationBarTitleDisplayMode(.inline)
        .task { await rooms.refresh() }
        .refreshable { await rooms.refresh() }
        .sheet(isPresented: $newRoom) {
            NewRoomView(model: model, account: account, rooms: rooms)
                .keepsOpenForCodeLinks()
        }
    }

    private func ending(_ room: RoomCopy) -> String {
        guard room.hasEnded() else { return "Ended" }
        return "Ended \((room.closedAt ?? room.endsAt).formatted(date: .abbreviated, time: .shortened))"
    }

    private func approvals(_ room: RoomCopy) -> Int {
        rooms.book.approvals.filter { $0.room == room.id }.count
    }

    private func row(_ room: RoomCopy) -> some View {
        NavigationLink {
            RoomView(rooms: rooms, id: room.id)
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(room.terms.guestName).font(BrandFont.headline)
                    Text(room.terms.purpose)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .lineLimit(2)
                }
                Spacer()
                if let count = rooms.states[room.id]?.waitingCount, count > 0 {
                    Text("\(count) waiting")
                        .font(BrandFont.caption.weight(.semibold))
                        .foregroundStyle(BrandColor.primaryText)
                }
            }
        }
        .accessibilityIdentifier("rooms.row")
    }
}

/// The last thing that went wrong, in one row.
struct RoomProblem: View {
    @ObservedObject var rooms: RoomsModel

    var body: some View {
        if let message = rooms.message {
            Section {
                Text(message)
                    .font(BrandFont.subheadline)
                    .foregroundStyle(BrandColor.danger)
                    .accessibilityIdentifier("rooms.message")
            }
            .brandRow()
        }
    }
}

// MARK: - Practice

/// A whole room with a made-up guest, on this iPhone only.
struct PracticeRoomView: View {
    @StateObject private var rooms = RoomsModel.practice()
    @State private var room: UUID?

    var body: some View {
        if let room {
            RoomView(rooms: rooms, id: room)
        } else {
            List {
                Section {
                    Text("Practice what happens in a room: finish the connection checks, read what your assistant wants to send, approve or refuse it, and pass on a reply.")
                        .font(BrandFont.body)
                    Text("Sam Lee and both assistants are made up. Nothing leaves this iPhone.")
                        .font(BrandFont.body)
                    Button {
                        Task { room = await rooms.startPractice() }
                    } label: {
                        Label("Start", systemImage: "faceid")
                    }
                    .disabled(rooms.working)
                    .accessibilityIdentifier("rooms.practice.start")
                }
                .brandRow()
                RoomProblem(rooms: rooms)
            }
            .brandList()
            .navigationTitle("Practice room")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}

// MARK: - New room

struct NewRoomView: View {
    @ObservedObject var model: WalletModel
    let account: Last1Account
    @ObservedObject var rooms: RoomsModel
    @ObservedObject private var center = DesktopCenter.shared
    @State private var terms = RoomTerms(guestName: "", guestEmail: "", purpose: "")
    @State private var rulebook: RoomRulebook?
    @State private var confirmNoAlerts = false
    @State private var askingForAlerts = false
    @State private var opened: RoomCopy?
    @State private var pickingContact = false
    @State private var showsOptions = false
    @Environment(\.dismiss) private var dismiss

    private var canSavePurpose: Bool {
        let text = RoomText.normalized(terms.purpose)
        return !text.isEmpty && text.count <= RoomTerms.maxPurposeLength
            && !rooms.book.purposes.contains { $0.caseInsensitiveCompare(text) == .orderedSame }
    }

    private var problem: String? {
        do { try terms.normalized().check(); return nil } catch { return (error as? WalletError)?.message }
    }

    var body: some View {
        NavigationStack {
            Form {
                if let opened {
                    openedSections(opened)
                } else {
                    formSections
                }
            }
            .brandList()
            .navigationTitle(opened == nil ? "New room" : "Room open")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(opened == nil ? "Cancel" : "Done") { dismiss() }
                }
            }
            .overlay { if rooms.working || askingForAlerts { ProgressView() } }
            .confirmationDialog("Open without alerts?", isPresented: $confirmNoAlerts, titleVisibility: .visible) {
                Button("Open without alerts") { Task { await open() } }
                    .accessibilityIdentifier("rooms.new.noAlerts")
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This iPhone won't tell you when a message is waiting. You would have to look in the wallet.")
            }
        }
        .interactiveDismissDisabled(rooms.working)
        .onAppear { rulebook = rulebook ?? rooms.rulebooks.first }
    }

    @ViewBuilder
    private var formSections: some View {
        if !rooms.book.people.isEmpty {
            Section {
                ForEach(rooms.book.people.prefix(5)) { person in
                    Button {
                        terms.guestName = person.name
                        terms.guestEmail = person.email
                    } label: {
                        LabeledContent(person.name, value: person.email)
                    }
                    .accessibilityIdentifier("rooms.new.person")
                }
                .onDelete { offsets in
                    let gone = Set(offsets.map { rooms.book.people[$0].email })
                    try? rooms.update { $0.people.removeAll { gone.contains($0.email) } }
                }
            } header: {
                Text("Recent guests")
            } footer: {
                Text("Swipe left to remove one.")
            }
            .brandRow()
        }
        Section {
            TextField("Name", text: $terms.guestName)
                .textContentType(.name)
                .accessibilityIdentifier("rooms.new.name")
            TextField("Email", text: $terms.guestEmail)
                .keyboardType(.emailAddress)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .accessibilityIdentifier("rooms.new.email")
            Button { pickingContact = true } label: { Label("Choose from Contacts", systemImage: "person.crop.circle.badge.plus") }
                .accessibilityIdentifier("rooms.new.contact")
                .background(EmailContactPicker(isPresented: $pickingContact) { name, email in
                    if !name.isEmpty { terms.guestName = name }
                    terms.guestEmail = email.lowercased()
                })
        } header: {
            Text("Guest")
        } footer: {
            Text("Only someone who signs in to Last1 ID with this address can join.")
        }
        .brandRow()
        Section {
            TextField("Agree on a date for the January call", text: $terms.purpose)
                .accessibilityLabel("What the room is for")
                .accessibilityIdentifier("rooms.new.purpose")
            NavigationLink {
                RoomPurposesView(rooms: rooms) { terms.purpose = $0 }
            } label: {
                Label("Choose from your list", systemImage: "list.bullet")
            }
            .accessibilityIdentifier("rooms.new.purposes")
            if canSavePurpose {
                Button { try? rooms.update { $0.addPurpose(terms.purpose) } } label: { Label("Save this to your list", systemImage: "plus") }
                    .accessibilityIdentifier("rooms.new.purpose.save")
            }
        } header: {
            Text("What it is for")
        } footer: {
            Text("Your guest sees this line, and the room's receipt keeps it for a year. Leave confidential details out.")
        }
        .brandRow()
        Section {
            DisclosureGroup(isExpanded: $showsOptions) {
                Picker("Open for", selection: $terms.hours) {
                    ForEach(RoomTerms.lengths, id: \.self) { Text(roomLength($0)).tag($0) }
                }
                if rooms.rulebooks.count > 1 {
                    Picker("Rules", selection: $rulebook) {
                        ForEach(rooms.rulebooks) { Text($0.title).tag(Optional($0)) }
                    }
                }
                Toggle("See your guest's messages first", isOn: $terms.seeFirst)
                    .accessibilityIdentifier("rooms.new.seeFirst")
            } label: {
                LabeledContent("Options", value: "Open for \(roomLength(terms.hours))")
            }
            .accessibilityIdentifier("rooms.new.options")
        } footer: {
            Text("You approve each message your assistant sends. Messages are plain text\(rulebook.map { ", checked against these rules: \($0.title)" } ?? ""). "
                 + (terms.seeFirst ? RoomCopyText.seeFirstOn : RoomCopyText.seeFirstOff))
        }
        .brandRow()
        Section {
            Button {
                Task { await openWithAlerts() }
            } label: {
                Label("Open room", systemImage: "faceid")
            }
            .buttonStyle(BrandPrimaryButtonStyle())
            .disabled(problem != nil || rulebook == nil || rooms.working || askingForAlerts)
            .accessibilityIdentifier("rooms.new.open")
        } footer: {
            if !terms.guestEmail.isEmpty, let problem { Text(problem) }
        }
        .listRowBackground(Color.clear)
        RoomProblem(rooms: rooms)
    }

    @ViewBuilder
    private func openedSections(_ room: RoomCopy) -> some View {
        Section {
            Text("Send \(room.terms.guestName) the invitation. The link works once, for \(room.terms.guestEmail) only, and lasts 24 hours.")
            if let link = rooms.states[room.id]?.invitation {
                RoomInvitationLink(room: room, link: link)
            }
        }
        .brandRow()
    }

    /// The first room asks for alerts. A room opens without them only when you
    /// say so.
    private func openWithAlerts() async {
        if RoomAlertSetup.isOn(rooms.book, token: center.deviceToken) { return await open() }
        #if DEBUG
        if DebugDemoData.isOn { return await open() }
        #endif
        askingForAlerts = true
        let on = (try? await RoomAlertSetup(account: account, store: model.passkeyStore, rooms: rooms).turnOn()) ?? false
        askingForAlerts = false
        if on { await open() } else { confirmNoAlerts = true }
    }

    private func open() async {
        guard let rulebook else { return }
        opened = await rooms.open(terms, rulebook: rulebook, account: account.identityId)
    }
}

/// What rooms are for: ready-made lines and the person's own. All of them can
/// be deleted.
struct RoomPurposesView: View {
    @ObservedObject var rooms: RoomsModel
    let onPick: (String) -> Void
    @State private var typed = ""
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        List {
            Section {
                HStack {
                    TextField("Add your own", text: $typed)
                        .onSubmit(add)
                        .accessibilityIdentifier("rooms.purposes.new")
                    Button("Add", action: add)
                        .disabled(RoomText.normalized(typed).isEmpty || typed.count > RoomTerms.maxPurposeLength)
                        .accessibilityIdentifier("rooms.purposes.add")
                }
            }
            .brandRow()
            Section {
                ForEach(rooms.book.purposes, id: \.self) { purpose in
                    Button(purpose) {
                        onPick(purpose)
                        dismiss()
                    }
                    .accessibilityIdentifier("rooms.purposes.row")
                }
                .onDelete { offsets in try? rooms.update { $0.removePurposes(at: offsets) } }
            } footer: {
                Text("Tap one to use it. Swipe left to delete it. The list stays on this iPhone.")
            }
            .brandRow()
            if !RoomBook.readyPurposes.allSatisfy(rooms.book.purposes.contains) {
                Section {
                    Button("Bring back the ready-made ones") { try? rooms.update { $0.restoreReadyPurposes() } }
                        .accessibilityIdentifier("rooms.purposes.restore")
                }
                .brandRow()
            }
        }
        .brandList()
        .navigationTitle("What it is for")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { EditButton() }
    }

    private func add() {
        try? rooms.update { $0.addPurpose(typed) }
        typed = ""
    }
}

/// The system contact picker, for one email address. iOS runs it outside the
/// app, so there is no Contacts permission: the wallet sees only what is picked.
private struct EmailContactPicker: UIViewControllerRepresentable {
    @Binding var isPresented: Bool
    let onPick: (_ name: String, _ email: String) -> Void

    func makeCoordinator() -> Coordinator { Coordinator() }
    func makeUIViewController(context: Context) -> UIViewController { UIViewController() }

    func updateUIViewController(_ host: UIViewController, context: Context) {
        let coordinator = context.coordinator
        coordinator.onPick = onPick
        guard isPresented else { return }
        Task { @MainActor in
            isPresented = false
            guard host.presentedViewController == nil else { return }
            let picker = CNContactPickerViewController()
            picker.delegate = coordinator
            picker.displayedPropertyKeys = [CNContactEmailAddressesKey]
            picker.predicateForEnablingContact = NSPredicate(format: "emailAddresses.@count > 0")
            // One address: a tap on the person is enough. Several: the card opens to choose.
            picker.predicateForSelectionOfContact = NSPredicate(format: "emailAddresses.@count == 1")
            picker.predicateForSelectionOfProperty = NSPredicate(format: "key == 'emailAddresses'")
            host.present(picker, animated: true)
        }
    }

    @MainActor
    final class Coordinator: NSObject, CNContactPickerDelegate {
        var onPick: (String, String) -> Void = { _, _ in }

        /// UIKit calls these on the main thread. Only the copied text crosses over.
        nonisolated func contactPicker(_ picker: CNContactPickerViewController, didSelect contact: CNContact) {
            guard let email = contact.emailAddresses.first.map({ $0.value as String }) else { return }
            pick(Self.name(contact), email)
        }

        nonisolated func contactPicker(_ picker: CNContactPickerViewController, didSelect contactProperty: CNContactProperty) {
            guard let email = contactProperty.value as? String else { return }
            pick(Self.name(contactProperty.contact), email)
        }

        private nonisolated func pick(_ name: String, _ email: String) {
            MainActor.assumeIsolated { onPick(name, email) }
        }

        private nonisolated static func name(_ contact: CNContact) -> String {
            [contact.givenName, contact.familyName].filter { !$0.isEmpty }.joined(separator: " ")
        }
    }
}

func roomLength(_ hours: Int) -> String {
    hours == 168 ? "7 days" : "\(hours) hours"
}

enum RoomCopyText {
    static let seeFirstOn = "Your assistant gets a message only after you pass it on."
    static let seeFirstOff = "Nobody checks a message before your assistant reads it. A harmful one could steer what your assistant does in your other apps."
}

struct RoomInvitationLink: View {
    let room: RoomCopy
    let link: URL

    var body: some View {
        ShareLink(
            item: "Join my room for our assistants: \(room.terms.purpose)\n\(link.absoluteString)\nSign in with \(room.terms.guestEmail)."
        ) {
            Label("Share the invitation", systemImage: "square.and.arrow.up")
        }
        .accessibilityIdentifier("rooms.invite")
    }
}

// MARK: - One room

struct RoomView: View {
    @ObservedObject var rooms: RoomsModel
    let id: UUID
    @State private var confirmClose = false
    @State private var confirmSeeFirstOff = false
    @State private var newEmail = ""
    @State private var changeEmail = false

    var body: some View {
        List {
            if rooms.isPractice {
                Section {
                    Text("Practice: Sam Lee and both assistants are made up, and nothing leaves this iPhone.")
                        .font(BrandFont.footnote)
                        .accessibilityIdentifier("rooms.practice.notice")
                    if rooms.states[id]?.assistantWords != nil {
                        Text("In a real room, your assistant tells you two words. Here, tap They match.")
                            .font(BrandFont.footnote)
                    }
                }
                .brandRow()
            }
            if let copy = rooms.copy(id) {
                if let state = rooms.states[id] {
                    content(copy, state)
                } else {
                    Section { Text(rooms.gone.contains(id) || copy.hasEnded() ? "This room has ended." : "Loading this room.").foregroundStyle(BrandColor.mutedForeground) }.brandRow()
                }
            } else {
                Section {
                    Text("This iPhone did not open that room, so it can't show it.")
                        .accessibilityIdentifier("rooms.unknown")
                }
                .brandRow()
            }
            RoomProblem(rooms: rooms)
        }
        .brandList()
        .navigationTitle(rooms.copy(id)?.terms.guestName ?? "Room")
        .navigationBarTitleDisplayMode(.inline)
        .disabled(rooms.working)
        .overlay { if rooms.working { ProgressView() } }
        .task { await rooms.refresh() }
        .refreshable { await rooms.refresh() }
        .confirmationDialog("Close this room?", isPresented: $confirmClose, titleVisibility: .visible) {
            Button("Close room", role: .destructive) { act(.close) }
                .accessibilityIdentifier("rooms.close.confirm")
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Both assistants lose access and the room's copy of the messages is deleted. This can't be undone. The assistants' own apps may keep what they read.")
        }
        .confirmationDialog("Let your assistant read messages first?", isPresented: $confirmSeeFirstOff, titleVisibility: .visible) {
            Button("Turn off with Face ID", role: .destructive) { act(.seeFirst(false)) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(RoomCopyText.seeFirstOff)
        }
        .alert("Make a new invitation", isPresented: $changeEmail) {
            TextField("Email", text: $newEmail)
                .keyboardType(.emailAddress)
                .textInputAutocapitalization(.never)
            Button("Invite with Face ID") {
                act(.guestEmail(newEmail.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()))
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("It lasts 24 hours. The old one stops working, and anyone who joined with it is out.")
        }
    }

    private func act(_ action: RoomAction) {
        Task { await rooms.perform(action, room: id) }
    }

    @ViewBuilder
    private func content(_ copy: RoomCopy, _ state: RoomState) -> some View {
        let ended = state.ended || copy.hasEnded()
        if ended {
            Section { Text("This room has ended.").font(BrandFont.headline) }.brandRow()
        }
        RoomChecksSection(copy: copy, state: state) { act($0) }
        if state.needsContinue, !ended {
            Section {
                Button { act(.resume(delivered: state.delivered)) } label: { Label("Continue", systemImage: "faceid") }
                    .accessibilityIdentifier("rooms.continue")
            } footer: {
                Text("Ten messages went out since you last looked, so both assistants are waiting for you.")
            }
            .brandRow()
        }
        if !state.drafts.isEmpty, !ended {
            Section("Waiting for your approval") {
                ForEach(state.drafts) { draft in
                    NavigationLink {
                        RoomApprovalView(rooms: rooms, room: id, draft: draft)
                            .id(draft) // Another text starts over, so its end has to be seen too.
                    } label: {
                        Text(verbatim: draft.text).lineLimit(2)
                    }
                    .accessibilityIdentifier("rooms.draft")
                }
            }
            .brandRow()
        }
        if !state.messages.isEmpty {
            Section("Conversation") {
                ForEach(state.messages) { message in
                    RoomMessageRow(message: message, guest: copy.terms.guestName, ended: ended) { act($0) }
                }
            }
            .brandRow()
        }
        details(copy, state)
        if !ended { controls(copy, state) }
    }

    private func details(_ copy: RoomCopy, _ state: RoomState) -> some View {
        Section("Room") {
            LabeledContent("For", value: copy.terms.purpose)
            LabeledContent("Invited address", value: copy.terms.guestEmail)
            LabeledContent("Rules", value: copy.rulebook.title)
            LabeledContent("Ends", value: copy.endsAt.formatted(date: .abbreviated, time: .shortened))
        }
        .brandRow()
    }

    @ViewBuilder
    private func controls(_ copy: RoomCopy, _ state: RoomState) -> some View {
        Section {
            Toggle("See your guest's messages first", isOn: Binding(
                get: { state.seeFirst },
                set: { on in if on { act(.seeFirst(true)) } else { confirmSeeFirstOff = true } }
            ))
            .accessibilityIdentifier("rooms.seeFirst")
        } footer: {
            Text((state.seeFirst ? RoomCopyText.seeFirstOn : RoomCopyText.seeFirstOff) + " A change applies to new messages only.")
        }
        .brandRow()
        Section {
            if copy.confirmed == nil, !rooms.isPractice {
                if let link = state.invitation { RoomInvitationLink(room: copy, link: link) }
                Button("Make a new invitation") {
                    newEmail = copy.terms.guestEmail
                    changeEmail = true
                }
            }
            let choices = copy.extensions()
            if !choices.isEmpty {
                Menu("Extend") {
                    ForEach(choices, id: \.hours) { choice in
                        Button("By \(roomLength(choice.hours))") { act(.extend(endsAt: Int(choice.endsAt.timeIntervalSince1970))) }
                    }
                }
                .accessibilityIdentifier("rooms.extend")
            }
            Button("Close room", role: .destructive) { confirmClose = true }
                .accessibilityIdentifier("rooms.close")
        } footer: {
            Text("A room can run for 14 days at most.")
        }
        .brandRow()
    }
}

/// One message. The other side's text is shown as plain text and marked as
/// coming from outside.
private struct RoomMessageRow: View {
    let message: RoomMessage
    let guest: String
    let ended: Bool
    let act: (RoomAction) -> Void
    @State private var confirmPass = false

    var body: some View {
        VStack(alignment: .leading, spacing: BrandSpace.xs) {
            HStack {
                Text(message.side == .yours ? "Your assistant" : "\(guest)'s assistant")
                    .font(BrandFont.footnote.weight(.semibold))
                    .foregroundStyle(message.side == .yours ? BrandColor.primaryText : BrandColor.foreground)
                Spacer()
                Text(message.sentAt.formatted(date: .omitted, time: .shortened))
                    .font(BrandFont.caption)
                    .foregroundStyle(BrandColor.mutedForeground)
            }
            Text(verbatim: message.text)
                .font(BrandFont.body)
                .fixedSize(horizontal: false, vertical: true)
            if message.side == .guest { handling }
        }
        .padding(.vertical, BrandSpace.xs)
    }

    @ViewBuilder
    private var handling: some View {
        switch message.handling {
        case .passed:
            Text("Your assistant can read this.").font(BrandFont.caption).foregroundStyle(BrandColor.mutedForeground)
        case .kept:
            Text("Kept from your assistant.").font(BrandFont.caption).foregroundStyle(BrandColor.mutedForeground)
        case .waiting where !ended:
            HStack {
                Button("Keep") { act(.keep(message: message.id)) }
                    .buttonStyle(.bordered)
                    .accessibilityLabel("Keep from your assistant")
                    .accessibilityIdentifier("rooms.keep")
                Button("Pass to your assistant") { confirmPass = true }
                    .buttonStyle(.bordered)
                    .accessibilityIdentifier("rooms.pass")
            }
            // Passing on can't be undone, so one stray tap must not be enough.
            .alert("Let your assistant read this?", isPresented: $confirmPass) {
                Button("Pass it on") { act(.pass(message: message.id)) }
                    .accessibilityIdentifier("rooms.pass.confirm")
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("You can't take it back. Keep the message if it tells your assistant what to do.")
            }
        case .waiting:
            EmptyView()
        }
    }
}

// MARK: - Connection checks

/// Who is on each side and how that was checked. It names each check and
/// claims nothing beyond it.
struct RoomChecksSection: View {
    let copy: RoomCopy
    let state: RoomState
    let act: (RoomAction) -> Void

    var body: some View {
        if state.isConnected(copy), let handshake = copy.confirmed {
            Section {
                Text("Connection checks complete")
                    .font(BrandFont.headline)
                    .accessibilityAddTraits(.isHeader)
                    .accessibilityIdentifier("rooms.checks.complete")
                if let words = try? handshake.words() {
                    LabeledContent("Room words", value: words.joined(separator: ", "))
                        .accessibilityIdentifier("rooms.words")
                }
                side("Your side", ["Your approval key"] + connection(handshake.yourAssistant))
                side(copy.terms.guestName, ["Invited email verified"] + connection(handshake.guestAssistant))
                NavigationLink("What was checked?") { RoomChecksHelpView() }
            } footer: {
                Text("These checks do not verify who else can use either account or whether messages are safe.")
            }
            .brandRow()
        } else {
            Section {
                Text(state.paused == nil ? "Connection checks" : "Paused")
                    .font(BrandFont.headline)
                    .accessibilityAddTraits(.isHeader)
                if let paused = state.paused {
                    Text(verbatim: paused).foregroundStyle(BrandColor.warning)
                }
                ForEach(state.checks) { check in
                    Label(check.title, systemImage: check.done ? "checkmark.circle.fill" : "circle.dashed")
                        .foregroundStyle(check.done ? BrandColor.foreground : BrandColor.mutedForeground)
                        .accessibilityValue(check.done ? "Done" : "Missing")
                }
                if let words = state.assistantWords {
                    VStack(alignment: .leading, spacing: BrandSpace.sm) {
                        Text("Ask your assistant to check in to the room. Does it answer with these two words?")
                        Text(verbatim: words.joined(separator: " "))
                            .font(BrandFont.title)
                            .accessibilityIdentifier("rooms.assistantWords")
                        HStack {
                            Button("They match") { act(.words(words, match: true)) }
                                .buttonStyle(.borderedProminent)
                                .accessibilityIdentifier("rooms.wordsMatch")
                            Button("They don't") { act(.words(words, match: false)) }
                                .buttonStyle(.bordered)
                        }
                    }
                }
                if let handshake = state.handshake {
                    // The signature covers these, so they are shown before Face ID.
                    side("Your side", connection(handshake.yourAssistant))
                    side(copy.terms.guestName, ["Signed in as \(handshake.guestEmail)"] + connection(handshake.guestAssistant))
                        .accessibilityIdentifier("rooms.checks.connections")
                    Button { act(.confirmHandshake) } label: { Label("Finish the checks", systemImage: "faceid") }
                        .accessibilityIdentifier("rooms.checks.finish")
                }
                NavigationLink("What is checked?") { RoomChecksHelpView() }
            } footer: {
                Text("No message can be sent until every check is done and you finish them with Face ID.")
            }
            .brandRow()
        }
    }

    /// Which app is connected, as Last1 ID reported it, and when its words matched.
    private func connection(_ assistant: RoomHandshake.Assistant) -> [String] {
        let time = Date(timeIntervalSince1970: TimeInterval(assistant.wordsMatchedAt))
        return [
            "Account connected through \(assistant.returnAddress)", "App \(assistant.client)",
            "Words matched \(time.formatted(date: .omitted, time: .shortened))",
        ]
    }

    private func side(_ title: String, _ lines: [String]) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(BrandFont.subheadline.weight(.semibold))
            ForEach(lines, id: \.self) { Text(verbatim: $0).font(BrandFont.subheadline).foregroundStyle(BrandColor.mutedForeground) }
        }
        .accessibilityElement(children: .combine)
    }
}

struct RoomChecksHelpView: View {
    private let checks: [(String, String)] = [
        ("Your approval key", "The room was opened with the key on this iPhone, which needs Face ID or your passcode."),
        ("Invited email verified", "Your guest signed in to Last1 ID with the address you invited."),
        ("Account connected", "The owner of each account allowed it in Last1 ID. The web address and the app shown are where that sign-in went. Check that they belong to the assistant app you expect."),
        ("Words matched", "Each of you saw the same two words in your assistant's chat and here, or on the room's page."),
        ("Room words", "Four words made from all of the above. If you are on a call, compare them. The same words mean you are both looking at the same room."),
    ]
    private let limits = [
        "They don't show that a message is true or harmless.",
        "They don't show who else can use either account, or which bot in it wrote a message.",
        "Messages are not end-to-end encrypted. The room service can read them while the room is open.",
        "They rely on the room service being honest about what it shows your guest.",
        "Each assistant's provider, such as Grok, handles the messages and may keep copies that closing the room does not delete.",
    ]

    var body: some View {
        List {
            Section("What was checked") {
                ForEach(checks, id: \.0) { title, text in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(title).font(BrandFont.headline)
                        Text(text).font(BrandFont.subheadline).foregroundStyle(BrandColor.mutedForeground)
                    }
                }
            }
            .brandRow()
            Section("What these checks can't show") {
                ForEach(limits, id: \.self) { Text($0).font(BrandFont.subheadline) }
            }
            .brandRow()
        }
        .brandList()
        .navigationTitle("Connection checks")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// MARK: - Approve one message

/// Shows the exact text and signs it with Face ID. Approve stays off until the
/// end of the text has been on the screen.
struct RoomApprovalView: View {
    @ObservedObject var rooms: RoomsModel
    let room: UUID
    /// Fixed when the screen opens, so what is signed is what was shown.
    let draft: RoomDraft
    @State private var sawEnd = false
    @State private var refusing = false
    @State private var note = ""
    @Environment(\.dismiss) private var dismiss

    private var copy: RoomCopy? { rooms.copy(room) }
    private var problem: String? {
        guard let copy, let state = rooms.states[room] else { return "This iPhone did not open that room." }
        guard state.drafts.contains(draft) else { return "This request is no longer waiting." }
        return state.problem(with: draft, copy: copy)
    }
    private var marked: [String] { RoomText.mixedAlphabetWords(draft.text).map { String(draft.text[$0]) } }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BrandSpace.md) {
                if let copy {
                    VStack(alignment: .leading, spacing: BrandSpace.xs) {
                        Text("To \(copy.terms.guestName) and their assistant")
                            .font(BrandFont.title)
                            .accessibilityAddTraits(.isHeader)
                        Text(verbatim: copy.terms.purpose).foregroundStyle(BrandColor.mutedForeground)
                        Text("\(draft.text.count.formatted()) characters. This is exactly what will be sent.")
                            .font(BrandFont.footnote)
                            .foregroundStyle(BrandColor.mutedForeground)
                            .accessibilityIdentifier("rooms.approval.length")
                    }
                }
                if rooms.isPractice { warning("This is practice. Nothing is sent.") }
                if rooms.book.approvalsToday() >= RoomBook.manyApprovals {
                    warning("You have approved \(rooms.book.approvalsToday()) messages today. Take a moment before the next one.")
                }
                if !draft.reason.isEmpty {
                    Text(verbatim: "Your assistant's reason: \(draft.reason)")
                        .font(BrandFont.subheadline)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .accessibilityIdentifier("rooms.approval.reason")
                }
                ForEach(draft.labels, id: \.self) { warning($0) }
                if !marked.isEmpty {
                    warning("Some words mix alphabets, which can make one word look like another: \(marked.joined(separator: ", "))")
                        .accessibilityIdentifier("rooms.approval.mixed")
                }
                VStack(alignment: .leading, spacing: BrandSpace.md) {
                    Text(Self.text(draft.text))
                        .font(BrandFont.body)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("rooms.approval.text")
                    Text("End of message")
                        .font(BrandFont.caption)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .onScrollVisibilityChange(threshold: 0.9) { visible in if visible { sawEnd = true } }
                }
                .brandCard()
            }
            .foregroundStyle(BrandColor.foreground)
            .padding(BrandSpace.md)
        }
        .brandScreen()
        .safeAreaInset(edge: .bottom) { buttons }
        .navigationTitle("Approve message")
        .navigationBarTitleDisplayMode(.inline)
        .alert("Refuse this message?", isPresented: $refusing) {
            TextField("Note for your assistant (optional)", text: $note)
            Button("Refuse", role: .destructive) {
                Task { if await rooms.perform(.refuse(proposal: draft.id, note: RoomText.normalized(note)), room: room) { dismiss() } }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Your assistant can write it again. Every version needs its own approval.")
        }
    }

    private var buttons: some View {
        VStack(spacing: BrandSpace.sm) {
            if let problem = rooms.message ?? problem {
                Text(problem)
                    .font(BrandFont.footnote)
                    .foregroundStyle(BrandColor.danger)
                    .accessibilityIdentifier("rooms.approval.problem")
            } else if !sawEnd {
                Text("Scroll to the end to approve.")
                    .font(BrandFont.footnote)
                    .foregroundStyle(BrandColor.mutedForeground)
            }
            HStack(spacing: BrandSpace.sm) {
                Button("Refuse") { refusing = true }
                    .buttonStyle(BrandSecondaryButtonStyle())
                    .accessibilityIdentifier("rooms.refuse")
                Button {
                    Task { if await rooms.approve(draft, room: room) { dismiss() } }
                } label: {
                    Label("Approve", systemImage: "faceid")
                }
                .buttonStyle(BrandPrimaryButtonStyle())
                .disabled(!sawEnd || problem != nil)
                .accessibilityIdentifier("rooms.approve")
            }
        }
        .disabled(rooms.working)
        .padding(BrandSpace.md)
        .background(.bar)
    }

    private func warning(_ text: String) -> some View {
        Label { Text(verbatim: text) } icon: { Image(systemName: "exclamationmark.triangle.fill") }
            .font(BrandFont.subheadline)
            .foregroundStyle(BrandColor.warning)
    }

    /// The text itself, with nothing read as formatting. Words that mix
    /// alphabets are underlined and coloured.
    static func text(_ plain: String) -> AttributedString {
        var out = AttributedString()
        var index = plain.startIndex
        for range in RoomText.mixedAlphabetWords(plain) {
            out += AttributedString(String(plain[index..<range.lowerBound]))
            var word = AttributedString(String(plain[range]))
            word.swiftUI.underlineStyle = .single
            word.swiftUI.foregroundColor = BrandColor.warning
            out += word
            index = range.upperBound
        }
        return out + AttributedString(String(plain[index...]))
    }
}

// MARK: - From an alert or a link

/// Opens the room, or the exact message to approve, that an alert or a link in
/// your assistant's chat names.
struct RoomLinkSheet: View {
    @ObservedObject var rooms: RoomsModel
    let link: RoomLink
    let close: () -> Void
    @State private var loaded = false

    private var draft: RoomDraft? { rooms.states[link.room]?.drafts.first { $0.id == link.proposal } }

    var body: some View {
        NavigationStack {
            Group {
                if let draft {
                    RoomApprovalView(rooms: rooms, room: link.room, draft: draft)
                        .id(draft) // Another text starts over, so its end has to be seen too.
                } else if loaded {
                    RoomView(rooms: rooms, id: link.room)
                } else {
                    ProgressView()
                }
            }
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Close", action: close) } }
        }
        .task {
            await rooms.refresh()
            loaded = true
        }
    }
}
