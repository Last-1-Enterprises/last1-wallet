import SwiftUI

/// Shown when the person long-presses a text field, taps AutoFill, then
/// Passwords, and picks Last1 Wallet. Tapping a line inserts its text.
struct AutofillTextPickerScreen: View {
    let entries: [AutofillEntry]
    /// Logins with a two-factor code. iOS opens this screen from a code field
    /// too, and doesn't say which field or site it is for.
    var codes: [LoginRecord] = []
    let onCancel: () -> Void
    let onSelect: (AutofillEntry) -> Void
    var onSelectCode: (LoginRecord) -> Void = { _ in }
    @State private var busy = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: BrandSpace.md) {
                    Text(entries.isEmpty && !codes.isEmpty ? "Fill from Last1 Wallet" : "Fill from your profile")
                        .font(BrandFont.title)
                        .foregroundStyle(BrandColor.foreground)
                        .accessibilityAddTraits(.isHeader)
                    if entries.isEmpty, codes.isEmpty {
                        Text("Your AutoFill profile is empty. Open Last1 Wallet, go to the Me tab, then AutoFill profiles, and add the details you type into signup forms.")
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.mutedForeground)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("autofill.empty")
                        Button("Close") { onCancel() }
                            .buttonStyle(BrandPrimaryButtonStyle())
                    } else if !entries.isEmpty {
                        Text("Tap what goes in this field. Phone, address and birthday ask for Face ID first.")
                            .font(BrandFont.footnote)
                            .foregroundStyle(BrandColor.mutedForeground)
                            .fixedSize(horizontal: false, vertical: true)
                        ForEach(entries) { entry in
                            Button {
                                busy = true
                                onSelect(entry)
                            } label: {
                                VStack(alignment: .leading, spacing: BrandSpace.xs) {
                                    HStack(spacing: BrandSpace.xs) {
                                        Text(entry.label)
                                            .font(BrandFont.caption)
                                            .foregroundStyle(BrandColor.mutedForeground)
                                        if entry.fromLast1 {
                                            Image(systemName: "checkmark.seal.fill")
                                                .font(BrandFont.caption)
                                                .foregroundStyle(BrandColor.success)
                                                .accessibilityLabel("From your Last1 ID")
                                        }
                                        if entry.needsUserVerification {
                                            Image(systemName: "faceid")
                                                .font(BrandFont.caption)
                                                .foregroundStyle(BrandColor.mutedForeground)
                                                .accessibilityLabel("Asks for Face ID")
                                        }
                                    }
                                    Text(entry.text)
                                        .font(BrandFont.headline)
                                        .foregroundStyle(BrandColor.foreground)
                                        .lineLimit(2)
                                }
                                .multilineTextAlignment(.leading)
                                .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            .buttonStyle(BrandSecondaryButtonStyle())
                            .disabled(busy)
                            .accessibilityIdentifier("autofill.entry.\(entry.id)")
                        }
                    }
                    if !codes.isEmpty { codeList }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(BrandSpace.lg)
            }
            .brandScreen()
            .navigationTitle("Last1 Wallet")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { onCancel() }
                }
            }
        }
        .tint(BrandColor.primaryText)
    }

    @ViewBuilder private var codeList: some View {
        Text("Two-factor codes")
            .font(BrandFont.headline)
            .foregroundStyle(BrandColor.foreground)
            .accessibilityAddTraits(.isHeader)
        Text("Pick the code for the site or app you are signing in to. It asks for Face ID first.")
            .font(BrandFont.footnote)
            .foregroundStyle(BrandColor.mutedForeground)
            .fixedSize(horizontal: false, vertical: true)
        ForEach(codes) { record in
            Button {
                busy = true
                onSelectCode(record)
            } label: {
                VStack(alignment: .leading, spacing: BrandSpace.xs) {
                    Text(record.site)
                        .font(BrandFont.headline)
                        .foregroundStyle(BrandColor.foreground)
                    Text(record.username.isEmpty ? "No username" : record.username)
                        .font(BrandFont.caption)
                        .foregroundStyle(BrandColor.mutedForeground)
                }
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(BrandSecondaryButtonStyle())
            .disabled(busy)
            .accessibilityIdentifier("autofill.code")
        }
    }
}
