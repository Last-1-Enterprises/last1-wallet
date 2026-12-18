import SwiftUI

/// Shown when the person long-presses a text field, taps AutoFill, then
/// Passwords, and picks Last1 Wallet. Tapping a line inserts its text.
struct AutofillTextPickerScreen: View {
    let entries: [AutofillEntry]
    let onCancel: () -> Void
    let onSelect: (AutofillEntry) -> Void
    @State private var busy = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: BrandSpace.md) {
                    Text("Fill from your profile")
                        .font(BrandFont.title)
                        .foregroundStyle(BrandColor.foreground)
                        .accessibilityAddTraits(.isHeader)
                    if entries.isEmpty {
                        Text("Your AutoFill profile is empty. Open Last1 Wallet, go to the Me tab, then AutoFill profiles, and add the details you type into signup forms.")
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.mutedForeground)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("autofill.empty")
                        Button("Close") { onCancel() }
                            .buttonStyle(BrandPrimaryButtonStyle())
                    } else {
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
                                .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            .buttonStyle(BrandSecondaryButtonStyle())
                            .disabled(busy)
                            .accessibilityIdentifier("autofill.entry.\(entry.id)")
                        }
                    }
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
}
