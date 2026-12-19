import SwiftUI
import UIKit

/// Last1 Wallet visual tokens.
///
/// Theme: Cobalt Mono from 21st.dev (a shadcn/ui theme), carried over by hand
/// for 1.1. Its dark primary (#8C71FF) is the Last1 ID brand accent violet and
/// its light primary (#0F62FE) is a deep cobalt, so the app keeps the brand's
/// blue/violet pairing in both appearances.
///
/// Cobalt Mono tokens, dark | light:
/// - background #0A0A0C | #FDFDFF, foreground #F8F8FC | #0D0D12
/// - card #121216 | #FFFFFF, secondary #1E1B3A | #EDEBFF, muted #1A1A24 | #F1F1F8
/// - muted-foreground #A1A1B5 | #62627A, border #2A2A35 | #E2E2EE
/// - primary #8C71FF | #0F62FE, primary-foreground #FFFFFF | #F3F4F6
///
/// iOS changes from the web theme, for contrast and for grouped lists:
/// - The dark label on the violet fill is the background (#0A0A0C), not white:
///   white on #8C71FF is under 4.5:1.
/// - The light background is a touch darker (#F5F5FA) and the dark card a touch
///   lighter (#16161C), so white or near-black list rows stand off the screen
///   without a border.
/// iOS text uses system text styles (Dynamic Type).
enum BrandAppearance {
    /// Screenshot runs pass one of these. A normal launch follows the system appearance.
    static var screenshotOverride: ColorScheme? {
        #if DEBUG
        let args = ProcessInfo.processInfo.arguments
        if args.contains("-ui-appearance-dark") { return .dark }
        if args.contains("-ui-appearance-light") { return .light }
        #endif
        return nil
    }

    /// Screenshot runs hold the expired request card on screen. A normal launch renews it.
    static var holdExpiredRequest: Bool {
        #if DEBUG
        return ProcessInfo.processInfo.arguments.contains("-ui-screenshot-expired")
        #else
        return false
        #endif
    }
}

/// The appearance chosen in Settings. System follows the iPhone setting.
enum AppAppearance: String, CaseIterable, Identifiable {
    case system
    case light
    case dark

    static let storageKey = "appearance"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .system: return "System"
        case .light: return "Light"
        case .dark: return "Dark"
        }
    }

    var symbol: String {
        switch self {
        case .system: return "iphone"
        case .light: return "sun.max.fill"
        case .dark: return "moon.fill"
        }
    }

    var colorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}

enum BrandColor {
    static let background = adaptive(light: (245, 245, 250), dark: (10, 10, 12))
    static let foreground = adaptive(light: (13, 13, 18), dark: (248, 248, 252))
    static let card = adaptive(light: (255, 255, 255), dark: (22, 22, 28))
    /// Cobalt Mono `secondary`: the tinted surface behind the Last1 ID card and selected chips.
    static let secondary = adaptive(light: (237, 235, 255), dark: (30, 27, 58))
    static let muted = adaptive(light: (241, 241, 248), dark: (26, 26, 36))
    static let mutedForeground = adaptive(light: (88, 88, 110), dark: (161, 161, 181))
    static let border = adaptive(light: (226, 226, 238), dark: (42, 42, 53))
    /// Cobalt Mono `primary`: violet in dark, cobalt in light.
    static let primary = adaptive(light: (15, 98, 254), dark: (140, 113, 255))
    /// Primary as text and strokes. Both values pass 4.5:1 on the background and card.
    static let primaryText = adaptive(light: (15, 98, 254), dark: (163, 143, 255))
    /// Label on a primary fill.
    static let onPrimary = adaptive(light: (255, 255, 255), dark: (10, 10, 12))
    /// The other brand hue: cobalt in dark, violet in light. Used in the Last1 ID card's rings.
    static let accent = adaptive(light: (110, 86, 207), dark: (92, 146, 255))
    static let success = adaptive(light: (21, 128, 61), dark: (52, 211, 153))
    static let warning = adaptive(light: (180, 83, 9), dark: (245, 159, 10))
    static let danger = adaptive(light: (200, 30, 30), dark: (248, 113, 113))
    /// QR modules need a white field in both appearances.
    static let qrField = Color.white

    private static func rgb(_ red: CGFloat, _ green: CGFloat, _ blue: CGFloat) -> Color {
        Color(red: red / 255, green: green / 255, blue: blue / 255)
    }

    private static func adaptive(light: (CGFloat, CGFloat, CGFloat), dark: (CGFloat, CGFloat, CGFloat)) -> Color {
        Color(uiColor: UIColor { traits in
            let channel = traits.userInterfaceStyle == .dark ? dark : light
            return UIColor(red: channel.0 / 255, green: channel.1 / 255, blue: channel.2 / 255, alpha: 1)
        })
    }
}

enum BrandFont {
    static let largeTitle = Font.system(.largeTitle, design: .default).weight(.semibold)
    static let title = Font.system(.title2, design: .default).weight(.semibold)
    static let headline = Font.system(.headline, design: .default)
    static let body = Font.system(.body, design: .default)
    static let subheadline = Font.system(.subheadline, design: .default)
    static let footnote = Font.system(.footnote, design: .default)
    static let caption = Font.system(.caption, design: .default)
    static let mono = Font.system(.caption, design: .monospaced)
}

enum BrandSpace {
    static let xs: CGFloat = 4
    static let sm: CGFloat = 8
    static let md: CGFloat = 16
    static let lg: CGFloat = 24
    static let xl: CGFloat = 32
    static let tap: CGFloat = 44
}

enum BrandRadius {
    static let card: CGFloat = 20
    static let control: CGFloat = 14
    /// The Last1 ID card on the ID tab.
    static let hero: CGFloat = 24
    /// iOS app-icon continuous corner, as a fraction of the mark tile.
    static let mark: CGFloat = 0.22
}

struct BrandMark: View {
    var decorative: Bool = false
    @ScaledMetric(relativeTo: .largeTitle) private var scaled: CGFloat = 96

    init(side: CGFloat = 96, decorative: Bool = false) {
        self.decorative = decorative
        _scaled = ScaledMetric(wrappedValue: side, relativeTo: .largeTitle)
    }

    var body: some View {
        Image("Last1Mark")
            .renderingMode(.original)
            .resizable()
            .scaledToFit()
            .frame(width: scaled, height: scaled)
            .clipShape(RoundedRectangle(cornerRadius: scaled * BrandRadius.mark, style: .continuous))
            .accessibilityLabel("Last1 Wallet")
            .accessibilityHidden(decorative)
    }
}

struct BrandCard: ViewModifier {
    func body(content: Content) -> some View {
        content
            .padding(BrandSpace.md)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(BrandColor.card)
            .clipShape(RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous)
                    .stroke(BrandColor.border, lineWidth: 1)
            )
    }
}

extension View {
    func brandCard() -> some View {
        modifier(BrandCard())
    }

    /// A screen on the theme backdrop. On a List or Form it also hides the system grey.
    func brandScreen() -> some View {
        frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            .scrollContentBackground(.hidden)
            .background { BrandBackdrop() }
    }

    /// A List or Form on the theme backdrop instead of the system grey.
    func brandList() -> some View {
        scrollContentBackground(.hidden)
            .background { BrandBackdrop() }
    }

    /// A List row on the theme card colour. Put it on a Section or ForEach.
    func brandRow() -> some View {
        listRowBackground(BrandColor.card)
    }
}

/// A rounded-square tile behind an SF Symbol, used at the start of list rows.
struct BrandIconChip: View {
    let systemName: String
    var tint: Color = BrandColor.primaryText
    var fill: Color = BrandColor.muted
    @ScaledMetric(relativeTo: .body) private var side: CGFloat = 32

    var body: some View {
        Image(systemName: systemName)
            .font(.system(size: side * 0.5, weight: .semibold))
            .symbolRenderingMode(.hierarchical)
            .foregroundStyle(tint)
            .frame(width: side, height: side)
            .background(fill, in: RoundedRectangle(cornerRadius: side * 0.28, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// A large two-line action tile: an icon above a short label. Two sit side by side on the ID tab.
struct BrandTileButtonStyle: ButtonStyle {
    var prominent: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(BrandFont.headline)
            .multilineTextAlignment(.leading)
            .foregroundStyle(prominent ? BrandColor.onPrimary : BrandColor.foreground)
            .frame(maxWidth: .infinity, minHeight: 92, alignment: .bottomLeading)
            .padding(BrandSpace.md)
            .contentShape(RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous))
            .glassEffect(
                prominent ? Glass.regular.tint(BrandColor.primary).interactive() : Glass.regular.interactive(),
                in: RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous)
            )
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .animation(.snappy(duration: 0.18), value: configuration.isPressed)
    }
}

/// The tile label: icon on top, words underneath.
struct BrandTileLabel: View {
    let title: String
    let systemImage: String
    let iconTint: Color

    var body: some View {
        VStack(alignment: .leading, spacing: BrandSpace.md) {
            Image(systemName: systemImage)
                .font(.system(size: 22, weight: .semibold))
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(iconTint)
                .accessibilityHidden(true)
            Text(title)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// The Last1 ID card on the ID tab: a pass-like card on the tinted surface,
/// with two faint rings in the corner, the mark, a status pill, the account,
/// and a footer of proofs and unused copies.
struct BrandIdentityCard: View {
    let title: String
    let account: String?
    let status: String
    let statusIsGood: Bool
    let proofs: String
    let copies: String

    var body: some View {
        VStack(alignment: .leading, spacing: BrandSpace.md) {
            HStack(spacing: BrandSpace.sm + 4) {
                BrandMark(side: 40, decorative: true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(BrandFont.headline)
                        .foregroundStyle(BrandColor.foreground)
                    Text("Issued by auth.last1.id")
                        .font(BrandFont.caption)
                        .foregroundStyle(BrandColor.mutedForeground)
                }
                Spacer(minLength: BrandSpace.sm)
                Label(status, systemImage: statusIsGood ? "checkmark.seal.fill" : "exclamationmark.circle")
                    .font(BrandFont.caption.weight(.semibold))
                    .labelStyle(.titleAndIcon)
                    .foregroundStyle(statusIsGood ? BrandColor.onPrimary : BrandColor.foreground)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(statusIsGood ? BrandColor.primary : BrandColor.muted, in: Capsule())
            }
            if let account, !account.isEmpty {
                VStack(alignment: .leading, spacing: 2) {
                    Text("ACCOUNT")
                        .font(BrandFont.caption.weight(.medium))
                        .tracking(1)
                        .foregroundStyle(BrandColor.mutedForeground)
                    Text(account)
                        .font(.system(.title2, design: .default).weight(.semibold))
                        .foregroundStyle(BrandColor.foreground)
                        .lineLimit(1)
                        .minimumScaleFactor(0.6)
                }
            }
            Divider().overlay(BrandColor.border)
            ViewThatFits(in: .horizontal) {
                HStack {
                    footerItem(proofs, systemImage: "checkmark.shield")
                    Spacer(minLength: BrandSpace.sm)
                    footerItem(copies, systemImage: "square.on.square")
                }
                VStack(alignment: .leading, spacing: BrandSpace.xs) {
                    footerItem(proofs, systemImage: "checkmark.shield")
                    footerItem(copies, systemImage: "square.on.square")
                }
            }
        }
        .padding(BrandSpace.md + 2)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(alignment: .topTrailing) {
            ZStack {
                Circle().stroke(BrandColor.primary.opacity(0.28), lineWidth: 1).frame(width: 200, height: 200)
                Circle().stroke(BrandColor.accent.opacity(0.32), lineWidth: 1).frame(width: 120, height: 120)
            }
            .offset(x: 70, y: -70)
            .accessibilityHidden(true)
        }
        .clipShape(RoundedRectangle(cornerRadius: BrandRadius.hero, style: .continuous))
        .glassEffect(
            .regular.tint(BrandColor.secondary.opacity(0.6)).interactive(),
            in: RoundedRectangle(cornerRadius: BrandRadius.hero, style: .continuous)
        )
    }

    private func footerItem(_ text: String, systemImage: String) -> some View {
        Label(text, systemImage: systemImage)
            .font(BrandFont.footnote)
            .foregroundStyle(BrandColor.mutedForeground)
            .lineLimit(1)
    }
}

struct BrandPrimaryButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        BrandButtonLabel(configuration: configuration, kind: .primary)
    }
}

struct BrandSecondaryButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        BrandButtonLabel(configuration: configuration, kind: .secondary)
    }
}

struct BrandTextButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        BrandButtonLabel(configuration: configuration, kind: .text)
    }
}

private struct BrandButtonLabel: View {
    enum Kind {
        case primary
        case secondary
        case text
    }

    let configuration: ButtonStyle.Configuration
    let kind: Kind
    @Environment(\.isEnabled) private var isEnabled

    private var shape: RoundedRectangle {
        RoundedRectangle(cornerRadius: BrandRadius.control, style: .continuous)
    }

    var body: some View {
        let label = configuration.label
            .font(kind == .text ? BrandFont.body : BrandFont.headline)
            .multilineTextAlignment(.center)
            .foregroundStyle(foreground)
            .frame(maxWidth: .infinity, minHeight: BrandSpace.tap)
            .padding(.horizontal, BrandSpace.md)
            .padding(.vertical, kind == .text ? 0 : BrandSpace.sm)
            .contentShape(shape)
            .opacity(isEnabled ? 1 : 0.55)
            .scaleEffect(configuration.isPressed && kind != .text ? 0.98 : 1)
            .animation(.snappy(duration: 0.18), value: configuration.isPressed)
        switch kind {
        case .primary:
            // Liquid Glass tinted with the theme primary: the prominent action.
            label.glassEffect(.regular.tint(BrandColor.primary).interactive(), in: shape)
        case .secondary:
            label
                .glassEffect(.regular.interactive(), in: shape)
                .overlay(shape.stroke(BrandColor.primaryText.opacity(0.5), lineWidth: 1))
        case .text:
            label
        }
    }

    private var foreground: Color {
        switch kind {
        case .primary:
            return BrandColor.onPrimary
        case .secondary, .text:
            return BrandColor.primaryText
        }
    }
}

/// The screen behind everything: the theme background with two soft glows of
/// the brand hues at the top, so Liquid Glass controls have colour to refract.
struct BrandBackdrop: View {
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let strength = scheme == .dark ? 0.22 : 0.12
        GeometryReader { proxy in
            let width = proxy.size.width
            ZStack {
                BrandColor.background
                RadialGradient(
                    colors: [BrandColor.primary.opacity(strength), .clear],
                    center: UnitPoint(x: 0.1, y: 0.0),
                    startRadius: 0,
                    endRadius: width * 0.9
                )
                RadialGradient(
                    colors: [BrandColor.accent.opacity(strength * 0.8), .clear],
                    center: UnitPoint(x: 0.95, y: 0.05),
                    startRadius: 0,
                    endRadius: width * 0.75
                )
            }
        }
        .ignoresSafeArea()
        .accessibilityHidden(true)
    }
}

/// A short explainer at the top of a list: an icon chip beside the words.
struct BrandTip: View {
    let systemImage: String
    let text: String

    var body: some View {
        HStack(alignment: .top, spacing: BrandSpace.sm + 4) {
            BrandIconChip(systemName: systemImage, tint: BrandColor.primaryText, fill: BrandColor.secondary)
            Text(text)
                .font(BrandFont.footnote)
                .foregroundStyle(BrandColor.mutedForeground)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// A site's first letter on a coloured tile, so lists of sites scan at a glance.
/// The colour comes from the name, so a site keeps its colour everywhere.
struct BrandMonogram: View {
    let name: String
    @ScaledMetric(relativeTo: .body) private var side: CGFloat = 36

    private static let palette: [Color] = [
        BrandColor.primary,
        BrandColor.accent,
        Color(red: 0.06, green: 0.59, blue: 0.53),
        Color(red: 0.85, green: 0.38, blue: 0.13),
        Color(red: 0.80, green: 0.20, blue: 0.45),
        Color(red: 0.24, green: 0.48, blue: 0.85),
    ]

    private var letter: String {
        let host = name.lowercased()
            .replacingOccurrences(of: "https://", with: "")
            .replacingOccurrences(of: "http://", with: "")
            .replacingOccurrences(of: "www.", with: "")
        return host.first.map { String($0).uppercased() } ?? "?"
    }

    private var color: Color {
        let sum = name.lowercased().unicodeScalars.reduce(0) { ($0 &* 31 &+ Int($1.value)) & 0x7fffffff }
        return Self.palette[sum % Self.palette.count]
    }

    var body: some View {
        Text(letter)
            .font(.system(size: side * 0.46, weight: .bold, design: .rounded))
            .foregroundStyle(.white)
            .frame(width: side, height: side)
            .background(color.gradient, in: RoundedRectangle(cornerRadius: side * 0.28, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// Labels in settings lists: the symbol on a tinted tile, like iOS Settings.
struct BrandChipLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: BrandSpace.sm + 4) {
            configuration.icon
                .font(.system(size: 15, weight: .semibold))
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(BrandColor.primaryText)
                .frame(width: 30, height: 30)
                .background(BrandColor.secondary, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .accessibilityHidden(true)
            configuration.title
        }
    }
}
