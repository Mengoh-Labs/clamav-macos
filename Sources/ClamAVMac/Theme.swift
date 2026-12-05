import AppKit
import SwiftUI

enum ClamTheme {
    static let red = Color(hex: 0xB83033)
    static let deepRed = Color(hex: 0xB92229)
    static let logoRed = Color(hex: 0xE8544B) // Most frequent opaque red in the unchanged official PNG.
    static let accent = logoRed
    static let blue = Color(hex: 0x5B98CE)
    static let canvas = adaptive(light: 0xEFEFF0, dark: 0x161719)
    static let surface = adaptive(light: 0xFFFFFF, dark: 0x202126)
    static let panel = adaptive(light: 0xF5F5F5, dark: 0x18191D)
    static let inset = adaptive(light: 0xECEDEF, dark: 0x141519)
    static let ink = Color(nsColor: .labelColor)
    static let muted = Color(nsColor: .secondaryLabelColor)
    static var hairline: Color { ink.opacity(0.08) }
    static func heading(_ size: CGFloat = 37) -> Font { .system(size: size, weight: .regular, design: .serif) }
    private static func adaptive(light: UInt32, dark: UInt32) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let value = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? dark : light
            return NSColor(srgbRed: CGFloat((value >> 16) & 255) / 255, green: CGFloat((value >> 8) & 255) / 255, blue: CGFloat(value & 255) / 255, alpha: 1)
        })
    }
}
private extension Color {
    init(hex: UInt32) { self.init(red: Double((hex >> 16) & 255) / 255, green: Double((hex >> 8) & 255) / 255, blue: Double(hex & 255) / 255) }
}

enum ClamAppearance {
    static let key = "clamav.interface.appearance"
    static func scheme(_ value: String) -> ColorScheme? { value == "dark" ? .dark : value == "light" ? .light : nil }
}

struct ClamNavigationMaterial: ViewModifier {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast
    @ViewBuilder func body(content: Content) -> some View {
        if reduceTransparency || contrast == .increased { content.background(ClamTheme.canvas, in: RoundedRectangle(cornerRadius: 20)) }
        else if #available(macOS 26.0, *) { content.glassEffect(.regular, in: RoundedRectangle(cornerRadius: 20)) }
        else { content.background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 20)) }
    }
}

struct ClamPressStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.scaleEffect(configuration.isPressed && !reduceMotion ? 0.94 : 1)
            .opacity(configuration.isPressed ? 0.6 : (enabled ? 1 : 0.45))
            .brightness(configuration.isPressed ? 0.06 : 0)
            .animation(reduceMotion ? nil : .spring(response: 0.22, dampingFraction: 0.6), value: configuration.isPressed)
    }
}

struct ClamActionStyle: ButtonStyle {
    var primary = true
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed && !reduceMotion ? 0.96 : 1)
            .opacity(configuration.isPressed ? 0.7 : (enabled ? 1 : 0.45))
            .animation(reduceMotion ? nil : .spring(response: 0.22, dampingFraction: 0.6), value: configuration.isPressed)
            .font(.system(size: 12, weight: .semibold))
            .padding(.horizontal, 16).padding(.vertical, 10)
            .foregroundStyle(primary ? .white : ClamTheme.ink)
            .background(primary ? ClamTheme.red : ClamTheme.ink.opacity(0.06), in: RoundedRectangle(cornerRadius: 9))
            .contentShape(RoundedRectangle(cornerRadius: 9))
    }
}

struct ClamPanel<Content: View>: View {
    var padding: CGFloat = 20
    var radius: CGFloat = 12
    @ViewBuilder var content: Content
    @Environment(\.colorSchemeContrast) private var contrast
    var body: some View {
        content.padding(padding).frame(maxWidth: .infinity, alignment: .leading)
            .background(ClamTheme.panel, in: RoundedRectangle(cornerRadius: radius))
            .overlay { if contrast == .increased { RoundedRectangle(cornerRadius: radius).stroke(ClamTheme.ink.opacity(0.45)).allowsHitTesting(false) } }
    }
}

struct ClamSectionHeading: View {
    let title: String
    var detail: String? = nil
    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title).font(.system(size: 17, weight: .semibold))
            if let detail { Text(detail).font(.system(size: 11)).foregroundStyle(ClamTheme.muted) }
        }
    }
}

struct ClamEmptyState: View {
    let title: String
    let detail: String
    let symbol: String
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Image(systemName: symbol).font(.system(size: 27, weight: .ultraLight)).foregroundStyle(ClamTheme.muted)
            Text(title).font(ClamTheme.heading(21))
            Text(detail).font(.system(size: 12)).lineSpacing(4).foregroundStyle(ClamTheme.muted).fixedSize(horizontal: false, vertical: true)
        }.padding(25).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }
}

struct ClamSearchField: View {
    @Binding var text: String
    let prompt: String
    var body: some View {
        HStack(spacing: 7) {
            Image(systemName: "magnifyingglass").foregroundStyle(ClamTheme.muted)
            TextField(prompt, text: $text).textFieldStyle(.plain).font(.system(size: 12)).accessibilityLabel(prompt)
            if !text.isEmpty { Button { text = "" } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(ClamTheme.muted) }.buttonStyle(ClamPressStyle()).accessibilityLabel("Clear search") }
        }.padding(.horizontal, 10).padding(.vertical, 8).background(ClamTheme.inset, in: RoundedRectangle(cornerRadius: 7))
    }
}

struct EngineLoadingPlaceholder: View {
    var lines = 3
    var title = "Starting engine…"
    var accessibilityText = "Engine is starting and checking definitions"
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 7) {
                if reduceMotion { Image(systemName: "hourglass").font(.system(size: 11)) }
                else { ProgressView().controlSize(.mini) }
                Text(title).font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
            }
            ForEach(0..<lines, id: \.self) { index in
                RoundedRectangle(cornerRadius: 4).fill(ClamTheme.ink.opacity(0.07)).frame(maxWidth: index == 0 ? .infinity : 180, minHeight: 8, maxHeight: 8).accessibilityHidden(true)
            }
        }.accessibilityElement(children: .ignore).accessibilityLabel(accessibilityText)
    }
}

@MainActor enum ClamAssets {
    static let officialLogo: NSImage? = {
        guard let url = Bundle.module.url(forResource: "clamav-official", withExtension: "png"), let image = NSImage(contentsOf: url) else { return nil }
        image.isTemplate = false
        return image
    }()
}

/// Matches the ordinary transparent native titlebar in OmniFlow's shell.
struct ClamWindowChrome: NSViewRepresentable {
    var appearance: String
    func makeNSView(context: Context) -> NSView {
        let view = Probe()
        view.requestedAppearance = appearance
        return view
    }
    func updateNSView(_ view: NSView, context: Context) {
        guard let view = view as? Probe else { return }
        view.requestedAppearance = appearance
        view.configure()
    }
    private final class Probe: NSView {
        var requestedAppearance = "system"
        override func viewDidMoveToWindow() { super.viewDidMoveToWindow(); configure() }
        func configure() {
            guard let window else { return }
            let override: NSAppearance? = requestedAppearance == "light" ? NSAppearance(named: .aqua) : requestedAppearance == "dark" ? NSAppearance(named: .darkAqua) : nil
            // Clearing both overrides restores the Mac's current appearance; a
            // preferredColorScheme(nil) trait alone can retain the previous style.
            if NSApp.appearance?.name != override?.name { NSApp.appearance = override }
            if window.appearance?.name != override?.name { window.appearance = override }
            window.styleMask.insert(.fullSizeContentView)
            window.titleVisibility = .hidden
            window.titlebarAppearsTransparent = true
            window.titlebarSeparatorStyle = .none
            window.toolbarStyle = .unified
            window.isOpaque = false
            window.backgroundColor = .clear
        }
    }
}

struct ClamWindowBackdrop: NSViewRepresentable {
    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView(); view.material = .underWindowBackground; view.blendingMode = .behindWindow; view.state = .followsWindowActiveState
        return view
    }
    func updateNSView(_ view: NSVisualEffectView, context: Context) { }
}
