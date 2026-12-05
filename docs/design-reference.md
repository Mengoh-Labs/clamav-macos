# Native console design references

Use the native Omniflow application as the reference for layout, navigation, spacing, typography, tables, themes and window behavior. This is a native SwiftUI console; it does not embed Omniflow or its source.

ClamAV identity comes from Cisco's official site. The PNG at `Sources/ClamAVMac/Resources/clamav-official.png` is the original, unmodified 305×248 RGBA image downloaded from https://www.clamav.net/assets/clamav-trademark.png on 2026-12-05. Copyright Cisco and/or its affiliates; ClamAV is their trademark. Display scaling preserves its aspect ratio. This community Mac frontend does not imply Cisco endorsement.

Official website stylesheet source: https://www.clamav.net/assets/application-23b57fd2531ec28deb5aee90e56f5eb69dc44066975e1ae2ca5017f2a85e0a1d.css

Palette observations from that stylesheet, rather than a claimed brand-standards document:

| Role | Source color |
| --- | --- |
| Primary download action | `#B83033` |
| Accent red / action hover | `#EF3E42` |
| Deep red | `#B92229` |
| Dark body | `#222222` |
| Dark raised/hover surface | `#2C2C2C` |
| Primary dark text | `#FFFFFF` |
| Supporting dark text | `#AAAAAA` |
| Secondary blue | `#5B98CE` |

Use neutral body text. Red belongs to actions, selection and semantic threat indicators; it is not the default paragraph color. Light appearance adapts native neutral surfaces while retaining the ClamAV red identity. Status text must remain distinguishable from brand decoration, and color never replaces a status label. Keep readable contrast and native keyboard focus.

The website footer identifies its content license as Creative Commons Attribution–NoDerivs: https://creativecommons.org/licenses/by-nd/2.5/ . Preserve the logo without artwork changes and retain attribution. Other project code licensing is described separately in THIRD-PARTY-NOTICES.md.

Logo SHA-256: `898680efcada02bf4420c8cb95dc70f2db5810b872f180544aeaa06303f82f97`.

## Native component adaptation

The console follows Omniflow's fixed 216-point navigation, ten-point content gap, transparent unified titlebar, opaque inset content pane, serif page headings, filled surfaces, footer controls and restrained press feedback. Navigation and keyboard focus are independent. The UI keeps native tables with real scan/finding/quarantine columns and reports retained-history scope explicitly.

The implemented neutral surface hierarchy is adapted from the native Omniflow reference: dark canvas `#161719`, pane `#202126`, panel `#18191D`; light canvas `#EFEFF0`, pane white, panel `#F5F5F5`. The ClamAV action/selection identity remains `#B83033`, `#B92229` and `#EF3E42`. These implementation neutrals are not asserted to be an official ClamAV brand standard. The sidebar uses the same direct light/dark quick-action button as Omniflow: one click changes appearance without opening a menu. The Settings picker also offers System. Appearance remains app-local and never changes global macOS preferences.

Empty, loading, selected-record, search and settings-save states use the same component system. A completed or cancelled scan is never described as full-machine protection, and test/PUA/heuristic findings are not relabelled as confirmed malware.
