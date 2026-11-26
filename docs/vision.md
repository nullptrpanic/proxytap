# ProxyTap (`proxytap`) Vision

Build a lightweight, self-contained **macOS** transparent proxy and traffic manipulation tool that combines **zero-config system/per-app traffic interception, HTTP/HTTPS decryption with powerful packet rewriting, and a native Shadowsocks outbound** in one place.

## Background & Pain Points

- **Proxifier**: Supports system-wide and per-app transparent traffic interception without manual proxy setup, but cannot decrypt HTTP/HTTPS or modify packets.
- **Charles**: Inspects HTTP/HTTPS traffic, but requires manual proxy configuration and offers weak packet rewriting capabilities.
- **Traditional Shadowsocks clients**: Bundle a heavy collection of external binaries, making deployment and maintenance bloated.

## Core Goals

1. **Zero-Config Transparent Interception**: Seamlessly intercept system-wide and per-app traffic on macOS without manual proxy settings, including proxy-unaware apps and CLI tools.
2. **HTTP/HTTPS Decryption & Powerful Rewriting**: Decrypt HTTPS via a local CA for live traffic inspection, paired with far stronger packet modification capabilities than Charles.
3. **Native Shadowsocks Integration**: Embed native Shadowsocks protocol support directly with zero external binary dependencies.
4. **Lightweight macOS-First Design**: Focus exclusively on macOS with a Rust core to keep the footprint minimal, predictable, and self-contained.
