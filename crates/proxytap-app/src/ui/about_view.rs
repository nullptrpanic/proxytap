use gpui_kit::component::ActiveTheme;
use gpui_kit::*;
use proxytap_tray::AppLanguage;

use super::SharedController;
use super::i18n::tr;

pub fn render_about_view(controller: &SharedController, cx: &App) -> AnyElement {
    let theme = cx.theme();
    let cfg = controller.config();
    let lang = cfg.language;
    let status = controller.engine_status();

    let http_line = match (lang, status.http_addr) {
        (AppLanguage::Zh, Some(addr)) => format!("HTTP 代理运行中：{addr}"),
        (AppLanguage::En, Some(addr)) => format!("HTTP Proxy running: {addr}"),
        (AppLanguage::Zh, None) => format!(
            "HTTP 代理未运行（配置监听 {}:{}）",
            cfg.http.listen_addr, cfg.http.port
        ),
        (AppLanguage::En, None) => format!(
            "HTTP Proxy stopped (configured {}:{})",
            cfg.http.listen_addr, cfg.http.port
        ),
    };
    let pac_line = match (lang, status.pac_addr) {
        (AppLanguage::Zh, Some(addr)) => format!("PAC 服务运行中：http://{addr}/proxy.pac"),
        (AppLanguage::En, Some(addr)) => format!("PAC Server running: http://{addr}/proxy.pac"),
        (AppLanguage::Zh, None) => format!("PAC 服务未运行（配置端口 {}）", cfg.pac.port),
        (AppLanguage::En, None) => format!("PAC Server stopped (configured port {})", cfg.pac.port),
    };
    let version_line = match lang {
        AppLanguage::Zh => format!("版本 {}", env!("CARGO_PKG_VERSION")),
        AppLanguage::En => format!("Version {}", env!("CARGO_PKG_VERSION")),
    };

    div()
        .flex()
        .flex_col()
        .size_full()
        .bg(theme.background)
        .items_center()
        .justify_center()
        .gap_3()
        .p_6()
        .child(
            div()
                .text_xl()
                .font_weight(FontWeight::BOLD)
                .text_color(theme.foreground)
                .child("ProxyTap"),
        )
        .child(
            div()
                .text_sm()
                .text_color(theme.muted_foreground)
                .child(version_line),
        )
        .child(
            div()
                .max_w(px(360.))
                .text_center()
                .text_sm()
                .text_color(theme.muted_foreground)
                .child(tr(
                    lang,
                    "轻量、自包含的 macOS 原生代理工具（纯 Rust 核心，零外部依赖）。",
                    "Lightweight, self-contained native macOS proxy utility (pure Rust core, zero external dependencies).",
                )),
        )
        .child(
            div()
                .mt_2()
                .w_full()
                .max_w(px(360.))
                .p_3p5()
                .rounded(px(8.))
                .border_1()
                .border_color(theme.border)
                .bg(theme.sidebar)
                .flex()
                .flex_col()
                .gap_1p5()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(http_line)
                .child(pac_line),
        )
        .into_any_element()
}
