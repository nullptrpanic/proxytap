use gpui_kit::component::ActiveTheme;
use gpui_kit::*;

use super::SharedController;

pub fn render_about_view(controller: &SharedController, cx: &App) -> AnyElement {
    let theme = cx.theme();
    let cfg = controller.config();
    let status = controller.engine_status();

    let http_line = match status.http_addr {
        Some(addr) => format!("HTTP 代理运行中：{addr}"),
        None => format!(
            "HTTP 代理未运行（配置监听 {}:{}）",
            cfg.http.listen_addr, cfg.http.port
        ),
    };
    let pac_line = match status.pac_addr {
        Some(addr) => format!("PAC 服务运行中：http://{addr}/proxy.pac"),
        None => format!("PAC 服务未运行（配置端口 {}）", cfg.pac.port),
    };

    div()
        .flex()
        .flex_col()
        .flex_1()
        .items_center()
        .justify_center()
        .gap_3()
        .p_8()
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
                .child(format!("版本 {}", env!("CARGO_PKG_VERSION"))),
        )
        .child(
            div()
                .max_w(px(400.))
                .text_center()
                .text_sm()
                .text_color(theme.muted_foreground)
                .child(
                    "轻量、自包含的 macOS 原生 Shadowsocks 代理工具（纯 Rust 核心，零外部依赖）。",
                ),
        )
        .child(
            div()
                .mt_3()
                .p_3()
                .rounded(px(8.))
                .border_1()
                .border_color(theme.border)
                .bg(theme.sidebar)
                .flex()
                .flex_col()
                .gap_1()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(http_line)
                .child(pac_line),
        )
        .into_any_element()
}
