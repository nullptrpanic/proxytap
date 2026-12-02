use gpui_kit::component::ActiveTheme;
use gpui_kit::*;
use proxytap_i18n::{t, tf};

use super::SharedController;

pub fn render_about_view(controller: &SharedController, cx: &App) -> AnyElement {
    let theme = cx.theme();
    let cfg = controller.config();
    let lang = cfg.language;
    let status = controller.engine_status();

    let http_line = match status.http_addr {
        Some(addr) => tf!(lang, "about.http_running", addr = addr),
        None => tf!(
            lang,
            "about.http_stopped",
            host = cfg.http.listen_addr,
            port = cfg.http.port
        ),
    };
    let pac_line = match status.pac_addr {
        Some(addr) => tf!(lang, "about.pac_running", addr = addr),
        None => tf!(lang, "about.pac_stopped", port = cfg.pac.port),
    };
    let version_line = tf!(lang, "about.version", version = env!("CARGO_PKG_VERSION"));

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
                .child(t!(lang, "about.description")),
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
