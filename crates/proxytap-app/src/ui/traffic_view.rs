use gpui_kit::component::ActiveTheme;
use gpui_kit::*;

pub fn render_traffic_view(cx: &App) -> AnyElement {
    let theme = cx.theme();
    let sections = ["连接", "请求", "规则"];

    div()
        .flex()
        .flex_1()
        .size_full()
        .child(
            div()
                .w(px(148.))
                .h_full()
                .border_r_1()
                .border_color(theme.border)
                .bg(theme.sidebar)
                .p_3()
                .flex()
                .flex_col()
                .gap_1()
                .children(sections.iter().enumerate().map(|(idx, name)| {
                    let active = idx == 0;
                    div()
                        .px_3()
                        .py_1p5()
                        .rounded(px(6.))
                        .text_sm()
                        .bg(if active {
                            theme.accent
                        } else {
                            gpui_kit::transparent_black()
                        })
                        .text_color(if active {
                            theme.accent_foreground
                        } else {
                            theme.muted_foreground
                        })
                        .child(*name)
                })),
        )
        .child(
            div()
                .flex_1()
                .h_full()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap_3()
                .p_8()
                .child(
                    div()
                        .px_3()
                        .py_1()
                        .rounded(px(999.))
                        .bg(theme.accent)
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.accent_foreground)
                        .child("即将推出"),
                )
                .child(
                    div()
                        .text_lg()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.foreground)
                        .child("流量面板"),
                )
                .child(
                    div()
                        .max_w(px(380.))
                        .text_center()
                        .text_sm()
                        .text_color(theme.muted_foreground)
                        .child(
                            "将来在这里放按应用和目标列出的实时连接（类似 Proxifier），以及 HTTP(S) 请求查看和改写（类似 Charles）。",
                        ),
                ),
        )
        .into_any_element()
}
