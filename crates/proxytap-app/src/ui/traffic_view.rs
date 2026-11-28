use gpui_kit::component::{ActiveTheme, Icon, IconName};
use gpui_kit::*;

use super::SharedController;
use super::i18n::tr;

pub struct TrafficView {
    controller: SharedController,
}

impl TrafficView {
    pub fn new(controller: SharedController) -> Self {
        Self { controller }
    }
}

impl Render for TrafficView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let lang = self.controller.config().language;

        div()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .size_full()
            .bg(theme.background)
            .p_8()
            .gap_3p5()
            .child(
                Icon::new(IconName::Network)
                    .size(px(40.))
                    .text_color(theme.muted_foreground.opacity(0.55)),
            )
            .child(
                div()
                    .text_base()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme.foreground)
                    .child(tr(
                        lang,
                        "流量看板 · 即将推出",
                        "Traffic Dashboard · Coming Soon",
                    )),
            )
            .child(
                div()
                    .max_w(px(400.))
                    .text_center()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child(tr(
                        lang,
                        "实时连接列表、路由命中统计与 HTTP(S) 请求看板正在统一设计中，将在后续版本上线。",
                        "Live connections, routing insights, and HTTP(S) request inspection are being designed and will ship in an upcoming release.",
                    )),
            )
            .child(
                div()
                    .max_w(px(400.))
                    .text_center()
                    .text_xs()
                    .text_color(theme.muted_foreground.opacity(0.85))
                    .child(tr(
                        lang,
                        "透明代理与中间人 (MITM) 快捷开关位于菜单栏托盘中。",
                        "Transparent Proxy and MITM toggles are available directly in the menu bar.",
                    )),
            )
    }
}
