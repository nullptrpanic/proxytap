use gpui_kit::component::{ActiveTheme, Icon, IconName};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

use super::theme::{active_tab_bg, hover_tab_bg};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrafficSection {
    Connections,
    Requests,
    Rules,
}

impl TrafficSection {
    const ALL: &'static [TrafficSection] = &[
        TrafficSection::Connections,
        TrafficSection::Requests,
        TrafficSection::Rules,
    ];

    const fn title(self) -> &'static str {
        match self {
            TrafficSection::Connections => "连接",
            TrafficSection::Requests => "请求",
            TrafficSection::Rules => "规则",
        }
    }

    const fn description(self) -> &'static str {
        match self {
            TrafficSection::Connections => {
                "将来在这里放按应用和目标列出的实时连接（类似 Proxifier），支持进程过滤与流量统计。"
            }
            TrafficSection::Requests => {
                "将来在这里放 HTTP(S) 明文请求列表、请求头/响应头查看与规则改写（类似 Charles / ModHeader）。"
            }
            TrafficSection::Rules => {
                "将来在这里配置按应用/域名/路径匹配的透明代理分流与请求改写规则。"
            }
        }
    }
}

pub struct TrafficView {
    section: TrafficSection,
}

impl TrafficView {
    pub fn new() -> Self {
        Self {
            section: TrafficSection::Connections,
        }
    }
}

impl Render for TrafficView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let is_dark = theme.is_dark();

        div()
            .flex()
            .size_full()
            .bg(theme.background)
            .child(
                div()
                    .w(px(168.))
                    .h_full()
                    .border_r_1()
                    .border_color(theme.border)
                    .bg(theme.sidebar)
                    .p_3()
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .children(TrafficSection::ALL.iter().enumerate().map(|(i, sec)| {
                        let active = self.section == *sec;
                        let target = *sec;
                        div()
                            .id(("traffic-sec", i))
                            .px_3()
                            .py_2()
                            .rounded(px(7.))
                            .border_1()
                            .border_color(if active {
                                theme.border
                            } else {
                                gpui_kit::transparent_black()
                            })
                            .bg(if active {
                                active_tab_bg(is_dark)
                            } else {
                                gpui_kit::transparent_black()
                            })
                            .when(!active, |el| el.hover(|s| s.bg(hover_tab_bg(is_dark))))
                            .text_sm()
                            .font_weight(if active {
                                FontWeight::MEDIUM
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(if active {
                                theme.foreground
                            } else {
                                theme.muted_foreground
                            })
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                this.section = target;
                                cx.notify();
                            }))
                            .child(sec.title())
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
                    .gap_3p5()
                    .p_8()
                    .child(
                        Icon::new(IconName::Network)
                            .size(px(38.))
                            .text_color(theme.muted_foreground.opacity(0.55)),
                    )
                    .child(
                        div()
                            .text_base()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.foreground)
                            .child(format!("{} · 即将推出", self.section.title())),
                    )
                    .child(
                        div()
                            .max_w(px(400.))
                            .text_center()
                            .text_sm()
                            .text_color(theme.muted_foreground)
                            .child(self.section.description()),
                    ),
            )
    }
}
