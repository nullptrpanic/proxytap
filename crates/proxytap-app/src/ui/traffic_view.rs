use std::sync::Arc;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, IconName};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_transparent::TransparentStatus;
use proxytap_tray::config::ProxyMode;

use super::theme::{active_tab_bg, hover_tab_bg};
use super::{NoticeCallback, SharedController};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrafficSection {
    TransparentProxy,
    Connections,
    Requests,
    Rules,
}

impl TrafficSection {
    const ALL: &'static [TrafficSection] = &[
        TrafficSection::TransparentProxy,
        TrafficSection::Connections,
        TrafficSection::Requests,
        TrafficSection::Rules,
    ];

    const fn title(self) -> &'static str {
        match self {
            TrafficSection::TransparentProxy => "透明代理",
            TrafficSection::Connections => "连接",
            TrafficSection::Requests => "请求",
            TrafficSection::Rules => "规则",
        }
    }

    const fn description(self) -> &'static str {
        match self {
            TrafficSection::TransparentProxy => {
                "基于 macOS NETransparentProxyProvider 拦截出站 TCP，提取 TLS SNI / HTTP Host 域名后转发至 HTTP 代理。"
            }
            TrafficSection::Connections => {
                "将来在这里放按应用和目标列出的实时连接（类似 Proxifier），支持进程过滤与流量统计。"
            }
            TrafficSection::Requests => {
                "将来在这里放 HTTP(S) 明文请求列表、请求头/响应头查看与规则改写（类似 Charles / ModHeader）。"
            }
            TrafficSection::Rules => {
                "后续在这里提供透明代理 Proxifier 规则与自定义 HTTP 代理的可视化编辑；当前已支持通过 config.json 配置。"
            }
        }
    }
}

pub struct TrafficView {
    controller: SharedController,
    on_notice: NoticeCallback,
    section: TrafficSection,
    status: TransparentStatus,
    busy: bool,
}

impl TrafficView {
    pub fn new(
        controller: SharedController,
        on_notice: NoticeCallback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut view = Self {
            controller,
            on_notice,
            section: TrafficSection::TransparentProxy,
            status: TransparentStatus::Stopped,
            busy: false,
        };
        view.refresh_status(window, cx);
        view
    }

    pub fn refresh_status(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ctrl = Arc::clone(&self.controller);
        cx.spawn_in(window, async move |weak, cx| {
            let status = cx
                .background_executor()
                .spawn(async move { ctrl.transparent_status() })
                .await;
            let _ = weak.update(cx, |this, cx| {
                this.status = status;
                cx.notify();
            });
        })
        .detach();
    }

    fn toggle_transparent(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let target_enabled = !self.controller.config().transparent.enabled;
        self.busy = true;
        cx.notify();

        let ctrl = Arc::clone(&self.controller);
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { ctrl.set_transparent_enabled(target_enabled) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                this.busy = false;
                match res {
                    Ok(next_status) => {
                        this.status = next_status.clone();
                        let banner = match next_status {
                            TransparentStatus::NeedsApproval => Some((
                                "系统扩展已提交，请在「系统设置 → 登录项与扩展 → 网络扩展」中批准后重试"
                                    .to_string(),
                                false,
                            )),
                            _ if target_enabled && !this.controller.config().enabled => Some((
                                "透明代理已开启，打开菜单栏代理主开关后自动生效".to_string(),
                                false,
                            )),
                            _ => None,
                        };
                        match banner {
                            Some((msg, is_err)) => (this.on_notice)(Some(msg), is_err, cx),
                            None => (this.on_notice)(None, false, cx),
                        }
                    }
                    Err(err) => {
                        let status = this.controller.transparent_status();
                        this.status = status;
                        (this.on_notice)(Some(err.to_string()), true, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn toggle_mitm(&mut self, cx: &mut Context<Self>) {
        let next = !self.controller.config().transparent.mitm_enabled;
        match self.controller.set_mitm_enabled(next) {
            Ok(()) => {
                let msg = if next {
                    "已记录中间人 (MITM) 预留开关为开启（当前版本暂不执行 TLS 劫持）"
                } else {
                    "已关闭中间人 (MITM) 预留开关"
                };
                (self.on_notice)(Some(msg.to_string()), false, cx);
            }
            Err(err) => {
                (self.on_notice)(Some(err.to_string()), true, cx);
            }
        }
        cx.notify();
    }

    fn render_transparent_section(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let cfg = self.controller.config();
        let transparent_enabled = cfg.transparent.enabled;
        let mitm_enabled = cfg.transparent.mitm_enabled;
        let default_proxy = self.controller.effective_default_transparent_proxy();
        let mode_label = match cfg.mode {
            ProxyMode::Pac => "PAC 自动模式（命中 PAC 域名走默认代理，其余直连）",
            ProxyMode::Global => "全局模式（未命中自定义规则时走默认代理）",
            ProxyMode::Manual => "手动模式（系统代理关闭，未命中自定义规则时走默认代理）",
        };
        let status_label = if transparent_enabled
            && !cfg.enabled
            && matches!(self.status, TransparentStatus::Stopped)
        {
            "已开启（待开启代理主开关）"
        } else {
            self.status.badge_label()
        };
        let status_error = match &self.status {
            TransparentStatus::Error(e) => Some(e.clone()),
            _ => None,
        };
        let needs_approval = matches!(self.status, TransparentStatus::NeedsApproval);
        let not_in_apps = matches!(self.status, TransparentStatus::NotInApplications);

        div()
            .flex_1()
            .h_full()
            .p_5()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .p_4()
                    .rounded(px(10.))
                    .border_1()
                    .border_color(theme.border)
                    .bg(theme.sidebar)
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme.foreground)
                                                    .child("透明代理 (NETransparentProxyProvider)"),
                                            )
                                            .child(
                                                div()
                                                    .px_2()
                                                    .py_0p5()
                                                    .rounded(px(999.))
                                                    .border_1()
                                                    .border_color(theme.border)
                                                    .text_xs()
                                                    .text_color(theme.muted_foreground)
                                                    .child(status_label),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(
                                                "拦截出站 TCP 流量，提取 TLS SNI / HTTP Host 域名后转发到 HTTP 代理，关闭代理或退出时自动停止。",
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        Button::new("refresh-transparent-status")
                                            .label("刷新状态")
                                            .disabled(self.busy)
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.refresh_status(window, cx);
                                            })),
                                    )
                                    .child(
                                        Button::new("toggle-transparent-proxy")
                                            .label(if self.busy {
                                                "处理中..."
                                            } else if transparent_enabled {
                                                "关闭透明代理"
                                            } else {
                                                "开启透明代理"
                                            })
                                            .when(!transparent_enabled, |b| b.primary())
                                            .disabled(self.busy)
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.toggle_transparent(window, cx);
                                            })),
                                    ),
                            ),
                    )
                    .when(needs_approval, |el| {
                        el.child(
                            div()
                                .pt_2()
                                .border_t_1()
                                .border_color(theme.border)
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(
                                            "需要在「系统设置 → 通用 → 登录项与扩展 → 网络扩展」中允许 ProxyTap 系统扩展。",
                                        ),
                                )
                                .child(
                                    Button::new("open-ne-settings")
                                        .label("打开系统设置")
                                        .primary()
                                        .on_click(cx.listener(|this, _, _window, _cx| {
                                            this.controller.open_network_extension_settings();
                                        })),
                                ),
                        )
                    })
                    .when(not_in_apps, |el| {
                        el.child(
                            div()
                                .pt_2()
                                .border_t_1()
                                .border_color(theme.border)
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(
                                    "提示：macOS 要求应用位于 /Applications/ProxyTap.app 才允许激活系统扩展，请先移入「应用程序」目录后再开启。",
                                ),
                        )
                    })
                    .when_some(status_error, |el, err_msg| {
                        el.child(
                            div()
                                .pt_2()
                                .border_t_1()
                                .border_color(theme.border)
                                .text_xs()
                                .text_color(theme.danger)
                                .child(format!("系统扩展提示：{err_msg}")),
                        )
                    }),
            )
            .child(
                div()
                    .p_4()
                    .rounded(px(10.))
                    .border_1()
                    .border_color(theme.border)
                    .bg(theme.sidebar)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme.foreground)
                                    .child("中间人 (MITM)"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(
                                        "预留功能开关：当前仅保存状态，不执行 TLS 解密、证书劫持或明文改写。",
                                    ),
                            ),
                    )
                    .child(
                        Button::new("toggle-mitm-placeholder")
                            .label(if mitm_enabled {
                                "中间人：已开启（预留）"
                            } else {
                                "中间人：已关闭"
                            })
                            .when(mitm_enabled, |b| b.primary())
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.toggle_mitm(cx);
                            })),
                    ),
            )
            .child(
                div()
                    .p_4()
                    .rounded(px(10.))
                    .border_1()
                    .border_color(theme.border)
                    .bg(theme.sidebar)
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.foreground)
                            .child("当前转发目标与预置防回环放行"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(format!(
                                "最低优先级默认代理：{} ({}{})",
                                default_proxy.name,
                                default_proxy.display_address(),
                                if default_proxy.is_local_builtin {
                                    " · 自动适配当前 HTTP 端口"
                                } else {
                                    " · 自定义代理"
                                }
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(format!("当前兜底策略：{mode_label}")),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(format!(
                                "预置放行（最高优先级）：ProxyTap 自身进程 & 127.0.0.1 / ::1 / 局域网直连 · 自定义代理 {} 个 · 自定义规则 {} 条",
                                cfg.transparent.proxies.len(),
                                cfg.transparent.rules.len()
                            )),
                    ),
            )
    }
}

impl Render for TrafficView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let is_dark = theme.is_dark();

        let body: AnyElement = match self.section {
            TrafficSection::TransparentProxy => {
                self.render_transparent_section(cx).into_any_element()
            }
            other => div()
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
                        .child(format!("{} · 即将推出", other.title())),
                )
                .child(
                    div()
                        .max_w(px(400.))
                        .text_center()
                        .text_sm()
                        .text_color(theme.muted_foreground)
                        .child(other.description()),
                )
                .into_any_element(),
        };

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
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.section = target;
                                if target == TrafficSection::TransparentProxy {
                                    this.refresh_status(window, cx);
                                }
                                cx.notify();
                            }))
                            .child(sec.title())
                    })),
            )
            .child(body)
    }
}
