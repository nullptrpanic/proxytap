use std::sync::Arc;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::select::{Select, SelectEvent, SelectState};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, IconName, IndexPath};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_tray::config::{CipherMethod, ServerConfig};
use uuid::Uuid;

use super::theme::card_surface_bg;
use super::window_shell::close_window_deferred;
use super::{NoticeCallback, SharedController};

#[derive(Debug, Clone)]
struct ServerDraft {
    id: String,
    remark: String,
    host: String,
    port_text: String,
    method: CipherMethod,
    password: String,
}

impl ServerDraft {
    fn from_config(cfg: ServerConfig) -> Self {
        Self {
            id: cfg.id,
            remark: cfg.remark,
            host: cfg.host,
            port_text: cfg.port.to_string(),
            method: cfg.method,
            password: cfg.password,
        }
    }

    fn display_label(&self) -> String {
        let trimmed = self.remark.trim();
        if trimmed.is_empty() {
            if self.host.is_empty() {
                "未命名服务器".to_string()
            } else {
                format!("{}:{}", self.host, self.port_text)
            }
        } else {
            trimmed.to_string()
        }
    }

    fn into_server_config(self) -> Result<ServerConfig, &'static str> {
        let host = self.host.trim().to_string();
        if host.is_empty() {
            return Err("请填写所有服务器的地址");
        }
        let port = parse_port_field(&self.port_text)?;
        if self.password.is_empty() {
            return Err("请填写所有服务器的密码");
        }
        Ok(ServerConfig {
            id: self.id,
            remark: self.remark.trim().to_string(),
            host,
            port,
            method: self.method,
            password: self.password,
        })
    }
}

pub fn parse_port_field(raw: &str) -> Result<u16, &'static str> {
    let port: u16 = raw
        .trim()
        .parse()
        .map_err(|_| "服务器端口必须在 1-65535 之间")?;
    if port == 0 {
        return Err("服务器端口必须在 1-65535 之间");
    }
    Ok(port)
}

fn cipher_items() -> Vec<&'static str> {
    CipherMethod::ALL.iter().map(|c| c.as_str()).collect()
}

fn cipher_index(method: CipherMethod) -> IndexPath {
    let row = CipherMethod::ALL
        .iter()
        .position(|c| *c == method)
        .unwrap_or(1);
    IndexPath::default().row(row)
}

pub struct ServersView {
    controller: SharedController,
    on_saved: NoticeCallback,
    drafts: Vec<ServerDraft>,
    selected_idx: Option<usize>,
    host_input: Entity<InputState>,
    port_input: Entity<InputState>,
    cipher_select: Entity<SelectState<Vec<&'static str>>>,
    password_input: Entity<InputState>,
    remark_input: Entity<InputState>,
    selected_cipher: CipherMethod,
    saving: bool,
    _cipher_sub: Subscription,
}

impl ServersView {
    pub fn new(
        controller: SharedController,
        on_saved: NoticeCallback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let host_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("例如 jp1.example.com"));
        let port_input = cx.new(|cx| InputState::new(window, cx).placeholder("8388"));
        let cipher_select = cx.new(|cx| {
            SelectState::new(
                cipher_items(),
                Some(cipher_index(CipherMethod::Aes256Gcm2022)),
                window,
                cx,
            )
        });
        let password_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("服务器密码")
                .masked(true)
        });
        let remark_input = cx.new(|cx| InputState::new(window, cx).placeholder("例如 东京 01"));

        let cipher_sub = cx.subscribe_in(
            &cipher_select,
            window,
            |this, _, event: &SelectEvent<Vec<&'static str>>, _window, cx| {
                if let SelectEvent::Confirm(Some(raw)) = event
                    && let Ok(method) = raw.parse::<CipherMethod>()
                {
                    this.selected_cipher = method;
                    if let Some(idx) = this.selected_idx
                        && let Some(draft) = this.drafts.get_mut(idx)
                    {
                        draft.method = method;
                    }
                    cx.notify();
                }
            },
        );

        let mut view = Self {
            controller,
            on_saved,
            drafts: Vec::new(),
            selected_idx: None,
            host_input,
            port_input,
            cipher_select,
            password_input,
            remark_input,
            selected_cipher: CipherMethod::Aes256Gcm2022,
            saving: false,
            _cipher_sub: cipher_sub,
        };
        view.reload_from_controller(window, cx);
        view
    }

    pub fn reload_from_controller(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cfg = self.controller.config();
        self.drafts = cfg
            .servers
            .into_iter()
            .map(ServerDraft::from_config)
            .collect();
        self.selected_idx = cfg
            .selected_server
            .as_deref()
            .and_then(|id| self.drafts.iter().position(|s| s.id == id))
            .or_else(|| (!self.drafts.is_empty()).then_some(0));
        self.saving = false;
        self.load_selected_into_inputs(window, cx);
        cx.notify();
    }

    fn flush_inputs_into_selected(&mut self, cx: &App) {
        let Some(idx) = self.selected_idx else {
            return;
        };
        if let Some(draft) = self.drafts.get_mut(idx) {
            draft.host = self.host_input.read(cx).value().trim().to_string();
            draft.port_text = self.port_input.read(cx).value().trim().to_string();
            draft.method = self.selected_cipher;
            draft.password = self.password_input.read(cx).value().to_string();
            draft.remark = self.remark_input.read(cx).value().trim().to_string();
        }
    }

    fn load_selected_into_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let current = self.selected_idx.and_then(|i| self.drafts.get(i)).cloned();
        match current {
            Some(draft) => {
                self.selected_cipher = draft.method;
                self.cipher_select.update(cx, |s, cx| {
                    s.set_selected_index(Some(cipher_index(draft.method)), window, cx);
                });
                self.host_input
                    .update(cx, |s, cx| s.set_value(draft.host, window, cx));
                self.port_input
                    .update(cx, |s, cx| s.set_value(draft.port_text, window, cx));
                self.password_input
                    .update(cx, |s, cx| s.set_value(draft.password, window, cx));
                self.remark_input
                    .update(cx, |s, cx| s.set_value(draft.remark, window, cx));
            }
            None => {
                self.selected_cipher = CipherMethod::Aes256Gcm2022;
                self.cipher_select.update(cx, |s, cx| {
                    s.set_selected_index(
                        Some(cipher_index(CipherMethod::Aes256Gcm2022)),
                        window,
                        cx,
                    );
                });
                self.host_input
                    .update(cx, |s, cx| s.set_value("", window, cx));
                self.port_input
                    .update(cx, |s, cx| s.set_value("", window, cx));
                self.password_input
                    .update(cx, |s, cx| s.set_value("", window, cx));
                self.remark_input
                    .update(cx, |s, cx| s.set_value("", window, cx));
            }
        }
    }

    fn select_index(&mut self, idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_idx == Some(idx) {
            return;
        }
        self.flush_inputs_into_selected(cx);
        self.selected_idx = Some(idx);
        self.load_selected_into_inputs(window, cx);
        cx.notify();
    }

    fn add_server(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.flush_inputs_into_selected(cx);
        let next_num = self.drafts.len() + 1;
        self.drafts.push(ServerDraft {
            id: Uuid::new_v4().to_string(),
            remark: format!("服务器 {next_num}"),
            host: String::new(),
            port_text: "8388".to_string(),
            method: CipherMethod::Aes256Gcm2022,
            password: String::new(),
        });
        self.selected_idx = Some(self.drafts.len() - 1);
        self.load_selected_into_inputs(window, cx);
        cx.notify();
    }

    fn remove_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(idx) = self.selected_idx else {
            return;
        };
        if idx < self.drafts.len() {
            self.drafts.remove(idx);
        }
        self.selected_idx = if self.drafts.is_empty() {
            None
        } else {
            Some(idx.min(self.drafts.len() - 1))
        };
        self.load_selected_into_inputs(window, cx);
        cx.notify();
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        self.flush_inputs_into_selected(cx);
        let mut validated = Vec::with_capacity(self.drafts.len());
        for draft in self.drafts.clone() {
            match draft.into_server_config() {
                Ok(cfg) => validated.push(cfg),
                Err(msg) => {
                    (self.on_saved)(Some(msg.to_string()), true, cx);
                    return;
                }
            }
        }

        let selected_id = self
            .selected_idx
            .and_then(|i| validated.get(i))
            .map(|s| s.id.clone());
        self.saving = true;
        cx.notify();

        let ctrl = Arc::clone(&self.controller);
        let on_saved = self.on_saved.clone();
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { ctrl.save_servers(validated, selected_id) })
                .await;
            if weak
                .update_in(cx, |this, window, cx| {
                    this.saving = false;
                    match res {
                        Ok(()) => {
                            (this.on_saved)(None, false, cx);
                            close_window_deferred(window, cx);
                        }
                        Err(err) => {
                            (this.on_saved)(Some(err.to_string()), true, cx);
                            cx.notify();
                        }
                    }
                })
                .is_err()
            {
                let _ = cx.update(|_window, cx| {
                    (on_saved)(None, false, cx);
                });
            }
        })
        .detach();
    }
}

impl Render for ServersView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let is_dark = theme.is_dark();
        let has_selected = self.selected_idx.is_some();

        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(theme.background)
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h(px(0.))
                    .child(
                        // Left server list column (ShadowsocksX-NG style)
                        div()
                            .w(px(230.))
                            .h_full()
                            .border_r_1()
                            .border_color(theme.border)
                            .bg(theme.sidebar)
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .id("srv-list-scroll")
                                    .flex_1()
                                    .overflow_y_scroll()
                                    .py_1p5()
                                    .flex()
                                    .flex_col()
                                    .children(self.drafts.iter().enumerate().map(
                                        |(idx, draft)| {
                                            let is_sel = self.selected_idx == Some(idx);
                                            let label = draft.display_label();
                                            let addr = if draft.host.is_empty() {
                                                "未填写地址".to_string()
                                            } else {
                                                format!("{}:{}", draft.host, draft.port_text)
                                            };
                                            div()
                                                .id(("srv-item", idx))
                                                .px_3p5()
                                                .py_2()
                                                .cursor_pointer()
                                                .bg(if is_sel {
                                                    theme.primary
                                                } else {
                                                    gpui_kit::transparent_black()
                                                })
                                                .text_color(if is_sel {
                                                    theme.primary_foreground
                                                } else {
                                                    theme.foreground
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.select_index(idx, window, cx);
                                                    },
                                                ))
                                                .child(
                                                    div()
                                                        .text_sm()
                                                        .font_weight(if is_sel {
                                                            FontWeight::MEDIUM
                                                        } else {
                                                            FontWeight::NORMAL
                                                        })
                                                        .child(label),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(if is_sel {
                                                            theme.primary_foreground.opacity(0.85)
                                                        } else {
                                                            theme.muted_foreground
                                                        })
                                                        .child(addr),
                                                )
                                        },
                                    )),
                            )
                            .child(
                                // Bottom +/- bar matching ShadowsocksX-NG
                                div()
                                    .border_t_1()
                                    .border_color(theme.border)
                                    .h(px(36.))
                                    .flex()
                                    .items_center()
                                    .child(
                                        div()
                                            .id("srv-add")
                                            .w(px(38.))
                                            .h_full()
                                            .border_r_1()
                                            .border_color(theme.border)
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .cursor_pointer()
                                            .text_color(theme.foreground)
                                            .hover(|s| s.bg(theme.accent))
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.add_server(window, cx);
                                            }))
                                            .child(Icon::new(IconName::Plus).size(px(15.))),
                                    )
                                    .child(
                                        div()
                                            .id("srv-del")
                                            .w(px(38.))
                                            .h_full()
                                            .border_r_1()
                                            .border_color(theme.border)
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .when(has_selected, |el| {
                                                el.cursor_pointer()
                                                    .text_color(theme.foreground)
                                                    .hover(|s| s.bg(theme.accent))
                                                    .on_click(cx.listener(|this, _, window, cx| {
                                                        this.remove_selected(window, cx);
                                                    }))
                                            })
                                            .when(!has_selected, |el| {
                                                el.text_color(theme.muted_foreground.opacity(0.45))
                                            })
                                            .child(Icon::new(IconName::Minus).size(px(15.))),
                                    ),
                            ),
                    )
                    .child(
                        // Right ShadowsocksX-NG style grouped box
                        div()
                            .flex_1()
                            .p_5()
                            .flex()
                            .flex_col()
                            .justify_center()
                            .when(!has_selected, |el| {
                                el.items_center().child(
                                    div().text_sm().text_color(theme.muted_foreground).child(
                                        "点击左下角「＋」添加服务器，或从托盘菜单导入 ss:// 链接",
                                    ),
                                )
                            })
                            .when(has_selected, |el| {
                                el.child(
                                    div()
                                        .w_full()
                                        .p_5()
                                        .rounded(px(8.))
                                        .border_1()
                                        .border_color(theme.border)
                                        .bg(card_surface_bg(is_dark))
                                        .flex()
                                        .flex_col()
                                        .gap_4()
                                        .child(form_row(
                                            "地址",
                                            &theme,
                                            div()
                                                .flex()
                                                .flex_1()
                                                .items_center()
                                                .gap_2()
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .child(Input::new(&self.host_input)),
                                                )
                                                .child(
                                                    div()
                                                        .text_sm()
                                                        .text_color(theme.muted_foreground)
                                                        .child(":"),
                                                )
                                                .child(
                                                    div()
                                                        .w(px(90.))
                                                        .child(Input::new(&self.port_input)),
                                                ),
                                        ))
                                        .child(form_row(
                                            "加密方法",
                                            &theme,
                                            div().flex_1().child(Select::new(&self.cipher_select)),
                                        ))
                                        .child(form_row(
                                            "密码",
                                            &theme,
                                            div().flex_1().child(
                                                Input::new(&self.password_input).mask_toggle(),
                                            ),
                                        ))
                                        .child(form_row(
                                            "备注",
                                            &theme,
                                            div().flex_1().child(Input::new(&self.remark_input)),
                                        )),
                                )
                            }),
                    ),
            )
            .child(
                div()
                    .border_t_1()
                    .border_color(theme.border)
                    .px_5()
                    .py_3()
                    .flex()
                    .justify_end()
                    .gap_2p5()
                    .child(
                        Button::new("srv-cancel")
                            .min_w(px(88.))
                            .label("取消")
                            .disabled(self.saving)
                            .on_click(cx.listener(|_this, _, window, cx| {
                                close_window_deferred(window, cx);
                            })),
                    )
                    .child(
                        Button::new("srv-save")
                            .min_w(px(88.))
                            .primary()
                            .label(if self.saving {
                                "保存中…"
                            } else {
                                "确定"
                            })
                            .disabled(self.saving)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.save(window, cx);
                            })),
                    ),
            )
    }
}

fn form_row(
    label: &'static str,
    theme: &gpui_kit::component::Theme,
    content: impl IntoElement,
) -> Div {
    div()
        .flex()
        .items_center()
        .gap_3p5()
        .child(
            div()
                .w(px(76.))
                .flex()
                .justify_end()
                .text_sm()
                .text_color(theme.foreground)
                .child(label),
        )
        .child(content)
}

#[cfg(test)]
mod tests {
    use super::parse_port_field;

    #[test]
    fn parse_port_field_rejects_invalid_and_zero_ports() {
        assert_eq!(parse_port_field("8388"), Ok(8388));
        assert_eq!(parse_port_field(" 443 "), Ok(443));
        assert!(parse_port_field("").is_err());
        assert!(parse_port_field("abc").is_err());
        assert!(parse_port_field("0").is_err());
        assert!(parse_port_field("70000").is_err());
    }
}
