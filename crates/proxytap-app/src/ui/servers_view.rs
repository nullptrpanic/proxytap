use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::{ActiveTheme, Disableable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_tray::config::{CipherMethod, ServerConfig};
use uuid::Uuid;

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

pub struct ServersView {
    controller: SharedController,
    on_saved: NoticeCallback,
    drafts: Vec<ServerDraft>,
    selected_idx: Option<usize>,
    host_input: Entity<InputState>,
    port_input: Entity<InputState>,
    password_input: Entity<InputState>,
    remark_input: Entity<InputState>,
    selected_cipher: CipherMethod,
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
        let password_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("服务器密码")
                .masked(true)
        });
        let remark_input = cx.new(|cx| InputState::new(window, cx).placeholder("例如 东京 01"));

        let mut view = Self {
            controller,
            on_saved,
            drafts: Vec::new(),
            selected_idx: None,
            host_input,
            port_input,
            password_input,
            remark_input,
            selected_cipher: CipherMethod::Aes256Gcm2022,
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
        match self.controller.save_servers(validated, selected_id) {
            Ok(()) => {
                self.reload_from_controller(window, cx);
                (self.on_saved)(Some("服务器配置已保存".to_string()), false, cx);
            }
            Err(err) => {
                (self.on_saved)(Some(err.to_string()), true, cx);
            }
        }
    }
}

impl Render for ServersView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let has_selected = self.selected_idx.is_some();

        div()
            .flex()
            .flex_col()
            .size_full()
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h(px(0.))
                    .child(
                        div()
                            .w(px(210.))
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
                                    .p_2()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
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
                                                .px_2p5()
                                                .py_1p5()
                                                .rounded(px(6.))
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
                                                .child(div().text_sm().child(label))
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(if is_sel {
                                                            theme.primary_foreground
                                                        } else {
                                                            theme.muted_foreground
                                                        })
                                                        .child(addr),
                                                )
                                        },
                                    )),
                            )
                            .child(
                                div()
                                    .border_t_1()
                                    .border_color(theme.border)
                                    .p_2()
                                    .flex()
                                    .gap_2()
                                    .child(Button::new("srv-add").label("＋").on_click(
                                        cx.listener(|this, _, window, cx| {
                                            this.add_server(window, cx);
                                        }),
                                    ))
                                    .child(
                                        Button::new("srv-del")
                                            .label("－")
                                            .disabled(!has_selected)
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.remove_selected(window, cx);
                                            })),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .p_5()
                            .flex()
                            .flex_col()
                            .gap_3p5()
                            .when(!has_selected, |el| {
                                el.items_center().justify_center().child(
                                    div().text_sm().text_color(theme.muted_foreground).child(
                                        "点击左下角「＋」添加服务器，或从托盘剪贴板导入 ss:// 链接",
                                    ),
                                )
                            })
                            .when(has_selected, |el| {
                                el.child(form_row(
                                    "地址",
                                    &theme,
                                    div()
                                        .flex()
                                        .flex_1()
                                        .items_center()
                                        .gap_2()
                                        .child(div().flex_1().child(Input::new(&self.host_input)))
                                        .child(
                                            div()
                                                .text_sm()
                                                .text_color(theme.muted_foreground)
                                                .child(":"),
                                        )
                                        .child(
                                            div().w(px(88.)).child(Input::new(&self.port_input)),
                                        ),
                                ))
                                .child(form_row(
                                    "加密方法",
                                    &theme,
                                    div().flex().flex_1().flex_wrap().gap_1p5().children(
                                        CipherMethod::ALL.iter().enumerate().map(|(i, cipher)| {
                                            let active = self.selected_cipher == *cipher;
                                            let c = *cipher;
                                            div()
                                                .id(("cipher-opt", i))
                                                .px_2p5()
                                                .py_1()
                                                .rounded(px(5.))
                                                .border_1()
                                                .border_color(if active {
                                                    theme.primary
                                                } else {
                                                    theme.border
                                                })
                                                .bg(if active {
                                                    theme.primary
                                                } else {
                                                    theme.background
                                                })
                                                .text_color(if active {
                                                    theme.primary_foreground
                                                } else {
                                                    theme.foreground
                                                })
                                                .text_xs()
                                                .cursor_pointer()
                                                .on_click(cx.listener(
                                                    move |this, _, _window, cx| {
                                                        this.selected_cipher = c;
                                                        cx.notify();
                                                    },
                                                ))
                                                .child(cipher.as_str())
                                        }),
                                    ),
                                ))
                                .child(form_row(
                                    "密码",
                                    &theme,
                                    div()
                                        .flex_1()
                                        .child(Input::new(&self.password_input).mask_toggle()),
                                ))
                                .child(form_row(
                                    "备注",
                                    &theme,
                                    div().flex_1().child(Input::new(&self.remark_input)),
                                ))
                            }),
                    ),
            )
            .child(
                div()
                    .border_t_1()
                    .border_color(theme.border)
                    .px_4()
                    .py_3()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        Button::new("srv-cancel")
                            .label("取消")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.reload_from_controller(window, cx);
                            })),
                    )
                    .child(
                        Button::new("srv-save")
                            .primary()
                            .label("确定")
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
        .gap_3()
        .child(
            div()
                .w(px(76.))
                .flex()
                .justify_end()
                .text_sm()
                .text_color(theme.muted_foreground)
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
