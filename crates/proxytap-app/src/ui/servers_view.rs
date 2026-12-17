use std::sync::Arc;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::select::{Select, SelectEvent, SelectState};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, IconName, IndexPath};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_core::UpstreamEndpoint;
use proxytap_i18n::{t, tf};
use proxytap_tray::config::{AppLanguage, CipherMethod, ServerConfig, UpstreamProtocol};
use uuid::Uuid;

use super::i18n::format_controller_error;
use super::theme::{active_tab_bg, hover_tab_bg};
use super::tooltip::HoverTooltipExt;
use super::window_shell::close_window_deferred;
use super::{NoticeCallback, SharedController};

const HTTP: &str = "HTTP (CONNECT)";
const SS: &str = "Shadowsocks";
const DEFAULT_CIPHER: CipherMethod = CipherMethod::Aes256Gcm2022;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ServerDraft {
    id: String,
    remark: String,
    host: String,
    port_text: String,
    protocol: UpstreamProtocol,
}

impl ServerDraft {
    fn from_config(cfg: ServerConfig) -> Self {
        Self {
            id: cfg.id,
            remark: cfg.remark,
            host: cfg.host,
            port_text: cfg.port.to_string(),
            protocol: cfg.protocol,
        }
    }

    fn display_label(&self, lang: AppLanguage) -> String {
        let trimmed = self.remark.trim();
        if trimmed.is_empty() {
            if self.host.is_empty() {
                t!(lang, "servers.untitled").to_string()
            } else {
                format!("{}:{}", self.host, self.port_text)
            }
        } else {
            trimmed.to_string()
        }
    }

    fn is_http(&self) -> bool {
        matches!(self.protocol, UpstreamProtocol::Http { .. })
    }

    fn set_http(&mut self, http: bool) {
        if self.is_http() == http {
            return;
        }
        // A protocol change must never reuse a secret from the other protocol.
        self.protocol = if http {
            UpstreamProtocol::Http {
                username: None,
                password: None,
            }
        } else {
            UpstreamProtocol::Shadowsocks {
                method: DEFAULT_CIPHER,
                password: String::new(),
            }
        };
    }

    fn endpoint_summary(&self, lang: AppLanguage) -> String {
        let address = if self.host.is_empty() {
            t!(lang, "servers.address_not_set").to_string()
        } else {
            format!("{}:{}", self.host, self.port_text)
        };
        match &self.protocol {
            UpstreamProtocol::Shadowsocks { method, .. } => format!("{address} · {method}"),
            UpstreamProtocol::Http { .. } => format!("{address} · {HTTP}"),
        }
    }

    fn into_server_config(self, lang: AppLanguage) -> Result<ServerConfig, &'static str> {
        let host = self.host.trim().to_string();
        if host.is_empty() {
            return Err(t!(lang, "servers.err.missing_host"));
        }
        let port =
            parse_port_field(&self.port_text).map_err(|_| t!(lang, "servers.err.invalid_port"))?;
        match &self.protocol {
            UpstreamProtocol::Shadowsocks { password, .. } if password.is_empty() => {
                return Err(t!(lang, "servers.err.missing_password"));
            }
            UpstreamProtocol::Http { username, password } => {
                if !UpstreamEndpoint::valid_http_host(&host) {
                    return Err(t!(lang, "servers.err.invalid_http_host"));
                }
                if !UpstreamEndpoint::valid_http_auth(
                    username.as_deref().unwrap_or_default(),
                    password.as_deref().unwrap_or_default(),
                ) {
                    return Err(t!(lang, "servers.err.invalid_http_auth"));
                }
            }
            _ => {}
        }
        Ok(ServerConfig {
            id: self.id,
            remark: self.remark.trim().to_string(),
            host,
            port,
            protocol: self.protocol,
        })
    }
}

pub fn parse_port_field(raw: &str) -> Result<u16, &'static str> {
    let port: u16 = raw.trim().parse().map_err(|_| "invalid port")?;
    if port == 0 {
        return Err("invalid port");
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
    baseline_drafts: Vec<ServerDraft>,
    baseline_selected_id: Option<String>,
    selected_idx: Option<usize>,
    host_input: Entity<InputState>,
    port_input: Entity<InputState>,
    protocol_select: Entity<SelectState<Vec<&'static str>>>,
    cipher_select: Entity<SelectState<Vec<&'static str>>>,
    username_input: Entity<InputState>,
    password_input: Entity<InputState>,
    remark_input: Entity<InputState>,
    saving: bool,
    _protocol_sub: Subscription,
    _cipher_sub: Subscription,
}

impl ServersView {
    pub fn new(
        controller: SharedController,
        on_saved: NoticeCallback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let lang = controller.config().language;
        let host_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(t!(lang, "servers.placeholder.host"))
        });
        let port_input = cx.new(|cx| InputState::new(window, cx).placeholder("8388"));
        let username_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(t!(lang, "servers.placeholder.username"))
        });
        let protocol_select = cx.new(|cx| {
            SelectState::new(
                vec![SS, HTTP],
                Some(IndexPath::default().row(0)),
                window,
                cx,
            )
        });
        let cipher_select = cx.new(|cx| {
            SelectState::new(
                cipher_items(),
                Some(cipher_index(DEFAULT_CIPHER)),
                window,
                cx,
            )
        });
        let password_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(t!(lang, "servers.placeholder.password"))
                .masked(true)
        });
        let remark_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(t!(lang, "servers.placeholder.remark"))
        });

        let protocol_sub = cx.subscribe_in(
            &protocol_select,
            window,
            |this, _, event: &SelectEvent<Vec<&'static str>>, window, cx| {
                if let SelectEvent::Confirm(Some(label)) = event
                    && let Some(idx) = this.selected_idx
                    && let Some(draft) = this.drafts.get_mut(idx)
                    && !this.saving
                    && draft.is_http() != (*label == HTTP)
                {
                    draft.set_http(*label == HTTP);
                    this.load_protocol_inputs(window, cx);
                    cx.notify();
                }
            },
        );
        let cipher_sub = cx.subscribe_in(
            &cipher_select,
            window,
            |this, _, event: &SelectEvent<Vec<&'static str>>, _window, cx| {
                if let SelectEvent::Confirm(Some(raw)) = event
                    && let Ok(value) = raw.parse::<CipherMethod>()
                    && let Some(idx) = this.selected_idx
                    && let Some(draft) = this.drafts.get_mut(idx)
                    && let UpstreamProtocol::Shadowsocks { method, .. } = &mut draft.protocol
                {
                    *method = value;
                    cx.notify();
                }
            },
        );

        let mut view = Self {
            controller,
            on_saved,
            drafts: Vec::new(),
            baseline_drafts: Vec::new(),
            baseline_selected_id: None,
            selected_idx: None,
            host_input,
            port_input,
            protocol_select,
            username_input,
            cipher_select,
            password_input,
            remark_input,
            _protocol_sub: protocol_sub,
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
        self.baseline_drafts = self.drafts.clone();
        self.baseline_selected_id = self
            .selected_idx
            .and_then(|i| self.drafts.get(i))
            .map(|s| s.id.clone());
        self.saving = false;
        self.load_selected_into_inputs(window, cx);
        cx.notify();
    }

    fn selected_with_inputs(&self, cx: &App) -> Option<(usize, ServerDraft)> {
        let idx = self.selected_idx?;
        let mut draft = self.drafts.get(idx)?.clone();
        draft.host = self.host_input.read(cx).value().trim().to_string();
        draft.port_text = self.port_input.read(cx).value().trim().to_string();
        draft.remark = self.remark_input.read(cx).value().trim().to_string();
        let secret = self.password_input.read(cx).value().to_string();
        match &mut draft.protocol {
            UpstreamProtocol::Shadowsocks { password, .. } => *password = secret,
            UpstreamProtocol::Http { username, password } => {
                let user = self.username_input.read(cx).value().trim().to_string();
                *username = (!user.is_empty()).then_some(user);
                *password = (!secret.is_empty()).then_some(secret);
            }
        }
        Some((idx, draft))
    }

    pub fn has_unsaved_changes(&self, cx: &App) -> bool {
        let cur_selected_id = self
            .selected_idx
            .and_then(|i| self.drafts.get(i))
            .map(|s| s.id.clone());
        let live = self.selected_with_inputs(cx);
        cur_selected_id != self.baseline_selected_id
            || self.drafts.len() != self.baseline_drafts.len()
            || self.drafts.iter().enumerate().any(|(i, draft)| {
                let current = live
                    .as_ref()
                    .filter(|(idx, _)| *idx == i)
                    .map_or(draft, |(_, d)| d);
                current != &self.baseline_drafts[i]
            })
    }

    /// Refreshes server state when refocusing the window without discarding unsaved user edits.
    /// If the user has unsaved edits, preserves them while appending any brand-new servers added
    /// externally (e.g. via tray clipboard import).
    pub fn sync_from_controller_preserving_drafts(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.saving {
            cx.notify();
            return;
        }
        if !self.has_unsaved_changes(cx) {
            let cfg = self.controller.config();
            let next_drafts: Vec<ServerDraft> = cfg
                .servers
                .into_iter()
                .map(ServerDraft::from_config)
                .collect();
            let next_selected_id = cfg
                .selected_server
                .as_deref()
                .and_then(|id| next_drafts.iter().find(|s| s.id == id))
                .or_else(|| next_drafts.first())
                .map(|s| s.id.clone());
            if next_drafts != self.baseline_drafts || next_selected_id != self.baseline_selected_id
            {
                self.reload_from_controller(window, cx);
            } else {
                cx.notify();
            }
            return;
        }
        self.flush_inputs_into_selected(cx);
        let cfg = self.controller.config();
        let mut added_any = false;
        for srv in cfg.servers {
            let in_drafts = self.drafts.iter().any(|d| d.id == srv.id);
            let in_baseline = self.baseline_drafts.iter().any(|d| d.id == srv.id);
            if !in_drafts && !in_baseline {
                self.drafts.push(ServerDraft::from_config(srv));
                added_any = true;
            }
        }
        if added_any && self.selected_idx.is_none() && !self.drafts.is_empty() {
            self.selected_idx = Some(0);
            self.load_selected_into_inputs(window, cx);
        }
        cx.notify();
    }

    fn flush_inputs_into_selected(&mut self, cx: &App) {
        if let Some((idx, draft)) = self.selected_with_inputs(cx) {
            self.drafts[idx] = draft;
        }
    }

    fn load_protocol_inputs(&self, window: &mut Window, cx: &mut Context<Self>) {
        let protocol = self
            .selected_idx
            .and_then(|i| self.drafts.get(i))
            .map(|d| &d.protocol);
        let (method, user, secret) = match protocol {
            Some(UpstreamProtocol::Shadowsocks { method, password }) => {
                (*method, "", password.as_str())
            }
            Some(UpstreamProtocol::Http { username, password }) => (
                DEFAULT_CIPHER,
                username.as_deref().unwrap_or_default(),
                password.as_deref().unwrap_or_default(),
            ),
            None => (DEFAULT_CIPHER, "", ""),
        };

        self.cipher_select.update(cx, |s, cx| {
            s.set_selected_index(Some(cipher_index(method)), window, cx)
        });
        self.username_input
            .update(cx, |s, cx| s.set_value(user.to_string(), window, cx));
        self.password_input
            .update(cx, |s, cx| s.set_value(secret.to_string(), window, cx));
    }

    fn load_selected_into_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let draft = self.selected_idx.and_then(|i| self.drafts.get(i));
        let row = usize::from(draft.is_some_and(ServerDraft::is_http));
        self.protocol_select.update(cx, |s, cx| {
            s.set_selected_index(Some(IndexPath::default().row(row)), window, cx)
        });
        for (input, value) in [
            (&self.host_input, draft.map(|d| &d.host)),
            (&self.port_input, draft.map(|d| &d.port_text)),
            (&self.remark_input, draft.map(|d| &d.remark)),
        ] {
            input.update(cx, |s, cx| {
                s.set_value(value.cloned().unwrap_or_default(), window, cx)
            });
        }
        self.load_protocol_inputs(window, cx);
    }

    fn select_index(&mut self, idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving || self.selected_idx == Some(idx) {
            return;
        }
        self.flush_inputs_into_selected(cx);
        self.selected_idx = Some(idx);
        self.load_selected_into_inputs(window, cx);
        cx.notify();
    }

    fn add_server(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        self.flush_inputs_into_selected(cx);
        let lang = self.controller.config().language;
        let next_num = self.drafts.len() + 1;
        let remark = tf!(lang, "servers.default_name", num = next_num);
        self.drafts.push(ServerDraft {
            id: Uuid::new_v4().to_string(),
            remark,
            host: String::new(),
            port_text: "8388".to_string(),
            protocol: UpstreamProtocol::Shadowsocks {
                method: DEFAULT_CIPHER,
                password: String::new(),
            },
        });
        self.selected_idx = Some(self.drafts.len() - 1);
        self.load_selected_into_inputs(window, cx);
        cx.notify();
    }

    fn remove_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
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
        let lang = self.controller.config().language;
        let mut validated = Vec::with_capacity(self.drafts.len());
        for draft in self.drafts.clone() {
            match draft.into_server_config(lang) {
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
                            this.baseline_drafts = this.drafts.clone();
                            this.baseline_selected_id = this
                                .selected_idx
                                .and_then(|i| this.drafts.get(i))
                                .map(|s| s.id.clone());
                            (this.on_saved)(None, false, cx);
                            close_window_deferred(window, cx);
                        }
                        Err(err) => {
                            (this.on_saved)(Some(format_controller_error(lang, &err)), true, cx);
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
        let lang = self.controller.config().language;
        let selected_draft = self.selected_idx.and_then(|i| self.drafts.get(i)).cloned();
        let has_selected = selected_draft.is_some();
        let server_count = self.drafts.len();
        let count_text = if server_count == 1 {
            t!(lang, "servers.count_one").to_string()
        } else {
            tf!(lang, "servers.count_other", count = server_count)
        };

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
                        // Left sidebar: inset macOS rounded pills
                        div()
                            .w(px(232.))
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
                                            let label = draft.display_label(lang);
                                            let addr = draft.endpoint_summary(lang);
                                            div()
                                                .id(("srv-item", idx))
                                                .px_3()
                                                .py_2()
                                                .rounded(px(7.))
                                                .border_1()
                                                .border_color(if is_sel {
                                                    theme.border
                                                } else {
                                                    gpui_kit::transparent_black()
                                                })
                                                .bg(if is_sel {
                                                    active_tab_bg(is_dark)
                                                } else {
                                                    gpui_kit::transparent_black()
                                                })
                                                .when(!is_sel && !self.saving, |el| {
                                                    el.hover(|s| s.bg(hover_tab_bg(is_dark)))
                                                })
                                                .when(!self.saving, |el| {
                                                    el.cursor_pointer().on_click(cx.listener(
                                                        move |this, _, window, cx| {
                                                            this.select_index(idx, window, cx);
                                                        },
                                                    ))
                                                })
                                                .child(
                                                    div()
                                                        .flex()
                                                        .items_center()
                                                        .gap_2()
                                                        .child(
                                                            div()
                                                                .w(px(6.))
                                                                .h(px(6.))
                                                                .rounded_full()
                                                                .flex_shrink_0()
                                                                .bg(if is_sel {
                                                                    theme.primary
                                                                } else {
                                                                    theme
                                                                        .muted_foreground
                                                                        .opacity(0.35)
                                                                }),
                                                        )
                                                        .child(
                                                            div()
                                                                .id(("ss-srv-label-tip", idx))
                                                                .text_sm()
                                                                .font_weight(if is_sel {
                                                                    FontWeight::SEMIBOLD
                                                                } else {
                                                                    FontWeight::NORMAL
                                                                })
                                                                .text_color(theme.foreground)
                                                                .overflow_hidden()
                                                                .whitespace_nowrap()
                                                                .full_text_tooltip(
                                                                    label.clone(),
                                                                    false,
                                                                )
                                                                .child(label),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .id(("ss-srv-addr-tip", idx))
                                                        .pl(px(14.))
                                                        .mt_0p5()
                                                        .font_family("Menlo")
                                                        .text_xs()
                                                        .text_color(theme.muted_foreground)
                                                        .overflow_hidden()
                                                        .whitespace_nowrap()
                                                        .full_text_tooltip(addr.clone(), true)
                                                        .child(addr),
                                                )
                                        },
                                    )),
                            )
                            .child(
                                // Bottom +/- toolbar
                                div()
                                    .border_t_1()
                                    .border_color(theme.border)
                                    .h(px(36.))
                                    .px_1p5()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1()
                                            .child(
                                                div()
                                                    .id("srv-add")
                                                    .w(px(28.))
                                                    .h(px(26.))
                                                    .rounded(px(5.))
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .when(!self.saving, |el| {
                                                        el.cursor_pointer()
                                                            .text_color(theme.foreground)
                                                            .hover(|s| s.bg(hover_tab_bg(is_dark)))
                                                            .on_click(cx.listener(
                                                                |this, _, window, cx| {
                                                                    this.add_server(window, cx);
                                                                },
                                                            ))
                                                    })
                                                    .when(self.saving, |el| {
                                                        el.text_color(
                                                            theme.muted_foreground.opacity(0.4),
                                                        )
                                                    })
                                                    .child(Icon::new(IconName::Plus).size(px(14.))),
                                            )
                                            .child(
                                                div()
                                                    .id("srv-del")
                                                    .w(px(28.))
                                                    .h(px(26.))
                                                    .rounded(px(5.))
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .when(has_selected && !self.saving, |el| {
                                                        el.cursor_pointer()
                                                            .text_color(theme.foreground)
                                                            .hover(|s| s.bg(hover_tab_bg(is_dark)))
                                                            .on_click(cx.listener(
                                                                |this, _, window, cx| {
                                                                    this.remove_selected(
                                                                        window, cx,
                                                                    );
                                                                },
                                                            ))
                                                    })
                                                    .when(!has_selected || self.saving, |el| {
                                                        el.text_color(
                                                            theme.muted_foreground.opacity(0.4),
                                                        )
                                                    })
                                                    .child(
                                                        Icon::new(IconName::Minus).size(px(14.)),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .pr_2()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(count_text),
                                    ),
                            ),
                    )
                    .child(
                        // Right detail pane: clean top-aligned native macOS Settings form
                        div()
                            .flex_1()
                            .h_full()
                            .flex()
                            .flex_col()
                            .when_none(&selected_draft, |el| {
                                el.items_center()
                                    .justify_center()
                                    .gap_2()
                                    .p_8()
                                    .child(
                                        Icon::new(IconName::Network)
                                            .size(px(32.))
                                            .text_color(theme.muted_foreground.opacity(0.5)),
                                    )
                                    .child(
                                        div()
                                            .text_sm()
                                            .text_color(theme.muted_foreground)
                                            .child(t!(lang, "servers.empty_hint")),
                                    )
                            })
                            .when_some(selected_draft, |el, draft| {
                                el.child(
                                    // Top summary header
                                    div()
                                        .px_6()
                                        .py_4()
                                        .border_b_1()
                                        .border_color(theme.border)
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child({
                                            let detail_label = draft.display_label(lang);
                                            div()
                                                .id("ss-srv-detail-label-tip")
                                                .text_base()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(theme.foreground)
                                                .truncate()
                                                .full_text_tooltip(detail_label.clone(), false)
                                                .child(detail_label)
                                        })
                                        .child({
                                            let detail_ep = draft.endpoint_summary(lang);
                                            div()
                                                .id("ss-srv-detail-ep-tip")
                                                .font_family("Menlo")
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .truncate()
                                                .full_text_tooltip(detail_ep.clone(), true)
                                                .child(detail_ep)
                                        }),
                                )
                                .child(
                                    // Clean full-bleed form body
                                    div()
                                        .flex_1()
                                        .px_6()
                                        .py_5()
                                        .flex()
                                        .flex_col()
                                        .gap_4()
                                        .child(
                                            div()
                                                .flex()
                                                .items_start()
                                                .gap_3()
                                                .child(
                                                    div().flex_1().child(field_block(
                                                        t!(lang, "servers.field.host"),
                                                        &theme,
                                                        div()
                                                            .id("ss-srv-host-input-tip")
                                                            .w_full()
                                                            .input_value_tooltip(
                                                                &self.host_input,
                                                                true,
                                                            )
                                                            .child(Input::new(&self.host_input)),
                                                    )),
                                                )
                                                .child(
                                                    div().w(px(110.)).child(field_block(
                                                        t!(lang, "common.port"),
                                                        &theme,
                                                        div()
                                                            .id("ss-srv-port-input-tip")
                                                            .w_full()
                                                            .input_value_tooltip(
                                                                &self.port_input,
                                                                true,
                                                            )
                                                            .child(Input::new(&self.port_input)),
                                                    )),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_start()
                                                .gap_3()
                                                .child(
                                                    div().w(px(164.)).child(field_block(
                                                        t!(lang, "servers.field.protocol"),
                                                        &theme,
                                                        Select::new(&self.protocol_select)
                                                            .disabled(self.saving),
                                                    )),
                                                )
                                                .child(div().flex_1().min_w_0().child(
                                                    if draft.is_http() {
                                                        field_block(
                                                            t!(lang, "servers.field.username"),
                                                            &theme,
                                                            Input::new(&self.username_input),
                                                        )
                                                    } else {
                                                        field_block(
                                                            t!(lang, "servers.field.cipher"),
                                                            &theme,
                                                            Select::new(&self.cipher_select),
                                                        )
                                                    },
                                                )),
                                        )
                                        .child(field_block(
                                            if draft.is_http() {
                                                t!(lang, "servers.field.http_password")
                                            } else {
                                                t!(lang, "servers.field.password")
                                            },
                                            &theme,
                                            Input::new(&self.password_input).mask_toggle(),
                                        ))
                                        .child(field_block(
                                            t!(lang, "servers.field.remark"),
                                            &theme,
                                            div()
                                                .id("ss-srv-remark-input-tip")
                                                .w_full()
                                                .input_value_tooltip(&self.remark_input, false)
                                                .child(Input::new(&self.remark_input)),
                                        )),
                                )
                            }),
                    ),
            )
            .child(
                div()
                    .border_t_1()
                    .border_color(theme.border)
                    .bg(theme.sidebar)
                    .px_5()
                    .py_3()
                    .flex()
                    .justify_end()
                    .gap_2p5()
                    .child(
                        Button::new("srv-cancel")
                            .min_w(px(84.))
                            .label(t!(lang, "common.cancel"))
                            .disabled(self.saving)
                            .on_click(cx.listener(|_this, _, window, cx| {
                                close_window_deferred(window, cx);
                            })),
                    )
                    .child(
                        Button::new("srv-save")
                            .min_w(px(84.))
                            .primary()
                            .label(if self.saving {
                                t!(lang, "common.saving")
                            } else {
                                t!(lang, "common.confirm")
                            })
                            .disabled(self.saving)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.save(window, cx);
                            })),
                    ),
            )
    }
}

fn field_block(
    label: &'static str,
    theme: &gpui_kit::component::Theme,
    control: impl IntoElement,
) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1p5()
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.muted_foreground)
                .child(label),
        )
        .child(control)
}

#[cfg(test)]
mod tests {
    use super::{AppLanguage, CipherMethod, ServerConfig, ServerDraft, parse_port_field};
    use proxytap_tray::UpstreamProtocol;

    #[test]
    fn switching_protocol_clears_secrets_and_validates_http_inputs() {
        let mut draft = ServerDraft::from_config(ServerConfig {
            id: "node".into(),
            remark: String::new(),
            host: "proxy.example".into(),
            port: 3128,
            protocol: UpstreamProtocol::Shadowsocks {
                method: CipherMethod::Aes128Gcm,
                password: "ss-only".into(),
            },
        });
        let lang = AppLanguage::En;
        draft.set_http(true);
        let http = draft.clone().into_server_config(lang).unwrap();
        assert_eq!(http.port, 3128);
        assert_eq!(
            http.protocol,
            UpstreamProtocol::Http {
                username: None,
                password: None
            }
        );
        draft.protocol = UpstreamProtocol::Http {
            username: None,
            password: Some("http-only".into()),
        };
        assert!(draft.clone().into_server_config(lang).is_err());
        draft.protocol = UpstreamProtocol::Http {
            username: Some("a:b".into()),
            password: None,
        };
        assert!(draft.clone().into_server_config(lang).is_err());
        draft.protocol = UpstreamProtocol::Http {
            username: Some("alice".into()),
            password: Some("http-only".into()),
        };
        draft.host = "http://proxy.example:3128".into();
        assert!(draft.clone().into_server_config(lang).is_err());
        draft.host = "[::1]".into();
        assert!(draft.clone().into_server_config(lang).is_ok());
        draft.set_http(false);
        assert!(draft.into_server_config(lang).is_err());
    }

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
