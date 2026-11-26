use gpui_kit::component::ActiveTheme;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Textarea, TextareaState};
use gpui_kit::*;

use super::{NoticeCallback, SharedController};

pub struct PacRulesView {
    controller: SharedController,
    on_saved: NoticeCallback,
    editor: Entity<TextareaState>,
}

impl PacRulesView {
    pub fn new(
        controller: SharedController,
        on_saved: NoticeCallback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let initial = controller.get_user_rules();
        let editor = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder("! 每行一条 AutoProxy 规则，例如 ||example.com 或 @@||internal.corp")
                .default_value(initial)
        });
        Self {
            controller,
            on_saved,
            editor,
        }
    }

    pub fn reload(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.controller.get_user_rules();
        self.editor
            .update(cx, |s, cx| s.set_value(text, window, cx));
        cx.notify();
    }

    fn save(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let text = self.editor.read(cx).value().to_string();
        match self.controller.set_user_rules(&text) {
            Ok(count) => {
                (self.on_saved)(
                    Some(format!("用户规则已保存，当前共 {count} 条域名规则")),
                    false,
                    cx,
                );
            }
            Err(err) => {
                (self.on_saved)(Some(err.to_string()), true, cx);
            }
        }
    }
}

impl Render for PacRulesView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();

        div()
            .flex()
            .flex_col()
            .size_full()
            .child(
                div()
                    .flex_1()
                    .p_5()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(
                                "AutoProxy 语法，与 GFWList 合并生成 PAC。|| 匹配域名，@@ 表示直连例外，! 开头为注释。",
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .child(Textarea::new(&self.editor).h(px(320.))),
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
                    .child(Button::new("pac-cancel").label("取消").on_click(
                        cx.listener(|this, _, window, cx| {
                            this.reload(window, cx);
                        }),
                    ))
                    .child(
                        Button::new("pac-save")
                            .primary()
                            .label("保存并更新 PAC")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.save(window, cx);
                            })),
                    ),
            )
    }
}
