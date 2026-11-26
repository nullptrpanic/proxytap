use std::time::Duration;

use gpui_kit::component::ActiveTheme;
use gpui_kit::component::button::Button;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::*;

use crate::platform::{LogTailer, filter_log_lines};

use super::{NoticeCallback, SharedController};

pub struct LogsView {
    controller: SharedController,
    on_notice: NoticeCallback,
    filter_input: Entity<InputState>,
    tailer: LogTailer,
    rendered_lines: Vec<String>,
    last_filter: String,
    scroll_handle: ScrollHandle,
    _filter_sub: Subscription,
    _poll_task: Task<()>,
}

impl LogsView {
    pub fn new(
        controller: SharedController,
        on_notice: NoticeCallback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let filter_input = cx.new(|cx| InputState::new(window, cx).placeholder("过滤关键字…"));
        let filter_sub = cx.subscribe_in(
            &filter_input,
            window,
            |this, _, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.recompute_filtered(cx);
                }
            },
        );

        let poll_task = cx.spawn_in(window, async move |weak, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let keep_going = weak
                    .update_in(cx, |this, window, cx| {
                        this.refresh_if_changed(window, cx);
                    })
                    .is_ok();
                if !keep_going {
                    break;
                }
            }
        });

        let mut view = Self {
            controller,
            on_notice,
            filter_input,
            tailer: LogTailer::default(),
            rendered_lines: Vec::new(),
            last_filter: String::new(),
            scroll_handle: ScrollHandle::new(),
            _filter_sub: filter_sub,
            _poll_task: poll_task,
        };
        view.refresh_if_changed(window, cx);
        view
    }

    pub fn refresh_if_changed(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let path = self.controller.log_path();
        let file_changed = self.tailer.poll(&path);
        let filter = self.filter_input.read(cx).value().to_string();
        if !file_changed && filter == self.last_filter {
            return;
        }
        self.recompute_filtered(cx);
    }

    fn recompute_filtered(&mut self, cx: &mut Context<Self>) {
        let filter = self.filter_input.read(cx).value().to_string();
        let filtered = filter_log_lines(self.tailer.content(), &filter, 500);
        self.last_filter = filter;
        self.rendered_lines = if filtered.is_empty() {
            Vec::new()
        } else {
            filtered.lines().map(ToOwned::to_owned).collect()
        };
        cx.notify();
    }

    fn clear_logs(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        match self.controller.clear_logs() {
            Ok(()) => {
                self.tailer.reset();
                self.rendered_lines.clear();
                cx.notify();
            }
            Err(err) => {
                (self.on_notice)(Some(err.to_string()), true, cx);
            }
        }
    }
}

impl Render for LogsView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let path_text = self.controller.log_path().display().to_string();

        div()
            .flex()
            .flex_col()
            .size_full()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_4()
                    .py_2p5()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(div().w(px(240.)).child(Input::new(&self.filter_input)))
                    .child(
                        Button::new("logs-refresh")
                            .label("刷新")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.tailer.reset();
                                this.refresh_if_changed(window, cx);
                            })),
                    )
                    .child(div().flex_1())
                    .child(
                        Button::new("logs-clear")
                            .label("清空")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.clear_logs(window, cx);
                            })),
                    ),
            )
            .child(
                div()
                    .id("logs-scroll-area")
                    .flex_1()
                    .min_h(px(0.))
                    .overflow_y_scroll()
                    .track_scroll(&self.scroll_handle)
                    .p_3()
                    .bg(theme.sidebar)
                    .font_family("Menlo")
                    .text_xs()
                    .text_color(theme.foreground)
                    .child(if self.rendered_lines.is_empty() {
                        div()
                            .text_color(theme.muted_foreground)
                            .child("暂无日志")
                            .into_any_element()
                    } else {
                        div()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .children(
                                self.rendered_lines
                                    .iter()
                                    .cloned()
                                    .map(|line| div().whitespace_nowrap().child(line)),
                            )
                            .into_any_element()
                    }),
            )
            .child(
                div()
                    .border_t_1()
                    .border_color(theme.border)
                    .px_4()
                    .py_1p5()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(format!("日志文件：{path_text}")),
            )
    }
}
