use std::cell::RefCell;
use std::ops::Range;
use std::rc::Rc;

use gpui_kit::base::{TextSelectionHandle, TextSelectionRegistration, TextSelectionRun};
use gpui_kit::*;

type KvRowSelection = (Option<String>, Option<String>);

/// Collects per-row projected selections `(key_text, value_text)` during paint so `⌘C`
/// on a multi-row KV selection joins same-row key+value as `"Key: Value"` and rows with `"\n"`.
#[derive(Clone, Default)]
pub struct KvSelectionTracker {
    rows: Rc<RefCell<Vec<KvRowSelection>>>,
}

impl KvSelectionTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Resets the row slots at the start of rendering a KV view.
    pub fn reset(&self, row_count: usize) {
        let mut rows = self.rows.borrow_mut();
        rows.clear();
        rows.resize(row_count, (None, None));
    }

    pub fn record(&self, row_ix: usize, is_value: bool, selected: Option<String>) {
        let mut rows = self.rows.borrow_mut();
        if let Some(slot) = rows.get_mut(row_ix) {
            if is_value {
                slot.1 = selected;
            } else {
                slot.0 = selected;
            }
        }
    }

    /// Formats the currently projected drag-selection across all KV rows cleanly.
    pub fn format_selected_text(&self) -> String {
        let rows = self.rows.borrow();
        let mut lines = Vec::new();
        for (k, v) in rows.iter() {
            match (k.as_deref(), v.as_deref()) {
                (Some(ks), Some(vs)) if !ks.is_empty() && !vs.is_empty() => {
                    lines.push(format!("{ks}: {vs}"));
                }
                (Some(ks), _) if !ks.is_empty() => lines.push(ks.to_string()),
                (_, Some(vs)) if !vs.is_empty() => lines.push(vs.to_string()),
                _ => {}
            }
        }
        lines.join("\n")
    }
}

/// Collects per-line projected selections during paint for multi-line selectable popovers.
#[derive(Clone, Default)]
pub struct LineSelectionTracker {
    lines: Rc<RefCell<Vec<Option<String>>>>,
}

impl LineSelectionTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&self, line_count: usize) {
        let mut lines = self.lines.borrow_mut();
        lines.clear();
        lines.resize(line_count, None);
    }

    pub fn record(&self, line_ix: usize, selected: Option<String>) {
        let mut lines = self.lines.borrow_mut();
        if let Some(slot) = lines.get_mut(line_ix) {
            *slot = selected;
        }
    }

    pub fn snapshot(&self) -> Vec<Option<String>> {
        self.lines.borrow().clone()
    }
}

/// Native mouse-drag-selectable text cell participating in `gpui_kit::base::TextSelection`.
/// Inherits font, size, color, and wrapping from its parent `div`, paints macOS blue
/// selection quads across single-line and multi-line wrapped text, and never steals clicks.
pub struct SelectableText {
    selection: TextSelectionHandle,
    text: SharedString,
    styled_text: StyledText,
    document_order: u64,
    selection_color: Hsla,
    force_select_all: bool,
    tracker: Option<(KvSelectionTracker, usize, bool)>,
    line_tracker: Option<(LineSelectionTracker, usize)>,
}

impl SelectableText {
    pub fn new(
        selection: TextSelectionHandle,
        text: impl Into<SharedString>,
        document_order: u64,
        selection_color: Hsla,
        force_select_all: bool,
    ) -> Self {
        let text = text.into();
        Self {
            selection,
            styled_text: StyledText::new(text.clone()),
            text,
            document_order,
            selection_color,
            force_select_all,
            tracker: None,
            line_tracker: None,
        }
    }

    pub fn with_tracker(
        mut self,
        tracker: KvSelectionTracker,
        row_ix: usize,
        is_value: bool,
    ) -> Self {
        self.tracker = Some((tracker, row_ix, is_value));
        self
    }

    pub fn with_line_tracker(mut self, tracker: LineSelectionTracker, line_ix: usize) -> Self {
        self.line_tracker = Some((tracker, line_ix));
        self
    }
}

impl Element for SelectableText {
    type RequestLayoutState = ();
    type PrepaintState = Hitbox;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static std::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        id: Option<&GlobalElementId>,
        inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        self.styled_text
            .request_layout(id, inspector_id, window, cx)
    }

    fn prepaint(
        &mut self,
        id: Option<&GlobalElementId>,
        inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        self.styled_text
            .prepaint(id, inspector_id, bounds, &mut (), window, cx);
        let hitbox = window.insert_hitbox(bounds, HitboxBehavior::Normal);
        self.selection.register(
            TextSelectionRegistration::new(hitbox.clone(), bounds)
                .with_document_order(self.document_order)
                .with_text_bounds(vec![bounds])
                .with_rendered_element(&self.selection, window, cx),
            window,
            cx,
        );
        hitbox
    }

    fn paint(
        &mut self,
        id: Option<&GlobalElementId>,
        inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut Self::RequestLayoutState,
        hitbox: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        window.set_cursor_style(CursorStyle::IBeam, hitbox);

        let layout = self.styled_text.layout().clone();
        let projection = self.selection.update_runs(
            &[
                TextSelectionRun::new(self.text.clone(), layout.clone(), bounds)
                    .with_document_order(self.document_order),
            ],
            cx,
        );

        let selected_range: Option<Range<usize>> = if self.force_select_all {
            (!self.text.is_empty()).then_some(0..self.text.len())
        } else {
            projection
                .ranges()
                .first()
                .cloned()
                .flatten()
                .filter(|r| !r.is_empty())
        };

        if let Some((tracker, row_ix, is_value)) = &self.tracker {
            let slice = selected_range
                .as_ref()
                .and_then(|r| self.text.get(r.clone()))
                .map(str::to_string);
            tracker.record(*row_ix, *is_value, slice);
        }

        if let Some((tracker, line_ix)) = &self.line_tracker {
            let slice = selected_range
                .as_ref()
                .and_then(|r| self.text.get(r.clone()))
                .map(str::to_string);
            tracker.record(*line_ix, slice);
        }

        if let Some(range) = selected_range {
            paint_selection_quads(&layout, range, bounds, self.selection_color, window);
        }

        self.styled_text
            .paint(id, inspector_id, bounds, &mut (), &mut (), window, cx);
    }
}

fn paint_selection_quads(
    layout: &TextLayout,
    range: Range<usize>,
    bounds: Bounds<Pixels>,
    color: Hsla,
    window: &mut Window,
) {
    let line_height = layout.line_height();
    if line_height <= px(0.) {
        return;
    }
    let start_pos = layout
        .position_for_index(range.start)
        .unwrap_or(bounds.origin);
    let end_pos = layout.position_for_index(range.end).unwrap_or_else(|| {
        point(
            bounds.right(),
            (bounds.bottom() - line_height).max(bounds.top()),
        )
    });

    let same_row = (end_pos.y - start_pos.y).abs() < line_height * 0.5;
    if same_row {
        let right = end_pos.x.max(start_pos.x + px(2.));
        let rect = Bounds::from_corners(start_pos, point(right, start_pos.y + line_height));
        window.paint_quad(fill(rect, color));
        return;
    }

    // Multi-line wrapped selection: first row tail, full middle rows, last row head.
    let first_rect = Bounds::from_corners(
        start_pos,
        point(
            bounds.right().max(start_pos.x + px(2.)),
            start_pos.y + line_height,
        ),
    );
    window.paint_quad(fill(first_rect, color));

    let mid_top = start_pos.y + line_height;
    if end_pos.y > mid_top + px(0.5) {
        let mid_rect = Bounds::from_corners(
            point(bounds.left(), mid_top),
            point(bounds.right(), end_pos.y),
        );
        window.paint_quad(fill(mid_rect, color));
    }

    if end_pos.x > bounds.left() + px(0.5) {
        let last_rect = Bounds::from_corners(
            point(bounds.left(), end_pos.y),
            point(end_pos.x, end_pos.y + line_height),
        );
        window.paint_quad(fill(last_rect, color));
    }
}

#[cfg(test)]
mod tests {
    use super::KvSelectionTracker;

    #[test]
    fn kv_selection_tracker_formats_single_value_and_multi_row_pairs() {
        let tracker = KvSelectionTracker::new();
        tracker.reset(3);
        tracker.record(0, false, Some("SNI".to_string()));
        tracker.record(0, true, Some("chatgpt.com".to_string()));
        tracker.record(1, true, Some("TLS 1.3".to_string()));
        tracker.record(2, false, Some("Client ALPN".to_string()));
        tracker.record(2, true, None);
        assert_eq!(
            tracker.format_selected_text(),
            "SNI: chatgpt.com\nTLS 1.3\nClient ALPN"
        );
    }
}
