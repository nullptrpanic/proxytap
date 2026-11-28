# accesskit_macos (local patch for 0.26.3)

This is a local backport of upstream AccessKit PR #835 (released in `accesskit_macos` 0.27.2) applied onto `accesskit_macos` 0.26.3 via workspace `[patch.crates-io]`.

## Why this patch exists

On Touch Bar MacBook Pros, AppKit's `_NSTouchBarFinderObservation` attaches Key-Value Observing (KVO) for `"nextResponder"` to `NSWindow.contentView`, wrapping AccessKit's dynamic subclass into `NSKVONotifying_AccessKitSubclassOfNSView`.

Unpatched `accesskit_macos` 0.26.3 unconditionally called `object_setClass(view, prev_class)` in `SubclassingAdapter::drop()`, stripping `NSKVONotifying_*` before AppKit's `NSDisplayCycleFlush` invalidated `_NSTouchBarFinderObservation`. Foundation KVO then threw an uncaught `NSRangeException` out of `CA::Transaction::commit()` / `UpdateCycle`, wedging the macOS display cycle and freezing the app.

## Removal condition

Remove `patches/accesskit_macos/` and the `[patch.crates-io]` entry in the workspace `Cargo.toml` once `gpui-kit` / `gpui-pre-macos` updates to `accesskit_macos >= 0.27.2`.
