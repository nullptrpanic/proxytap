use std::cell::Cell;
use std::ffi::c_void;
use std::rc::Rc;

use accesskit::{ActionHandler, ActionRequest, ActivationHandler, TreeUpdate};
use accesskit_macos::SubclassingAdapter;
use objc2::msg_send;
use objc2::rc::{Allocated, Id};
use objc2::runtime::AnyObject;
use objc2_app_kit::NSView;
use objc2_foundation::{MainThreadMarker, NSArray, NSObject, NSPoint, NSRect, NSString};

#[derive(Default)]
struct HandlerState {
    dropped: Cell<bool>,
}

struct DummyActivation(Rc<HandlerState>);
impl ActivationHandler for DummyActivation {
    fn request_initial_tree(&mut self) -> Option<TreeUpdate> {
        None
    }
}
impl Drop for DummyActivation {
    fn drop(&mut self) {
        self.0.dropped.set(true);
    }
}

struct DummyAction;
impl ActionHandler for DummyAction {
    fn do_action(&mut self, _request: ActionRequest) {}
}

fn runtime_class_name(view: &NSView) -> &str {
    let obj: &AnyObject = view;
    obj.class().name()
}

fn new_view(mtm: MainThreadMarker) -> Id<NSView> {
    let alloc: Allocated<NSView> = mtm.alloc();
    unsafe { NSView::initWithFrame(alloc, NSRect::ZERO) }
}

fn observe_next_responder(view: &NSView) -> (Id<NSObject>, Id<NSString>) {
    let observer = NSObject::new();
    let key_path = NSString::from_str("nextResponder");
    let no_context: *mut c_void = std::ptr::null_mut();
    let _: () = unsafe {
        msg_send![view, addObserver: &*observer, forKeyPath: &*key_path, options: 0usize, context: no_context]
    };
    (observer, key_path)
}

fn remove_observer(view: &NSView, observer: &NSObject, key_path: &NSString) {
    let _: () = unsafe { msg_send![view, removeObserver: observer, forKeyPath: key_path] };
}

fn main() {
    let mtm = MainThreadMarker::new().expect("kvo_teardown must run on macOS main thread");

    // 1. Unobserved view restores NSView cleanly on drop.
    {
        let view = new_view(mtm);
        let state = Rc::new(HandlerState::default());
        let adapter = unsafe {
            SubclassingAdapter::new(
                Id::as_ptr(&view) as *mut c_void,
                DummyActivation(Rc::clone(&state)),
                DummyAction,
            )
        };
        assert_eq!(runtime_class_name(&view), "AccessKitSubclassOfNSView");
        drop(adapter);
        assert!(state.dropped.get());
        assert_eq!(runtime_class_name(&view), "NSView");
    }

    // 2. Simulates Touch Bar `_NSTouchBarFinderObservation` observing `nextResponder`
    //    on `NSWindow.contentView`, then `MacWindow::drop()` dropping `SubclassingAdapter`
    //    before `NSDisplayCycleFlush` removes the observer.
    {
        let view = new_view(mtm);
        let state = Rc::new(HandlerState::default());
        let adapter = unsafe {
            SubclassingAdapter::new(
                Id::as_ptr(&view) as *mut c_void,
                DummyActivation(Rc::clone(&state)),
                DummyAction,
            )
        };
        assert_eq!(runtime_class_name(&view), "AccessKitSubclassOfNSView");

        let (observer, key_path) = observe_next_responder(&view);
        assert_eq!(
            runtime_class_name(&view),
            "NSKVONotifying_AccessKitSubclassOfNSView"
        );

        drop(adapter);
        assert!(state.dropped.get());
        assert_eq!(
            runtime_class_name(&view),
            "NSKVONotifying_AccessKitSubclassOfNSView"
        );

        // Must NOT throw NSRangeException ("Cannot remove an observer...").
        remove_observer(&view, &observer, &key_path);
        assert_eq!(runtime_class_name(&view), "AccessKitSubclassOfNSView");

        // Fallback accessibility methods must work safely after drop.
        let _: *mut NSArray<NSObject> = unsafe { msg_send![&*view, accessibilityChildren] };
        let _: *mut AnyObject = unsafe { msg_send![&*view, accessibilityFocusedUIElement] };
        let _: *mut AnyObject =
            unsafe { msg_send![&*view, accessibilityHitTest: NSPoint::new(0., 0.)] };
    }

    // 3. View already wrapped by KVO prior to adapter creation stays intact without panicking.
    {
        let view = new_view(mtm);
        let (observer, key_path) = observe_next_responder(&view);
        assert_eq!(runtime_class_name(&view), "NSKVONotifying_NSView");

        let adapter = unsafe {
            SubclassingAdapter::new(
                Id::as_ptr(&view) as *mut c_void,
                DummyActivation(Rc::new(HandlerState::default())),
                DummyAction,
            )
        };
        assert_eq!(runtime_class_name(&view), "NSKVONotifying_NSView");
        drop(adapter);
        assert_eq!(runtime_class_name(&view), "NSKVONotifying_NSView");

        remove_observer(&view, &observer, &key_path);
        assert_eq!(runtime_class_name(&view), "NSView");
    }

    println!("kvo_teardown: all 3 macOS KVO scenarios passed!");
}
