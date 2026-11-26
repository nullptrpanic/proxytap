use objc2::AnyThread;
use objc2::rc::Retained;
use objc2_app_kit::{NSBezierPath, NSColor, NSImage, NSImageSymbolConfiguration};
use objc2_foundation::{NSPoint, NSSize, NSString};

/// Draws a crisp 16×16 template paper-plane icon for the macOS status bar.
pub fn paper_plane_icon(enabled: bool) -> Retained<NSImage> {
    let size = NSSize::new(16.0, 16.0);
    let image = NSImage::initWithSize(NSImage::alloc(), size);

    #[allow(deprecated)]
    {
        image.lockFocus();
        let path = NSBezierPath::bezierPath();
        // Paper plane silhouette in AppKit bottom-left coordinates
        path.moveToPoint(NSPoint::new(1.5, 8.2));
        path.lineToPoint(NSPoint::new(14.5, 14.0));
        path.lineToPoint(NSPoint::new(10.4, 2.0));
        path.lineToPoint(NSPoint::new(7.6, 6.8));
        path.closePath();

        if enabled {
            NSColor::blackColor().setFill();
            path.fill();
        } else {
            NSColor::colorWithWhite_alpha(0.0, 0.55).setStroke();
            path.setLineWidth(1.3);
            path.stroke();
        }
        image.unlockFocus();
    }

    image.setTemplate(true);
    image
}

/// Accent-tinted SF Symbol for the prominent "流量面板…" menu item.
pub fn traffic_panel_symbol() -> Option<Retained<NSImage>> {
    let name = NSString::from_str("waveform.path.ecg.rectangle");
    let img = NSImage::imageWithSystemSymbolName_accessibilityDescription(&name, None)?;
    let color_cfg = NSImageSymbolConfiguration::configurationWithHierarchicalColor(
        &NSColor::controlAccentColor(),
    );
    let styled = img.imageWithSymbolConfiguration(&color_cfg).unwrap_or(img);
    styled.setTemplate(false);
    Some(styled)
}
