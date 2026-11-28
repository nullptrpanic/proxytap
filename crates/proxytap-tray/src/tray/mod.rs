pub mod icon;
pub mod macos;
pub mod model;

pub use macos::TrayController;
pub use model::{
    TrayEvent, TrayServerItem, TraySnapshot, format_mitm_badge, format_mode_tooltip,
    format_server_menu_title, format_status_title, format_toggle_button, format_transparent_badge,
};
