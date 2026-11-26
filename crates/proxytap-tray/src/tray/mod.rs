pub mod icon;
pub mod macos;
pub mod model;

pub use macos::TrayController;
pub use model::{
    TrayEvent, TrayServerItem, TraySnapshot, format_server_menu_title, format_status_title,
};
