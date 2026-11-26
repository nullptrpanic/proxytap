use std::io;

use proxytap_logger::{LevelFilter, resolve_level_from_env};

fn main() {
    let level = resolve_level_from_env();
    let _ = proxytap_logger::init(io::stderr(), level.max(LevelFilter::Info));
    proxytap_daemon::run_daemon_server();
}
