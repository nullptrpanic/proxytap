use std::fs;
use std::io::Write;

use proxytap_logger::{
    LOG_FILE_NAME, SingleFileWriter, default_log_dir, resolve_level_from_env, resolve_log_dir,
};
use tempfile::tempdir;

#[test]
fn writes_to_single_proxytap_log_and_reports_size() {
    let dir = tempdir().unwrap();
    let mut writer = SingleFileWriter::new(dir.path().to_path_buf(), 1024).unwrap();
    let handle = writer.handle();

    writeln!(writer, "{{\"message\":\"first\"}}").unwrap();
    writeln!(writer, "{{\"message\":\"second\"}}").unwrap();

    let path = dir.path().join(LOG_FILE_NAME);
    assert_eq!(handle.log_path(), path);
    let content = fs::read_to_string(&path).unwrap();
    assert_eq!(
        content,
        "{\"message\":\"first\"}\n{\"message\":\"second\"}\n"
    );
    assert_eq!(handle.size_bytes(), content.len() as u64);
}

#[test]
fn auto_clears_when_exceeding_max_size_without_nul_hole() {
    let dir = tempdir().unwrap();
    let mut writer = SingleFileWriter::new(dir.path().to_path_buf(), 32).unwrap();
    let handle = writer.handle();

    let first = "12345678901234567890\n"; // 21 bytes
    let second = "abcdefghijklmnopqrst\n"; // 21 bytes (21 + 21 = 42 > 32)
    writer.write_all(first.as_bytes()).unwrap();
    assert_eq!(handle.size_bytes(), 21);

    writer.write_all(second.as_bytes()).unwrap();
    let raw = fs::read(handle.log_path()).unwrap();
    assert!(!raw.contains(&0), "truncated file must not have NUL hole");
    assert_eq!(raw, second.as_bytes());
    assert_eq!(handle.size_bytes(), second.len() as u64);
}

#[test]
fn writeln_at_exact_boundary_preserves_formatted_line() {
    // Reproduces Finding #2: writeln! splits payload and "\n" into two write() calls.
    // With max_size = 20: first write = 10 bytes, second writeln! = 10 bytes + "\n" (11 bytes).
    // 10 + 10 == 20 (fits), 20 + 1 == 21 (exceeds) must NOT wipe the 10-byte payload!
    let dir = tempdir().unwrap();
    let mut writer = SingleFileWriter::new(dir.path().to_path_buf(), 20).unwrap();
    let handle = writer.handle();

    let first = "123456789".to_string();
    let second = "abcdefghij".to_string();
    writeln!(writer, "{first}").unwrap(); // 10 bytes
    writeln!(writer, "{second}").unwrap(); // 11 bytes split into "abcdefghij" + "\n"

    let raw = fs::read(handle.log_path()).unwrap();
    assert!(!raw.contains(&0));
    assert_eq!(raw, b"abcdefghij\n");
    assert_eq!(handle.size_bytes(), 11);
}

#[test]
fn zero_max_size_means_unlimited() {
    let dir = tempdir().unwrap();
    let mut writer = SingleFileWriter::new(dir.path().to_path_buf(), 0).unwrap();
    let handle = writer.handle();

    writer.write_all(&[b'a'; 128]).unwrap();
    writer.write_all(&[b'b'; 128]).unwrap();
    assert_eq!(handle.size_bytes(), 256);
}

#[test]
fn manual_clear_truncates_active_file_without_nul_hole() {
    let dir = tempdir().unwrap();
    let mut writer = SingleFileWriter::new(dir.path().to_path_buf(), 1024).unwrap();
    let handle = writer.handle();

    writer.write_all(b"before clear\n").unwrap();
    assert!(handle.size_bytes() > 0);

    handle.clear().unwrap();
    assert_eq!(handle.size_bytes(), 0);
    assert_eq!(fs::read(handle.log_path()).unwrap(), b"");

    writer.write_all(b"after clear\n").unwrap();
    let raw = fs::read(handle.log_path()).unwrap();
    assert!(!raw.contains(&0), "manual clear must not leave NUL hole");
    assert_eq!(raw, b"after clear\n");
    assert_eq!(handle.size_bytes(), b"after clear\n".len() as u64);
}

#[test]
fn set_config_switches_directory_and_updates_limit_live() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    let nested_b = dir_b.path().join("nested");

    let mut writer = SingleFileWriter::new(dir_a.path().to_path_buf(), 1024).unwrap();
    let handle = writer.handle();

    writer.write_all(b"in dir a\n").unwrap();
    handle.set_config(nested_b.clone(), 16).unwrap();
    assert_eq!(handle.current_dir(), nested_b);

    writer.write_all(b"1234567890\n").unwrap();
    writer.write_all(b"abcdefghij\n").unwrap(); // exceeds 16 -> auto-clears in dir_b

    assert_eq!(
        fs::read_to_string(nested_b.join(LOG_FILE_NAME)).unwrap(),
        "abcdefghij\n"
    );
    assert_eq!(
        fs::read_to_string(dir_a.path().join(LOG_FILE_NAME)).unwrap(),
        "in dir a\n"
    );
}

#[test]
fn resolve_log_dir_and_env_level_behave_as_specified() {
    let def = default_log_dir();
    assert!(def.ends_with("Library/Logs/ProxyTap"));
    assert_eq!(resolve_log_dir(None), def);
    assert_eq!(resolve_log_dir(Some("")), def);
    assert_eq!(resolve_log_dir(Some("   ")), def);
    assert_eq!(
        resolve_log_dir(Some("/tmp/custom-logs")),
        std::path::PathBuf::from("/tmp/custom-logs")
    );
    assert_eq!(resolve_log_dir(Some("~/Library/Logs/ProxyTap")), def);
    let _ = resolve_level_from_env();
}
