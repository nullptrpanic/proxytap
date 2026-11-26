use std::io;
use std::io::Write;
use std::sync::{Arc, Mutex};

use serde::ser::Error;
use serde::{Serialize, Serializer};

#[derive(Clone)]
struct SharedWriter {
    buffer: Arc<Mutex<Vec<u8>>>,
}

impl SharedWriter {
    fn new() -> Self {
        Self {
            buffer: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn content(&self) -> String {
        let buffer = self.buffer.lock().unwrap();
        String::from_utf8_lossy(&buffer).to_string()
    }
}

impl Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buffer.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
struct BrokenValue;

impl Serialize for BrokenValue {
    fn serialize<S>(&self, _: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        Err(S::Error::custom("broken value"))
    }
}

#[test]
fn logger_macros_are_available_from_logger_module() {
    let writer = SharedWriter::new();
    proxytap_logger::init(writer.clone(), proxytap_logger::LevelFilter::Debug).unwrap();

    proxytap_logger::info!("node started");
    proxytap_logger::debug!("run {}", 1);
    proxytap_logger::warn!("flow {} slow", 2);

    let second_writer = SharedWriter::new();
    assert!(
        proxytap_logger::init(second_writer.clone(), proxytap_logger::LevelFilter::Error).is_ok()
    );

    proxytap_logger::debug!("still debug");

    let arguments = format_args!("external record");
    let record = proxytap_logger::log::Record::builder()
        .args(arguments)
        .level(proxytap_logger::log::Level::Warn)
        .file(Some("external.rs"))
        .line(Some(7))
        .build();
    proxytap_logger::log::logger().log(&record);

    let arguments = format_args!("workspace record");
    let record = proxytap_logger::log::Record::builder()
        .args(arguments)
        .level(proxytap_logger::log::Level::Info)
        .file(Some("crates/proxytap-core/src/lib.rs"))
        .build();
    proxytap_logger::log::logger().log(&record);

    let entry = proxytap_logger::LoggerEntry::new().with_entry("bad", BrokenValue);
    proxytap_logger::info!(entry = entry, "bad entry");

    let entry = proxytap_logger::LoggerEntry::default()
        .with_entry("first", 1_u32)
        .with_entry("second", "two");
    assert!(!entry.is_error());
    assert_eq!(
        serde_json::to_value(entry.clone()).unwrap(),
        serde_json::json!({"first": 1, "second": "two"})
    );
    proxytap_logger::output!(entry = entry, "structured output");

    let error_entry = proxytap_logger::LoggerEntry::new().with_error("broken");
    assert!(error_entry.is_error());
    proxytap_logger::output!(entry = error_entry, "failed output");
    proxytap_logger::log::logger().flush();

    let content = writer.content();
    assert!(content.contains("\"level\":\"INFO\""));
    assert!(content.contains("\"message\":\"node started\""));
    assert!(content.contains("\"level\":\"DEBUG\""));
    assert!(content.contains("\"message\":\"run 1\""));
    assert!(content.contains("\"level\":\"WARN\""));
    assert!(content.contains("\"message\":\"flow 2 slow\""));
    assert!(content.contains("\"message\":\"still debug\""));
    assert!(content.contains("\"message\":\"external record\""));
    assert!(content.contains("\"file\":\"external.rs\""));
    assert!(content.contains("\"file\":\"proxytap-core/src/lib.rs\""));
    assert!(content.contains("\"line\":7"));
    assert!(content.contains("\"message\":\"bad entry\""));
    assert!(content.contains("\"logger_error\""));
    assert!(content.contains("\"first\":1"));
    assert!(content.contains("\"second\":\"two\""));
    assert!(content.contains("\"message\":\"structured output\""));
    assert!(content.contains("\"message\":\"failed output\""));
    assert!(content.contains("\"error\":\"broken\""));
    assert!(!content.contains("\n\n"));
    assert_eq!(second_writer.content(), "");
}
