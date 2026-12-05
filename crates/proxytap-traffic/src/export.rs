use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression;
use flate2::write::DeflateEncoder;
use serde::Serialize;

use crate::model::{HttpExchangeSnapshot, TcpGroupSnapshot};

const ROOT_DIR: &str = "proxytap_traffic";
static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Point-in-time snapshot of all visible TCP groups and full HTTP exchanges for ZIP export.
#[derive(Debug, Clone, Default)]
pub struct TrafficExportSnapshot {
    pub exported_at_ms: i64,
    pub total_sent_bytes: u64,
    pub total_recv_bytes: u64,
    pub tcp_groups: Vec<TcpGroupSnapshot>,
    pub http_exchanges: Vec<HttpExchangeSnapshot>,
}

impl TrafficExportSnapshot {
    pub fn is_empty(&self) -> bool {
        self.tcp_groups.is_empty() && self.http_exchanges.is_empty()
    }
}

/// Summary metrics returned after building or writing a traffic export ZIP archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficExportStats {
    pub tcp_group_count: usize,
    pub tcp_connection_count: usize,
    pub http_domain_count: usize,
    pub http_exchange_count: usize,
    pub zip_bytes: usize,
}

#[derive(Serialize)]
struct ExportIndex<'a> {
    exported_at_ms: i64,
    total_sent_bytes: u64,
    total_recv_bytes: u64,
    tcp_group_count: usize,
    tcp_connection_count: usize,
    http_domain_count: usize,
    http_exchange_count: usize,
    tcp_groups: Vec<TcpIndexEntry<'a>>,
    http_domains: Vec<HttpDomainIndexEntry>,
}

#[derive(Serialize)]
struct TcpIndexEntry<'a> {
    dir: String,
    group_key: &'a str,
    group_addr: &'a str,
    dest_port: u16,
    ip_known: bool,
    connection_count: usize,
    active_count: usize,
    error_count: usize,
    total_sent_bytes: u64,
    total_recv_bytes: u64,
    domains: &'a [String],
}

#[derive(Serialize)]
struct TcpGroupManifest<'a> {
    group_key: &'a str,
    group_addr: &'a str,
    dest_port: u16,
    ip_known: bool,
    active_count: usize,
    error_count: usize,
    total_count: usize,
    total_sent_bytes: u64,
    total_recv_bytes: u64,
    domains: &'a [String],
    connections: Vec<TcpConnFileRef<'a>>,
}

#[derive(Serialize)]
struct TcpConnFileRef<'a> {
    file: String,
    conn_id: u64,
    dest_host: &'a str,
    dest_ip: Option<&'a str>,
    dest_port: u16,
    active: bool,
    sent_bytes: u64,
    recv_bytes: u64,
    process: Option<&'a str>,
    error: Option<&'a str>,
}

#[derive(Serialize)]
struct HttpDomainIndexEntry {
    dir: String,
    origin: String,
    exchange_count: usize,
}

#[derive(Serialize)]
struct HttpDomainManifest {
    origin: String,
    exchange_count: usize,
    exchanges: Vec<HttpExchangeIndexEntry>,
}

#[derive(Serialize)]
struct HttpExchangeIndexEntry {
    dir: String,
    id: u64,
    conn_id: u64,
    method: String,
    url: String,
    status: Option<u16>,
    protocol: String,
    process: Option<String>,
    started_at_ms: i64,
    duration_ms: u64,
    blocked: bool,
    error: Option<String>,
}

#[derive(Serialize)]
struct HttpExchangeMetaFile<'a> {
    url: String,
    origin: String,
    #[serde(flatten)]
    meta: &'a crate::model::HttpExchangeMeta,
    resp_wire_bytes: u64,
    request_content_encoding: Option<&'a str>,
    request_body_bytes: usize,
    request_body_truncated: bool,
    request_decompressed: bool,
    headers_truncated: bool,
    response_body_bytes: usize,
    response_body_truncated: bool,
    response_decompressed: bool,
    sse_event_count: usize,
    sse_truncated: bool,
    ws_frame_count: usize,
    ws_truncated: bool,
    rewrite: Option<&'a crate::model::HttpRewriteSummary>,
}

/// Serializes all TCP groups (grouped by IP:port) and HTTP exchanges (grouped by origin/domain)
/// into a standard Deflate ZIP archive rooted under `proxytap_traffic/`.
pub fn export_traffic_to_zip_bytes(
    snapshot: &TrafficExportSnapshot,
) -> io::Result<(Vec<u8>, TrafficExportStats)> {
    let mut zip = ZipArchiveWriter::new(snapshot.exported_at_ms);

    let mut tcp_index = Vec::with_capacity(snapshot.tcp_groups.len());
    let mut tcp_connection_count = 0usize;
    let mut used_tcp_dirs = HashSet::new();

    for group in &snapshot.tcp_groups {
        let base_slug = sanitize_segment(&format!("{}_{}", group.group_addr, group.dest_port), 72);
        let dir_slug = make_unique_slug(base_slug, &mut used_tcp_dirs);
        let group_rel_dir = format!("tcp/{dir_slug}");
        let mut conn_refs = Vec::with_capacity(group.connections.len());

        for (idx, conn) in group.connections.iter().enumerate() {
            let file_name = format!("{:04}_conn_{}.json", idx + 1, conn.conn_id);
            let conn_json = to_pretty_json(conn)?;
            zip.add_file(
                &format!("{ROOT_DIR}/{group_rel_dir}/{file_name}"),
                &conn_json,
            )?;
            conn_refs.push(TcpConnFileRef {
                file: file_name,
                conn_id: conn.conn_id,
                dest_host: &conn.dest_host,
                dest_ip: conn.dest_ip.as_deref(),
                dest_port: conn.dest_port,
                active: conn.active,
                sent_bytes: conn.sent_bytes,
                recv_bytes: conn.recv_bytes,
                process: conn.process.as_ref().map(|p| p.name.as_str()),
                error: conn.error.as_deref(),
            });
            tcp_connection_count += 1;
        }

        let group_manifest = TcpGroupManifest {
            group_key: &group.group_key,
            group_addr: &group.group_addr,
            dest_port: group.dest_port,
            ip_known: group.ip_known,
            active_count: group.active_count,
            error_count: group.error_count,
            total_count: group.total_count,
            total_sent_bytes: group.total_sent_bytes,
            total_recv_bytes: group.total_recv_bytes,
            domains: &group.domains,
            connections: conn_refs,
        };
        zip.add_file(
            &format!("{ROOT_DIR}/{group_rel_dir}/group.json"),
            &to_pretty_json(&group_manifest)?,
        )?;
        tcp_index.push(TcpIndexEntry {
            dir: group_rel_dir,
            group_key: &group.group_key,
            group_addr: &group.group_addr,
            dest_port: group.dest_port,
            ip_known: group.ip_known,
            connection_count: group.connections.len(),
            active_count: group.active_count,
            error_count: group.error_count,
            total_sent_bytes: group.total_sent_bytes,
            total_recv_bytes: group.total_recv_bytes,
            domains: &group.domains,
        });
    }

    // Group HTTP exchanges by `origin()` (matching the Traffic Dashboard HTTP domain grouping).
    let mut http_by_origin: BTreeMap<String, Vec<&HttpExchangeSnapshot>> = BTreeMap::new();
    for ex in &snapshot.http_exchanges {
        http_by_origin.entry(ex.origin()).or_default().push(ex);
    }

    let mut http_domain_index = Vec::with_capacity(http_by_origin.len());
    let mut used_http_dirs = HashSet::new();
    let http_domain_count = http_by_origin.len();

    for (origin, exchanges) in http_by_origin {
        let origin_raw = origin.replace("://", "_");
        let origin_slug = make_unique_slug(sanitize_segment(&origin_raw, 80), &mut used_http_dirs);
        let domain_rel_dir = format!("http/{origin_slug}");
        let mut ex_entries = Vec::with_capacity(exchanges.len());

        for (idx, ex) in exchanges.iter().enumerate() {
            let method_slug = sanitize_segment(&ex.method, 16);
            let path_only = ex.path.split('?').next().unwrap_or("/");
            let path_slug = sanitize_segment(path_only.trim_matches('/'), 48);
            let ex_dir_name = if path_slug == "item" && path_only.trim_matches('/').is_empty() {
                format!("{:04}_{method_slug}_root", idx + 1)
            } else {
                format!("{:04}_{method_slug}_{path_slug}", idx + 1)
            };
            let ex_zip_prefix = format!("{ROOT_DIR}/{domain_rel_dir}/{ex_dir_name}");

            let meta_file = HttpExchangeMetaFile {
                url: ex.full_url(),
                origin: ex.origin(),
                meta: &ex.meta,
                resp_wire_bytes: ex.resp_wire_bytes,
                request_content_encoding: ex.request_content_encoding.as_deref(),
                request_body_bytes: ex.request_body.len(),
                request_body_truncated: ex.request_body_truncated,
                request_decompressed: ex.request_decompressed,
                headers_truncated: ex.headers_truncated,
                response_body_bytes: ex.response_body.len(),
                response_body_truncated: ex.response_body_truncated,
                response_decompressed: ex.response_decompressed,
                sse_event_count: ex.sse_events.len(),
                sse_truncated: ex.sse_truncated,
                ws_frame_count: ex.ws_frames.len(),
                ws_truncated: ex.ws_truncated,
                rewrite: ex.rewrite.as_ref(),
            };
            zip.add_file(
                &format!("{ex_zip_prefix}/meta.json"),
                &to_pretty_json(&meta_file)?,
            )?;
            zip.add_file(
                &format!("{ex_zip_prefix}/request.http"),
                &build_raw_request_bytes(ex),
            )?;
            zip.add_file(
                &format!("{ex_zip_prefix}/request_headers.json"),
                &to_pretty_json(&ex.request_headers)?,
            )?;
            if !ex.request_body.is_empty() {
                let ext = detect_body_extension(&ex.request_headers, &ex.request_body);
                zip.add_file(
                    &format!("{ex_zip_prefix}/request_body.{ext}"),
                    &ex.request_body,
                )?;
            }

            zip.add_file(
                &format!("{ex_zip_prefix}/response.http"),
                &build_raw_response_bytes(ex),
            )?;
            zip.add_file(
                &format!("{ex_zip_prefix}/response_headers.json"),
                &to_pretty_json(&ex.response_headers)?,
            )?;
            if !ex.response_body.is_empty() {
                let ext = detect_body_extension(&ex.response_headers, &ex.response_body);
                zip.add_file(
                    &format!("{ex_zip_prefix}/response_body.{ext}"),
                    &ex.response_body,
                )?;
            }

            if !ex.sse_events.is_empty() {
                zip.add_file(
                    &format!("{ex_zip_prefix}/sse_events.json"),
                    &to_pretty_json(&ex.sse_events)?,
                )?;
            }
            if !ex.ws_frames.is_empty() {
                zip.add_file(
                    &format!("{ex_zip_prefix}/ws_frames.json"),
                    &to_pretty_json(&ex.ws_frames)?,
                )?;
            }

            ex_entries.push(HttpExchangeIndexEntry {
                dir: ex_dir_name,
                id: ex.id,
                conn_id: ex.conn_id,
                method: ex.method.clone(),
                url: ex.full_url(),
                status: ex.status,
                protocol: ex.protocol.clone(),
                process: ex.process.as_ref().map(|p| p.name.clone()),
                started_at_ms: ex.started_at_ms,
                duration_ms: ex.duration_ms(snapshot.exported_at_ms),
                blocked: ex.blocked,
                error: ex.error.clone(),
            });
        }

        let domain_manifest = HttpDomainManifest {
            origin: origin.clone(),
            exchange_count: ex_entries.len(),
            exchanges: ex_entries,
        };
        zip.add_file(
            &format!("{ROOT_DIR}/{domain_rel_dir}/group.json"),
            &to_pretty_json(&domain_manifest)?,
        )?;
        http_domain_index.push(HttpDomainIndexEntry {
            dir: domain_rel_dir,
            origin,
            exchange_count: exchanges.len(),
        });
    }

    let index = ExportIndex {
        exported_at_ms: snapshot.exported_at_ms,
        total_sent_bytes: snapshot.total_sent_bytes,
        total_recv_bytes: snapshot.total_recv_bytes,
        tcp_group_count: snapshot.tcp_groups.len(),
        tcp_connection_count,
        http_domain_count,
        http_exchange_count: snapshot.http_exchanges.len(),
        tcp_groups: tcp_index,
        http_domains: http_domain_index,
    };
    zip.add_file(&format!("{ROOT_DIR}/index.json"), &to_pretty_json(&index)?)?;

    let bytes = zip.finish()?;
    let stats = TrafficExportStats {
        tcp_group_count: snapshot.tcp_groups.len(),
        tcp_connection_count,
        http_domain_count,
        http_exchange_count: snapshot.http_exchanges.len(),
        zip_bytes: bytes.len(),
    };
    Ok((bytes, stats))
}

/// Atomically writes the exported traffic ZIP to `path` with owner-only (`0600`) permissions on Unix.
pub fn export_traffic_to_zip_file(
    snapshot: &TrafficExportSnapshot,
    path: &Path,
) -> io::Result<TrafficExportStats> {
    let (bytes, stats) = export_traffic_to_zip_bytes(snapshot)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("proxytap-traffic.zip");
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!(
        ".{file_name}.tmp.{}.{}.{seq}",
        std::process::id(),
        snapshot.exported_at_ms.unsigned_abs()
    ));

    let write_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(stats)
}

fn to_pretty_json<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    serde_json::to_vec_pretty(value).map_err(io::Error::other)
}

fn build_raw_request_bytes(ex: &HttpExchangeSnapshot) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + ex.request_body.len());
    let _ = write!(out, "{} {} {}\r\n", ex.method, ex.path, ex.protocol);
    for (k, v) in &ex.request_headers {
        let _ = write!(out, "{k}: {v}\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&ex.request_body);
    out
}

fn build_raw_response_bytes(ex: &HttpExchangeSnapshot) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + ex.response_body.len());
    match ex.status {
        Some(code) => {
            if ex.status_text.is_empty() {
                let _ = write!(out, "{} {code}\r\n", ex.protocol);
            } else {
                let _ = write!(out, "{} {code} {}\r\n", ex.protocol, ex.status_text);
            }
        }
        None => {
            let _ = write!(out, "{} (no response)\r\n", ex.protocol);
        }
    }
    for (k, v) in &ex.response_headers {
        let _ = write!(out, "{k}: {v}\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&ex.response_body);
    out
}

fn detect_body_extension(headers: &[(String, String)], body: &[u8]) -> &'static str {
    let ct = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        });
    if let Some(mime) = ct.as_deref() {
        if mime.contains("json") {
            return "json";
        }
        if mime.contains("html") {
            return "html";
        }
        if mime == "image/svg+xml" {
            return "svg";
        }
        if mime.contains("xml") {
            return "xml";
        }
        if mime.contains("javascript") || mime.contains("ecmascript") {
            return "js";
        }
        if mime == "text/css" {
            return "css";
        }
        if mime.starts_with("text/") || mime == "application/x-www-form-urlencoded" {
            return "txt";
        }
        if mime == "image/png" {
            return "png";
        }
        if mime == "image/jpeg" {
            return "jpg";
        }
        if mime == "image/gif" {
            return "gif";
        }
        if mime == "image/webp" {
            return "webp";
        }
        if mime == "application/pdf" {
            return "pdf";
        }
    }
    if let Ok(text) = std::str::from_utf8(body) {
        let trimmed = text.trim();
        if (trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        {
            return "json";
        }
        if !text
            .bytes()
            .any(|b| b < 0x09 || (b > 0x0d && b < 0x20) || b == 0x7f)
        {
            return "txt";
        }
    }
    "bin"
}

fn sanitize_segment(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut prev_underscore = false;
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_' {
            out.push(ch);
            prev_underscore = ch == '_';
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    let cleaned = out.trim_matches(['_', '.']);
    // Reject dot-only or traversal-like tokens (`..`) unconditionally.
    let collapsed = cleaned.replace("..", "_");
    let final_str = collapsed.trim_matches(['_', '.']);
    if final_str.is_empty() {
        "item".to_string()
    } else {
        final_str.to_string()
    }
}

fn make_unique_slug(base: String, used: &mut HashSet<String>) -> String {
    let key = base.to_ascii_lowercase();
    if used.insert(key) {
        return base;
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{base}_{n}");
        if used.insert(candidate.to_ascii_lowercase()) {
            return candidate;
        }
        n += 1;
    }
}

// ==================== Minimal spec-compliant PKWARE ZIP32 writer ====================

struct CentralDirEntry {
    name: Vec<u8>,
    method: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    local_header_offset: u32,
}

struct ZipArchiveWriter {
    buf: Vec<u8>,
    entries: Vec<CentralDirEntry>,
    dos_time: u16,
    dos_date: u16,
}

impl ZipArchiveWriter {
    fn new(unix_ms: i64) -> Self {
        let (dos_date, dos_time) = unix_ms_to_dos_datetime(unix_ms);
        Self {
            buf: Vec::with_capacity(64 * 1024),
            entries: Vec::new(),
            dos_time,
            dos_date,
        }
    }

    fn add_file(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        if !name.starts_with(&format!("{ROOT_DIR}/"))
            || name.contains("..")
            || name.contains('\\')
            || name.contains('\0')
            || name.starts_with('/')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid zip entry path",
            ));
        }
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "zip entry name too long"))?;
        let uncompressed_size = u32::try_from(data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "zip entry exceeds 4 GiB"))?;
        let local_header_offset = u32::try_from(self.buf.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "zip archive exceeds 4 GiB")
        })?;

        let crc = crc32_ieee(data);
        let (method, payload): (u16, Vec<u8>) = if data.len() >= 64 {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(data)?;
            let deflated = enc.finish()?;
            if deflated.len() < data.len() {
                (8, deflated)
            } else {
                (0, data.to_vec())
            }
        } else {
            (0, data.to_vec())
        };
        let compressed_size = u32::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "zip entry exceeds 4 GiB"))?;

        // Local file header (30 bytes + name + payload)
        self.buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        self.buf.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        self.buf.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        self.buf.extend_from_slice(&method.to_le_bytes());
        self.buf.extend_from_slice(&self.dos_time.to_le_bytes());
        self.buf.extend_from_slice(&self.dos_date.to_le_bytes());
        self.buf.extend_from_slice(&crc.to_le_bytes());
        self.buf.extend_from_slice(&compressed_size.to_le_bytes());
        self.buf.extend_from_slice(&uncompressed_size.to_le_bytes());
        self.buf.extend_from_slice(&name_len.to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
        self.buf.extend_from_slice(name_bytes);
        self.buf.extend_from_slice(&payload);

        self.entries.push(CentralDirEntry {
            name: name_bytes.to_vec(),
            method,
            crc32: crc,
            compressed_size,
            uncompressed_size,
            local_header_offset,
        });
        Ok(())
    }

    fn finish(mut self) -> io::Result<Vec<u8>> {
        let entry_count = u16::try_from(self.entries.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many zip entries"))?;
        let cd_offset = u32::try_from(self.buf.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "zip archive exceeds 4 GiB")
        })?;

        for entry in &self.entries {
            let name_len = entry.name.len() as u16;
            self.buf.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            self.buf
                .extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes()); // Unix + 2.0
            self.buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
            self.buf.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8
            self.buf.extend_from_slice(&entry.method.to_le_bytes());
            self.buf.extend_from_slice(&self.dos_time.to_le_bytes());
            self.buf.extend_from_slice(&self.dos_date.to_le_bytes());
            self.buf.extend_from_slice(&entry.crc32.to_le_bytes());
            self.buf
                .extend_from_slice(&entry.compressed_size.to_le_bytes());
            self.buf
                .extend_from_slice(&entry.uncompressed_size.to_le_bytes());
            self.buf.extend_from_slice(&name_len.to_le_bytes());
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // comment len
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // disk number
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            self.buf
                .extend_from_slice(&(0o100644u32 << 16).to_le_bytes()); // regular file mode
            self.buf
                .extend_from_slice(&entry.local_header_offset.to_le_bytes());
            self.buf.extend_from_slice(&entry.name);
        }

        let cd_size = u32::try_from(self.buf.len() - cd_offset as usize).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "central dir exceeds 4 GiB")
        })?;

        // End of central directory record (22 bytes)
        self.buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // disk number
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // start disk
        self.buf.extend_from_slice(&entry_count.to_le_bytes());
        self.buf.extend_from_slice(&entry_count.to_le_bytes());
        self.buf.extend_from_slice(&cd_size.to_le_bytes());
        self.buf.extend_from_slice(&cd_offset.to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // comment len

        Ok(self.buf)
    }
}

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if c & 1 != 0 {
                c = 0xedb8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc = CRC32_TABLE[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Converts a Unix millisecond timestamp (UTC) into DOS `(date, time)` bitfields for ZIP headers.
fn unix_ms_to_dos_datetime(unix_ms: i64) -> (u16, u16) {
    let secs = (unix_ms / 1000).max(0);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400) as u32;
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = (sod % 60) / 2;

    // Civil-from-days algorithm (Howard Hinnant), epoch 1970-01-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    if month <= 2 {
        year += 1;
    }
    let dos_year = (year.clamp(1980, 2107) - 1980) as u16;
    let dos_date = (dos_year << 9) | ((month as u16) << 5) | (day as u16);
    let dos_time = ((hour as u16) << 11) | ((minute as u16) << 5) | (second as u16);
    (dos_date, dos_time)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Direction, HttpExchangeMeta, HttpKind, TrafficRoute, TrafficSource, WsFrame, WsOpcode,
    };

    #[test]
    fn empty_snapshot_produces_valid_zip_with_index_only() {
        let snap = TrafficExportSnapshot {
            exported_at_ms: 1_760_000_000_000,
            ..Default::default()
        };
        let (bytes, stats) = export_traffic_to_zip_bytes(&snap).expect("export empty snapshot");
        assert_eq!(stats.tcp_group_count, 0);
        assert_eq!(stats.tcp_connection_count, 0);
        assert_eq!(stats.http_domain_count, 0);
        assert_eq!(stats.http_exchange_count, 0);
        assert_eq!(stats.zip_bytes, bytes.len());
        // Must start with PK local file header signature.
        assert_eq!(&bytes[..4], b"PK\x03\x04");
        assert!(
            String::from_utf8_lossy(&bytes).contains("proxytap_traffic/index.json"),
            "archive should contain proxytap_traffic/index.json"
        );
    }

    #[test]
    fn slug_sanitization_and_deduplication_prevent_traversal_and_case_collisions() {
        assert_eq!(sanitize_segment("../../etc/passwd", 48), "etc_passwd");
        assert_eq!(sanitize_segment("...", 48), "item");
        assert_eq!(sanitize_segment("a...b", 48), "a_.b");

        let mut used = HashSet::new();
        assert_eq!(
            make_unique_slug("Api.Example.com".into(), &mut used),
            "Api.Example.com"
        );
        assert_eq!(
            make_unique_slug("api.example.com".into(), &mut used),
            "api.example.com_2"
        );
    }

    #[test]
    fn body_extension_and_ws_frames_and_repeated_atomic_overwrite() {
        assert_eq!(
            detect_body_extension(
                &[("Content-Type".into(), "image/png".into())],
                &[0x89, 0x50]
            ),
            "png"
        );
        assert_eq!(
            detect_body_extension(
                &[("Content-Type".into(), "image/svg+xml".into())],
                b"<svg/>"
            ),
            "svg"
        );
        assert_eq!(detect_body_extension(&[], &[0x00, 0xff, 0x10, 0x20]), "bin");

        let ex = HttpExchangeSnapshot {
            meta: HttpExchangeMeta {
                id: 1,
                conn_id: 7,
                stream_id: None,
                kind: HttpKind::WebSocket,
                method: "GET".into(),
                scheme: "wss".into(),
                host: "ws.example.com".into(),
                port: 443,
                path: "/socket".into(),
                protocol: "HTTP/1.1".into(),
                status: Some(101),
                status_text: "Switching Protocols".into(),
                active: false,
                incomplete: false,
                started_at_ms: 1_760_000_000_000,
                ttfb_ms: Some(10),
                ended_at_ms: Some(1_760_000_000_500),
                req_bytes: 4,
                resp_bytes: 4,
                content_type: Some("image/png".into()),
                content_encoding: None,
                route: TrafficRoute::Proxy,
                source: TrafficSource::SystemProxy,
                process: None,
                blocked: false,
                error: None,
            },
            resp_wire_bytes: 4,
            request_headers: vec![("Content-Type".into(), "application/octet-stream".into())],
            request_content_encoding: None,
            request_body: vec![0x00, 0x01, 0x02, 0xff],
            request_body_truncated: false,
            request_decompressed: false,
            response_headers: vec![("Content-Type".into(), "image/png".into())],
            headers_truncated: false,
            response_body: vec![0x89, 0x50, 0x4e, 0x47],
            response_body_truncated: false,
            response_decompressed: false,
            sse_events: Vec::new(),
            sse_truncated: false,
            ws_frames: vec![WsFrame {
                seq: 1,
                timestamp_ms: 1_760_000_000_012,
                direction: Direction::Inbound,
                opcode: WsOpcode::Text,
                size_bytes: 5,
                payload_text: Some("hello".into()),
                payload_bytes: b"hello".to_vec(),
                truncated: false,
            }],
            ws_truncated: false,
            rewrite: None,
        };

        let snap = TrafficExportSnapshot {
            exported_at_ms: 1_760_000_001_000,
            http_exchanges: vec![ex],
            ..Default::default()
        };

        let dir = std::env::temp_dir().join(format!("proxytap-export-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let dest = dir.join("out.zip");

        // Writing twice with identical exported_at_ms must succeed via atomic rename.
        export_traffic_to_zip_file(&snap, &dest).expect("first write");
        let stats = export_traffic_to_zip_file(&snap, &dest).expect("second overwrite");
        assert_eq!(stats.http_exchange_count, 1);

        let raw = fs::read(&dest).expect("read zip");
        let lossy = String::from_utf8_lossy(&raw);
        assert!(lossy.contains("request_body.bin"));
        assert!(lossy.contains("response_body.png"));
        assert!(lossy.contains("ws_frames.json"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zip_writer_rejects_traversal_entry_names() {
        let mut zip = ZipArchiveWriter::new(1_760_000_000_000);
        assert!(zip.add_file("../evil.txt", b"x").is_err());
        assert!(zip.add_file("proxytap_traffic/../evil.txt", b"x").is_err());
        assert!(zip.add_file("/abs/path.txt", b"x").is_err());
        assert!(zip.add_file("proxytap_traffic/a\\b.txt", b"x").is_err());
    }
}
