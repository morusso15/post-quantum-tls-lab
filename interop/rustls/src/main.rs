// rustls 0.23.49 (aws-lc-rs) peer for the cross-library interop probes.
// One-shot client or server on loopback, strict verification, TLS 1.3 only,
// fresh connection, actual negotiated group read from the request socket.
use std::env;
use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::process;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::client::ClientConnection;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::ServerName;
use rustls::server::ServerConnection;
use rustls::{ClientConfig, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig, StreamOwned};

const EVENT_SCHEMA: &str = "pqcutover.interop.event.v1";
const STACK: &str = "rustls";
const MAX_HEADER: usize = 8192;
const MAX_BODY: usize = 512;
const HTTP_CAP: usize = MAX_HEADER + MAX_BODY;

struct Event<'a> {
    event_type: &'a str,
    side: &'a str,
    request_id: Option<&'a str>,
    observation_id: Option<&'a str>,
    tls_version: Option<&'a str>,
    group: Option<&'a str>,
    stage: Option<&'a str>,
    reason: Option<&'a str>,
}

fn env_or(name: &str, default: &str) -> String {
    env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn timeout_ms() -> u64 {
    let n = env_or("PQ_TIMEOUT_MS", "5000")
        .parse::<u64>()
        .unwrap_or(5000);
    if (100..=60000).contains(&n) {
        n
    } else {
        5000
    }
}

fn now_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (hour, minute, second) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, minute, second
    )
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            _ => out.push(c),
        }
    }
    out
}

fn emit(ev: Event) {
    let mut parts = vec![
        format!("\"schema\":\"{}\"", EVENT_SCHEMA),
        format!("\"event_type\":\"{}\"", json_escape(ev.event_type)),
        format!("\"side\":\"{}\"", json_escape(ev.side)),
        format!("\"stack\":\"{}\"", STACK),
    ];
    if let Some(v) = ev.request_id {
        parts.push(format!("\"request_id\":\"{}\"", json_escape(v)));
    }
    if let Some(v) = ev.observation_id {
        parts.push(format!("\"observation_id\":\"{}\"", json_escape(v)));
    }
    if let Some(v) = ev.tls_version {
        parts.push(format!("\"tls_version\":\"{}\"", json_escape(v)));
    }
    if let Some(v) = ev.group {
        parts.push(format!("\"group\":\"{}\"", json_escape(v)));
    }
    if let Some(v) = ev.stage {
        parts.push(format!("\"stage\":\"{}\"", json_escape(v)));
    }
    if let Some(v) = ev.reason {
        parts.push(format!("\"reason\":\"{}\"", json_escape(v)));
    }
    parts.push(format!("\"observed_at\":\"{}\"", now_utc()));
    let line = format!("{{{}}}\n", parts.join(","));
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    let _ = lock.write_all(line.as_bytes());
    let _ = lock.flush();
}

fn emit_error(side: &str, request_id: Option<&str>, stage: &str, reason: &str) {
    emit(Event {
        event_type: "transport_error",
        side,
        request_id,
        observation_id: None,
        tls_version: None,
        group: None,
        stage: Some(stage),
        reason: Some(reason),
    });
}

fn emit_observation(side: &str, request_id: &str, oid: &str, version: &str, group: &str) {
    emit(Event {
        event_type: "handshake_observation",
        side,
        request_id: Some(request_id),
        observation_id: Some(oid),
        tls_version: Some(version),
        group: Some(group),
        stage: None,
        reason: None,
    });
}

fn valid_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    s.as_bytes().iter().enumerate().all(|(i, c)| {
        if matches!(i, 8 | 13 | 18 | 23) {
            *c == b'-'
        } else {
            c.is_ascii_hexdigit()
        }
    })
}

fn new_uuid() -> Result<String, String> {
    let mut f = fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
    let mut b = [0u8; 16];
    f.read_exact(&mut b).map_err(|e| e.to_string())?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{:02x}", x)).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

fn parse_groups(spec: &str) -> Result<Vec<&'static dyn SupportedKxGroup>, String> {
    if spec.is_empty() {
        return Err("empty group list".to_string());
    }
    let mut out: Vec<&'static dyn SupportedKxGroup> = Vec::new();
    for name in spec.split(':') {
        let group: &'static dyn SupportedKxGroup = match name {
            "X25519MLKEM768" => rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            "X25519" => rustls::crypto::aws_lc_rs::kx_group::X25519,
            _ => return Err(format!("unsupported group '{}'", name)),
        };
        if out.iter().any(|g| g.name() == group.name()) {
            return Err(format!("duplicate group '{}'", name));
        }
        out.push(group);
    }
    Ok(out)
}

fn provider_with_groups(spec: &str) -> Result<Arc<CryptoProvider>, String> {
    let groups = parse_groups(spec)?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    Ok(Arc::new(provider))
}

fn group_name(group: &'static dyn SupportedKxGroup) -> String {
    match group.name() {
        NamedGroup::X25519MLKEM768 => "X25519MLKEM768".to_string(),
        NamedGroup::X25519 => "X25519".to_string(),
        other => format!("{:?}", other),
    }
}

fn version_name(version: Option<ProtocolVersion>) -> String {
    match version {
        Some(ProtocolVersion::TLSv1_3) => "TLSv1.3".to_string(),
        Some(ProtocolVersion::TLSv1_2) => "TLSv1.2".to_string(),
        Some(v) => format!("{:?}", v),
        None => "unknown".to_string(),
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_content_length(value: &str) -> Result<usize, String> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid_content_length".to_string());
    }
    value
        .parse::<usize>()
        .map_err(|_| "invalid_content_length".to_string())
}

fn split_header(line: &str) -> Result<(&str, &str), &'static str> {
    let (name, value) = line.split_once(':').ok_or("malformed_header")?;
    if name.is_empty() {
        return Err("malformed_header");
    }
    let value = value.trim_matches(|c| c == ' ' || c == '\t');
    if value.is_empty() || value.len() > 128 {
        return Err("malformed_header_value");
    }
    if value
        .chars()
        .any(|c| (c as u32) < 0x20 || (c as u32) >= 0x7f)
    {
        return Err("malformed_header_value");
    }
    Ok((name, value))
}

fn content_length(header: &[u8]) -> Result<usize, String> {
    let text = std::str::from_utf8(header).map_err(|_| "malformed_header".to_string())?;
    let mut lines = text.split("\r\n");
    let _status = lines.next().ok_or("malformed_header")?;
    let mut found: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = split_header(line)?;
        if name.eq_ignore_ascii_case("content-length") {
            if found.is_some() {
                return Err("duplicate_header".to_string());
            }
            found = Some(parse_content_length(value)?);
        }
    }
    found.ok_or_else(|| "missing_content_length".to_string())
}

fn read_http<R: Read>(reader: &mut R) -> Result<(Vec<u8>, usize), String> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_len: Option<usize> = None;
    let mut total: Option<usize> = None;
    loop {
        if header_len.is_none() {
            if let Some(pos) = find_header_end(&buf) {
                let hl = pos + 4;
                let cl = content_length(&buf[..hl])?;
                if cl > MAX_BODY {
                    return Err("body_too_large".to_string());
                }
                header_len = Some(hl);
                total = Some(hl + cl);
            }
        }
        if let (Some(hl), Some(t)) = (header_len, total) {
            if buf.len() >= t {
                buf.truncate(t);
                return Ok((buf, hl));
            }
        }
        if buf.len() >= HTTP_CAP {
            return Err("http_too_large".to_string());
        }
        let n = reader
            .read(&mut chunk)
            .map_err(|e| format!("read_failed: {}", e))?;
        if n == 0 {
            return Err("unexpected_eof".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > HTTP_CAP {
            return Err("http_too_large".to_string());
        }
    }
}

fn parse_response(data: &[u8], header_len: usize) -> Result<(u16, &[u8]), String> {
    if header_len < 12 || header_len > data.len() {
        return Err("malformed_response".to_string());
    }
    let header = std::str::from_utf8(&data[..header_len])
        .map_err(|_| "malformed_response".to_string())?;
    let mut lines = header.split("\r\n");
    let status = lines.next().ok_or("bad_status_line")?;
    if !status.starts_with("HTTP/1.1 ") || status.len() < 12 {
        return Err("bad_status_line".to_string());
    }
    let code_str = &status[9..12];
    if !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("bad_status_line".to_string());
    }
    if status.len() > 12 && !status[12..].starts_with(' ') {
        return Err("bad_status_line".to_string());
    }
    let code: u16 = code_str
        .parse()
        .map_err(|_| "bad_status_line".to_string())?;
    let mut have_cl = false;
    let mut seen_ct = false;
    let mut seen_conn = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) =
            split_header(line).map_err(|_| "malformed_response_header".to_string())?;
        if name.eq_ignore_ascii_case("content-length") {
            if have_cl {
                return Err("duplicate_header".to_string());
            }
            have_cl = true;
            let n = parse_content_length(value)?;
            if n > MAX_BODY {
                return Err("body_too_large".to_string());
            }
            if n != data.len() - header_len {
                return Err("content_length_mismatch".to_string());
            }
        } else if name.eq_ignore_ascii_case("content-type") {
            if seen_ct {
                return Err("duplicate_header".to_string());
            }
            seen_ct = true;
        } else if name.eq_ignore_ascii_case("connection") {
            if seen_conn {
                return Err("duplicate_header".to_string());
            }
            seen_conn = true;
        } else {
            return Err("unknown_response_header".to_string());
        }
    }
    if !have_cl {
        return Err("missing_content_length".to_string());
    }
    Ok((code, &data[header_len..]))
}

fn parse_request(data: &[u8], header_len: usize) -> Result<String, String> {
    if header_len < 4 || header_len > data.len() {
        return Err("malformed_request".to_string());
    }
    let header =
        std::str::from_utf8(&data[..header_len]).map_err(|_| "malformed_request".to_string())?;
    let mut lines = header.split("\r\n");
    let request_line = lines.next().ok_or("malformed_request")?;
    if request_line != "POST /probe HTTP/1.1" {
        return Err("bad_request_line".to_string());
    }
    let mut have_host = false;
    let mut have_id = false;
    let mut have_cl = false;
    let mut have_conn = false;
    let mut request_id = String::new();
    let mut declared_cl: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err("obs_fold_not_allowed".to_string());
        }
        let (name, value) = line.split_once(':').ok_or("malformed_header")?;
        if name.is_empty() {
            return Err("malformed_header".to_string());
        }
        if name
            .chars()
            .any(|c| (c as u32) <= 0x20 || (c as u32) >= 0x7f)
        {
            return Err("malformed_header_name".to_string());
        }
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        if value.is_empty() || value.len() > 128 {
            return Err("malformed_header_value".to_string());
        }
        if value
            .chars()
            .any(|c| (c as u32) < 0x20 || (c as u32) >= 0x7f)
        {
            return Err("malformed_header_value".to_string());
        }
        if name.eq_ignore_ascii_case("host") {
            if have_host {
                return Err("duplicate_header".to_string());
            }
            have_host = true;
        } else if name.eq_ignore_ascii_case("x-request-id") {
            if have_id {
                return Err("duplicate_request_id".to_string());
            }
            if !valid_uuid(value) {
                return Err("invalid_request_id".to_string());
            }
            request_id = value.to_string();
            have_id = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if have_cl {
                return Err("duplicate_header".to_string());
            }
            let n = parse_content_length(value)?;
            if n > MAX_BODY {
                return Err("body_too_large".to_string());
            }
            declared_cl = Some(n);
            have_cl = true;
        } else if name.eq_ignore_ascii_case("connection") {
            if have_conn {
                return Err("duplicate_header".to_string());
            }
            if !value.eq_ignore_ascii_case("close") {
                return Err("bad_connection_header".to_string());
            }
            have_conn = true;
        } else {
            return Err("unknown_header".to_string());
        }
    }
    if !have_id {
        return Err("missing_request_id".to_string());
    }
    if !have_host {
        return Err("missing_host".to_string());
    }
    if !have_cl {
        return Err("missing_content_length".to_string());
    }
    let body = &data[header_len..];
    let cl = declared_cl.unwrap_or(0);
    if cl != body.len() {
        return Err("content_length_mismatch".to_string());
    }
    if cl < 1 || cl > MAX_BODY {
        return Err("invalid_body_length".to_string());
    }
    let expected = format!("PQPROBE {}", request_id);
    if body != expected.as_bytes() {
        return Err("request_id_body_mismatch".to_string());
    }
    Ok(request_id)
}

fn resolve_addr(host: &str, port: &str) -> Result<Vec<std::net::SocketAddr>, String> {
    let parsed_port: u16 = port.parse().map_err(|_| "invalid_port".to_string())?;
    (host, parsed_port)
        .to_socket_addrs()
        .map(|it| it.collect())
        .map_err(|e| format!("resolve_failed: {}", e))
}

fn run_client(rid: &str, timeout_ms: u64) -> i32 {
    let host = env_or("PQ_HOST", "127.0.0.1");
    let port = env_or("PQ_PORT", "19443");
    let server_name_str = env_or("PQ_SERVER_NAME", "localhost");
    let ca_file = env_or("PQ_CLIENT_CA", "/fixtures/certs/ca.crt");
    let groups_spec = env_or("PQ_CLIENT_GROUPS", "X25519MLKEM768");
    let timeout = Duration::from_millis(timeout_ms);

    let provider = match provider_with_groups(&groups_spec) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("rustls client config error: {}", e);
            emit_error("client", Some(rid), "config", "invalid_group_list");
            return 2;
        }
    };
    let ca_pem = match fs::read(&ca_file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("rustls client CA read error: {}", e);
            emit_error("client", Some(rid), "config", "ca_load_failed");
            return 2;
        }
    };
    let mut roots = RootCertStore::empty();
    let mut reader = BufReader::new(&ca_pem[..]);
    let mut added = 0usize;
    for cert in rustls_pemfile::certs(&mut reader) {
        if let Ok(cert) = cert {
            if roots.add(cert).is_ok() {
                added += 1;
            }
        }
    }
    if added == 0 {
        emit_error("client", Some(rid), "config", "ca_load_failed");
        return 2;
    }
    let builder = match ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
    {
        Ok(b) => b,
        Err(e) => {
            eprintln!("rustls client protocol config error: {}", e);
            emit_error("client", Some(rid), "config", "tls_config_failed");
            return 2;
        }
    };
    let config = builder.with_root_certificates(roots).with_no_client_auth();
    let server_name = match ServerName::try_from(server_name_str.clone()) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("rustls client server name error: {}", e);
            emit_error("client", Some(rid), "config", "server_name_failed");
            return 2;
        }
    };
    let mut conn = match ClientConnection::new(Arc::new(config), server_name) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("rustls client connection error: {}", e);
            emit_error("client", Some(rid), "config", "tls_config_failed");
            return 2;
        }
    };
    let addrs = match resolve_addr(&host, &port) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("rustls client address error: {}", e);
            emit_error("client", Some(rid), "tcp_connect", "connect_failed");
            return 3;
        }
    };
    let sock = match addrs
        .iter()
        .find_map(|addr| TcpStream::connect_timeout(addr, timeout).ok())
    {
        Some(s) => s,
        None => {
            emit_error("client", Some(rid), "tcp_connect", "connect_failed");
            return 3;
        }
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    let mut sock = sock;

    let mut steps = 0;
    while conn.is_handshaking() {
        steps += 1;
        if steps > 64 {
            eprintln!("rustls client handshake step limit reached");
            emit_error("client", Some(rid), "handshake", "handshake_failed");
            return 4;
        }
        if let Err(e) = conn.complete_io(&mut sock) {
            eprintln!("rustls client handshake failed: {}", e);
            emit_error("client", Some(rid), "handshake", "handshake_failed");
            return 4;
        }
    }
    let version = version_name(conn.protocol_version());
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        emit_error("client", Some(rid), "observe", "unexpected_tls_version");
        return 5;
    }
    let group = match conn.negotiated_key_exchange_group() {
        Some(g) => group_name(g),
        None => {
            emit_error("client", Some(rid), "observe", "group_observation_failed");
            return 5;
        }
    };

    let body = format!("PQPROBE {}", rid);
    let req = format!(
        "POST /probe HTTP/1.1\r\nHost: {}\r\nX-Request-ID: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        server_name_str,
        rid,
        body.len(),
        body
    );
    let mut stream = StreamOwned::new(conn, sock);
    if let Err(e) = stream.write_all(req.as_bytes()).and_then(|_| stream.flush()) {
        eprintln!("rustls client write failed: {}", e);
        emit_error("client", Some(rid), "request", "write_failed");
        return 6;
    }
    let (data, header_len) = match read_http(&mut stream) {
        Ok(v) => v,
        Err(_) => {
            emit_error("client", Some(rid), "response", "absent_or_malformed_response");
            return 7;
        }
    };
    let (status, resp_body) = match parse_response(&data, header_len) {
        Ok(v) => v,
        Err(reason) => {
            emit_error("client", Some(rid), "response", &reason);
            return 7;
        }
    };
    if status != 200 {
        emit_error(
            "client",
            Some(rid),
            "response",
            &format!("http_status_{}", status),
        );
        return 8;
    }
    if resp_body != body.as_bytes() {
        emit_error("client", Some(rid), "response", "body_echo_mismatch");
        return 9;
    }
    let oid = match new_uuid() {
        Ok(v) => v,
        Err(_) => {
            emit_error("client", Some(rid), "observe", "observation_id_failed");
            return 5;
        }
    };
    emit_observation("client", rid, &oid, &version, &group);
    let _ = stream.conn.send_close_notify();
    let _ = stream.flush();
    0
}

fn run_server(rid: &str, timeout_ms: u64) -> i32 {
    let bind = env_or("PQ_BIND", "127.0.0.1");
    let port = env_or("PQ_PORT", "19443");
    let cert_file = env_or("PQ_SERVER_CERT", "/fixtures/certs/server.crt");
    let key_file = env_or("PQ_SERVER_KEY", "/fixtures/certs/server.key");
    let groups_spec = env_or("PQ_SERVER_GROUPS", "X25519MLKEM768");
    let timeout = Duration::from_millis(timeout_ms);

    let provider = match provider_with_groups(&groups_spec) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("rustls server config error: {}", e);
            emit_error("server", Some(rid), "config", "invalid_group_list");
            return 2;
        }
    };
    let cert_pem = match fs::read(&cert_file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("rustls server cert read error: {}", e);
            emit_error("server", Some(rid), "config", "cert_load_failed");
            return 2;
        }
    };
    let key_pem = match fs::read(&key_file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("rustls server key read error: {}", e);
            emit_error("server", Some(rid), "config", "cert_load_failed");
            return 2;
        }
    };
    let mut cert_reader = BufReader::new(&cert_pem[..]);
    let certs: Vec<_> = match rustls_pemfile::certs(&mut cert_reader).collect() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("rustls server cert parse error: {}", e);
            emit_error("server", Some(rid), "config", "cert_load_failed");
            return 2;
        }
    };
    if certs.is_empty() {
        emit_error("server", Some(rid), "config", "cert_load_failed");
        return 2;
    }
    let mut key_reader = BufReader::new(&key_pem[..]);
    let key = match rustls_pemfile::private_key(&mut key_reader) {
        Ok(Some(k)) => k,
        Ok(None) => {
            emit_error("server", Some(rid), "config", "cert_load_failed");
            return 2;
        }
        Err(e) => {
            eprintln!("rustls server key parse error: {}", e);
            emit_error("server", Some(rid), "config", "cert_load_failed");
            return 2;
        }
    };
    let builder = match ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
    {
        Ok(b) => b,
        Err(e) => {
            eprintln!("rustls server protocol config error: {}", e);
            emit_error("server", Some(rid), "config", "tls_config_failed");
            return 2;
        }
    };
    let mut config = match builder.with_no_client_auth().with_single_cert(certs, key) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("rustls server certificate error: {}", e);
            emit_error("server", Some(rid), "config", "cert_load_failed");
            return 2;
        }
    };
    config.send_tls13_tickets = 0;

    let parsed_port: u16 = match port.parse() {
        Ok(p) => p,
        Err(_) => {
            emit_error("server", Some(rid), "config", "invalid_port");
            return 2;
        }
    };
    let listener = match TcpListener::bind((bind.as_str(), parsed_port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("rustls server listen error: {}", e);
            emit_error("server", Some(rid), "listen", "listen_failed");
            return 3;
        }
    };
    if listener.set_nonblocking(true).is_err() {
        emit_error("server", Some(rid), "listen", "listen_failed");
        return 3;
    }
    let deadline = Instant::now() + timeout;
    let sock = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    emit_error("server", Some(rid), "accept", "accept_timeout");
                    return 3;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                eprintln!("rustls server accept error: {}", e);
                emit_error("server", Some(rid), "accept", "accept_failed");
                return 3;
            }
        }
    };
    let _ = sock.set_nonblocking(false);
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    let mut sock = sock;
    let mut conn = match ServerConnection::new(Arc::new(config)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("rustls server connection error: {}", e);
            emit_error("server", Some(rid), "handshake", "handshake_failed");
            return 4;
        }
    };
    let mut steps = 0;
    while conn.is_handshaking() {
        steps += 1;
        if steps > 64 {
            emit_error("server", Some(rid), "handshake", "handshake_failed");
            return 4;
        }
        if let Err(e) = conn.complete_io(&mut sock) {
            eprintln!("rustls server handshake failed: {}", e);
            emit_error("server", Some(rid), "handshake", "handshake_failed");
            return 4;
        }
    }
    let version = version_name(conn.protocol_version());
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        emit_error("server", Some(rid), "observe", "unexpected_tls_version");
        return 5;
    }
    let group = match conn.negotiated_key_exchange_group() {
        Some(g) => group_name(g),
        None => {
            emit_error("server", Some(rid), "observe", "group_observation_failed");
            return 5;
        }
    };

    let mut stream = StreamOwned::new(conn, sock);
    let (data, header_len) = match read_http(&mut stream) {
        Ok(v) => v,
        Err(_) => {
            emit_error("server", Some(rid), "request", "absent_or_malformed_request");
            return 6;
        }
    };
    let req_id = match parse_request(&data, header_len) {
        Ok(v) => v,
        Err(reason) => {
            let _ = stream.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            let _ = stream.flush();
            emit_error("server", Some(rid), "request", &reason);
            return 6;
        }
    };
    let oid = match new_uuid() {
        Ok(v) => v,
        Err(_) => {
            emit_error("server", Some(&req_id), "observe", "observation_id_failed");
            return 5;
        }
    };
    emit_observation("server", &req_id, &oid, &version, &group);
    let body = &data[header_len..];
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut resp = head.into_bytes();
    resp.extend_from_slice(body);
    if let Err(e) = stream.write_all(&resp).and_then(|_| stream.flush()) {
        eprintln!("rustls server write failed: {}", e);
        return 7;
    }
    let _ = stream.conn.send_close_notify();
    let _ = stream.flush();
    0
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().skip(1).any(|a| a == "--version") {
        println!(
            "rustls-peer {} (rustls {}, aws-lc-rs {}, rustls-pemfile {})",
            env!("CARGO_PKG_VERSION"),
            env!("PIN_RUSTLS_VERSION"),
            env!("PIN_AWS_LC_RS_VERSION"),
            env!("PIN_RUSTLS_PEMFILE_VERSION")
        );
        return;
    }
    let role = match args.get(1).map(|s| s.as_str()) {
        Some("client") => "client",
        Some("server") => "server",
        _ => {
            eprintln!("usage: {} client|server|--version", args[0]);
            process::exit(2);
        }
    };
    let rid = env_or("PQ_REQUEST_ID", "");
    if !valid_uuid(&rid) {
        let reason = if rid.is_empty() {
            "missing_request_id"
        } else {
            "invalid_request_id"
        };
        emit_error(role, if rid.is_empty() { None } else { Some(&rid) }, "config", reason);
        process::exit(2);
    }
    let timeout_ms = timeout_ms();
    let code = if role == "client" {
        run_client(&rid, timeout_ms)
    } else {
        run_server(&rid, timeout_ms)
    };
    process::exit(code);
}
