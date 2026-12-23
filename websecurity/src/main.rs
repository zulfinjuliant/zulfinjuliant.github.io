//! WebSecurity — background security monitor for https://zulfinjuliant.github.io.
//! Rust scanner + WAF/rate-limit server on 127.0.0.1:8080, React dashboard on /.
//! Build/run: cargo run --release        Serve + scan every 60s in background.
//!              cargo run --release -- --once   One scan, JSON to stdout (for CI/cron).

use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TARGET: &str = "https://zulfinjuliant.github.io/";
const PORT: u16 = 8080;
const SCAN_EVERY_SECS: u64 = 60;

const MAX_REQUEST: usize = 8192;
const MAX_CONCURRENT: usize = 64;
const RATE_LIMIT: usize = 60;
const RATE_WINDOW: Duration = Duration::from_secs(10);
const BAN_STRIKES: u32 = 3;
const BAN_DURATION: Duration = Duration::from_secs(600);

// (name, lowercase key)
const HEADERS: [(&str, &str); 6] = [
    ("Content-Security-Policy", "content-security-policy"),
    ("X-Frame-Options", "x-frame-options"),
    ("X-Content-Type-Options", "x-content-type-options"),
    ("Strict-Transport-Security", "strict-transport-security"),
    ("Referrer-Policy", "referrer-policy"),
    ("Permissions-Policy", "permissions-policy"),
];

// On every response. CSP itself is per-route (nonce for the dashboard, 'none' elsewhere).
const RESPONSE_HEADERS: &str = "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nPermissions-Policy: camera=(), microphone=(), geolocation=()\r\n";
const STRICT_CSP: &str = "Content-Security-Policy: default-src 'none'; sandbox\r\n";

// Lowercase substrings that mark an attack attempt in the decoded URL.
const ATTACK_PATTERNS: &[&str] = &[
    "<script", "javascript:", "onerror=", "onclick=", "<iframe", "<svg", "<img", "alert(",
    "document.cookie", "eval(", "union select", "select * from", "' or '", "or 1=1",
    "drop table", "information_schema", "xp_cmdshell", "load_file", "into outfile",
    "sleep(", "benchmark(", "/etc/passwd", "../", "..\\",
];

// Paths that must never be served by this static dashboard.
const SENSITIVE_PATHS: &[&str] = &[
    "/.env", "/.git", "/.svn", "/.aws", "/.ssh", "/wp-", "/phpmyadmin", "/backup",
    "/.bak", "config.php", "/.ds_store", ".php",
];

// Known offensive scanner / brute-force user agents.
const SCANNER_UAS: &[&str] = &[
    "sqlmap", "nikto", "nmap", "masscan", "zgrab", "hydra", "dirbuster", "gobuster",
    "wfuzz", "nuclei", "openvas", "nessus",
];

#[derive(Clone, Serialize)]
struct HeaderCheck {
    name: &'static str,
    present: bool,
    value: Option<String>,
}

#[derive(Clone, Serialize)]
struct Report {
    target: String,
    reachable: bool,
    status_code: Option<u16>,
    https: bool,
    score: u8,
    total: u8,
    headers: Vec<HeaderCheck>,
    scanned_at_ms: u64,
    error: Option<String>,
}

#[derive(Clone, Serialize)]
struct Event {
    at_ms: u64,
    ip: String,
    reason: String,
    path: String,
}

#[derive(Clone, Serialize)]
struct Defense {
    blocked: u64,
    rate_limited: u64,
    banned_total: u64,
    banned_now: usize,
    events: Vec<Event>,
}

#[derive(Serialize)]
struct ApiResponse {
    #[serde(flatten)]
    scan: Report,
    defense: Defense,
}

struct Guard {
    hits: HashMap<String, VecDeque<Instant>>,
    strikes: HashMap<String, (u32, Instant)>,
    banned_until: HashMap<String, Instant>,
    events: VecDeque<Event>,
    blocked: u64,
    rate_limited: u64,
    banned_total: u64,
}

impl Guard {
    fn new() -> Self {
        Self {
            hits: HashMap::new(),
            strikes: HashMap::new(),
            banned_until: HashMap::new(),
            events: VecDeque::new(),
            blocked: 0,
            rate_limited: 0,
            banned_total: 0,
        }
    }

    fn is_banned(&mut self, ip: &str) -> bool {
        match self.banned_until.get(ip).copied() {
            Some(until) if until > Instant::now() => true,
            Some(_) => {
                self.banned_until.remove(ip);
                false
            }
            None => false,
        }
    }

    fn log(&mut self, ip: &str, reason: &str, path: &str) {
        let safe: String = path.chars().filter(|c| !c.is_control()).take(200).collect();
        eprintln!("[block] {} {} {} {}", now_ms(), ip, reason, safe);
        self.events.push_back(Event {
            at_ms: now_ms(),
            ip: ip.to_string(),
            reason: reason.to_string(),
            path: safe,
        });
        while self.events.len() > 50 {
            self.events.pop_front();
        }
    }

    // One WAF violation = one strike; BAN_STRIKES strikes ban the IP.
    // Strikes older than BAN_DURATION expire, so the map cannot grow without bound.
    fn strike(&mut self, ip: &str, reason: &str, path: &str) {
        self.blocked += 1;
        self.log(ip, reason, path);
        let now = Instant::now();
        let entry = self.strikes.entry(ip.to_string()).or_insert((0, now));
        if now.duration_since(entry.1) > BAN_DURATION {
            *entry = (0, now);
        }
        entry.0 += 1;
        let strikes = entry.0;
        if strikes >= BAN_STRIKES {
            self.banned_until.insert(ip.to_string(), now + BAN_DURATION);
            self.banned_total += 1;
            self.strikes.remove(ip);
        }
    }

    fn rate_ok(&mut self, ip: &str) -> bool {
        let now = Instant::now();
        let cutoff = now - RATE_WINDOW;
        let queue = self.hits.entry(ip.to_string()).or_default();
        while matches!(queue.front(), Some(t) if *t < cutoff) {
            queue.pop_front();
        }
        queue.push_back(now);
        if self.hits.len() > 1024 {
            self.hits.retain(|_, q| !q.is_empty());
            self.strikes.retain(|k, _| self.hits.contains_key(k));
        }
        queue.len() <= RATE_LIMIT
    }

    fn snapshot(&self) -> Defense {
        let now = Instant::now();
        Defense {
            blocked: self.blocked,
            rate_limited: self.rate_limited,
            banned_total: self.banned_total,
            banned_now: self.banned_until.values().filter(|&&u| u > now).count(),
            events: self.events.iter().rev().take(20).cloned().collect(),
        }
    }
}

struct App {
    report: Mutex<Report>,
    guard: Mutex<Guard>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(0);

// SplitMix64 over time ns + pid + counter: fresh CSP nonce per dashboard response.
fn nonce() -> String {
    let mut x = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ (u64::from(std::process::id())).wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ NONCE_COUNTER.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::SeqCst);
    let mut next = move || {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    format!("{:016x}{:016x}", next(), next())
}

fn scan() -> Report {
    let mut headers: Vec<HeaderCheck> = HEADERS
        .map(|(name, _)| HeaderCheck {
            name,
            present: false,
            value: None,
        })
        .to_vec();

    let mut report = Report {
        target: TARGET.to_string(),
        reachable: false,
        status_code: None,
        https: TARGET.starts_with("https://"),
        score: 0,
        total: headers.len() as u8,
        headers,
        scanned_at_ms: now_ms(),
        error: None,
    };

    // Target is a compile-time constant, never user input: no SSRF surface.
    let request = ureq::get(TARGET)
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(10))
        .timeout_write(Duration::from_secs(10))
        .max_redirects(5);
    match request.call() {
        Ok(resp) => {
            report.reachable = true;
            report.status_code = Some(resp.status().as_u16());
            let mut score: u8 = 0;
            for h in &mut report.headers {
                if let Some(v) = resp.header(h.name) {
                    h.present = true;
                    h.value = Some(v.to_string());
                    score += 1;
                }
            }
            report.score = score;
        }
        Err(e) => report.error = Some(e.to_string()),
    }
    report
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => out.push(b),
                    Err(_) => out.push(b'%'),
                }
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Returns why a request is hostile, or None if it looks benign.
/// Input must already be URL-decoded (twice) and lowercased.
fn waf_violation(path_lower: &str, ua_lower: &str) -> Option<&'static str> {
    if ua_lower.is_empty() {
        return Some("missing user-agent");
    }
    if SCANNER_UAS.iter().any(|s| ua_lower.contains(s)) {
        return Some("scanner user-agent");
    }
    if SENSITIVE_PATHS.iter().any(|s| path_lower.contains(s)) {
        return Some("sensitive path");
    }
    if path_lower.contains('\0') {
        return Some("null byte");
    }
    if ATTACK_PATTERNS.iter().any(|p| path_lower.contains(p)) {
        return Some("attack pattern");
    }
    None
}

fn header_value(text: &str, name: &str) -> String {
    text.lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_string())
        })
        .unwrap_or_default()
}

fn respond(
    stream: &mut std::net::TcpStream,
    code: &str,
    ctype: &str,
    body: &str,
    extra: &str,
    head_only: bool,
) {
    let head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}{}\r\n",
        code,
        ctype,
        body.len(),
        extra,
        RESPONSE_HEADERS
    );
    let _ = stream.write_all(head.as_bytes());
    if !head_only {
        let _ = stream.write_all(body.as_bytes());
    }
    let _ = stream.flush();
}

fn strike(app: &App, ip: &str, reason: &str, path: &str) {
    app.guard
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .strike(ip, reason, path);
}

fn handle(mut stream: std::net::TcpStream, app: Arc<App>, active: Arc<AtomicUsize>) {
    if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONCURRENT {
        respond(&mut stream, "503 Service Unavailable", "text/plain", "busy", STRICT_CSP, false);
        active.fetch_sub(1, Ordering::SeqCst);
        return;
    }
    handle_inner(&mut stream, &app);
    active.fetch_sub(1, Ordering::SeqCst);
}

fn handle_inner(stream: &mut std::net::TcpStream, app: &App) {
    let ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_default();

    {
        let mut guard = app.guard.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_banned(&ip) {
            drop(guard);
            respond(stream, "403 Forbidden", "text/plain", "forbidden", STRICT_CSP, false);
            return;
        }
    }

    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    // Read headers only, capped: oversized/no-terminator = malformed or slowloris probe.
    let mut raw: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 1024];
    let mut complete = false;
    let mut oversize = false;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > MAX_REQUEST {
                    oversize = true;
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if raw.ends_with(&[13, 10, 13, 10]) || raw.ends_with(&[10, 10]) {
                    complete = true;
                    break;
                }
                if raw.len() >= MAX_REQUEST {
                    oversize = true;
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if oversize || !complete || raw.is_empty() {
        strike(app, &ip, "oversized/malformed request", "");
        respond(stream, "431 Request Header Fields Too Large", "text/plain", "too large", STRICT_CSP, false);
        return;
    }

    let text = String::from_utf8_lossy(&raw);
    let mut parts = text.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    let head_only = method == "HEAD";
    if method != "GET" && !head_only {
        strike(app, &ip, "method not allowed", raw_target);
        respond(stream, "405 Method Not Allowed", "text/plain", "method not allowed", STRICT_CSP, false);
        return;
    }

    let path_only = raw_target.split('?').next().unwrap_or("/");
    // Inspect path AND query string: attacks hide in ?q=... (previously stripped before the WAF).
    // Decode twice so %252e%252e style double-encoding cannot slip past.
    let decoded = url_decode(&url_decode(raw_target)).to_lowercase();
    let ua = header_value(&text, "user-agent").to_lowercase();
    if let Some(reason) = waf_violation(&decoded, &ua) {
        strike(app, &ip, reason, &decoded);
        respond(stream, "403 Forbidden", "text/plain", "forbidden", STRICT_CSP, head_only);
        return;
    }

    {
        let mut guard = app.guard.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.rate_ok(&ip) {
            guard.rate_limited += 1;
            guard.log(&ip, "rate limit exceeded", &decoded);
            drop(guard);
            respond(stream, "429 Too Many Requests", "text/plain", "slow down", "Retry-After: 10\r\nContent-Security-Policy: default-src 'none'; sandbox\r\n", head_only);
            return;
        }
    }

    // 'unsafe-eval' stays: the Tailwind browser bundle may compile via eval. Inline scripts need the nonce.
    let (code, body, ctype, extra): (&str, String, &str, String) = match path_only {
        "/" | "/index.html" => {
            let n = nonce();
            let csp = format!("Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{}' 'unsafe-eval' https://unpkg.com https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'\r\n", n);
            ("200 OK", HTML.replace("__WS_NONCE__", &n), "text/html; charset=utf-8", csp)
        }
        "/api/report" => {
            let report = app
                .report
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let defense = app
                .guard
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .snapshot();
            let body = serde_json::to_string(&ApiResponse { scan: report, defense })
                .unwrap_or_else(|_| "{}".to_string());
            ("200 OK", body, "application/json", "Cache-Control: no-store\r\nX-Robots-Tag: noindex\r\nContent-Security-Policy: default-src 'none'; sandbox\r\n".to_string())
        }
        _ => ("404 Not Found", "not found".to_string(), "text/plain", STRICT_CSP.to_string()),
    };
    respond(stream, code, ctype, &body, &extra, head_only);
}

const HTML: &str = include_str!("../index.html");

fn run_server(app: Arc<App>) -> std::io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", PORT))?;
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let app = Arc::clone(&app);
        let active = Arc::clone(&active);
        thread::spawn(move || handle(stream, app, active));
    }
    Ok(())
}

fn start_scanner(report: Arc<Mutex<Report>>) {
    thread::spawn(move || loop {
        let fresh = scan();
        if let Ok(mut cur) = report.lock() {
            *cur = fresh;
        }
        thread::sleep(Duration::from_secs(SCAN_EVERY_SECS));
    });
}

fn main() {
    if std::env::args().any(|a| a == "--once") {
        let report = scan();
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
        std::process::exit(if report.reachable { 0 } else { 1 });
    }

    let report = Arc::new(Mutex::new(scan()));
    start_scanner(Arc::clone(&report));
    let app = Arc::new(App {
        report,
        guard: Mutex::new(Guard::new()),
    });
    run_server(app).expect("websecurity server");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_attacks_and_scanners() {
        let ua = "Mozilla/5.0";
        assert!(waf_violation("/?q=<script>alert(1)</script>", ua).is_some());
        assert!(waf_violation("/index.php?id=1 union select password", ua).is_some());
        assert!(waf_violation("/.env", ua).is_some());
        assert!(waf_violation("/wp-login.php", ua).is_some());
        assert!(waf_violation("/", "sqlmap/1.7").is_some());
        assert!(waf_violation("/", "").is_some());
        assert!(waf_violation("/", ua).is_none());
        assert!(waf_violation("/api/report", ua).is_none());
    }

    #[test]
    fn query_string_is_inspected() {
        // The handler decodes the full target (path + query), so encoded payloads in ?q= must be caught.
        let target = "/?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E";
        let decoded = url_decode(&url_decode(target)).to_lowercase();
        assert!(waf_violation(&decoded, "Mozilla/5.0").is_some());
    }

    #[test]
    fn nonces_are_unique_hex() {
        let (a, b) = (nonce(), nonce());
        assert_ne!(a, b);
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn double_encoding_does_not_bypass() {
        let decoded = url_decode(&url_decode("%252e%252e%252fetc%252fpasswd")).to_lowercase();
        assert!(waf_violation(&decoded, "Mozilla/5.0").is_some());
        assert_eq!(url_decode("a+b%20c"), "a b c");
    }

    #[test]
    fn rate_limit_and_ban() {
        let mut guard = Guard::new();
        for _ in 0..RATE_LIMIT {
            assert!(guard.rate_ok("1.2.3.4"));
        }
        assert!(!guard.rate_ok("1.2.3.4"));
        for _ in 0..BAN_STRIKES {
            guard.strike("9.9.9.9", "attack pattern", "/x");
        }
        assert!(guard.is_banned("9.9.9.9"));
        assert_eq!(guard.snapshot().banned_now, 1);
    }
}
