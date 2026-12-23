// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
//! Bulk HTTP/1.1 fetcher with keep-alive, used for probing and content
//! discovery. It only fetches and measures; deciding what is interesting is
//! the job of the Python side, so both engines share one set of rules.
//!
//! It is a deliberate guest: per-host limits, back-off on 429/503 and an early
//! stop for hosts that do not answer at all.

use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{OnceCell, Semaphore};
use tokio::time::timeout;

use crate::args::Args;
use crate::tls::{describe, Tls};
use crate::util::{fnv1a, html_title, printable, socket_budget, stdin_lines, Out, Rate};

const MAX_HEAD: usize = 128 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct Url {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Bytes that must never reach the request line unescaped. This is what keeps
/// a crafted path or redirect from injecting headers.
fn escape_path(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if (0x21..0x7f).contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl Url {
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        let (scheme, rest) = raw.split_once("://")?;
        let tls = match scheme.to_ascii_lowercase().as_str() {
            "http" => false,
            "https" => true,
            _ => return None,
        };
        let cut = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(cut);
        let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, after) = v6.split_once(']')?;
            h.parse::<std::net::Ipv6Addr>().ok()?;
            (format!("[{h}]"), after.strip_prefix(':'))
        } else {
            let (h, p) = authority.split_once(':').map_or((authority, None), |(h, p)| (h, Some(p)));
            (h.to_ascii_lowercase(), p)
        };
        let valid = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'[' | b']' | b':');
        if host.is_empty() || host.len() > 253 || !host.bytes().all(valid) {
            return None;
        }
        let port = match port {
            Some(p) if !p.is_empty() => p.parse().ok().filter(|&p| p != 0)?,
            _ => {
                if tls {
                    443
                } else {
                    80
                }
            }
        };
        let tail = tail.split('#').next().unwrap_or("");
        let path = if tail.starts_with('/') { escape_path(tail) } else { format!("/{}", escape_path(tail)) };
        Some(Self { tls, host, port, path })
    }

    fn authority(&self) -> String {
        if self.port == if self.tls { 443 } else { 80 } {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn text(&self) -> String {
        format!("{}://{}{}", if self.tls { "https" } else { "http" }, self.authority(), self.path)
    }

    /// Resolves a Location header against this URL.
    pub fn join(&self, loc: &str) -> Option<Self> {
        let loc = loc.trim();
        let base = |path: String| Some(Self { path, ..self.clone() });
        if loc.contains("://") && loc.find("://") < loc.find(['/', '?', '#']).or(Some(usize::MAX)) {
            return Self::parse(loc);
        }
        if let Some(rest) = loc.strip_prefix("//") {
            return Self::parse(&format!("{}://{rest}", if self.tls { "https" } else { "http" }));
        }
        let loc = loc.split('#').next().unwrap_or("");
        let own = self.path.split('?').next().unwrap_or("/");
        if loc.is_empty() {
            return base(self.path.clone());
        }
        if loc.starts_with('?') {
            return base(format!("{own}{}", escape_path(loc)));
        }
        let (path, query) = loc.split_once('?').map_or((loc, None), |(p, q)| (p, Some(q)));
        let merged = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("{}/{path}", own.rsplit_once('/').map_or("", |(d, _)| d))
        };
        let mut parts: Vec<&str> = Vec::new();
        for seg in merged.split('/').skip(1) {
            match seg {
                "." => {}
                ".." => drop(parts.pop()),
                s => parts.push(s),
            }
        }
        if matches!(merged.rsplit('/').next(), Some("." | "..")) {
            parts.push("");
        }
        let mut out = escape_path(&format!("/{}", parts.join("/")));
        if let Some(q) = query {
            out.push('?');
            out.push_str(&escape_path(q));
        }
        base(out)
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

struct Conn {
    io: Box<dyn Io>,
    buf: Vec<u8>,
    ip: Option<IpAddr>,
    tls: Option<String>,
    cipher: Option<String>,
    used: bool,
}

struct Reply {
    version: u8,
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    truncated: bool,
    reusable: bool,
}

/// Failure class (machine readable) plus detail.
type Fail = (&'static str, String);

impl Conn {
    async fn fill(&mut self) -> Result<usize, Fail> {
        let mut chunk = [0u8; 16 * 1024];
        let n = self.io.read(&mut chunk).await.map_err(|e| ("reset", e.to_string()))?;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n)
    }

    async fn line(&mut self) -> Result<Vec<u8>, Fail> {
        loop {
            if let Some(at) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=at).collect();
                while matches!(line.last(), Some(b'\n' | b'\r')) {
                    line.pop();
                }
                return Ok(line);
            }
            if self.buf.len() > MAX_HEAD {
                return Err(("protocol", "line too long".into()));
            }
            if self.fill().await? == 0 {
                return Err(("reset", "connection closed early".into()));
            }
        }
    }

    /// Moves up to `n` bytes into `body`; false means the peer closed first.
    async fn take(&mut self, n: usize, body: &mut Vec<u8>) -> Result<bool, Fail> {
        let mut left = n;
        while left > 0 {
            if self.buf.is_empty() && self.fill().await? == 0 {
                return Ok(false);
            }
            let k = left.min(self.buf.len());
            body.extend(self.buf.drain(..k));
            left -= k;
        }
        Ok(true)
    }

    async fn reply(&mut self, head_only: bool, max_body: usize) -> Result<Reply, Fail> {
        let (version, status, headers) = loop {
            let mut slots = [httparse::EMPTY_HEADER; 128];
            let mut parsed = httparse::Response::new(&mut slots);
            let mut config = httparse::ParserConfig::default();
            config
                .allow_spaces_after_header_name_in_responses(true)
                .allow_obsolete_multiline_headers_in_responses(true)
                .ignore_invalid_headers_in_responses(true);
            match config.parse_response(&mut parsed, &self.buf) {
                Ok(httparse::Status::Complete(n)) => {
                    let head = (
                        parsed.version.unwrap_or(1),
                        parsed.code.unwrap_or(0),
                        parsed
                            .headers
                            .iter()
                            .map(|h| (h.name.to_ascii_lowercase(), printable(h.value, 8192)))
                            .collect::<Vec<_>>(),
                    );
                    self.buf.drain(..n);
                    if (100..200).contains(&head.1) && head.1 != 101 {
                        continue;
                    }
                    break head;
                }
                Ok(httparse::Status::Partial) if self.buf.len() > MAX_HEAD => {
                    return Err(("protocol", "header too large".into()))
                }
                Ok(httparse::Status::Partial) => {
                    if self.fill().await? == 0 {
                        return Err(("reset", "closed before a full response".into()));
                    }
                }
                Err(e) => return Err(("protocol", e.to_string())),
            }
        };
        let get = |name: &str| headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
        let has_token =
            |name: &str, token: &str| get(name).is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)));
        let mut reusable = if version == 0 { has_token("connection", "keep-alive") } else { !has_token("connection", "close") };
        let (mut body, mut truncated) = (Vec::new(), false);
        if !head_only && !matches!(status, 101 | 204 | 304) {
            if has_token("transfer-encoding", "chunked") {
                loop {
                    let line = self.line().await?;
                    let size = String::from_utf8_lossy(&line);
                    let size = size.split(';').next().unwrap_or("").trim().to_string();
                    let size = usize::from_str_radix(&size, 16).map_err(|_| ("protocol", format!("bad chunk size '{size}'")))?;
                    if size == 0 {
                        while !self.line().await.unwrap_or_default().is_empty() {}
                        break;
                    }
                    let room = max_body.saturating_sub(body.len());
                    let complete = self.take(size.min(room), &mut body).await?;
                    if !complete || size > room {
                        (truncated, reusable) = (size > room, false);
                        break;
                    }
                    self.line().await?;
                }
            } else if let Some(len) = get("content-length").and_then(|v| v.split(',').next()?.trim().parse::<usize>().ok()) {
                let complete = self.take(len.min(max_body), &mut body).await?;
                if len > max_body || !complete {
                    (truncated, reusable) = (len > max_body, false);
                }
            } else {
                reusable = false;
                truncated = self.take(max_body, &mut body).await?;
            }
            body = decompress(body, get("content-encoding").unwrap_or(""), max_body);
        }
        Ok(Reply { version, status, headers, body, truncated, reusable })
    }
}

/// Inflates with a hard output limit, so a compression bomb stays small.
fn decompress(data: Vec<u8>, encoding: &str, limit: usize) -> Vec<u8> {
    let limit = limit as u64;
    let mut out = Vec::new();
    match encoding.trim().to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => drop(flate2::read::MultiGzDecoder::new(&data[..]).take(limit).read_to_end(&mut out)),
        "deflate" => {
            if flate2::read::ZlibDecoder::new(&data[..]).take(limit).read_to_end(&mut out).is_err() || out.is_empty() {
                out.clear();
                drop(flate2::read::DeflateDecoder::new(&data[..]).take(limit).read_to_end(&mut out));
            }
        }
        _ => return data,
    }
    if out.is_empty() {
        data
    } else {
        out
    }
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() { T[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    out
}

#[derive(Clone)]
struct Proxy {
    host: String,
    port: u16,
    auth: Option<String>,
}

impl Proxy {
    fn parse(raw: &str) -> Result<Self, String> {
        let bad = || format!("unsupported proxy '{raw}' (only http:// proxies)");
        let rest = raw.trim_end_matches('/');
        let rest = match rest.split_once("://") {
            Some(("http", r)) => r,
            Some(_) => return Err(bad()),
            None => rest,
        };
        let (auth, addr) = rest.rsplit_once('@').map_or((None, rest), |(a, h)| (Some(base64(a.as_bytes())), h));
        let (host, port) = addr.rsplit_once(':').ok_or_else(bad)?;
        Ok(Self { host: host.to_string(), port: port.parse().map_err(|_| bad())?, auth })
    }
}

#[derive(Default)]
struct HostState {
    ok: AtomicU32,
    failed: AtomicU32,
    strikes: AtomicU32,
    resume: Mutex<Option<Instant>>,
    addrs: OnceCell<Vec<IpAddr>>,
}

#[derive(Deserialize)]
struct JobSpec {
    url: String,
    #[serde(default)]
    id: Option<serde_json::Value>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(default)]
    data: Option<String>,
}

#[derive(Serialize)]
struct Step {
    url: String,
    status: u16,
}

#[derive(Serialize, Default)]
struct Event {
    t: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<serde_json::Value>,
    url: String,
    #[serde(rename = "final")]
    final_url: String,
    status: u16,
    ver: &'static str,
    ms: u64,
    ip: Option<IpAddr>,
    len: usize,
    words: usize,
    lines: usize,
    hash: String,
    ctype: String,
    title: Option<String>,
    loc: Option<String>,
    headers: Vec<(String, String)>,
    chain: Vec<Step>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    trunc: bool,
    tls: Option<String>,
    cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    err: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    msg: Option<String>,
}

type PoolKey = (bool, String, u16, String);

struct Client {
    tls: Tls,
    pool: Mutex<HashMap<PoolKey, Vec<Conn>>>,
    hosts: Mutex<HashMap<String, Arc<HostState>>>,
    gates: Mutex<HashMap<String, Arc<Semaphore>>>,
    limit: Duration,
    connect_limit: Duration,
    max_body: usize,
    show_body: usize,
    follow: u32,
    scope: Vec<String>,
    headers: Vec<(String, String)>,
    agent: String,
    method: String,
    retries: u32,
    per_host: usize,
    rate: Rate,
    proxy_http: Option<Proxy>,
    proxy_https: Option<Proxy>,
    no_proxy: Vec<String>,
    done: AtomicU64,
}

fn header_safe(s: &str) -> String {
    s.chars().filter(|c| !matches!(c, '\r' | '\n' | '\0')).collect()
}

/// One entry of NO_PROXY: `*`, a name (with its subdomains), an address or a
/// network such as `10.0.0.0/8`.
fn bypasses(rule: &str, host: &str) -> bool {
    let rule = rule.trim_start_matches('*').trim_start_matches('.');
    if let (Some((net, bits)), Ok(ip)) = (rule.split_once('/'), host.parse::<Ipv4Addr>()) {
        return match (net.parse::<Ipv4Addr>(), bits.parse::<u32>()) {
            (Ok(net), Ok(bits @ 0..=32)) => (u32::from(net) ^ u32::from(ip)).checked_shr(32 - bits).unwrap_or(0) == 0,
            _ => false,
        };
    }
    rule.is_empty() || host.trim_matches(['[', ']']) == rule || host.ends_with(&format!(".{rule}"))
}

impl Client {
    fn state(&self, host: &str) -> Arc<HostState> {
        self.hosts.lock().unwrap().entry(host.to_string()).or_default().clone()
    }

    fn proxy_for(&self, url: &Url) -> Option<&Proxy> {
        if self.no_proxy.iter().any(|rule| bypasses(rule, &url.host)) {
            return None;
        }
        if url.tls {
            self.proxy_https.as_ref()
        } else {
            self.proxy_http.as_ref()
        }
    }

    async fn dial(&self, host: &str, port: u16) -> Result<(TcpStream, IpAddr), Fail> {
        let bare = host.trim_matches(['[', ']']);
        let state = self.state(host);
        let addrs = state
            .addrs
            .get_or_try_init(|| async {
                if let Ok(ip) = bare.parse::<IpAddr>() {
                    return Ok(vec![ip]);
                }
                let found = timeout(self.connect_limit, tokio::net::lookup_host((bare, port))).await;
                let mut ips: Vec<IpAddr> = match found {
                    Ok(Ok(it)) => it.map(|a| a.ip()).collect(),
                    Ok(Err(e)) => return Err(("dns", e.to_string())),
                    Err(_) => return Err(("dns", "lookup timed out".to_string())),
                };
                ips.sort_by_key(IpAddr::is_ipv6); // IPv4 first: broken IPv6 is common
                ips.dedup();
                Ok(ips)
            })
            .await?;
        let mut last: Fail = ("connect", "no address".into());
        for &ip in addrs.iter().take(4) {
            match timeout(self.connect_limit, TcpStream::connect(SocketAddr::new(ip, port))).await {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    return Ok((s, ip));
                }
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => last = ("refused", e.to_string()),
                Ok(Err(e)) => last = ("connect", e.to_string()),
                Err(_) => last = ("timeout", "connect timed out".into()),
            }
        }
        Err(last)
    }

    async fn open(&self, url: &Url, sni: &str) -> Result<Conn, Fail> {
        let fresh = |io: Box<dyn Io>, ip| Conn { io, buf: Vec::new(), ip, tls: None, cipher: None, used: false };
        let (tcp, ip) = match self.proxy_for(url) {
            Some(p) => {
                let (mut tcp, _) = self.dial(&p.host, p.port).await?;
                if url.tls {
                    let auth = p.auth.as_ref().map(|a| format!("Proxy-Authorization: Basic {a}\r\n")).unwrap_or_default();
                    let target = format!("{}:{}", url.host, url.port);
                    let hello = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n");
                    tcp.write_all(hello.as_bytes()).await.map_err(|e| ("proxy", e.to_string()))?;
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        let b = tcp.read_u8().await.map_err(|_| ("proxy", "proxy closed the connection".to_string()))?;
                        head.push(b);
                        if head.len() > 16_384 {
                            return Err(("proxy", "oversized proxy reply".into()));
                        }
                    }
                    let line = String::from_utf8_lossy(&head);
                    let first = line.lines().next().unwrap_or("");
                    if first.split_whitespace().nth(1) != Some("200") {
                        return Err(("proxy", printable(first.as_bytes(), 120)));
                    }
                }
                (tcp, None)
            }
            None => {
                let (tcp, ip) = self.dial(&url.host, url.port).await?;
                (tcp, Some(ip))
            }
        };
        if !url.tls {
            return Ok(fresh(Box::new(tcp), ip));
        }
        let stream = self.tls.connect(tcp, sni, self.connect_limit).await.map_err(|e| ("tls", e))?;
        let (version, cipher) = describe(&stream);
        let mut conn = fresh(Box::new(stream), ip);
        (conn.tls, conn.cipher) = (version, cipher);
        Ok(conn)
    }

    async fn once(
        &self,
        url: &Url,
        job: &JobSpec,
        method: &str,
    ) -> Result<(Reply, Option<IpAddr>, Option<String>, Option<String>), Fail> {
        let host = job.host.as_deref().map_or_else(|| url.authority(), header_safe);
        let sni = job.host.as_deref().unwrap_or(&url.host).split(':').next().unwrap_or("").to_string();
        let sni = if sni.is_empty() || url.host.starts_with('[') { url.host.clone() } else { sni };
        let mut path = url.path.clone();
        let mut extra = String::new();
        if let (false, Some(p)) = (url.tls, self.proxy_for(url)) {
            path = url.text();
            if let Some(a) = &p.auth {
                extra = format!("Proxy-Authorization: Basic {a}\r\n");
            }
        }
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {}\r\n", self.agent);
        let mut custom: Vec<(String, String)> = self.headers.clone();
        custom.extend(job.headers.iter().map(|(k, v)| (header_safe(k), header_safe(v))));
        if !custom.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept")) {
            req.push_str("Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\n");
        }
        req.push_str("Accept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n");
        for (k, v) in &custom {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str(&extra);
        let data = job.data.as_deref().unwrap_or("");
        if !data.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
            req.push_str(&format!("Content-Length: {}\r\n", data.len()));
        }
        req.push_str("\r\n");
        req.push_str(data);

        let key = (url.tls, url.host.clone(), url.port, sni.clone());
        loop {
            let pooled = self.pool.lock().unwrap().get_mut(&key).and_then(Vec::pop);
            let mut conn = match pooled {
                Some(c) => c,
                None => self.open(url, &sni).await?,
            };
            let reused = conn.used;
            conn.used = true;
            let work = async {
                conn.io.write_all(req.as_bytes()).await.map_err(|e| ("reset", e.to_string()))?;
                conn.io.flush().await.map_err(|e| ("reset", e.to_string()))?;
                conn.reply(method == "HEAD", self.max_body).await
            };
            match timeout(self.limit, work).await {
                Ok(Ok(reply)) => {
                    let (ip, tls, cipher) = (conn.ip, conn.tls.clone(), conn.cipher.clone());
                    if reply.reusable && conn.buf.is_empty() {
                        let mut pool = self.pool.lock().unwrap();
                        let idle = pool.entry(key).or_default();
                        if idle.len() < self.per_host {
                            idle.push(conn);
                        }
                    }
                    return Ok((reply, ip, tls, cipher));
                }
                // The server may have closed an idle connection: try a new one.
                Ok(Err(("reset", _))) if reused => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(("timeout", "no response in time".into())),
            }
        }
    }

    fn in_scope(&self, host: &str) -> bool {
        self.scope.is_empty() || self.scope.iter().any(|s| host == s || host.ends_with(&format!(".{s}")))
    }

    async fn attempt(
        &self,
        url: &Url,
        job: &JobSpec,
        method: &str,
    ) -> Result<(Reply, Option<IpAddr>, Option<String>, Option<String>), Fail> {
        let state = self.state(&url.host);
        let mut tries = 0;
        loop {
            if state.ok.load(Relaxed) == 0 && state.failed.load(Relaxed) >= 6 {
                return Err(("host_down", "host stopped answering, skipped".into()));
            }
            let pause = *state.resume.lock().unwrap();
            if let Some(until) = pause.filter(|t| *t > Instant::now()) {
                tokio::time::sleep_until(until.into()).await;
            }
            self.rate.wait().await;
            match self.once(url, job, method).await {
                Ok(r) => {
                    state.ok.fetch_add(1, Relaxed);
                    if matches!(r.0.status, 429 | 503) && tries < self.retries {
                        let hint = r.0.headers.iter().find(|(k, _)| k == "retry-after").and_then(|(_, v)| v.parse::<u64>().ok());
                        let strikes = state.strikes.fetch_add(1, Relaxed).min(4);
                        // A bare 503 is often a permanent page, so only 429 or an explicit hint waits.
                        if r.0.status == 429 || hint.is_some() {
                            let wait = Duration::from_secs(hint.unwrap_or(1 << strikes).min(20));
                            *state.resume.lock().unwrap() = Some(Instant::now() + wait);
                            tries += 1;
                            continue;
                        }
                    }
                    return Ok(r);
                }
                Err(e) => {
                    state.failed.fetch_add(1, Relaxed);
                    if tries >= self.retries || matches!(e.0, "dns" | "refused" | "tls" | "proxy") {
                        return Err(e);
                    }
                    tries += 1;
                }
            }
        }
    }

    async fn run_job(&self, job: JobSpec) -> Event {
        let method = header_safe(job.method.as_deref().unwrap_or(&self.method)).to_ascii_uppercase();
        let mut ev = Event { t: "http", id: job.id.clone(), url: job.url.clone(), ver: "", ..Event::default() };
        let Some(mut url) = Url::parse(&job.url) else {
            (ev.err, ev.msg) = (Some("bad_url"), Some("not an http(s) URL".into()));
            return ev;
        };
        let started = Instant::now();
        let gate =
            self.gates.lock().unwrap().entry(url.host.clone()).or_insert_with(|| Arc::new(Semaphore::new(self.per_host))).clone();
        let _permit = gate.acquire().await;
        loop {
            let result = self.attempt(&url, &job, &method).await;
            ev.final_url = url.text();
            ev.ms = started.elapsed().as_millis() as u64;
            let (reply, ip, tls, cipher) = match result {
                Ok(r) => r,
                Err((code, msg)) => {
                    (ev.err, ev.msg) = (Some(code), Some(printable(msg.as_bytes(), 200)));
                    return ev;
                }
            };
            let location = reply.headers.iter().find(|(k, _)| k == "location").map(|(_, v)| v.clone());
            if let (301 | 302 | 303 | 307 | 308, Some(loc)) = (reply.status, &location) {
                if (ev.chain.len() as u32) < self.follow {
                    if let Some(next) = url.join(loc).filter(|n| *n != url && self.in_scope(&n.host)) {
                        ev.chain.push(Step { url: url.text(), status: reply.status });
                        url = next;
                        continue;
                    }
                }
            }
            ev.status = reply.status;
            ev.ver = if reply.version == 0 { "1.0" } else { "1.1" };
            (ev.ip, ev.tls, ev.cipher, ev.trunc, ev.loc) = (ip, tls, cipher, reply.truncated, location);
            ev.len = reply.body.len();
            ev.words = reply.body.split(u8::is_ascii_whitespace).filter(|w| !w.is_empty()).count();
            ev.lines = reply.body.iter().filter(|&&b| b == b'\n').count();
            ev.hash = format!("{:016x}", fnv1a(&reply.body));
            ev.ctype = reply.headers.iter().find(|(k, _)| k == "content-type").map(|(_, v)| v.clone()).unwrap_or_default();
            let binary = reply.body.iter().take(512).any(|&b| b == 0);
            if !binary {
                let text = String::from_utf8_lossy(&reply.body);
                ev.title = html_title(&text);
                if self.show_body > 0 {
                    let mut cut = self.show_body.min(text.len());
                    while !text.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    ev.body = Some(text[..cut].to_string());
                }
            }
            ev.headers = reply.headers;
            return ev;
        }
    }
}

fn parse_job(line: &str) -> Result<JobSpec, String> {
    if line.starts_with('{') {
        return serde_json::from_str(line).map_err(|e| e.to_string());
    }
    let (method, url) = match line.split_once(' ') {
        Some((m, u)) if m.bytes().all(|b| b.is_ascii_uppercase()) => (Some(m.to_string()), u),
        _ => (None, line),
    };
    Ok(JobSpec { url: url.to_string(), id: None, method, host: None, headers: HashMap::new(), data: None })
}

pub async fn run(args: &Args, out: Out) -> Result<(), String> {
    let conc = socket_budget(args.num("concurrency", 40usize, 1, 2000)?);
    let ms = |key: &str, default: u64| args.num(key, default, 100, 300_000).map(Duration::from_millis);
    let proxy = |key: &str| args.get(key).filter(|s| !s.is_empty()).map(Proxy::parse).transpose();
    // Headers travel through a JSON option so values may contain any character.
    let headers: HashMap<String, String> = match args.get("headers") {
        Some(raw) => serde_json::from_str(raw).map_err(|e| format!("--headers: {e}"))?,
        None => HashMap::new(),
    };
    let client = Arc::new(Client {
        tls: Tls::new(&["http/1.1"]),
        pool: Mutex::default(),
        hosts: Mutex::default(),
        gates: Mutex::default(),
        limit: ms("timeout", 10_000)?,
        connect_limit: ms("connect-timeout", 6_000)?,
        max_body: args.num("max-body", 2usize << 20, 1024, 64 << 20)?,
        show_body: args.num("body", 0usize, 0, 16 << 20)?,
        follow: args.num("follow", 0u32, 0, 20)?,
        scope: args.list("scope").iter().map(|s| s.to_ascii_lowercase()).collect(),
        headers: headers.iter().map(|(k, v)| (header_safe(k), header_safe(v))).collect(),
        agent: header_safe(args.get("agent").unwrap_or("AuRecon/1.0")),
        method: args.get("method").unwrap_or("GET").to_string(),
        retries: args.num("retries", 1u32, 0, 10)?,
        per_host: args.num("per-host", conc, 1, 2000)?,
        rate: Rate::new(args.num("rps", 0f64, 0.0, 1e6)?),
        proxy_http: proxy("proxy-http")?,
        proxy_https: proxy("proxy-https")?,
        no_proxy: args.list("no-proxy"),
        done: AtomicU64::new(0),
    });
    let started = Instant::now();
    let jobs = Arc::new(tokio::sync::Mutex::new(stdin_lines(1024)));
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..conc {
        let (client, jobs, out) = (client.clone(), jobs.clone(), out.clone());
        workers.spawn(async move {
            loop {
                let Some(line) = jobs.lock().await.recv().await else { break };
                match parse_job(&line) {
                    Ok(job) => {
                        let event = client.run_job(job).await;
                        out.emit(&event).await;
                    }
                    Err(e) => out.emit(&json!({"t": "error", "code": "bad_job", "msg": e})).await,
                }
                client.done.fetch_add(1, Relaxed);
            }
        });
    }
    while workers.join_next().await.is_some() {}
    out.emit(&json!({"t": "end", "done": client.done.load(Relaxed), "ms": started.elapsed().as_millis() as u64})).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let u = Url::parse("HTTPS://User:pw@Example.com:8443/a b?x=1#frag").unwrap();
        assert_eq!((u.tls, u.host.as_str(), u.port, u.path.as_str()), (true, "example.com", 8443, "/a%20b?x=1"));
        assert_eq!(Url::parse("http://h?q").unwrap().path, "/?q");
        assert_eq!(Url::parse("http://[::1]:81/").unwrap().text(), "http://[::1]:81/");
        assert_eq!(Url::parse("https://h:443/").unwrap().text(), "https://h/");
        for bad in ["ftp://x/", "example.com", "http:///x", "http://a b/", "http://h:0/", "http://h:99999/", "http://h\r\nX: 1/"]
        {
            assert!(Url::parse(bad).is_none(), "{bad:?}");
        }
        // Traversal sequences are part of a recon wordlist and stay as they are.
        assert_eq!(Url::parse("http://h/..;/x").unwrap().path, "/..;/x");
    }

    #[test]
    fn proxy_exceptions() {
        for (rule, host, want) in [
            ("*", "example.com", true),
            (".example.com", "a.example.com", true),
            ("*.example.com", "example.com", true),
            ("example.com", "badexample.com", false),
            ("10.0.0.0/8", "10.200.1.1", true),
            ("172.16.0.0/12", "172.32.0.1", false),
            ("0.0.0.0/0", "8.8.8.8", true),
            ("10.0.0.0/8", "example.com", false),
            ("::1", "[::1]", true),
        ] {
            assert_eq!(bypasses(rule, host), want, "{rule} {host}");
        }
    }

    #[test]
    fn no_header_injection() {
        let u = Url::parse("http://h/x\r\nEvil: 1").unwrap();
        assert!(!u.path.contains(['\r', '\n', ' ']));
        assert_eq!(u.join("/y\r\nSet-Cookie: a").unwrap().path, "/y%0D%0ASet-Cookie:%20a");
        assert_eq!(header_safe("a\r\nb"), "ab");
    }

    #[test]
    fn redirects() {
        let u = Url::parse("https://h/a/b?x").unwrap();
        for (loc, want) in [
            ("/c", "https://h/c"),
            ("c?d=/e", "https://h/a/c?d=/e"),
            ("../c", "https://h/c"),
            ("?z", "https://h/a/b?z"),
            ("//o/p", "https://o/p"),
            ("http://o", "http://o/"),
            ("/go?to=https://x/", "https://h/go?to=https://x/"),
            ("../../../..", "https://h/"),
        ] {
            assert_eq!(u.join(loc).unwrap().text(), want, "{loc}");
        }
        assert!(u.join("javascript://x").is_none());
    }

    #[test]
    fn base64_padding() {
        assert_eq!(["", "f", "fo", "foo", "foob"].map(|s| base64(s.as_bytes())), ["", "Zg==", "Zm8=", "Zm9v", "Zm9vYg=="]);
    }

    #[test]
    fn proxies() {
        let p = Proxy::parse("http://u:p@127.0.0.1:8080/").unwrap();
        assert_eq!((p.host.as_str(), p.port, p.auth.as_deref()), ("127.0.0.1", 8080, Some("dTpw")));
        assert!(Proxy::parse("socks5://x:1").is_err());
    }

    async fn feed(raw: &[u8], head_only: bool, max: usize) -> Result<Reply, Fail> {
        let (mut a, b) = tokio::io::duplex(1 << 20);
        a.write_all(raw).await.unwrap();
        drop(a);
        let mut c = Conn { io: Box::new(b), buf: Vec::new(), ip: None, tls: None, cipher: None, used: false };
        c.reply(head_only, max).await
    }

    #[tokio::test]
    async fn bodies() {
        let r = feed(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n2\r\nde\r\n0\r\nT: 1\r\n\r\n", false, 100).await.ok().unwrap();
        assert_eq!((r.status, r.body.as_slice(), r.reusable), (200, &b"abcde"[..], true));
        let r = feed(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789", false, 4).await.ok().unwrap();
        assert_eq!((r.body.as_slice(), r.truncated, r.reusable), (&b"0123"[..], true, false));
        let r = feed(b"HTTP/1.0 200 OK\r\n\r\nuntil close", false, 100).await.ok().unwrap();
        assert_eq!((r.body.as_slice(), r.truncated, r.reusable), (&b"until close"[..], false, false));
        let r = feed(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", true, 100).await.ok().unwrap();
        assert!(r.body.is_empty() && r.reusable);
        assert_eq!(
            feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", false, 9).await.err().unwrap().0,
            "protocol"
        );
        assert_eq!(feed(b"garbage\r\n\r\n", false, 9).await.err().unwrap().0, "protocol");
        assert_eq!(feed(b"", false, 9).await.err().unwrap().0, "reset");
    }

    #[test]
    fn compression_is_bounded() {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        e.write_all(&vec![b'a'; 5_000_000]).unwrap();
        let bomb = e.finish().unwrap();
        assert_eq!(decompress(bomb, "gzip", 1000).len(), 1000);
        assert_eq!(decompress(b"plain".to_vec(), "gzip", 1000), b"plain");
    }
}
