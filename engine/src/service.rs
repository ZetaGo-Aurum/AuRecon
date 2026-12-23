// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
//! Service identification for an open TCP port.
//!
//! The order matters for being quick and polite: listen first (SSH, FTP, SMTP
//! and MySQL greet on their own), then one harmless protocol hello, then a
//! plain HTTP request, then TLS. No credentials are ever tried.

use std::net::IpAddr;
use std::sync::LazyLock;
use std::time::Duration;

use regex::bytes::Regex as Bytes;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::tls::{describe, Tls};
use crate::util::{html_title, printable};

const TLS_PORTS: &[u16] =
    &[443, 465, 563, 636, 853, 989, 990, 992, 993, 995, 2376, 3269, 4433, 4443, 5061, 5986, 6443, 6697, 8443, 8883, 9443, 10443];
const HTTP_PORTS: &[u16] = &[
    80, 81, 88, 591, 2375, 3000, 3001, 4200, 5000, 5601, 7001, 8000, 8008, 8080, 8081, 8088, 8090, 8161, 8180, 8888, 8983, 9000,
    9090, 9200, 15672,
];

#[derive(Debug, Default, Clone, PartialEq, Serialize)]
pub struct Service {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub tls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,
}

struct Sig {
    service: &'static str,
    /// Fixed product name; empty when the banner itself names the product.
    product: &'static str,
    re: Bytes,
}

/// (service, product, pattern). Named groups: p = product, v = version, i = info.
const SIGNATURES: &[(&str, &str, &str)] = &[
    ("ssh", "OpenSSH", r"^SSH-[\d.]+-OpenSSH_(?P<v>[\w.]+)[ -]?(?P<i>[^\r\n]*)"),
    ("ssh", "Dropbear", r"^SSH-[\d.]+-dropbear_?(?P<v>[\w.]*)"),
    ("ssh", "", r"^SSH-[\d.]+-(?P<p>[^\s_\r\n]+)_?(?P<v>[\w.]*)"),
    ("ftp", "vsftpd", r"^220[ -][^\r\n]*vsFTPd (?P<v>[\w.]+)"),
    ("ftp", "ProFTPD", r"^220[ -][^\r\n]*ProFTPD ?(?P<v>[\d.]+\w*)?"),
    ("ftp", "Pure-FTPd", r"^220[ -][^\r\n]*Pure-FTPd"),
    ("ftp", "FileZilla Server", r"^220[ -][^\r\n]*FileZilla Server(?: version)? ?(?P<v>[\d.]+\w*)?"),
    ("ftp", "Microsoft FTP", r"^220[ -][^\r\n]*Microsoft FTP Service"),
    ("smtp", "Postfix", r"^220[ -][^\r\n]*ESMTP Postfix(?: \((?P<i>[^)]*)\))?"),
    ("smtp", "Exim", r"^220[ -][^\r\n]*Exim (?P<v>[\d.]+\w*)"),
    ("smtp", "Sendmail", r"^220[ -][^\r\n]*Sendmail (?P<v>[\d.]+)"),
    ("smtp", "Microsoft Exchange", r"^220[ -][^\r\n]*Microsoft ESMTP MAIL Service"),
    ("smtp", "", r"^220[ -][^\r\n]*(?:ESMTP|SMTP)"),
    ("ftp", "", r"^220[ -][^\r\n]*(?i:ftp)"),
    ("pop3", "Dovecot", r"^\+OK[^\r\n]*Dovecot"),
    ("pop3", "", r"^\+OK[^\r\n]*"),
    ("imap", "Dovecot", r"^\* OK[^\r\n]*Dovecot"),
    ("imap", "Courier", r"^\* OK[^\r\n]*Courier-IMAP"),
    ("imap", "", r"^\* (?:OK|PREAUTH)[^\r\n]*IMAP"),
    ("mysql", "MariaDB", r"(?s-u)^.{3}\x00\x0a(?:5\.5\.5-)?(?P<v>\d+\.\d+\.\d+)-MariaDB"),
    ("mysql", "MySQL", r"(?s-u)^.{3}\x00\x0a(?P<v>\d+\.\d+\.\d+)"),
    ("mysql", "MySQL", r"(?s-u)^.{3}\x00\xff..(?:#\w{5})?Host .* is not allowed to connect"),
    ("vnc", "", r"^RFB (?P<v>\d{3}\.\d{3})"),
    ("rsync", "rsync", r"^@RSYNCD: (?P<v>[\d.]+)"),
    ("redis", "Redis", r"^(?:\+PONG|-NOAUTH|-DENIED|-ERR (?:operation not permitted|unknown command))"),
    ("memcached", "Memcached", r"^VERSION (?P<v>[\w.]+)"),
    ("mongodb", "MongoDB", r"(?s-u)(?:maxWireVersion|ismaster|isWritablePrimary)"),
    ("amqp", "", r"^AMQP"),
    ("rtsp", "", r"^RTSP/1\.\d"),
    ("nntp", "", r"^20[01][ -][^\r\n]*(?i:nntp|news)"),
    ("irc", "", r"^:\S+ (?:NOTICE|020|439) "),
    ("svn", "Subversion", r"^\( success \( \d"),
    ("rdp", "Microsoft RDP", r"(?s-u)^\x03\x00\x00[\x0b-\x20].\xd0"),
    ("telnet", "", r"(?s-u)^\xff[\xfb-\xfe]"),
];

static TABLE: LazyLock<Vec<Sig>> = LazyLock::new(|| {
    SIGNATURES
        .iter()
        .map(|&(service, product, re)| Sig { service, product, re: Bytes::new(re).expect("built-in signature") })
        .collect()
});

fn text(m: Option<regex::bytes::Match<'_>>) -> Option<String> {
    m.map(|m| printable(m.as_bytes(), 80)).filter(|s| !s.is_empty())
}

/// Matches the first bytes a server sent against the signature table.
pub fn classify(data: &[u8]) -> Service {
    if data.starts_with(b"HTTP/") {
        return classify_http(data);
    }
    let mut out = Service { banner: Some(printable(data, 240)).filter(|s| !s.is_empty()), ..Service::default() };
    for sig in TABLE.iter() {
        let Some(c) = sig.re.captures(data) else { continue };
        out.service = Some(sig.service.into());
        out.product = if sig.product.is_empty() { text(c.name("p")) } else { Some(sig.product.into()) };
        out.version = text(c.name("v"));
        out.info = text(c.name("i"));
        if matches!(sig.service, "telnet" | "rdp" | "mysql" | "mongodb") {
            out.banner = None; // binary handshakes are not worth showing
        }
        break;
    }
    out
}

fn classify_http(data: &[u8]) -> Service {
    let raw = String::from_utf8_lossy(data);
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let status = lines.next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok());
    let header = |name: &str| {
        head.lines()
            .skip(1)
            .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)))
            .map(|(_, v)| v.trim())
    };
    let mut out = Service { service: Some("http".into()), status, title: html_title(body), ..Service::default() };
    if let Some(server) = header("server") {
        out.banner = Some(printable(server.as_bytes(), 160));
        let first = server.split([' ', '(']).next().unwrap_or(server);
        let (product, version) = first.split_once('/').map_or((first, None), |(p, v)| (p, Some(v)));
        out.product = Some(printable(product.as_bytes(), 60)).filter(|s| !s.is_empty());
        out.version = version.map(|v| printable(v.as_bytes(), 40)).filter(|s| !s.is_empty());
        out.info = server.split_once('(').and_then(|(_, r)| r.split_once(')')).map(|(i, _)| printable(i.as_bytes(), 60));
    }
    let named: Option<(&str, Option<String>)> = if let Some(v) = header("x-jenkins") {
        Some(("Jenkins", Some(printable(v.as_bytes(), 30))))
    } else if body.contains("You Know, for Search") || body.contains("\"cluster_name\"") {
        Some(("Elasticsearch", json_string(body, "number")))
    } else if body.contains("\"couchdb\"") {
        Some(("CouchDB", json_string(body, "version")))
    } else if head.contains("Docker/") {
        Some(("Docker API", None))
    } else if body.contains("\"apiVersion\"") && body.contains("\"Status\"") {
        Some(("Kubernetes API", None))
    } else {
        None
    };
    if let Some((product, version)) = named {
        out.product = Some(product.into());
        out.version = version;
    }
    out
}

/// `"key" : "value"` from a JSON body without parsing the whole document.
fn json_string(body: &str, key: &str) -> Option<String> {
    let at = body.find(&format!("\"{key}\""))? + key.len() + 2;
    let rest = body[at..].trim_start().strip_prefix(':')?.trim_start().strip_prefix('"')?;
    rest.split_once('"').map(|(v, _)| printable(v.as_bytes(), 40))
}

/// One harmless request for protocols that wait for the client to speak.
fn hello_for(port: u16) -> Option<&'static [u8]> {
    Some(match port {
        6379 | 6380 | 16379 => b"PING\r\n",
        11211 => b"version\r\n",
        5432 | 5433 => b"\x00\x00\x00\x08\x04\xd2\x16\x2f", // SSLRequest
        3389 => b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x0b\x00\x00\x00",
        554 | 8554 => b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n",
        5672 => b"AMQP\x00\x00\x09\x01",
        27017..=27019 => {
            // OP_MSG-era servers still answer the legacy isMaster query.
            b"\x3a\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00\x00\x00\x00\x00admin.$cmd\x00\
              \x00\x00\x00\x00\xff\xff\xff\xff\x13\x00\x00\x00\x10isMaster\x00\x01\x00\x00\x00\x00"
        }
        _ => return None,
    })
}

async fn read_some<S: AsyncRead + Unpin>(s: &mut S, first: Duration, max: usize) -> Vec<u8> {
    let mut buf = vec![0u8; max];
    let mut used = 0;
    let mut wait = first;
    while used < max {
        match timeout(wait, s.read(&mut buf[used..])).await {
            Ok(Ok(n)) if n > 0 => used += n,
            _ => break,
        }
        wait = Duration::from_millis(150).min(first); // only collect what follows at once
    }
    buf.truncate(used);
    buf
}

pub struct Prober {
    tls: Tls,
    limit: Duration,
    agent: String,
}

impl Prober {
    pub fn new(limit: Duration, agent: &str) -> Self {
        Self { tls: Tls::new(&["http/1.1"]), limit, agent: agent.to_string() }
    }

    async fn dial(&self, ip: IpAddr, port: u16) -> Option<TcpStream> {
        timeout(self.limit, TcpStream::connect((ip, port))).await.ok()?.ok()
    }

    fn request(&self, host: &str, port: u16) -> Vec<u8> {
        let host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
        format!("GET / HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n\r\n", self.agent)
            .into_bytes()
    }

    async fn http<S: AsyncRead + AsyncWrite + Unpin>(&self, s: &mut S, host: &str, port: u16) -> Vec<u8> {
        if timeout(self.limit, s.write_all(&self.request(host, port))).await.is_err() {
            return Vec::new();
        }
        read_some(s, self.limit, 16 * 1024).await
    }

    async fn over_tls(&self, tcp: TcpStream, host: &str, port: u16) -> Option<Service> {
        let mut s = self.tls.connect(tcp, host, self.limit).await.ok()?;
        let (version, _) = describe(&s);
        let mut data = Vec::new();
        if matches!(port, 465 | 563 | 990 | 992 | 993 | 995 | 6697) {
            data = read_some(&mut s, self.limit, 2048).await;
        }
        if data.is_empty() {
            data = self.http(&mut s, host, port).await;
        }
        let mut svc = if data.is_empty() { Service::default() } else { classify(&data) };
        svc.tls = true;
        svc.tls_version = version;
        svc.service = Some(match svc.service.as_deref() {
            Some("http") => "https".into(),
            Some(s) => format!("{s}s"),
            None => "tls".into(),
        });
        Some(svc)
    }

    pub async fn identify(&self, first: TcpStream, ip: IpAddr, name: Option<&str>, port: u16) -> Service {
        let host = name.map_or_else(|| ip.to_string(), String::from);
        let mut conn = Some(first);
        if TLS_PORTS.contains(&port) {
            if let Some(tcp) = conn.take() {
                if let Some(svc) = self.over_tls(tcp, &host, port).await {
                    return svc;
                }
            }
        }
        if !HTTP_PORTS.contains(&port) {
            if conn.is_none() {
                conn = self.dial(ip, port).await;
            }
            let Some(s) = conn.as_mut() else { return Service::default() };
            let hello = hello_for(port);
            if let Some(hello) = hello {
                let _ = timeout(self.limit, s.write_all(hello)).await;
            }
            let wait = if hello.is_some() { self.limit } else { self.limit.min(Duration::from_millis(900)) };
            let data = read_some(s, wait, 2048).await;
            if !data.is_empty() {
                if matches!(port, 5432 | 5433) && matches!(data[0], b'S' | b'N') && data.len() == 1 {
                    return Service {
                        service: Some("postgresql".into()),
                        product: Some("PostgreSQL".into()),
                        info: Some(if data[0] == b'S' { "TLS available" } else { "no TLS" }.into()),
                        ..Service::default()
                    };
                }
                return classify(&data);
            }
        }
        if conn.is_none() || hello_for(port).is_some() {
            conn = self.dial(ip, port).await;
        }
        let Some(mut s) = conn else { return Service::default() };
        let data = self.http(&mut s, &host, port).await;
        drop(s);
        let wants_tls = data.is_empty()
            || matches!(data[0], 0x15 | 0x16)
            || (data.starts_with(b"HTTP/") && {
                let t = String::from_utf8_lossy(&data);
                t.contains("HTTP request was sent to HTTPS port") || t.contains("HTTP request to an HTTPS server")
            });
        if wants_tls && !TLS_PORTS.contains(&port) {
            if let Some(tcp) = self.dial(ip, port).await {
                if let Some(svc) = self.over_tls(tcp, &host, port).await {
                    return svc;
                }
            }
        }
        if data.is_empty() {
            Service::default()
        } else {
            classify(&data)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(data: &[u8]) -> (String, String, String) {
        let s = classify(data);
        (s.service.unwrap_or_default(), s.product.unwrap_or_default(), s.version.unwrap_or_default())
    }

    #[test]
    fn banners() {
        let cases: &[(&[u8], &str, &str, &str)] = &[
            (b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", "ssh", "OpenSSH", "9.6p1"),
            (b"SSH-2.0-dropbear_2022.83\r\n", "ssh", "Dropbear", "2022.83"),
            (b"220 (vsFTPd 3.0.5)\r\n", "ftp", "vsftpd", "3.0.5"),
            (b"220 mail.example.com ESMTP Postfix (Debian/GNU)\r\n", "smtp", "Postfix", ""),
            (b"220 mx ESMTP Exim 4.97 Tue\r\n", "smtp", "Exim", "4.97"),
            (b"J\x00\x00\x00\x0a8.0.36\x00abc", "mysql", "MySQL", "8.0.36"),
            (b"Z\x00\x00\x00\x0a5.5.5-10.11.6-MariaDB-0+deb12u1\x00", "mysql", "MariaDB", "10.11.6"),
            (b"-NOAUTH Authentication required.\r\n", "redis", "Redis", ""),
            (b"VERSION 1.6.21\r\n", "memcached", "Memcached", "1.6.21"),
            (b"RFB 003.008\n", "vnc", "", "003.008"),
            (b"\xff\xfd\x18\xff\xfd\x20", "telnet", "", ""),
            (b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", "imap", "Dovecot", ""),
            (b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0 (Ubuntu)\r\n\r\n<title>Hi</title>", "http", "nginx", "1.24.0"),
            (
                b"HTTP/1.0 200 OK\r\n\r\n{\"cluster_name\":\"x\",\"version\":{\"number\" : \"8.1.0\"}}",
                "http",
                "Elasticsearch",
                "8.1.0",
            ),
        ];
        for (data, service, product, version) in cases {
            let got = seen(data);
            assert_eq!((got.0.as_str(), got.1.as_str(), got.2.as_str()), (*service, *product, *version));
        }
        assert_eq!(classify(b"hello").service, None);
        assert_eq!(classify(b"HTTP/1.1 200 OK\r\nServer: nginx (Ubuntu)\r\n\r\n").info.as_deref(), Some("Ubuntu"));
    }

    #[test]
    fn mongo_hello_length_field_is_right() {
        let hello = hello_for(27017).unwrap();
        assert_eq!(u32::from_le_bytes(hello[..4].try_into().unwrap()) as usize, hello.len());
    }
}
