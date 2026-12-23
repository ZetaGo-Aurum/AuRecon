// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
//! Output stream, rate limiting, input reading and small text helpers.

use std::io::{self, BufRead, Write};
use std::net::IpAddr;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::{mpsc, Mutex};

/// JSON-lines writer. A dedicated thread owns stdout, so slow consumers apply
/// back-pressure to the scan instead of growing memory.
#[derive(Clone)]
pub struct Out {
    tx: mpsc::Sender<Vec<u8>>,
}

impl Out {
    pub fn start() -> (Self, JoinHandle<()>) {
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(4096);
        let writer = std::thread::spawn(move || {
            let mut out = io::BufWriter::with_capacity(64 * 1024, io::stdout());
            while let Some(first) = rx.blocking_recv() {
                let mut ok = out.write_all(&first).is_ok();
                while let Ok(next) = rx.try_recv() {
                    ok = ok && out.write_all(&next).is_ok();
                }
                if !ok || out.flush().is_err() {
                    std::process::exit(0); // the reader went away
                }
            }
        });
        (Self { tx }, writer)
    }

    pub async fn emit<T: Serialize + ?Sized>(&self, value: &T) {
        if let Ok(mut line) = serde_json::to_vec(value) {
            line.push(b'\n');
            let _ = self.tx.send(line).await;
        }
    }

    pub fn emit_blocking<T: Serialize + ?Sized>(&self, value: &T) {
        if let Ok(mut line) = serde_json::to_vec(value) {
            line.push(b'\n');
            let _ = self.tx.blocking_send(line);
        }
    }
}

/// Evenly spaced permits: `n` events per second, 0 means unlimited.
pub struct Rate {
    gap: Option<Duration>,
    next: Mutex<Instant>,
}

impl Rate {
    pub fn new(per_second: f64) -> Self {
        let gap = (per_second > 0.0).then(|| Duration::from_secs_f64(1.0 / per_second));
        Self { gap, next: Mutex::new(Instant::now()) }
    }

    pub async fn wait(&self) {
        let Some(gap) = self.gap else { return };
        let slot = {
            let mut next = self.next.lock().await;
            let now = Instant::now();
            // Allow a short burst so timer granularity does not halve the rate.
            let floor = now.checked_sub(Duration::from_millis(20)).unwrap_or(now);
            let slot = (*next).max(floor);
            *next = slot + gap;
            slot
        };
        if slot > Instant::now() {
            tokio::time::sleep_until(slot.into()).await;
        }
    }
}

/// Reads stdin on its own thread and hands over trimmed, non-empty lines.
pub fn stdin_lines(capacity: usize) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel(capacity);
    std::thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if tx.blocking_send(line.to_string()).is_err() {
                break;
            }
        }
    });
    rx
}

/// "22,80,8000-8010", "-" or "all". Order is kept, duplicates are dropped.
pub fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut seen = vec![false; 65536];
    let mut out = Vec::new();
    let mut add = |p: u32| {
        if !seen[p as usize] {
            seen[p as usize] = true;
            out.push(p as u16);
        }
    };
    for part in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if part == "-" || part == "all" {
            (1..=65535).for_each(&mut add);
            continue;
        }
        let (lo, hi) = part.split_once('-').unwrap_or((part, part));
        let lo: u32 = if lo.is_empty() { 1 } else { lo.parse().map_err(|_| format!("bad port '{part}'"))? };
        let hi: u32 = if hi.is_empty() { 65535 } else { hi.parse().map_err(|_| format!("bad port '{part}'"))? };
        if lo == 0 || hi > 65535 || lo > hi {
            return Err(format!("bad port range '{part}'"));
        }
        (lo..=hi).for_each(&mut add);
    }
    if out.is_empty() {
        return Err("no ports given".into());
    }
    Ok(out)
}

/// A scan target line: an IP address, optionally followed by a host name used
/// for SNI and the Host header.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub ip: IpAddr,
    pub name: Option<String>,
}

pub fn parse_target(line: &str) -> Option<Target> {
    let mut parts = line.split_whitespace();
    let ip = parts.next()?.parse().ok()?;
    Some(Target { ip, name: parts.next().map(String::from) })
}

/// Raises the soft open-file limit and returns how many sockets are safe.
pub fn socket_budget(wanted: usize) -> usize {
    #[cfg(unix)]
    {
        // SAFETY: getrlimit/setrlimit only read and write the struct passed in.
        unsafe {
            let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 {
                let goal = lim.rlim_max.min(65_536);
                if lim.rlim_cur < goal {
                    let raised = libc::rlimit { rlim_cur: goal, rlim_max: lim.rlim_max };
                    if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                        lim.rlim_cur = goal;
                    }
                }
                let safe = (lim.rlim_cur as usize).saturating_sub(64).max(16);
                return wanted.min(safe);
            }
        }
    }
    wanted
}

/// Untrusted bytes as one printable line: no control or escape characters.
pub fn printable(data: &[u8], max_chars: usize) -> String {
    let mut out = String::new();
    for ch in String::from_utf8_lossy(data).chars().take(max_chars) {
        match ch {
            '\r' => {}
            '\n' | '\t' => out.push(' '),
            c if c.is_control() || is_unsafe_format(c) => out.push('.'),
            c => out.push(c),
        }
    }
    out.trim().to_string()
}

/// Bidirectional overrides and similar characters that can fake terminal text.
pub fn is_unsafe_format(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Text between the first `<title ...>` and `</title>`, entities untouched.
pub fn html_title(body: &str) -> Option<String> {
    let lower = body.get(..body.len().min(200_000)).unwrap_or(body).to_ascii_lowercase();
    let open = lower.find("<title")?;
    let start = open + lower[open..].find('>')? + 1;
    let end = start + lower[start..].find("</title")?;
    let raw = body.get(start..end)?;
    let text = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let text = printable(text.as_bytes(), 200);
    (!text.is_empty()).then_some(text)
}

/// 64-bit FNV-1a, used only to tell response bodies apart.
pub fn fnv1a(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_specs() {
        assert_eq!(parse_ports("80,22,80,8000-8002").unwrap(), [80, 22, 8000, 8001, 8002]);
        assert_eq!(parse_ports("-").unwrap().len(), 65535);
        assert_eq!(parse_ports("65534-").unwrap(), [65534, 65535]);
        for bad in ["", "0", "70000", "9-1", "x"] {
            assert!(parse_ports(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn target_lines() {
        assert_eq!(parse_target("1.2.3.4 host").unwrap().name.as_deref(), Some("host"));
        assert!(parse_target("::1").unwrap().ip.is_ipv6());
        assert!(parse_target("example.com").is_none());
    }

    #[test]
    fn printable_strips_escapes() {
        assert_eq!(printable(b"SSH-2.0\r\n", 50), "SSH-2.0");
        assert_eq!(printable(b"\x1b[31mred", 50), ".[31mred");
        assert_eq!(printable("a\u{202e}b".as_bytes(), 50), "a.b");
    }

    #[test]
    fn titles() {
        assert_eq!(html_title("<TITLE lang=en>\n Hi  there </title>").as_deref(), Some("Hi there"));
        assert_eq!(html_title("<title></title>"), None);
        assert_eq!(html_title("no title"), None);
        // Multi-byte characters whose lowercase form has another length must not panic.
        assert_eq!(html_title("İİİ<title>ok</title>").as_deref(), Some("ok"));
    }
}
