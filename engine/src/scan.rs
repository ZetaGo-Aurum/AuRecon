// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
//! TCP port scan. `connect()` works everywhere without privileges; on Linux a
//! half-open scan is available when the process may use raw sockets.

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::json;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::args::Args;
use crate::ffi::{SynSocket, SynState};
use crate::service::{Prober, Service};
use crate::util::{parse_ports, parse_target, socket_budget, stdin_lines, Out, Rate};

struct Host {
    ip: IpAddr,
    name: Option<String>,
    rtt_ms: AtomicU32,
}

#[derive(Default)]
struct Counters {
    done: AtomicU64,
    open: AtomicU64,
    closed: AtomicU64,
    filtered: AtomicU64,
}

#[derive(Serialize)]
struct PortEvent<'a> {
    t: &'static str,
    ip: IpAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<&'a str>,
    port: u16,
    proto: &'static str,
    state: &'static str,
    rtt: f32,
    #[serde(flatten)]
    service: Service,
}

struct Scan {
    out: Out,
    counters: Counters,
    prober: Option<Prober>,
    base: Duration,
    retries: u32,
}

enum Outcome {
    Open(TcpStream, Duration),
    Closed,
    Filtered,
}

impl Scan {
    /// Once a host has answered, waiting much longer than its round trip is
    /// wasted time. The last attempt always gets the full timeout.
    fn wait_for(&self, host: &Host, last: bool) -> Duration {
        let rtt = host.rtt_ms.load(Relaxed);
        if last || rtt == 0 {
            return self.base;
        }
        Duration::from_millis(u64::from(rtt) * 6 + 150).min(self.base)
    }

    async fn connect(&self, host: &Host, port: u16) -> Outcome {
        let mut attempt = 0;
        let mut starved = 0;
        loop {
            let started = Instant::now();
            let last = attempt >= self.retries;
            match timeout(self.wait_for(host, last), TcpStream::connect((host.ip, port))).await {
                Ok(Ok(stream)) => {
                    let rtt = started.elapsed();
                    host.rtt_ms.store((rtt.as_millis() as u32).max(1), Relaxed);
                    return Outcome::Open(stream, rtt);
                }
                Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {
                    host.rtt_ms.store((started.elapsed().as_millis() as u32).max(1), Relaxed);
                    return Outcome::Closed;
                }
                // Out of descriptors or local ports: wait instead of losing the port.
                Ok(Err(e)) if starved < 40 && matches!(e.raw_os_error(), Some(23 | 24 | 98 | 99 | 10024 | 10055)) => {
                    starved += 1;
                    tokio::time::sleep(Duration::from_millis(50 * starved)).await;
                    continue;
                }
                Ok(Err(e)) if e.kind() == ErrorKind::ConnectionReset => return Outcome::Closed,
                Ok(Err(_)) | Err(_) => {}
            }
            if last {
                return Outcome::Filtered;
            }
            attempt += 1;
        }
    }

    async fn report(&self, host: &Host, port: u16, stream: TcpStream, rtt: Duration) {
        self.counters.open.fetch_add(1, Relaxed);
        let service = match &self.prober {
            Some(p) => p.identify(stream, host.ip, host.name.as_deref(), port).await,
            None => Service::default(),
        };
        let event = PortEvent {
            t: "port",
            ip: host.ip,
            host: host.name.as_deref(),
            port,
            proto: "tcp",
            state: "open",
            rtt: rtt.as_secs_f32() * 1000.0,
            service,
        };
        self.out.emit(&event).await;
    }

    async fn probe(&self, host: &Host, port: u16) {
        match self.connect(host, port).await {
            Outcome::Open(stream, rtt) => self.report(host, port, stream, rtt).await,
            Outcome::Closed => drop(self.counters.closed.fetch_add(1, Relaxed)),
            Outcome::Filtered => drop(self.counters.filtered.fetch_add(1, Relaxed)),
        }
        self.counters.done.fetch_add(1, Relaxed);
    }

    async fn progress(self: Arc<Self>, total: u64) {
        loop {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let c = &self.counters;
            let event = json!({"t": "progress", "done": c.done.load(Relaxed), "total": total, "open": c.open.load(Relaxed)});
            self.out.emit(&event).await;
        }
    }
}

pub async fn run(args: &Args, out: Out) -> Result<(), String> {
    let ports = parse_ports(args.get("ports").ok_or("--ports is required")?)?;
    let base = Duration::from_millis(args.num("timeout", 1500u64, 50, 60_000)?);
    let wanted = args.num("concurrency", 600usize, 1, 20_000)?;
    let rate = args.num("rate", 0f64, 0.0, 1e6)?;
    let agent = args.get("agent").unwrap_or("AuRecon/1.0");

    let mut hosts: Vec<Arc<Host>> = Vec::new();
    let mut lines = stdin_lines(1024);
    while let Some(line) = lines.recv().await {
        match parse_target(&line) {
            Some(t) => hosts.push(Arc::new(Host { ip: t.ip, name: t.name, rtt_ms: AtomicU32::new(0) })),
            None => out.emit(&json!({"t": "error", "code": "bad_target", "msg": line})).await,
        }
    }
    let scan = Arc::new(Scan {
        out: out.clone(),
        counters: Counters::default(),
        prober: args.flag("banner").then(|| Prober::new(base.max(Duration::from_millis(1500)), agent)),
        base,
        retries: args.num("retries", 1u32, 0, 5)?,
    });
    let started = Instant::now();
    let total = ports.len() as u64 * hosts.len() as u64;
    let ticker = tokio::spawn(scan.clone().progress(total));

    let mut method = "connect";
    let (raw_hosts, plain): (Vec<_>, Vec<_>) = hosts.into_iter().partition(|h| args.flag("syn") && h.ip.is_ipv4());
    let mut plain = plain;
    if !raw_hosts.is_empty() {
        match SynSocket::open() {
            Ok(socket) => {
                method = "syn";
                half_open(&scan, socket, &raw_hosts, &ports, if rate > 0.0 { rate } else { 3000.0 }, wanted).await?;
            }
            Err(e) => {
                out.emit(
                    &json!({"t": "notice", "code": e.code(), "msg": format!("half-open scan unavailable: {e}; using connect")}),
                )
                .await;
                plain.extend(raw_hosts);
            }
        }
    }
    let gate = Arc::new(Semaphore::new(socket_budget(wanted)));
    let limiter = Rate::new(rate);
    let mut tasks = JoinSet::new();
    // Port by port across all hosts spreads the load over the targets.
    for &port in &ports {
        for host in &plain {
            let permit = gate.clone().acquire_owned().await.map_err(|e| e.to_string())?;
            limiter.wait().await;
            while tasks.try_join_next().is_some() {}
            let (scan, host) = (scan.clone(), host.clone());
            tasks.spawn(async move {
                scan.probe(&host, port).await;
                drop(permit);
            });
        }
    }
    while tasks.join_next().await.is_some() {}
    ticker.abort();
    let c = &scan.counters;
    out.emit(&json!({
        "t": "end", "method": method, "total": total, "open": c.open.load(Relaxed), "closed": c.closed.load(Relaxed),
        "filtered": c.filtered.load(Relaxed), "ms": started.elapsed().as_millis() as u64,
    }))
    .await;
    Ok(())
}

/// Sends SYN probes at a fixed rate and collects the answers in between.
async fn half_open(
    scan: &Arc<Scan>,
    mut socket: SynSocket,
    hosts: &[Arc<Host>],
    ports: &[u16],
    rate: f64,
    conc: usize,
) -> Result<(), String> {
    let index: HashMap<Ipv4Addr, Arc<Host>> =
        hosts.iter().filter_map(|h| if let IpAddr::V4(ip) = h.ip { Some((ip, h.clone())) } else { None }).collect();
    let targets: Vec<(Ipv4Addr, u16)> = ports.iter().flat_map(|&p| index.keys().map(move |&ip| (ip, p))).collect();
    let (rounds, settle) = (scan.retries + 1, scan.base);
    let shared = scan.clone();
    let open = tokio::task::spawn_blocking(move || {
        let mut answered: HashSet<(Ipv4Addr, u16)> = HashSet::new();
        let mut open = Vec::new();
        for round in 0..rounds {
            let pending: Vec<_> = targets.iter().filter(|t| !answered.contains(t)).copied().collect();
            let (started, mut sent) = (Instant::now(), 0u64);
            let mut take = |socket: &mut SynSocket, wait: i32| -> Result<usize, String> {
                let replies = socket.recv(wait).map_err(|e| e.to_string())?;
                let n = replies.len();
                for (ip, port, state, _ttl) in replies {
                    if answered.insert((ip, port)) {
                        shared.counters.done.fetch_add(1, Relaxed);
                        match state {
                            SynState::Open => open.push((ip, port)),
                            SynState::Closed => drop(shared.counters.closed.fetch_add(1, Relaxed)),
                        }
                    }
                }
                Ok(n)
            };
            for (ip, port) in pending {
                // An unroutable host is reported as filtered, not as a failure.
                let _ = socket.send(ip, port);
                sent += 1;
                if sent % 32 == 0 {
                    take(&mut socket, 0)?;
                    let due = Duration::from_secs_f64(sent as f64 / rate);
                    if let Some(pause) = due.checked_sub(started.elapsed()) {
                        std::thread::sleep(pause);
                    }
                }
            }
            let mut quiet = Instant::now();
            let patience = if round + 1 == rounds { settle } else { settle / 2 };
            while quiet.elapsed() < patience {
                if take(&mut socket, 50)? > 0 {
                    quiet = Instant::now();
                }
            }
        }
        let missing = (targets.len() - answered.len()) as u64;
        shared.counters.filtered.fetch_add(missing, Relaxed);
        shared.counters.done.fetch_add(missing, Relaxed);
        Ok::<_, String>(open)
    })
    .await
    .map_err(|e| e.to_string())??;

    let gate = Arc::new(Semaphore::new(socket_budget(conc).min(256)));
    let mut tasks = JoinSet::new();
    for (ip, port) in open {
        let (scan, host) = (scan.clone(), index[&ip].clone());
        let permit = gate.clone().acquire_owned().await.map_err(|e| e.to_string())?;
        tasks.spawn(async move {
            if let Outcome::Open(stream, rtt) = scan.connect(&host, port).await {
                scan.report(&host, port, stream, rtt).await;
            } else {
                // The SYN-ACK was real, only the follow-up connection failed.
                scan.counters.open.fetch_add(1, Relaxed);
                let event = PortEvent {
                    t: "port",
                    ip: host.ip,
                    host: host.name.as_deref(),
                    port,
                    proto: "tcp",
                    state: "open",
                    rtt: 0.0,
                    service: Service::default(),
                };
                scan.out.emit(&event).await;
            }
            drop(permit);
        });
    }
    while tasks.join_next().await.is_some() {}
    Ok(())
}
