// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
//! Bulk DNS resolution over UDP with several resolvers, wildcard filtering and
//! a second opinion from trusted resolvers for everything that is reported.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{oneshot, OnceCell, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::args::Args;
use crate::dnswire::{self as wire, Message};
use crate::util::{stdin_lines, Out, Rate};

type Waiting = HashMap<u16, (String, u16, oneshot::Sender<Message>)>;

struct Lane {
    socket: UdpSocket,
    waiting: Mutex<Waiting>,
}

struct Upstream {
    addr: SocketAddr,
    lanes: Vec<Arc<Lane>>,
    turn: AtomicUsize,
    good: AtomicU32,
    bad: AtomicU32,
}

/// Small xorshift generator seeded from the OS hasher; it only has to make
/// query ids and probe labels unpredictable enough for matching.
fn random() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish()
}

fn random_label() -> String {
    let mut x = random();
    let mut s = String::from("au");
    for _ in 0..12 {
        s.push(char::from(b"abcdefghijklmnopqrstuvwxyz0123456789"[(x % 36) as usize]));
        x = x.rotate_right(7) ^ random();
    }
    s
}

impl Upstream {
    async fn open(addr: SocketAddr, lanes: usize) -> std::io::Result<Arc<Self>> {
        let local: SocketAddr = if addr.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
        let mut list = Vec::new();
        for _ in 0..lanes {
            let socket = UdpSocket::bind(local).await?;
            socket.connect(addr).await?;
            let lane = Arc::new(Lane { socket, waiting: Mutex::new(HashMap::new()) });
            let reader = Arc::downgrade(&lane);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                while let Some(lane) = reader.upgrade() {
                    let Ok(got) = timeout(Duration::from_secs(1), lane.socket.recv(&mut buf)).await else { continue };
                    let Ok(n) = got else {
                        // ICMP errors surface here; the query itself will time out.
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    };
                    let Some(msg) = wire::parse(&buf[..n]) else { continue };
                    let mut waiting = lane.waiting.lock().unwrap();
                    // Accept an answer only if id, name and type all match.
                    let ours = waiting
                        .get(&msg.id)
                        .is_some_and(|(name, kind, _)| msg.question.as_ref().is_some_and(|(n, k)| n == name && k == kind));
                    if ours {
                        if let Some((_, _, tx)) = waiting.remove(&msg.id) {
                            let _ = tx.send(msg);
                        }
                    }
                }
            });
            list.push(lane);
        }
        Ok(Arc::new(Self { addr, lanes: list, turn: AtomicUsize::new(0), good: AtomicU32::new(0), bad: AtomicU32::new(0) }))
    }

    async fn ask(&self, name: &str, kind: u16, limit: Duration) -> Option<Message> {
        let lane = &self.lanes[self.turn.fetch_add(1, Relaxed) % self.lanes.len()];
        let (tx, rx) = oneshot::channel();
        let id = {
            let mut waiting = lane.waiting.lock().unwrap();
            let mut id = random() as u16;
            let mut tries = 0;
            while waiting.contains_key(&id) {
                id = id.wrapping_add(1);
                tries += 1;
                if tries > 65_535 {
                    return None;
                }
            }
            waiting.insert(id, (name.to_string(), kind, tx));
            id
        };
        let sent = lane.socket.send(&wire::query(id, name, kind)).await.is_ok();
        let answer = if sent { timeout(limit, rx).await.ok().and_then(Result::ok) } else { None };
        lane.waiting.lock().unwrap().remove(&id);
        match answer {
            Some(m) if m.truncated => Some(self.ask_tcp(name, kind, limit).await.unwrap_or(m)),
            other => other,
        }
    }

    async fn ask_tcp(&self, name: &str, kind: u16, limit: Duration) -> Option<Message> {
        timeout(limit * 2, async {
            let mut s = TcpStream::connect(self.addr).await.ok()?;
            let q = wire::query(random() as u16, name, kind);
            s.write_all(&[&(q.len() as u16).to_be_bytes()[..], &q].concat()).await.ok()?;
            let len = s.read_u16().await.ok()?;
            let mut buf = vec![0u8; usize::from(len)];
            s.read_exact(&mut buf).await.ok()?;
            wire::parse(&buf)
        })
        .await
        .ok()?
    }
}

pub struct Resolver {
    upstreams: Vec<Arc<Upstream>>,
    turn: AtomicUsize,
    limit: Duration,
    attempts: u32,
    rate: Rate,
}

impl Resolver {
    async fn new(servers: &[SocketAddr], limit: Duration, attempts: u32, qps: f64, lanes: usize) -> Result<Self, String> {
        let mut upstreams = Vec::new();
        for &addr in servers {
            if let Ok(u) = Upstream::open(addr, lanes).await {
                upstreams.push(u);
            }
        }
        if upstreams.is_empty() {
            return Err("no usable DNS resolver".into());
        }
        Ok(Self { upstreams, turn: AtomicUsize::new(0), limit, attempts, rate: Rate::new(qps) })
    }

    /// Round robin, skipping resolvers that mostly fail.
    fn pick(&self) -> &Arc<Upstream> {
        let n = self.upstreams.len();
        let start = self.turn.fetch_add(1, Relaxed);
        (0..n)
            .map(|i| &self.upstreams[(start + i) % n])
            .find(|u| {
                let (good, bad) = (u.good.load(Relaxed), u.bad.load(Relaxed));
                bad < 20 || bad < good.saturating_mul(3)
            })
            .unwrap_or(&self.upstreams[start % n])
    }

    /// A definitive answer (NOERROR or NXDOMAIN), or the last failure.
    async fn resolve(&self, name: &str, kind: u16) -> Option<Message> {
        let mut last = None;
        for _ in 0..self.attempts {
            self.rate.wait().await;
            let up = self.pick();
            match up.ask(name, kind, self.limit).await {
                Some(m) if matches!(m.rcode, 0 | 3) => {
                    up.good.fetch_add(1, Relaxed);
                    return Some(m);
                }
                other => {
                    up.bad.fetch_add(1, Relaxed);
                    last = other.or(last);
                }
            }
        }
        last
    }
}

#[derive(Default, Debug)]
struct Wild {
    ips: HashSet<String>,
    aliases: HashSet<String>,
}

impl Wild {
    fn exists(&self) -> bool {
        !self.ips.is_empty() || !self.aliases.is_empty()
    }
    fn covers(&self, m: &Message) -> bool {
        let (ips, aliases) = facts(m);
        aliases.iter().any(|a| self.aliases.contains(a)) || (!ips.is_empty() && ips.is_subset(&self.ips))
    }
    fn learn(&mut self, m: &Message) {
        let (ips, aliases) = facts(m);
        self.ips.extend(ips);
        self.aliases.extend(aliases);
    }
}

fn facts(m: &Message) -> (HashSet<String>, HashSet<String>) {
    let of = |kinds: &[&str]| {
        m.answers.iter().filter(|r| kinds.contains(&r.kind.as_str())).map(|r| r.data.clone()).collect::<HashSet<_>>()
    };
    (of(&["A", "AAAA"]), of(&["CNAME"]))
}

struct Job {
    out: Out,
    fast: Resolver,
    trusted: Option<Resolver>,
    wild: Mutex<HashMap<String, Arc<OnceCell<tokio::sync::Mutex<Wild>>>>>,
    check_wild: bool,
    root: Option<String>,
    all: bool,
    done: AtomicU64,
    found: AtomicU64,
    dropped: AtomicU64,
}

impl Job {
    /// Answers for random labels below `parent`. Asked once and then shared.
    async fn wild_for(&self, parent: &str) -> Arc<OnceCell<tokio::sync::Mutex<Wild>>> {
        let cell = self.wild.lock().unwrap().entry(parent.to_string()).or_default().clone();
        cell.get_or_init(|| async {
            let mut w = Wild::default();
            for i in 0..4 {
                if let Some(m) = self.fast.resolve(&format!("{}.{parent}", random_label()), wire::A).await {
                    w.learn(&m);
                }
                if i == 1 && !w.exists() {
                    break; // two clean misses are enough for a normal zone
                }
            }
            if w.exists() {
                let event = json!({"t": "wildcard", "parent": parent, "ips": w.ips, "cname": w.aliases});
                self.out.emit(&event).await;
            }
            tokio::sync::Mutex::new(w)
        })
        .await;
        cell
    }

    async fn is_wild(&self, name: &str, m: &Message) -> bool {
        let mut parent = name;
        while let Some((_, up)) = parent.split_once('.') {
            parent = up;
            if self.root.as_deref().is_some_and(|r| parent != r && !parent.ends_with(&format!(".{r}"))) || !parent.contains('.') {
                return false;
            }
            let cell = self.wild_for(parent).await;
            let Some(lock) = cell.get() else { continue };
            let mut w = lock.lock().await;
            if !w.exists() {
                continue;
            }
            if w.covers(m) {
                return true;
            }
            // Load-balanced wildcards rotate addresses: look again before trusting.
            for _ in 0..4 {
                if let Some(extra) = self.fast.resolve(&format!("{}.{parent}", random_label()), wire::A).await {
                    w.learn(&extra);
                }
                if w.covers(m) {
                    return true;
                }
            }
        }
        false
    }

    async fn handle(&self, name: String, kinds: &[u16]) {
        for &kind in kinds {
            let Some(mut m) = self.fast.resolve(&name, kind).await else {
                if self.all {
                    self.out
                        .emit(&json!({"t": "dns", "name": name, "q": wire::type_name(kind), "rcode": "TIMEOUT", "records": []}))
                        .await;
                }
                continue;
            };
            let positive = m.rcode == 0 && !m.answers.is_empty();
            if positive && self.check_wild && matches!(kind, wire::A | wire::AAAA) && self.is_wild(&name, &m).await {
                self.dropped.fetch_add(1, Relaxed);
                continue;
            }
            if positive {
                if let Some(trusted) = &self.trusted {
                    // Public resolvers sometimes lie. Only a clear "no" counts.
                    match trusted.resolve(&name, kind).await {
                        Some(t) if t.rcode == 3 || (t.rcode == 0 && t.answers.is_empty()) => {
                            self.dropped.fetch_add(1, Relaxed);
                            continue;
                        }
                        Some(t) if t.rcode == 0 => m = t,
                        _ => {}
                    }
                }
                self.found.fetch_add(1, Relaxed);
            }
            if positive || self.all {
                let event = json!({
                    "t": "dns", "name": name, "q": wire::type_name(kind), "rcode": wire::rcode_name(m.rcode), "records": m.answers,
                });
                self.out.emit(&event).await;
            }
        }
        self.done.fetch_add(1, Relaxed);
    }
}

fn servers(items: &[String]) -> Result<Vec<SocketAddr>, String> {
    items
        .iter()
        .map(|s| {
            s.parse::<SocketAddr>()
                .or_else(|_| s.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
                .map_err(|_| format!("bad resolver '{s}'"))
        })
        .collect()
}

fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, d] = v.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v) => {
            let hex: Vec<String> = v.octets().iter().rev().map(|b| format!("{:x}.{:x}", b & 15, b >> 4)).collect();
            format!("{}.ip6.arpa", hex.join("."))
        }
    }
}

pub async fn run(args: &Args, out: Out) -> Result<(), String> {
    let mut list = servers(&args.list("resolvers"))?;
    if list.is_empty() {
        list = servers(&["1.1.1.1".into(), "8.8.8.8".into(), "9.9.9.9".into()])?;
    }
    let trusted = servers(&args.list("trusted"))?;
    let limit = Duration::from_millis(args.num("timeout", 2000u64, 100, 30_000)?);
    let attempts = args.num("retries", 3u32, 0, 10)? + 1;
    let conc = args.num("concurrency", 300usize, 1, 5000)?;
    let qps = args.num("qps", 800f64, 0.0, 1e6)?;
    let ptr = args.flag("ptr");
    let kinds: Vec<u16> = if ptr {
        vec![wire::PTR]
    } else {
        let given = args.list("types");
        if given.is_empty() {
            vec![wire::A]
        } else {
            given.iter().map(|t| wire::type_number(t).ok_or(format!("unknown record type '{t}'"))).collect::<Result<_, _>>()?
        }
    };
    let root = args.get("domain").map(|d| wire::clean_name(d).ok_or(format!("bad domain '{d}'"))).transpose()?;
    let trusted =
        if trusted.is_empty() { None } else { Some(Resolver::new(&trusted, limit, attempts, (qps / 4.0).max(50.0), 1).await?) };
    let job = Arc::new(Job {
        out: out.clone(),
        fast: Resolver::new(&list, limit, attempts, qps, 2).await?,
        trusted,
        wild: Mutex::default(),
        check_wild: args.flag("wildcard"),
        root: root.clone(),
        all: args.flag("all"),
        done: AtomicU64::new(0),
        found: AtomicU64::new(0),
        dropped: AtomicU64::new(0),
    });
    let started = Instant::now();
    let ticker = tokio::spawn({
        let job = job.clone();
        async move {
            loop {
                tokio::time::sleep(Duration::from_millis(400)).await;
                let event = json!({"t": "progress", "done": job.done.load(Relaxed), "found": job.found.load(Relaxed)});
                job.out.emit(&event).await;
            }
        }
    });
    let gate = Arc::new(Semaphore::new(conc));
    let kinds = Arc::new(kinds);
    let mut tasks = JoinSet::new();
    let mut lines = stdin_lines(4096);
    let mut seen = HashSet::new();
    while let Some(line) = lines.recv().await {
        let name = match (&root, ptr) {
            (_, true) => line.parse().ok().map(reverse_name),
            (Some(root), _) => wire::clean_name(&format!("{}.{root}", line.trim_end_matches('.'))),
            (None, _) => wire::clean_name(&line),
        };
        let Some(name) = name.filter(|n| seen.insert(n.clone())) else { continue };
        let permit = gate.clone().acquire_owned().await.map_err(|e| e.to_string())?;
        while tasks.try_join_next().is_some() {}
        let (job, kinds) = (job.clone(), kinds.clone());
        tasks.spawn(async move {
            job.handle(name, &kinds).await;
            drop(permit);
        });
    }
    while tasks.join_next().await.is_some() {}
    ticker.abort();
    out.emit(&json!({
        "t": "end", "done": job.done.load(Relaxed), "found": job.found.load(Relaxed),
        "dropped": job.dropped.load(Relaxed), "ms": started.elapsed().as_millis() as u64,
    }))
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_names() {
        assert_eq!(reverse_name("192.0.2.1".parse().unwrap()), "1.2.0.192.in-addr.arpa");
        assert!(reverse_name("2001:db8::1".parse().unwrap()).starts_with("1.0.0.0."));
        assert!(reverse_name("2001:db8::1".parse().unwrap()).ends_with("8.b.d.0.1.0.0.2.ip6.arpa"));
    }

    #[test]
    fn resolver_lists() {
        let got = servers(&["1.1.1.1".into(), "127.0.0.1:5353".into(), "2606:4700:4700::1111".into()]).unwrap();
        assert_eq!(got.iter().map(SocketAddr::port).collect::<Vec<_>>(), [53, 5353, 53]);
        assert!(servers(&["dns.google".into()]).is_err());
    }

    #[test]
    fn labels_differ() {
        assert_ne!(random_label(), random_label());
        assert!(wire::clean_name(&random_label()).is_some());
    }
}
