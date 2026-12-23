// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
//! aurecon-engine: the native half of AuRecon.
//!
//! Every command reads its targets from stdin and writes one JSON object per
//! line to stdout. Options are `--key=value`. The Python side drives it, but
//! it also works on its own:
//!
//! ```text
//! echo 127.0.0.1 | aurecon-engine scan --ports=1-1000 --banner
//! ```

mod args;
mod dns;
mod dnswire;
mod extract;
mod ffi;
mod http;
mod ie;
mod scan;
mod service;
mod tls;
mod udp;
mod util;

use std::net::Ipv4Addr;
use std::process::ExitCode;

use serde_json::json;

use args::Args;
use util::{stdin_lines, Out};

const HELP: &str = "\
aurecon-engine - native engine of AuRecon

usage: aurecon-engine <command> [--key=value ...] < targets

  scan     TCP ports      --ports= [--banner] [--syn] [--concurrency=] [--timeout=ms] [--retries=] [--rate=]
  udp      UDP services   [--ports=] [--timeout=ms]
  dns      bulk DNS       [--domain=] [--types=A,AAAA] [--resolvers=] [--trusted=] [--wildcard] [--ptr] [--qps=]
  http     bulk HTTP      [--concurrency=] [--rps=] [--follow=] [--scope=] [--body=bytes] [--proxy-https=]
  extract  regex rules    --rules=file.json   (file names on stdin)
  ping     ICMP sweep     [--timeout=ms] [--rounds=]
  trace    route to IPv4  --ip= [--max=30]
  wifi     access points  [--iface=] [--mode=cached|listen|probe] [--timeout=ms]
  iface    local interfaces and default gateway
  neigh    neighbour (ARP/NDP) table
  version  build information
";

fn fail_event(out: &Out, e: ffi::NetError) {
    out.emit_blocking(&json!({"t": "error", "code": e.code(), "msg": e.to_string()}));
}

fn wifi(args: &Args, out: &Out) -> Result<(), String> {
    let mode = match args.get("mode").unwrap_or("listen") {
        "cached" => 0,
        "listen" => 1,
        "probe" => 2,
        other => return Err(format!("unknown wifi mode '{other}'")),
    };
    match ffi::wifi_scan(args.get("iface"), mode, args.num("timeout", 12_000, 500, 60_000)?) {
        Ok((list, cached)) => {
            for raw in &list {
                let beacon = ie::parse(&raw.ies, raw.freq_mhz, raw.capability);
                let mut event = serde_json::to_value(&beacon).map_err(|e| e.to_string())?;
                if let Some(o) = event.as_object_mut() {
                    o.insert("t".into(), "bss".into());
                    o.insert("iface".into(), raw.iface.clone().into());
                    o.insert("bssid".into(), raw.bssid.clone().into());
                    o.insert("freq".into(), raw.freq_mhz.into());
                    o.insert("signal".into(), raw.signal_dbm.into());
                    o.insert("connected".into(), raw.associated.into());
                    o.insert("seen_ms".into(), raw.seen_ms_ago.into());
                    o.insert("beacon_interval".into(), raw.beacon_interval.into());
                }
                out.emit_blocking(&event);
            }
            out.emit_blocking(&json!({"t": "end", "count": list.len(), "cached": cached}));
        }
        Err(e) => fail_event(out, e),
    }
    Ok(())
}

fn trace(args: &Args, out: &Out) -> Result<(), String> {
    let ip: Ipv4Addr = args.get("ip").ok_or("--ip is required")?.parse().map_err(|_| "--ip must be an IPv4 address")?;
    let (max, limit, tries) = (args.num("max", 30, 1, 64)?, args.num("timeout", 1500, 100, 10_000)?, args.num("tries", 2, 1, 5)?);
    let mut silent = 0;
    for ttl in 1..=max {
        let mut best = None;
        for _ in 0..tries {
            match ffi::trace_probe(ip, ttl, limit) {
                Ok(h) if h.ip.is_some() => {
                    best = Some(h);
                    break;
                }
                Ok(h) => best = best.or(Some(h)),
                Err(e) => {
                    fail_event(out, e);
                    return Ok(());
                }
            }
        }
        let Some(h) = best else { continue };
        out.emit_blocking(
            &json!({"t": "hop", "ttl": h.ttl, "ip": h.ip, "ms": h.rtt_us.map(|u| f64::from(u) / 1000.0), "reached": h.reached}),
        );
        silent = if h.ip.is_some() { 0 } else { silent + 1 };
        if h.reached || silent >= 8 {
            break;
        }
    }
    out.emit_blocking(&json!({"t": "end"}));
    Ok(())
}

fn ping(args: &Args, out: &Out) -> Result<(), String> {
    let mut lines = stdin_lines(4096);
    let mut ips = Vec::new();
    while let Some(line) = lines.blocking_recv() {
        ips.extend(line.split_whitespace().next().and_then(|s| s.parse::<Ipv4Addr>().ok()));
    }
    let (rounds, limit, gap) =
        (args.num("rounds", 2, 1, 10)?, args.num("timeout", 1000, 50, 30_000)?, args.num("gap", 300, 0, 100_000)?);
    // The Windows API sends one echo at a time, so spread it over threads.
    let width = if cfg!(windows) { ips.len().div_ceil(64).max(1) } else { ips.len().max(1) };
    let results: Vec<_> = std::thread::scope(|s| {
        let jobs: Vec<_> = ips.chunks(width).map(|c| s.spawn(move || ffi::ping(c, rounds, limit, gap))).collect();
        jobs.into_iter().map(|j| j.join().unwrap_or(Err(ffi::NetError::Os(0)))).collect()
    });
    let mut alive = 0;
    for r in results {
        match r {
            Ok(list) => {
                for e in list {
                    let Some(rtt) = e.rtt_us else { continue };
                    alive += 1;
                    out.emit_blocking(&json!({"t": "ping", "ip": e.ip, "ms": f64::from(rtt) / 1000.0, "ttl": e.ttl}));
                }
            }
            Err(e) => {
                fail_event(out, e);
                return Ok(());
            }
        }
    }
    out.emit_blocking(&json!({"t": "end", "sent": ips.len(), "alive": alive}));
    Ok(())
}

fn local(command: &str, out: &Out) {
    if command == "neigh" {
        match ffi::neighbours() {
            Ok(list) => {
                for n in &list {
                    out.emit_blocking(&json!({"t": "neigh", "ip": n.ip, "mac": n.mac, "iface": n.iface}));
                }
                out.emit_blocking(&json!({"t": "end", "count": list.len()}));
            }
            Err(e) => fail_event(out, e),
        }
        return;
    }
    match ffi::interfaces() {
        Ok(list) => {
            for i in &list {
                out.emit_blocking(&json!({
                    "t": "iface", "name": i.name, "index": i.index, "ip": i.ip, "prefix": i.prefix, "mac": i.mac,
                    "mtu": i.mtu, "up": i.up, "loopback": i.loopback,
                }));
            }
            if let Ok((ip, name)) = ffi::default_gateway() {
                out.emit_blocking(&json!({"t": "gateway", "ip": ip, "iface": name}));
            }
            out.emit_blocking(&json!({"t": "end", "count": list.len()}));
        }
        Err(e) => fail_event(out, e),
    }
}

fn dispatch(command: &str, args: &Args, out: &Out) -> Result<(), String> {
    match command {
        "wifi" => return wifi(args, out),
        "trace" => return trace(args, out),
        "ping" => return ping(args, out),
        "iface" | "neigh" => {
            local(command, out);
            return Ok(());
        }
        "scan" | "udp" | "dns" | "http" | "extract" => {}
        other => return Err(format!("unknown command '{other}'\n\n{HELP}")),
    }
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string())?;
    let result = runtime.block_on(async {
        match command {
            "scan" => scan::run(args, out.clone()).await,
            "udp" => udp::run(args, out.clone()).await,
            "dns" => dns::run(args, out.clone()).await,
            "http" => http::run(args, out.clone()).await,
            _ => extract::run(args, out.clone()).await,
        }
    });
    runtime.shutdown_background();
    result
}

/// What this build can do. Python fills the gaps with the system's own tools.
fn commands() -> Vec<&'static str> {
    let mut list = vec!["scan", "udp", "dns", "http", "extract", "ping", "iface"];
    if cfg!(any(target_os = "linux", target_os = "android")) {
        list.push("trace");
    }
    if cfg!(any(target_os = "linux", windows)) {
        list.push("wifi"); // Android and macOS only let system services see the radio
    }
    if cfg!(any(target_os = "linux", target_os = "android", target_os = "macos", windows)) {
        list.push("neigh");
    }
    list
}

fn main() -> ExitCode {
    let mut argv = std::env::args().skip(1);
    let command = argv.next().unwrap_or_else(|| "help".into());
    if matches!(command.as_str(), "help" | "-h" | "--help") {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if matches!(command.as_str(), "version" | "-V" | "--version") {
        let info = json!({
            "t": "version", "name": "aurecon-engine", "version": env!("CARGO_PKG_VERSION"), "protocol": 1,
            "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
            "commands": commands(),
            "syn": cfg!(any(target_os = "linux", target_os = "android")),
        });
        println!("{info}");
        return ExitCode::SUCCESS;
    }
    let (out, writer) = Out::start();
    let result = Args::parse(argv).and_then(|args| dispatch(&command, &args, &out));
    drop(out);
    // Tasks aborted at shutdown may still hold a sender for a moment.
    let _ = writer.join();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aurecon-engine: {e}");
            ExitCode::from(2)
        }
    }
}
