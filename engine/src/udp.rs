// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
//! UDP services answer only to a valid request, so each known port gets one
//! well-formed, read-only query. Silence says nothing and is not reported.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::args::Args;
use crate::util::{parse_ports, parse_target, printable, socket_budget, stdin_lines, Out, Rate};

/// (port, service, request)
const PROBES: &[(u16, &str, &[u8])] = &[
    (53, "dns", b"\x79\x79\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03"),
    (123, "ntp", b"\x23\x00\x06\x20\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x79\x79\x79\x79\0\0\0\0"),
    (137, "netbios-ns", b"\x79\x79\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"),
    // SNMPv3 engine discovery: asks who is there without guessing a community.
    (161, "snmp", b"\x30\x3a\x02\x01\x03\x30\x0f\x02\x02\x4a\x69\x02\x03\x00\xff\xe3\x04\x01\x04\x02\x01\x03\x04\x10\x30\x0e\x04\x00\x02\x01\x00\x02\x01\x00\x04\x00\x04\x00\x04\x00\x30\x12\x04\x00\x04\x00\xa0\x0c\x02\x02\x37\xf0\x02\x01\x00\x02\x01\x00\x30\x00"),
    (1900, "ssdp", b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"),
    (3478, "stun", b"\x00\x01\x00\x00\x21\x12\xa4\x42aurecon-stun"),
    (5353, "mdns", b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x80\x01"),
    (5683, "coap", b"\x40\x01\x79\x79\xbb.well-known\x04core"),
];

/// Host and group names from a NetBIOS node status reply.
fn netbios_names(d: &[u8]) -> Vec<(String, bool)> {
    // 12 header + 34 name + 10 fixed fields, then the name count.
    let Some(&count) = d.get(56) else { return Vec::new() };
    d.get(57..)
        .unwrap_or_default()
        .chunks_exact(18)
        .take(usize::from(count))
        .filter(|c| c[15] == 0) // suffix 00: workstation or domain name
        .map(|c| (printable(&c[..15], 15), c[16] & 0x80 != 0))
        .collect()
}

fn describe(port: u16, d: &[u8]) -> serde_json::Value {
    match port {
        137 => {
            let names = netbios_names(d);
            let pick = |group: bool| names.iter().find(|n| n.1 == group).map(|n| n.0.clone());
            json!({"name": pick(false), "workgroup": pick(true)})
        }
        1900 => {
            let text = String::from_utf8_lossy(d);
            let get = |key: &str| {
                text.lines()
                    .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(key)))
                    .map(|(_, v)| printable(v.as_bytes(), 200))
            };
            json!({"server": get("server"), "location": get("location"), "st": get("st")})
        }
        53 => {
            // The version string is the last character-string of the reply.
            let at = d.windows(5).rposition(|w| w == b"\x00\x10\x00\x03\x00").map(|i| i + 10);
            let version = at.and_then(|i| d.get(i + 1..i + 1 + usize::from(*d.get(i)?))).map(|v| printable(v, 100));
            json!({"version": version.filter(|v| !v.is_empty())})
        }
        123 => json!({"stratum": d.get(1)}),
        _ => json!({}),
    }
}

pub async fn run(args: &Args, out: Out) -> Result<(), String> {
    let wanted = args.get("ports").map(parse_ports).transpose()?;
    let probes: Vec<_> = PROBES.iter().filter(|p| wanted.as_ref().is_none_or(|w| w.contains(&p.0))).copied().collect();
    let limit = Duration::from_millis(args.num("timeout", 1200u64, 50, 30_000)?);
    let tries = args.num("retries", 1u32, 0, 5)? + 1;
    let gate = Arc::new(Semaphore::new(socket_budget(args.num("concurrency", 256usize, 1, 5000)?)));
    let rate = Rate::new(args.num("rate", 0f64, 0.0, 1e6)?);
    let mut tasks = JoinSet::new();
    let mut lines = stdin_lines(1024);
    while let Some(target) = lines.recv().await {
        let Some(target) = parse_target(&target) else { continue };
        for &(port, service, request) in &probes {
            let permit = gate.clone().acquire_owned().await.map_err(|e| e.to_string())?;
            rate.wait().await;
            while tasks.try_join_next().is_some() {}
            let (out, ip) = (out.clone(), target.ip);
            tasks.spawn(async move {
                let _permit = permit;
                let local: SocketAddr = if ip.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
                let Ok(socket) = UdpSocket::bind(local).await else { return };
                if socket.connect(SocketAddr::new(ip, port)).await.is_err() {
                    return;
                }
                let mut buf = vec![0u8; 4096];
                for _ in 0..tries {
                    let started = Instant::now();
                    if socket.send(request).await.is_err() {
                        return;
                    }
                    match timeout(limit, socket.recv(&mut buf)).await {
                        Ok(Ok(n)) => {
                            out.emit(&json!({
                                "t": "port", "ip": ip as IpAddr, "port": port, "proto": "udp", "state": "open", "service": service,
                                "tls": false, "rtt": started.elapsed().as_secs_f32() * 1000.0, "detail": describe(port, &buf[..n]),
                            }))
                            .await;
                            return;
                        }
                        Ok(Err(_)) => return, // ICMP port unreachable: closed
                        Err(_) => {}
                    }
                }
            });
        }
    }
    while tasks.join_next().await.is_some() {}
    out.emit(&json!({"t": "end"})).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netbios() {
        let mut d = vec![0u8; 56];
        d.push(3);
        for (name, suffix, flags) in
            [(b"KANTOR-PC      ", 0u8, 4u8), (b"WORKGROUP      ", 0, 0x84), (b"KANTOR-PC      ", 0x20, 4)]
        {
            d.extend(name);
            d.extend([suffix, flags, 0]);
        }
        assert_eq!(netbios_names(&d), [("KANTOR-PC".into(), false), ("WORKGROUP".into(), true)]);
        for cut in 0..d.len() {
            netbios_names(&d[..cut]);
        }
    }

    #[test]
    fn bind_version() {
        let mut d = b"\x79\x79\x85\x00\x00\x01\x00\x01\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03".to_vec();
        d.extend(b"\xc0\x0c\x00\x10\x00\x03\x00\x00\x00\x00\x00\x08\x079.18.24");
        assert_eq!(describe(53, &d)["version"], "9.18.24");
        assert!(describe(53, b"xx")["version"].is_null());
    }

    #[test]
    fn probe_sizes() {
        assert_eq!(PROBES.iter().find(|p| p.0 == 123).unwrap().2.len(), 48);
        assert_eq!(PROBES.iter().find(|p| p.0 == 3478).unwrap().2.len(), 20);
        assert_eq!(PROBES.iter().find(|p| p.0 == 161).unwrap().2.len(), 60);
    }
}
