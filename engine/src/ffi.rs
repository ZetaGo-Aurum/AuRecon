// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
//! Safe wrappers around the C layer (`csrc/aunet.h`). Every `unsafe` block of
//! the engine that crosses into C lives in this file.

use std::ffi::{c_char, c_int, c_void, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

const NAME_MAX: usize = 64;

#[repr(C)]
struct RawIface {
    name: [c_char; NAME_MAX],
    index: u32,
    mtu: u32,
    flags: u32,
    family: u8,
    prefix: u8,
    has_mac: u8,
    mac: [u8; 6],
    addr: [u8; 16],
}

#[repr(C)]
struct RawNeigh {
    iface: [c_char; NAME_MAX],
    family: u8,
    mac: [u8; 6],
    addr: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawEcho {
    ip_be: u32,
    rtt_us: i32,
    ttl: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawSynReply {
    ip_be: u32,
    port: u16,
    state: u8,
    ttl: u8,
}

#[repr(C)]
#[derive(Default)]
struct RawHop {
    ttl: i32,
    rtt_us: i32,
    ip_be: u32,
    reached: i32,
}

#[repr(C)]
struct RawBss {
    iface: [c_char; NAME_MAX],
    bssid: [u8; 6],
    associated: u8,
    freq_mhz: u32,
    signal_mbm: i32,
    capability: u16,
    beacon_interval: u16,
    seen_ms_ago: u32,
    ies: *const u8,
    ies_len: usize,
}

type Callback<T> = unsafe extern "C" fn(*mut c_void, *const T);

unsafe extern "C" {
    fn au_iface_list(cb: Callback<RawIface>, ctx: *mut c_void) -> c_int;
    fn au_default_gateway(addr: *mut u8, iface: *mut c_char) -> c_int;
    fn au_neigh_list(cb: Callback<RawNeigh>, ctx: *mut c_void) -> c_int;
    fn au_ping_sweep(items: *mut RawEcho, n: usize, rounds: c_int, timeout_ms: c_int, gap_us: c_int) -> c_int;
    fn au_syn_open(out: *mut *mut c_void) -> c_int;
    fn au_syn_send(s: *mut c_void, ip_be: u32, port: u16) -> c_int;
    fn au_syn_recv(s: *mut c_void, timeout_ms: c_int, out: *mut RawSynReply, max: c_int) -> c_int;
    fn au_syn_close(s: *mut c_void);
    fn au_trace_probe(ip_be: u32, ttl: c_int, timeout_ms: c_int, out: *mut RawHop) -> c_int;
    fn au_wifi_scan(
        iface: *const c_char,
        active: c_int,
        timeout_ms: c_int,
        cb: Callback<RawBss>,
        ctx: *mut c_void,
        out_cached: *mut c_int,
    ) -> c_int;
}

/// Error reported by the C layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetError {
    Unsupported,
    Permission,
    NoDevice,
    Timeout,
    Os(i32),
}

impl NetError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Permission => "permission",
            Self::NoDevice => "no_device",
            Self::Timeout => "timeout",
            Self::Os(_) => "os_error",
        }
    }
}

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => f.write_str("not supported on this operating system"),
            Self::Permission => f.write_str("permission denied (root or administrator rights needed)"),
            Self::NoDevice => f.write_str("no matching network device"),
            Self::Timeout => f.write_str("timed out"),
            Self::Os(e) => write!(f, "{}", std::io::Error::from_raw_os_error(*e)),
        }
    }
}

fn check(rc: c_int) -> Result<c_int, NetError> {
    match rc {
        0.. => Ok(rc),
        -10001 => Err(NetError::Unsupported),
        -10002 => Err(NetError::Permission),
        -10003 => Err(NetError::NoDevice),
        -10004 => Err(NetError::Timeout),
        e => Err(NetError::Os(-e)),
    }
}

fn name_of(raw: &[c_char; NAME_MAX]) -> String {
    let bytes: Vec<u8> = raw.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    crate::util::printable(&bytes, NAME_MAX)
}

fn ip_of(family: u8, raw: &[u8; 16]) -> IpAddr {
    if family == 6 {
        IpAddr::V6(Ipv6Addr::from(*raw))
    } else {
        IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))
    }
}

pub fn mac_string(mac: &[u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

fn be(ip: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(ip.octets())
}
fn from_be(raw: u32) -> Ipv4Addr {
    Ipv4Addr::from(raw.to_ne_bytes())
}

/// Runs a C enumeration that reports items through a callback.
fn collect<R, T>(convert: fn(&R) -> T, call: impl FnOnce(Callback<R>, *mut c_void) -> c_int) -> Result<Vec<T>, NetError> {
    struct Sink<R, T> {
        convert: fn(&R) -> T,
        items: Vec<T>,
    }
    unsafe extern "C" fn push<R, T>(ctx: *mut c_void, item: *const R) {
        // SAFETY: ctx is the Sink below, alive and not aliased for the whole
        // call; item points to a struct the C side keeps valid until we return.
        let (sink, item) = unsafe { (&mut *ctx.cast::<Sink<R, T>>(), &*item) };
        sink.items.push((sink.convert)(item));
    }
    let mut sink = Sink { convert, items: Vec::new() };
    check(call(push::<R, T>, (&raw mut sink).cast()))?;
    Ok(sink.items)
}

#[derive(Debug, Clone)]
pub struct Iface {
    pub name: String,
    pub index: u32,
    pub mtu: u32,
    pub up: bool,
    pub loopback: bool,
    pub mac: Option<String>,
    pub ip: IpAddr,
    pub prefix: u8,
}

pub fn interfaces() -> Result<Vec<Iface>, NetError> {
    // SAFETY: the callback and context follow the contract in aunet.h.
    collect(
        |r: &RawIface| Iface {
            name: name_of(&r.name),
            index: r.index,
            mtu: r.mtu,
            up: r.flags & 1 != 0,
            loopback: r.flags & 2 != 0,
            mac: (r.has_mac != 0).then(|| mac_string(&r.mac)),
            ip: ip_of(r.family, &r.addr),
            prefix: r.prefix,
        },
        |cb, ctx| unsafe { au_iface_list(cb, ctx) },
    )
}

pub fn default_gateway() -> Result<(Ipv4Addr, String), NetError> {
    let mut addr = [0u8; 4];
    let mut name = [0 as c_char; NAME_MAX];
    // SAFETY: both buffers have the sizes the C prototype asks for.
    check(unsafe { au_default_gateway(addr.as_mut_ptr(), name.as_mut_ptr()) })?;
    Ok((addr.into(), name_of(&name)))
}

#[derive(Debug, Clone)]
pub struct Neighbour {
    pub ip: IpAddr,
    pub mac: String,
    pub iface: String,
}

pub fn neighbours() -> Result<Vec<Neighbour>, NetError> {
    // SAFETY: the callback and context follow the contract in aunet.h.
    collect(
        |r: &RawNeigh| Neighbour { ip: ip_of(r.family, &r.addr), mac: mac_string(&r.mac), iface: name_of(&r.iface) },
        |cb, ctx| unsafe { au_neigh_list(cb, ctx) },
    )
}

#[derive(Debug, Clone)]
pub struct Echo {
    pub ip: Ipv4Addr,
    pub rtt_us: Option<u32>,
    pub ttl: Option<u8>,
}

/// Blocking ICMP sweep over at most 65535 addresses per call.
pub fn ping(ips: &[Ipv4Addr], rounds: i32, timeout_ms: i32, gap_us: i32) -> Result<Vec<Echo>, NetError> {
    let mut out = Vec::with_capacity(ips.len());
    for chunk in ips.chunks(16_384) {
        let mut items: Vec<RawEcho> = chunk.iter().map(|&ip| RawEcho { ip_be: be(ip), rtt_us: -1, ttl: -1 }).collect();
        // SAFETY: the pointer and length describe the live vector above.
        check(unsafe { au_ping_sweep(items.as_mut_ptr(), items.len(), rounds, timeout_ms, gap_us) })?;
        out.extend(items.iter().map(|e| Echo {
            ip: from_be(e.ip_be),
            rtt_us: u32::try_from(e.rtt_us).ok(),
            ttl: u8::try_from(e.ttl).ok(),
        }));
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SynState {
    Open,
    Closed,
}

/// Raw socket used by the half-open scan.
pub struct SynSocket(*mut c_void);

// SAFETY: the C object is one file descriptor and a few integers with no ties
// to the thread that opened it, and `&mut self` rules out use from two threads.
unsafe impl Send for SynSocket {}

impl SynSocket {
    pub fn open() -> Result<Self, NetError> {
        let mut raw = ptr::null_mut();
        // SAFETY: raw is a valid out pointer; on success it owns the object.
        check(unsafe { au_syn_open(&raw mut raw) })?;
        Ok(Self(raw))
    }

    pub fn send(&mut self, ip: Ipv4Addr, port: u16) -> Result<(), NetError> {
        // SAFETY: self.0 came from au_syn_open and is still open.
        check(unsafe { au_syn_send(self.0, be(ip), port) }).map(drop)
    }

    pub fn recv(&mut self, timeout_ms: i32) -> Result<Vec<(Ipv4Addr, u16, SynState, u8)>, NetError> {
        let mut buf = [RawSynReply::default(); 256];
        // SAFETY: the buffer holds 256 elements, which is the limit passed on.
        let n = check(unsafe { au_syn_recv(self.0, timeout_ms, buf.as_mut_ptr(), buf.len() as c_int) })?;
        Ok(buf[..n as usize]
            .iter()
            .map(|r| (from_be(r.ip_be), r.port, if r.state == 1 { SynState::Open } else { SynState::Closed }, r.ttl))
            .collect())
    }
}

impl Drop for SynSocket {
    fn drop(&mut self) {
        // SAFETY: called exactly once with the pointer from au_syn_open.
        unsafe { au_syn_close(self.0) }
    }
}

#[derive(Debug, Clone)]
pub struct Hop {
    pub ttl: i32,
    pub ip: Option<Ipv4Addr>,
    pub rtt_us: Option<u32>,
    pub reached: bool,
}

pub fn trace_probe(ip: Ipv4Addr, ttl: i32, timeout_ms: i32) -> Result<Hop, NetError> {
    let mut raw = RawHop::default();
    // SAFETY: raw is a valid out pointer.
    check(unsafe { au_trace_probe(be(ip), ttl, timeout_ms, &raw mut raw) })?;
    Ok(Hop {
        ttl: raw.ttl,
        ip: (raw.ip_be != 0).then(|| from_be(raw.ip_be)),
        rtt_us: u32::try_from(raw.rtt_us).ok(),
        reached: raw.reached != 0,
    })
}

#[derive(Debug, Clone)]
pub struct RawBeacon {
    pub iface: String,
    pub bssid: String,
    pub associated: bool,
    pub freq_mhz: u32,
    pub signal_dbm: Option<f32>,
    pub capability: u16,
    pub beacon_interval: u16,
    pub seen_ms_ago: u32,
    pub ies: Vec<u8>,
}

/// Returns the access points in range and whether the list came from cache.
/// `mode`: 0 cached list only, 1 listen-only scan, 2 scan with probe requests.
pub fn wifi_scan(iface: Option<&str>, mode: i32, timeout_ms: i32) -> Result<(Vec<RawBeacon>, bool), NetError> {
    let name = iface.and_then(|s| CString::new(s).ok());
    let mut cached: c_int = 0;
    let list = collect(
        |r: &RawBss| RawBeacon {
            iface: name_of(&r.iface),
            bssid: mac_string(&r.bssid),
            associated: r.associated != 0,
            freq_mhz: r.freq_mhz,
            signal_dbm: (r.signal_mbm != i32::MIN).then_some(r.signal_mbm as f32 / 100.0),
            capability: r.capability,
            beacon_interval: r.beacon_interval,
            seen_ms_ago: r.seen_ms_ago,
            ies: if r.ies.is_null() || r.ies_len == 0 {
                Vec::new()
            } else {
                // SAFETY: the C side guarantees ies/ies_len during the callback.
                unsafe { std::slice::from_raw_parts(r.ies, r.ies_len) }.to_vec()
            },
        },
        // SAFETY: name outlives the call, cached is a valid out pointer.
        |cb, ctx| unsafe {
            au_wifi_scan(name.as_ref().map_or(ptr::null(), |n| n.as_ptr()), mode, timeout_ms, cb, ctx, &raw mut cached)
        },
    )?;
    Ok((list, cached != 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_is_listed() {
        let list = interfaces().unwrap();
        let lo = list.iter().find(|i| i.loopback && i.ip.is_ipv4()).expect("no loopback");
        assert_eq!(lo.ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(lo.prefix, 8);
    }

    #[test]
    fn neighbour_table_is_readable_or_reports_why() {
        match neighbours() {
            Ok(list) => assert!(list.iter().all(|n| n.mac.len() == 17)),
            Err(e) => assert_ne!(e, NetError::Unsupported),
        }
    }

    #[test]
    fn localhost_answers_ping() {
        match ping(&[Ipv4Addr::LOCALHOST], 1, 500, 0) {
            Ok(r) => assert!(r[0].rtt_us.is_some(), "no reply: {r:?}"),
            Err(e) => assert_eq!(e, NetError::Permission),
        }
    }

    #[test]
    fn wifi_without_hardware_fails_cleanly() {
        if let Err(e) = wifi_scan(None, 0, 1000) {
            assert!(matches!(e, NetError::NoDevice | NetError::Permission | NetError::Unsupported | NetError::Os(_)));
        }
    }
}
