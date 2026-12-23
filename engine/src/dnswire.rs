// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
//! DNS messages: just enough encoding and very defensive decoding.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Serialize;

pub const A: u16 = 1;
pub const CNAME: u16 = 5;
pub const PTR: u16 = 12;
pub const AAAA: u16 = 28;

const NAMES: &[(u16, &str)] = &[
    (A, "A"),
    (2, "NS"),
    (CNAME, "CNAME"),
    (6, "SOA"),
    (PTR, "PTR"),
    (15, "MX"),
    (16, "TXT"),
    (AAAA, "AAAA"),
    (33, "SRV"),
    (257, "CAA"),
];

pub fn type_name(t: u16) -> String {
    NAMES.iter().find(|(n, _)| *n == t).map_or_else(|| format!("TYPE{t}"), |(_, s)| s.to_string())
}
pub fn type_number(s: &str) -> Option<u16> {
    NAMES.iter().find(|(_, n)| n.eq_ignore_ascii_case(s)).map(|(t, _)| *t)
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Record {
    #[serde(rename = "type")]
    pub kind: String,
    pub ttl: u32,
    pub data: String,
}

#[derive(Debug, Clone)]
pub struct Message {
    pub id: u16,
    pub rcode: u8,
    pub truncated: bool,
    pub question: Option<(String, u16)>,
    pub answers: Vec<Record>,
}

/// Lowercases and validates a host name. Underscores are allowed because
/// service labels such as `_dmarc` use them.
pub fn clean_name(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !name.is_empty()
        && name.len() <= 253
        && name
            .split('.')
            .all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')));
    ok.then_some(name)
}

/// Builds a recursive query with an EDNS buffer size of 1232 bytes.
pub fn query(id: u16, name: &str, kind: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(name.len() + 29);
    p.extend(id.to_be_bytes());
    p.extend([0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        p.push(label.len() as u8);
        p.extend(label.as_bytes());
    }
    p.push(0);
    p.extend(kind.to_be_bytes());
    p.extend([0, 1]);
    p.extend([0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    p
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.data.get(self.at)?;
        self.at += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes([self.u8()?, self.u8()?]))
    }
    fn u32(&mut self) -> Option<u32> {
        Some((u32::from(self.u16()?) << 16) | u32::from(self.u16()?))
    }

    /// Follows compression pointers, which may only point backwards.
    fn name(&mut self) -> Option<String> {
        let mut out = String::new();
        let mut at = self.at;
        let mut end = None;
        let mut limit = self.at;
        loop {
            let len = usize::from(*self.data.get(at)?);
            match len {
                0 => {
                    at += 1;
                    break;
                }
                1..=63 => {
                    let label = self.data.get(at + 1..at + 1 + len)?;
                    if !out.is_empty() {
                        out.push('.');
                    }
                    for &b in label {
                        if b.is_ascii_graphic() && b != b'.' {
                            out.push(b.to_ascii_lowercase() as char);
                        } else {
                            out.push_str(&format!("\\{b:03}"));
                        }
                    }
                    if out.len() > 1024 {
                        return None;
                    }
                    at += 1 + len;
                }
                192..=255 => {
                    let target = ((len & 0x3f) << 8) | usize::from(*self.data.get(at + 1)?);
                    end.get_or_insert(at + 2);
                    if target >= limit {
                        return None;
                    }
                    limit = target;
                    at = target;
                }
                _ => return None,
            }
        }
        self.at = end.unwrap_or(at);
        Some(out)
    }
}

fn text(data: &[u8]) -> String {
    let mut out = String::new();
    for ch in String::from_utf8_lossy(data).chars() {
        if ch.is_control() || crate::util::is_unsafe_format(ch) {
            out.extend(ch.escape_unicode());
        } else {
            out.push(ch);
        }
    }
    out
}

fn rdata(msg: &[u8], at: usize, len: usize, kind: u16) -> Option<String> {
    let raw = msg.get(at..at + len)?;
    let mut r = Reader { data: msg, at };
    Some(match kind {
        A => Ipv4Addr::from(<[u8; 4]>::try_from(raw).ok()?).to_string(),
        AAAA => Ipv6Addr::from(<[u8; 16]>::try_from(raw).ok()?).to_string(),
        2 | CNAME | PTR => r.name()?,
        15 => format!("{} {}", r.u16()?, r.name()?),
        33 => format!("{} {} {} {}", r.u16()?, r.u16()?, r.u16()?, r.name()?),
        6 => {
            let (m, n) = (r.name()?, r.name()?);
            format!("{m} {n} {} {} {} {} {}", r.u32()?, r.u32()?, r.u32()?, r.u32()?, r.u32()?)
        }
        16 => {
            let (mut out, mut rest) = (Vec::new(), raw);
            while let [n, tail @ ..] = rest {
                out.extend_from_slice(tail.get(..usize::from(*n))?);
                rest = &tail[usize::from(*n)..];
            }
            text(&out)
        }
        257 => {
            let tag_len = usize::from(*raw.get(1)?);
            let tag = raw.get(2..2 + tag_len)?;
            format!("{} {} \"{}\"", raw[0], text(tag), text(raw.get(2 + tag_len..)?))
        }
        _ => raw.iter().take(64).map(|b| format!("{b:02x}")).collect(),
    })
}

pub fn parse(data: &[u8]) -> Option<Message> {
    let mut r = Reader { data, at: 0 };
    let (id, flags) = (r.u16()?, r.u16()?);
    if flags & 0x8000 == 0 {
        return None; // not a response
    }
    let (qd, an, _, _) = (r.u16()?, r.u16()?, r.u16()?, r.u16()?);
    let mut msg = Message { id, rcode: (flags & 15) as u8, truncated: flags & 0x0200 != 0, question: None, answers: Vec::new() };
    for _ in 0..qd {
        let name = r.name()?;
        let kind = r.u16()?;
        r.u16()?;
        msg.question.get_or_insert((name, kind));
    }
    for _ in 0..an {
        r.name()?;
        let kind = r.u16()?;
        r.u16()?;
        let ttl = r.u32()?;
        let len = usize::from(r.u16()?);
        if let Some(data) = rdata(data, r.at, len, kind) {
            msg.answers.push(Record { kind: type_name(kind), ttl, data });
        }
        r.at += len;
        if r.at > r.data.len() {
            break;
        }
    }
    Some(msg)
}

pub fn rcode_name(code: u8) -> String {
    match code {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        5 => "REFUSED".into(),
        n => format!("RCODE{n}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(name: &str, kind: u16, rdata: &[u8]) -> Vec<u8> {
        let mut p = query(7, name, kind);
        p.truncate(p.len() - 11); // drop the EDNS record
        p[2] = 0x81;
        p[3] = 0x80;
        p[7] = 1;
        p[11] = 0;
        p.extend([0xc0, 12]);
        p.extend(kind.to_be_bytes());
        p.extend([0, 1, 0, 0, 0, 60]);
        p.extend((rdata.len() as u16).to_be_bytes());
        p.extend(rdata);
        p
    }

    #[test]
    fn names() {
        assert_eq!(clean_name(" WWW.Example.COM. ").as_deref(), Some("www.example.com"));
        assert_eq!(clean_name("_dmarc.example.com").as_deref(), Some("_dmarc.example.com"));
        for bad in ["", "a..b", "a b.com", "-".repeat(64).as_str(), "a/b"] {
            assert!(clean_name(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn decodes_common_records() {
        let m = parse(&answer("www.example.com", A, &[93, 184, 216, 34])).unwrap();
        assert_eq!(m.question, Some(("www.example.com".into(), A)));
        assert_eq!(m.answers, [Record { kind: "A".into(), ttl: 60, data: "93.184.216.34".into() }]);
        let m = parse(&answer("example.com", CNAME, &[1, b'x', 0xc0, 12])).unwrap();
        assert_eq!(m.answers[0].data, "x.example.com");
        let m = parse(&answer("example.com", 16, b"\x03v=s\x04pf1 ")).unwrap();
        assert_eq!(m.answers[0].data, "v=spf1 ");
        let m = parse(&answer("example.com", 257, b"\x00\x05issueletsencrypt.org")).unwrap();
        assert_eq!(m.answers[0].data, "0 issue \"letsencrypt.org\"");
    }

    #[test]
    fn pointer_loops_end() {
        let mut p = answer("example.com", CNAME, &[0xc0, 0]);
        assert!(parse(&p).is_some());
        let at = p.len() - 2;
        p[at] = 0xc0;
        p[at + 1] = at as u8; // points at itself
        assert!(parse(&p).unwrap().answers.is_empty());
    }

    #[test]
    fn garbage_never_panics() {
        let seed = answer("a.example.com", 15, &[0, 10, 1, b'm', 0xc0, 12]);
        let mut x = 88172645463325252u64;
        for _ in 0..40_000 {
            let mut d = seed.clone();
            for _ in 0..4 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let at = (x as usize) % d.len();
                d[at] = (x >> 32) as u8;
            }
            d.truncate((x >> 40) as usize % (seed.len() + 1));
            parse(&d);
        }
    }
}
