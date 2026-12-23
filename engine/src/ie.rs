// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
//! Parser for 802.11 information elements.
//!
//! Beacons are written by whoever owns a radio nearby, so this is hostile
//! input. Everything here works on slices with checked access; a malformed
//! element is skipped and can never affect the elements after it.

use serde::Serialize;

use crate::util::is_unsafe_format;

#[derive(Debug, Default, Clone, Serialize, PartialEq)]
pub struct Wps {
    pub configured: bool,
    pub locked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct Beacon {
    pub ssid: String,
    pub hidden: bool,
    pub channel: u32,
    pub band: &'static str,
    pub width: u16,
    pub generation: &'static str,
    pub security: &'static str,
    pub akm: Vec<&'static str>,
    pub ciphers: Vec<&'static str>,
    pub group_cipher: Option<&'static str>,
    pub pmf: &'static str,
    pub wps: Option<Wps>,
    pub country: Option<String>,
    pub stations: Option<u16>,
    pub utilization: Option<u8>,
    pub vendor_ouis: Vec<String>,
}

pub fn channel_of(freq: u32) -> (u32, &'static str) {
    match freq {
        2484 => (14, "2.4"),
        2401..=2483 => (freq.saturating_sub(2407) / 5, "2.4"),
        5935 => (2, "6"),
        5925..=7125 => (freq.saturating_sub(5950) / 5, "6"),
        4900..=5924 => ((freq - if freq < 5000 { 4000 } else { 5000 }) / 5, "5"),
        57000..=71000 => ((freq - 56160) / 2160, "60"),
        _ => (0, "?"),
    }
}

/// Network names are arbitrary bytes. Control characters are shown as escapes
/// so a hostile SSID cannot drive the user's terminal.
pub fn ssid_text(raw: &[u8]) -> String {
    let mut out = String::new();
    for ch in String::from_utf8_lossy(raw).chars() {
        if ch.is_control() || is_unsafe_format(ch) {
            out.extend(ch.escape_unicode());
        } else {
            out.push(ch);
        }
    }
    out
}

fn le16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*d.get(at)?, *d.get(at + 1)?]))
}

fn cipher(suite: &[u8]) -> &'static str {
    match suite {
        [0x00, 0x0f, 0xac | 0xad, 1] | [0x00, 0x50, 0xf2, 1] => "WEP-40",
        [0x00, 0x0f, 0xac, 2] | [0x00, 0x50, 0xf2, 2] => "TKIP",
        [0x00, 0x0f, 0xac, 4] | [0x00, 0x50, 0xf2, 4] => "CCMP-128",
        [0x00, 0x0f, 0xac, 5] | [0x00, 0x50, 0xf2, 5] => "WEP-104",
        [0x00, 0x0f, 0xac, 8] => "GCMP-128",
        [0x00, 0x0f, 0xac, 9] => "GCMP-256",
        [0x00, 0x0f, 0xac, 10] => "CCMP-256",
        _ => "other",
    }
}

fn akm(suite: &[u8]) -> &'static str {
    match suite {
        [0x00, 0x0f, 0xac, 1] | [0x00, 0x50, 0xf2, 1] => "802.1X",
        [0x00, 0x0f, 0xac, 2] | [0x00, 0x50, 0xf2, 2] => "PSK",
        [0x00, 0x0f, 0xac, 3] => "FT/802.1X",
        [0x00, 0x0f, 0xac, 4] => "FT/PSK",
        [0x00, 0x0f, 0xac, 5] => "802.1X-SHA256",
        [0x00, 0x0f, 0xac, 6] => "PSK-SHA256",
        [0x00, 0x0f, 0xac, 8] => "SAE",
        [0x00, 0x0f, 0xac, 9] => "FT/SAE",
        [0x00, 0x0f, 0xac, 11..=13] => "802.1X-SuiteB",
        [0x00, 0x0f, 0xac, 18] => "OWE",
        [0x00, 0x0f, 0xac, 24] => "SAE-EXT",
        [0x00, 0x0f, 0xac, 25] => "FT/SAE-EXT",
        _ => "other",
    }
}

#[derive(Default)]
struct Suites {
    group: Option<&'static str>,
    pairwise: Vec<&'static str>,
    akm: Vec<&'static str>,
    caps: Option<u16>,
}

/// Body shared by the RSN element and the older WPA vendor element. Both may
/// legally stop after any field.
fn parse_suites(d: &[u8]) -> Option<Suites> {
    le16(d, 0)?; // version
    let mut s = Suites { group: d.get(2..6).map(cipher), ..Suites::default() };
    let mut at = 6;
    if suite_list(d, &mut at, cipher, &mut s.pairwise).is_some() && suite_list(d, &mut at, akm, &mut s.akm).is_some() {
        s.caps = le16(d, at);
    }
    Some(s)
}

/// Reads a counted list of four-byte suite selectors. None if it is cut short.
fn suite_list(d: &[u8], at: &mut usize, name: fn(&[u8]) -> &'static str, list: &mut Vec<&'static str>) -> Option<()> {
    let count = le16(d, *at)?;
    *at += 2;
    for _ in 0..count.min(16) {
        let label = name(d.get(*at..*at + 4)?);
        if !list.contains(&label) {
            list.push(label);
        }
        *at += 4;
    }
    Some(())
}

fn parse_wps(mut d: &[u8]) -> Wps {
    let mut w = Wps::default();
    let text = |v: &[u8]| {
        let t = ssid_text(v).trim().chars().take(64).collect::<String>();
        (!t.is_empty()).then_some(t)
    };
    while let [a, b, c, e, rest @ ..] = d {
        let (kind, len) = (u16::from_be_bytes([*a, *b]), usize::from(u16::from_be_bytes([*c, *e])));
        let Some(value) = rest.get(..len) else { break };
        match kind {
            0x1044 => w.configured = value.first() == Some(&2),
            0x1057 => w.locked = value.first() == Some(&1),
            0x1021 => w.manufacturer = text(value),
            0x1023 => w.model = text(value),
            0x1011 => w.device = text(value),
            _ => {}
        }
        d = &rest[len..];
    }
    w
}

fn security_label(rsn: Option<&Suites>, wpa: Option<&Suites>, privacy: bool, owe_transition: bool) -> &'static str {
    let has = |s: Option<&Suites>, names: &[&str]| s.is_some_and(|s| s.akm.iter().any(|a| names.contains(a)));
    let sae = has(rsn, &["SAE", "FT/SAE", "SAE-EXT", "FT/SAE-EXT"]);
    let psk = has(rsn, &["PSK", "FT/PSK", "PSK-SHA256"]);
    let suite_b = has(rsn, &["802.1X-SuiteB"]);
    let eap = has(rsn, &["802.1X", "FT/802.1X", "802.1X-SHA256"]);
    if rsn.is_some() {
        return match (sae, psk, suite_b, eap) {
            _ if has(rsn, &["OWE"]) => "OWE",
            (true, true, ..) => "WPA2/WPA3-Personal",
            (true, ..) => "WPA3-Personal",
            (_, _, true, _) => "WPA3-Enterprise",
            (_, true, ..) if wpa.is_some() => "WPA/WPA2-Personal",
            (_, true, ..) => "WPA2-Personal",
            (_, _, _, true) if wpa.is_some() => "WPA/WPA2-Enterprise",
            (_, _, _, true) => "WPA2-Enterprise",
            _ => "WPA2",
        };
    }
    match wpa {
        Some(w) if w.akm.contains(&"802.1X") => "WPA-Enterprise",
        Some(_) => "WPA-Personal",
        None if privacy => "WEP",
        None if owe_transition => "Open (OWE transition)",
        None => "Open",
    }
}

pub fn parse(ies: &[u8], freq: u32, capability: u16) -> Beacon {
    let (channel, band) = channel_of(freq);
    let mut b = Beacon { channel, band, width: 20, hidden: true, pmf: "none", ..Beacon::default() };
    let (mut rsn, mut wpa) = (None, None);
    let (mut ht, mut vht, mut he, mut eht, mut owe_transition) = (false, false, false, false, false);
    let mut rest = ies;
    while let [id, len, tail @ ..] = rest {
        let Some(d) = tail.get(..usize::from(*len)) else { break };
        rest = &tail[usize::from(*len)..];
        match *id {
            0 => {
                b.hidden = d.iter().all(|&c| c == 0);
                b.ssid = if b.hidden { String::new() } else { ssid_text(d) };
            }
            3 if channel == 0 => b.channel = d.first().copied().unwrap_or(0).into(),
            7 => {
                if let Some(cc) = d.get(..2).filter(|c| c.iter().all(u8::is_ascii_uppercase)) {
                    b.country = Some(String::from_utf8_lossy(cc).into_owned());
                }
            }
            11 if d.len() >= 3 => {
                b.stations = le16(d, 0);
                b.utilization = Some((u16::from(d[2]) * 100 / 255) as u8);
            }
            45 => ht = true,
            48 => rsn = parse_suites(d),
            61 => {
                if d.get(1).is_some_and(|v| v & 3 != 0 && v & 4 != 0) {
                    b.width = b.width.max(40);
                }
            }
            191 => vht = true,
            192 if d.len() >= 3 => {
                let gap = d[1].abs_diff(d[2]);
                b.width = b.width.max(match d[0] {
                    1 if d[2] != 0 && (gap == 8 || gap == 16) => 160,
                    1 => 80,
                    2 | 3 => 160,
                    _ => 20,
                });
            }
            221 => match d {
                [0x00, 0x50, 0xf2, 1, body @ ..] => wpa = parse_suites(body),
                [0x00, 0x50, 0xf2, 4, body @ ..] => b.wps = Some(parse_wps(body)),
                [0x50, 0x6f, 0x9a, 0x1c, ..] => owe_transition = true,
                [x, y, z, ..] if (*x, *y, *z) != (0x00, 0x50, 0xf2) => {
                    let oui = format!("{x:02x}:{y:02x}:{z:02x}");
                    if !b.vendor_ouis.contains(&oui) && b.vendor_ouis.len() < 12 {
                        b.vendor_ouis.push(oui);
                    }
                }
                _ => {}
            },
            255 => match d {
                [35, ..] => he = true,
                [36, op @ ..] => {
                    he = true;
                    if let Some(w) = he_6ghz_width(op) {
                        b.width = b.width.max(w);
                    }
                }
                [108, ..] => eht = true,
                [106, op @ ..] => {
                    eht = true;
                    if op.first().is_some_and(|p| p & 1 != 0) {
                        if let Some(control) = op.get(5) {
                            b.width = b.width.max([20, 40, 80, 160, 320, 0, 0, 0][usize::from(control & 7)]);
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    b.generation = match (eht, he, vht, ht) {
        (true, ..) => "Wi-Fi 7",
        (_, true, ..) if band == "6" => "Wi-Fi 6E",
        (_, true, ..) => "Wi-Fi 6",
        (_, _, true, _) => "Wi-Fi 5",
        (_, _, _, true) => "Wi-Fi 4",
        _ => "legacy",
    };
    b.security = security_label(rsn.as_ref(), wpa.as_ref(), capability & 0x10 != 0, owe_transition);
    if let Some(caps) = rsn.as_ref().and_then(|s| s.caps) {
        b.pmf = match (caps & 0x40 != 0, caps & 0x80 != 0) {
            (true, _) => "required",
            (_, true) => "capable",
            _ => "none",
        };
    }
    for s in rsn.iter().chain(wpa.iter()) {
        for (list, items) in [(&mut b.ciphers, &s.pairwise), (&mut b.akm, &s.akm)] {
            for item in items {
                if !list.contains(item) {
                    list.push(item);
                }
            }
        }
    }
    b.group_cipher = rsn.as_ref().or(wpa.as_ref()).and_then(|s| s.group);
    b
}

/// Channel width from the optional "6 GHz operation information" field.
fn he_6ghz_width(op: &[u8]) -> Option<u16> {
    let params = u32::from_le_bytes([*op.first()?, *op.get(1)?, *op.get(2)?, 0]);
    let mut at = 6;
    if params & (1 << 14) != 0 {
        at += 3;
    }
    if params & (1 << 15) != 0 {
        at += 1;
    }
    if params & (1 << 17) == 0 {
        return None;
    }
    Some([20, 40, 80, 160][usize::from(op.get(at + 1)? & 3)])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn el(id: u8, d: &[u8]) -> Vec<u8> {
        let mut v = vec![id, d.len() as u8];
        v.extend_from_slice(d);
        v
    }
    fn rsn(akms: &[u8], caps: u16) -> Vec<u8> {
        let mut d = vec![1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, akms.len() as u8, 0];
        for a in akms {
            d.extend([0, 0x0f, 0xac, *a]);
        }
        d.extend(caps.to_le_bytes());
        el(48, &d)
    }

    #[test]
    fn channels() {
        for (freq, want) in [
            (2412, (1, "2.4")),
            (2472, (13, "2.4")),
            (2484, (14, "2.4")),
            (5180, (36, "5")),
            (5825, (165, "5")),
            (5955, (1, "6")),
            (6115, (33, "6")),
            (7115, (233, "6")),
            (0, (0, "?")),
        ] {
            assert_eq!(channel_of(freq), want, "{freq} MHz");
        }
    }

    #[test]
    fn wpa2_home_router() {
        let mut ies = el(0, b"Rumah Emas");
        ies.extend(el(7, b"ID "));
        ies.extend(el(11, &[5, 0, 128, 0, 0]));
        ies.extend(el(45, &[0; 26]));
        ies.extend(el(61, &[6, 5]));
        ies.extend(rsn(&[2], 0));
        let b = parse(&ies, 2437, 0x11);
        assert_eq!((b.ssid.as_str(), b.hidden, b.channel, b.width), ("Rumah Emas", false, 6, 40));
        assert_eq!((b.security, b.generation, b.pmf), ("WPA2-Personal", "Wi-Fi 4", "none"));
        assert_eq!((b.stations, b.utilization), (Some(5), Some(50)));
        assert_eq!(b.country.as_deref(), Some("ID"));
        assert_eq!(b.ciphers, ["CCMP-128"]);
    }

    #[test]
    fn security_labels() {
        let cases: [(Vec<u8>, u16, &str); 9] = [
            (vec![], 0, "Open"),
            (vec![], 0x10, "WEP"),
            (rsn(&[8], 0xc0), 0x10, "WPA3-Personal"),
            (rsn(&[2, 8], 0x80), 0x10, "WPA2/WPA3-Personal"),
            (rsn(&[1], 0), 0x10, "WPA2-Enterprise"),
            (rsn(&[12], 0xc0), 0x10, "WPA3-Enterprise"),
            (rsn(&[18], 0xc0), 0x10, "OWE"),
            (el(221, &[0x50, 0x6f, 0x9a, 0x1c, 0]), 0, "Open (OWE transition)"),
            (
                el(221, &[0, 0x50, 0xf2, 1, 1, 0, 0, 0x50, 0xf2, 2, 1, 0, 0, 0x50, 0xf2, 2, 1, 0, 0, 0x50, 0xf2, 2]),
                0x10,
                "WPA-Personal",
            ),
        ];
        for (ies, cap, want) in cases {
            assert_eq!(parse(&ies, 2412, cap).security, want);
        }
        assert_eq!(parse(&rsn(&[8], 0xc0), 2412, 0x10).pmf, "required");
        assert_eq!(parse(&rsn(&[2, 8], 0x80), 2412, 0x10).pmf, "capable");
    }

    #[test]
    fn widths_and_generations() {
        let mut ax = el(255, &[35, 0]);
        ax.extend(el(192, &[1, 42, 50, 0, 0]));
        let b = parse(&ax, 5180, 0);
        assert_eq!((b.width, b.generation), (160, "Wi-Fi 6"));
        // 6 GHz: HE operation with the 6 GHz info bit set, control = 3 (160 MHz)
        let b = parse(&el(255, &[36, 0, 0, 2, 0, 0, 0, 5, 3, 7, 15, 0]), 5975, 0);
        assert_eq!((b.width, b.generation, b.band), (160, "Wi-Fi 6E", "6"));
        let b = parse(&el(255, &[106, 1, 0, 0, 0, 0, 4, 0, 0]), 6135, 0);
        assert_eq!((b.width, b.generation), (320, "Wi-Fi 7"));
    }

    #[test]
    fn wps_details() {
        let mut d = vec![0, 0x50, 0xf2, 4, 0x10, 0x44, 0, 1, 2, 0x10, 0x57, 0, 1, 1];
        d.extend([0x10, 0x21, 0, 4]);
        d.extend(b"ACME");
        let w = parse(&el(221, &d), 2412, 0).wps.unwrap();
        assert!(w.configured && w.locked);
        assert_eq!(w.manufacturer.as_deref(), Some("ACME"));
    }

    #[test]
    fn hidden_and_hostile_names() {
        assert!(parse(&el(0, &[]), 2412, 0).hidden);
        assert!(parse(&el(0, &[0, 0, 0]), 2412, 0).hidden);
        let b = parse(&el(0, b"\x1b[2J\x07pwn"), 2412, 0);
        assert_eq!(b.ssid, "\\u{1b}[2J\\u{7}pwn");
        assert!(!b.ssid.chars().any(char::is_control));
    }

    /// Deterministic fuzzing: truncations, bit flips and pure noise.
    #[test]
    fn never_panics_on_garbage() {
        let mut seed = el(0, b"net");
        seed.extend(rsn(&[2, 8], 0xc0));
        seed.extend(el(192, &[1, 42, 50]));
        seed.extend(el(255, &[36, 0xff, 0xff, 0xff, 0, 0, 0, 1, 2]));
        seed.extend(el(221, &[0, 0x50, 0xf2, 4, 0x10, 0x21, 0xff, 0xff, 1]));
        for cut in 0..=seed.len() {
            parse(&seed[..cut], 5180, 0x10);
        }
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..40_000 {
            let mut data = seed.clone();
            for _ in 0..1 + next() % 6 {
                let at = (next() as usize) % data.len();
                data[at] = next() as u8;
            }
            parse(&data, (next() % 8000) as u32, next() as u16);
            let noise: Vec<u8> = (0..next() % 90).map(|_| next() as u8).collect();
            parse(&noise, 2412, 0);
        }
    }
}
