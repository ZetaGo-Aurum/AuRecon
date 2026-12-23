// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
//! Pattern extraction from files. Rust's regex engine runs in linear time, so
//! a minified five-megabyte bundle cannot stall it the way backtracking can.

use std::collections::HashMap;

use regex::RegexBuilder;
use serde::Deserialize;
use serde_json::json;

use crate::args::Args;
use crate::util::{stdin_lines, Out};

#[derive(Deserialize)]
struct Rule {
    id: String,
    re: String,
    /// Capture group that holds the value (0 = whole match).
    #[serde(default)]
    group: usize,
}

const PER_RULE: usize = 2000;

/// (rule id, value) -> (offset of the first hit, number of hits)
fn scan(text: &str, rules: &[(String, regex::Regex, usize)]) -> Vec<(String, String, usize, usize)> {
    let mut out = Vec::new();
    for (id, re, group) in rules {
        let mut seen: HashMap<&str, usize> = HashMap::new();
        for c in re.captures_iter(text) {
            let Some(m) = c.get(*group).or_else(|| c.get(0)).filter(|m| !m.is_empty() && m.len() <= 4096) else { continue };
            if let Some(&at) = seen.get(m.as_str()) {
                let hit: &mut (String, String, usize, usize) = &mut out[at];
                hit.3 += 1;
            } else if seen.len() < PER_RULE {
                seen.insert(m.as_str(), out.len());
                out.push((id.clone(), m.as_str().to_string(), m.start(), 1));
            }
        }
    }
    out
}

pub async fn run(args: &Args, out: Out) -> Result<(), String> {
    let path = args.get("rules").ok_or("--rules is required")?;
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let parsed: Vec<Rule> = serde_json::from_str(&raw).map_err(|e| format!("{path}: {e}"))?;
    let mut rules = Vec::new();
    for r in parsed {
        match RegexBuilder::new(&r.re).size_limit(20 << 20).build() {
            Ok(re) => rules.push((r.id, re, r.group)),
            Err(e) => out.emit(&json!({"t": "error", "code": "bad_rule", "id": r.id, "msg": e.to_string()})).await,
        }
    }
    let rules = std::sync::Arc::new(rules);
    let mut files = stdin_lines(256);
    let mut tasks = tokio::task::JoinSet::new();
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(std::thread::available_parallelism().map_or(2, usize::from)));
    while let Some(file) = files.recv().await {
        let permit = gate.clone().acquire_owned().await.map_err(|e| e.to_string())?;
        let (rules, out) = (rules.clone(), out.clone());
        tasks.spawn_blocking(move || {
            let _permit = permit;
            match std::fs::read(&file) {
                Ok(data) => {
                    let text = String::from_utf8_lossy(&data);
                    for (id, value, at, count) in scan(&text, &rules) {
                        out.emit_blocking(&json!({"t": "match", "file": file, "id": id, "m": value, "at": at, "n": count}));
                    }
                }
                Err(e) => out.emit_blocking(&json!({"t": "error", "code": "read", "file": file, "msg": e.to_string()})),
            }
        });
    }
    while tasks.join_next().await.is_some() {}
    out.emit(&json!({"t": "end"})).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_and_dedupe() {
        let rules = vec![("path".to_string(), regex::Regex::new(r#"["'](/[a-z/]+)["']"#).unwrap(), 1)];
        let got = scan(r#"get("/api/v"); post('/api/v'); go("/x")"#, &rules);
        assert_eq!(got.iter().map(|g| (g.1.as_str(), g.3)).collect::<Vec<_>>(), [("/api/v", 2), ("/x", 1)]);
    }
}
