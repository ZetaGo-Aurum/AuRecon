// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
//! Minimal `--key=value` / `--flag` parsing. The engine is driven by the
//! Python side, so a full argument parser would only add weight.

use std::collections::HashMap;
use std::str::FromStr;

#[derive(Debug, Default)]
pub struct Args {
    opts: HashMap<String, String>,
}

impl Args {
    pub fn parse<I: IntoIterator<Item = String>>(items: I) -> Result<Self, String> {
        let mut opts = HashMap::new();
        for item in items {
            let Some(body) = item.strip_prefix("--") else {
                return Err(format!("unexpected argument '{item}' (use --key=value)"));
            };
            let (key, value) = body.split_once('=').unwrap_or((body, "true"));
            if key.is_empty() {
                return Err("empty option name".into());
            }
            opts.insert(key.to_string(), value.to_string());
        }
        Ok(Self { opts })
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.opts.get(key).map(String::as_str)
    }

    pub fn flag(&self, key: &str) -> bool {
        matches!(self.get(key), Some("true" | "1" | "yes" | "on"))
    }

    pub fn num<T: FromStr + PartialOrd + Copy>(&self, key: &str, default: T, min: T, max: T) -> Result<T, String> {
        let Some(raw) = self.get(key) else {
            return Ok(default);
        };
        let value: T = raw.parse().map_err(|_| format!("--{key}: '{raw}' is not a number"))?;
        Ok(if value < min {
            min
        } else if value > max {
            max
        } else {
            value
        })
    }

    pub fn list(&self, key: &str) -> Vec<String> {
        self.get(key)
            .map(|v| v.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Args {
        Args::parse(items.iter().map(|s| s.to_string())).unwrap()
    }

    #[test]
    fn values_flags_and_lists() {
        let a = args(&["--ports=1-3,80", "--banner", "--x=a, b,,c"]);
        assert_eq!(a.get("ports"), Some("1-3,80"));
        assert!(a.flag("banner"));
        assert!(!a.flag("syn"));
        assert_eq!(a.list("x"), ["a", "b", "c"]);
    }

    #[test]
    fn numbers_are_clamped() {
        let a = args(&["--c=99999", "--bad=x"]);
        assert_eq!(a.num("c", 1usize, 1, 500).unwrap(), 500);
        assert_eq!(a.num("missing", 7usize, 1, 500).unwrap(), 7);
        assert!(a.num("bad", 1usize, 1, 2).is_err());
    }

    #[test]
    fn positional_is_an_error() {
        assert!(Args::parse(["oops".to_string()]).is_err());
    }
}
