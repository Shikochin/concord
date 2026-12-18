use concord_common::sync::{lock, read, write};
use concord_platform::HomeDir;
use std::collections::HashSet;
use std::collections::VecDeque;
use std::io::{self, Read};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Default)]
struct Domains {
    exact: HashSet<String>,
    suffix: HashSet<String>,
}

impl Domains {
    fn matches(&self, mut name: &str) -> bool {
        if self.exact.contains(name) {
            return true;
        }
        loop {
            if self.suffix.contains(name) {
                return true;
            }
            let Some((_, rest)) = name.split_once('.') else {
                return false;
            };
            name = rest;
        }
    }
}

#[derive(Default)]
struct Rules {
    deny: Domains,
    allow: Domains,
    skipped: u64,
    count: u64,
    zero: bool,
    dns: bool,
    connections: bool,
}

impl Rules {
    fn parse(input: &str) -> io::Result<Self> {
        let mut lines = input.lines();
        let mut r = Self::default();
        match lines.next() {
            Some("zero-both") => {
                r.zero = true;
                r.dns = true;
                r.connections = true;
            }
            Some("zero-dns") => {
                r.zero = true;
                r.dns = true;
            }
            Some(
                "off:both" | "off:dns" | "off:zero-both" | "off:zero-dns" | "off:connections"
                | "off:none",
            ) => {}
            Some("both") => {
                r.dns = true;
                r.connections = true
            }
            Some("dns") => r.dns = true,
            Some("connections") => r.connections = true,
            Some("none" | "off") => {}
            _ => return Err(io::Error::other("invalid ad filter settings")),
        }
        for raw in lines {
            let line = raw.trim().trim_start_matches('\u{feff}');
            if line.is_empty() || line.starts_with(['!', '#', '[']) {
                continue;
            }
            let (target, rule) = match line.strip_prefix("@@") {
                Some(rule) => (&mut r.allow, rule),
                None => (&mut r.deny, line),
            };
            let (set, domain) =
                if let Some(host) = rule.strip_prefix("||").and_then(|s| s.strip_suffix('^')) {
                    (&mut target.suffix, host)
                } else {
                    let mut words = rule.split_ascii_whitespace();
                    let host = match words.next() {
                        Some("0.0.0.0" | "127.0.0.1" | "::") => words.next().unwrap_or_default(),
                        Some(s) => s,
                        None => continue,
                    };
                    if words.next().is_some_and(|word| !word.starts_with('#')) {
                        r.skipped += 1;
                        continue;
                    }
                    (&mut target.exact, host)
                };
            let domain = domain.strip_suffix('.').unwrap_or(domain);
            if domain.len() > 253
                || !domain.contains('.')
                || domain.parse::<std::net::IpAddr>().is_ok()
                || !domain.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
            {
                r.skipped += 1;
                continue;
            }
            if set.insert(domain.to_ascii_lowercase()) {
                r.count += 1
            }
        }
        Ok(r)
    }
}

const MINUTES: usize = 60;
const MAX_EVENTS: usize = 200;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Default, Clone, Copy)]
struct Bucket {
    minute: u64,
    queries: u64,
    blocked: u64,
}
#[derive(Default)]
struct Metrics {
    queries: u64,
    micros: u64,
    dns: u64,
    connections: u64,
    buckets: Vec<Bucket>,
    events: VecDeque<(u64, String, String)>,
}
impl Metrics {
    fn record(&mut self, host: &str, action: &str, dns: bool, elapsed: Duration) {
        let time = now();
        let minute = time / 60;
        if self.buckets.is_empty() {
            self.buckets.resize(MINUTES, Bucket::default());
        }
        let Some(bucket) = self.buckets.get_mut((minute % MINUTES as u64) as usize) else {
            return;
        };
        if bucket.minute != minute {
            *bucket = Bucket {
                minute,
                ..Default::default()
            };
        }
        if dns {
            self.queries += 1;
            self.micros = self.micros.saturating_add(elapsed.as_micros() as u64);
            bucket.queries += 1;
        }
        if action.is_empty() {
            return;
        }
        if dns {
            self.dns += 1;
        } else {
            self.connections += 1;
        }
        bucket.blocked += 1;
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_back();
        }
        self.events
            .push_front((time, host.to_owned(), action.to_owned()));
    }
}
pub struct AdSnapshot {
    pub queries: u64,
    pub micros: u64,
    pub dns: u64,
    pub connections: u64,
    pub count: u64,
    pub skipped: u64,
    pub dns_enabled: bool,
    pub connections_enabled: bool,
    pub queries_history: Vec<u64>,
    pub blocked_history: Vec<u64>,
    pub events: Vec<(u64, String, String)>,
}
#[derive(Default)]
pub struct AdFilter {
    rules: RwLock<Rules>,
    metrics: Mutex<Metrics>,
}

impl AdFilter {
    pub fn reload(&self, home: &HomeDir) -> io::Result<()> {
        let rules = match home.open_read("adblock.txt") {
            Ok(file) => {
                // Match the importer's 16 MiB limit plus the mode line.
                let limit = 16 * 1024 * 1024 + 16;
                let mut input = String::new();
                file.take(limit + 1).read_to_string(&mut input)?;
                if input.len() as u64 > limit {
                    return Err(io::Error::other("filter too large"));
                }
                Rules::parse(&input)?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Rules::default(),
            Err(e) => return Err(e),
        };
        *write(&self.rules) = rules;
        Ok(())
    }
    pub fn snapshot(&self, reset: bool, details: bool) -> AdSnapshot {
        let r = read(&self.rules);
        let mut m = lock(&self.metrics);
        if reset {
            *m = Metrics::default();
        }
        let mut queries_history = Vec::with_capacity(MINUTES);
        let mut blocked_history = Vec::with_capacity(MINUTES);
        let minute = now() / 60;
        for age in (0..MINUTES).rev() {
            let at = minute.saturating_sub(age as u64);
            let bucket = m
                .buckets
                .get((at % MINUTES as u64) as usize)
                .filter(|b| b.minute == at)
                .copied()
                .unwrap_or_default();
            queries_history.push(bucket.queries);
            blocked_history.push(bucket.blocked);
        }
        AdSnapshot {
            queries: m.queries,
            micros: m.micros,
            dns: m.dns,
            connections: m.connections,
            count: r.count,
            skipped: r.skipped,
            dns_enabled: r.dns,
            connections_enabled: r.connections,
            queries_history,
            blocked_history,
            events: if details {
                m.events.iter().cloned().collect()
            } else {
                vec![]
            },
        }
    }
    pub(crate) fn filters_dns(&self) -> bool {
        let r = read(&self.rules);
        r.dns && r.count != 0
    }
    pub(crate) fn answered(&self, elapsed: Duration) {
        lock(&self.metrics).record("", "", true, elapsed);
    }
    pub fn blocks(&self, host: &str, dns: bool) -> bool {
        self.decision(host, dns, None).is_some()
    }
    pub(crate) fn decision(
        &self,
        host: &str,
        dns: bool,
        start: Option<std::time::Instant>,
    ) -> Option<bool> {
        let r = read(&self.rules);
        if !(if dns { r.dns } else { r.connections }) || r.count == 0 {
            return None;
        }
        let host = host.trim_end_matches('.');
        let lower;
        let host = if host.bytes().any(|b| b.is_ascii_uppercase()) {
            lower = host.to_ascii_lowercase();
            lower.as_str()
        } else {
            host
        };
        if !r.deny.matches(host) || r.allow.matches(host) {
            return None;
        }
        let action = if !dns {
            "REJECT"
        } else if r.zero {
            "Zero IP"
        } else {
            "NXDOMAIN"
        };
        lock(&self.metrics).record(
            host,
            action,
            dns,
            start.map(|s| s.elapsed()).unwrap_or_default(),
        );
        Some(r.zero)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adblock_boundaries_exceptions_and_counts() -> io::Result<()> {
        let f = AdFilter {
            rules: RwLock::new(Rules::parse(
                "both\n||ads.test^\n@@||ok.ads.test^\n0.0.0.0 tracker.test\n||ads.test^\n||bad.test^$dnstype=A\n",
            )?),
            ..Default::default()
        };
        assert!(f.blocks("cdn.ADS.test.", true));
        assert!(f.blocks("tracker.test", false));
        for d in [
            "notads.test",
            "ok.ads.test",
            "x.ok.ads.test",
            "bad.test",
            "sub.tracker.test",
        ] {
            assert!(!f.blocks(d, true))
        }
        let m = f.snapshot(false, true);
        assert_eq!(
            (m.dns, m.connections, m.count, m.skipped, m.events.len()),
            (1, 1, 3, 1, 2)
        );
        assert_eq!(m.blocked_history.iter().sum::<u64>(), 2);
        f.snapshot(true, false);
        assert_eq!(f.snapshot(false, false).dns, 0);
        Ok(())
    }

    #[test]
    fn adblock_accepts_dns_none_with_optional_connection_rejection() -> io::Result<()> {
        for (mode, connections) in [
            ("connections", true),
            ("none", false),
            ("off:connections", false),
            ("off:none", false),
        ] {
            let rules = Rules::parse(&format!("{mode}\n||ads.test^"))?;
            assert!(!rules.dns);
            assert_eq!(rules.connections, connections);
        }
        Ok(())
    }
}
