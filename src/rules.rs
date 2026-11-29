//! The rule model: what the user decided, per program. Plain Rust (no Windows calls), so it
//! is unit-tested on Linux as well.
//!
//! A program has an ordered list of rules and a fallback ("everything else"). A connection is
//! checked against the rules first; a block rule beats an allow rule (as in Windows Firewall);
//! if no rule matches, the fallback decides.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Fallback {
    /// Everything not covered by a rule is allowed.
    Allow,
    /// Blocked, and the user is asked (the default for a new program).
    Ask,
    /// Blocked without asking.
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
    /// Ping and other network control messages (IPv4); they have no ports.
    Icmp,
    /// The same for IPv6.
    Icmpv6,
}

impl Proto {
    pub fn number(self) -> u32 {
        match self {
            Proto::Tcp => 6,
            Proto::Udp => 17,
            Proto::Icmp => 1,
            Proto::Icmpv6 => 58,
        }
    }
    /// ICMP has no ports: rules on it never look at one.
    pub fn has_ports(self) -> bool {
        matches!(self, Proto::Tcp | Proto::Udp)
    }
    pub fn from_number(n: u32) -> Option<Self> {
        match n {
            6 => Some(Proto::Tcp),
            17 => Some(Proto::Udp),
            1 => Some(Proto::Icmp),
            58 => Some(Proto::Icmpv6),
            _ => None,
        }
    }
}

/// What a rule applies to. Fields left `None` match anything.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// Host name, or `*.example.com` for the name and everything under it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// One address, `a.b.c.d/nn`, or `first-last`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// "web" means TCP 80, 443 and UDP 443.
    #[serde(default)]
    pub web: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<Proto>,
    /// Remote port(s), e.g. "22" or "8000-8100".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<String>,
}

impl Target {
    pub fn any() -> Self {
        Self::default()
    }
    pub fn web() -> Self {
        Self { web: true, ..Self::default() }
    }
    pub fn is_any(&self) -> bool {
        self == &Self::default()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Expiry {
    Never,
    /// Unix time, seconds.
    At { unix: u64 },
    /// Until Windows restarts: valid while the boot time stays the same.
    UntilRestart { boot: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    User,
    Default,
    Eset,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub allow: bool,
    pub target: Target,
    pub expiry: Expiry,
    pub source: Source,
    /// For host rules: addresses seen for that name, so Windows Firewall can be told.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seen_addresses: Vec<String>,
    /// When each learned address was last seen in a DNS answer or a connection (Unix seconds).
    /// An address not seen for `ADDRESS_KEEP` leaves the list: the service may have moved away,
    /// and the address may belong to someone else by now.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub seen_at: BTreeMap<String, u64>,
    /// A rule for connections from outside to this program: `target.address` is the other
    /// computer (or network), `target.ports` the port here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inbound: bool,
    /// When the rule was made (missing for rules from before this was kept).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    /// Full path of the program (DOS form), lower case is used as the key.
    pub path: String,
    /// For svchost.exe: the service this entry is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub fallback: Fallback,
    /// Who set the fallback (shown as the reason for a block or an allow).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_source: Option<Source>,
    /// When "everything else" was last set (missing for choices made before this was kept).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_at: Option<u64>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// For a program known only by file name (as ESET exports it): the full paths it was
    /// seen running from. Windows Firewall needs full paths, so rules go to each of these.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seen_paths: Vec<String>,
}

impl Program {
    /// True when `path` is only a file name ("node.exe"), not a full path.
    pub fn by_file_name(&self) -> bool {
        !self.path.contains('\\') && !self.path.eq_ignore_ascii_case("System")
    }
}

/// A path on another computer (\\\\server\\share, \\\\?\\UNC\\…, \\Device\\Mup\\…). Never opened: just
/// looking at such a file makes Windows sign in to that computer, as this service.
pub fn is_remote_path(path: &str) -> bool {
    let p = path.trim().to_ascii_lowercase();
    if p.starts_with("\\\\?\\") {
        return p.starts_with("\\\\?\\unc\\"); // \\?\C:\… is a local long path
    }
    p.starts_with("\\\\") || p.starts_with("\\device\\mup")
}

/// "c:\\x\\node.exe" → "node.exe".
pub fn file_name(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

/// One connection attempt, as far as rules care.
#[derive(Clone, Debug)]
pub struct Attempt<'a> {
    pub ip: IpAddr,
    pub port: u16,
    pub proto: Option<Proto>,
    /// Host names known for this address (from the program's own DNS answer first).
    pub hosts: &'a [String],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Block,
    /// No rule and the fallback says ask.
    Ask,
}

pub fn program_key(path: &str, service: Option<&str>) -> String {
    match service {
        Some(s) => format!("{}|{}", path.to_lowercase(), s.to_lowercase()),
        None => path.to_lowercase(),
    }
}

impl Expiry {
    pub fn active(&self, now: u64, boot: u64) -> bool {
        match *self {
            Expiry::Never => true,
            Expiry::At { unix } => now < unix,
            Expiry::UntilRestart { boot: b } => b == boot,
        }
    }
}

pub fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_lowercase();
    let host = host.trim_end_matches('.').to_lowercase();
    match pattern.strip_prefix("*.") {
        Some(base) => host == base || host.ends_with(&format!(".{base}")),
        None => host == pattern,
    }
}

fn ip_to_u128(ip: IpAddr) -> (bool, u128) {
    match ip {
        IpAddr::V4(v4) => (false, u32::from(v4) as u128),
        IpAddr::V6(v6) => (true, u128::from(v6)),
    }
}

/// Our rule's id in a Windows Firewall filter name ("… NetVeto <program> · r257", "· in · r257").
pub fn rule_id_in_filter_name(filter_name: &str, prefix: &str) -> Option<String> {
    if !filter_name.contains(prefix) {
        return None;
    }
    filter_name.split(" · ").map(str::trim).find(|seg| seg.len() > 1 && seg.starts_with('r') && seg[1..].chars().all(|c| c.is_ascii_digit())).map(str::to_string)
}

/// How long a learned address stays without being seen again (a week).
pub const ADDRESS_KEEP: u64 = 7 * 24 * 60 * 60;

/// One address, `a.b.c.d/nn`, or `first-last`, several with commas.
pub fn valid_addresses(spec: &str) -> bool {
    !spec.trim().is_empty()
        && spec.split(',').all(|part| {
            let part = part.trim();
            if let Some((a, n)) = part.split_once('/') {
                let max = if a.contains(':') { 128 } else { 32 };
                a.trim().parse::<IpAddr>().is_ok() && n.trim().parse::<u8>().is_ok_and(|n| n <= max)
            } else if let Some((a, b)) = part.split_once('-') {
                a.trim().parse::<IpAddr>().is_ok() && b.trim().parse::<IpAddr>().is_ok()
            } else {
                part.parse::<IpAddr>().is_ok()
            }
        })
}

/// Whether `ip` is in `spec`: one address, a network, a range, or several of these with commas.
pub fn address_matches(spec: &str, ip: IpAddr) -> bool {
    spec.split(',').map(str::trim).filter(|p| !p.is_empty()).any(|p| address_matches_one(p, ip))
}

fn address_matches_one(spec: &str, ip: IpAddr) -> bool {
    let spec = spec.trim();
    if let Some((first, last)) = spec.split_once('-') {
        let (Ok(a), Ok(b)) = (first.trim().parse::<IpAddr>(), last.trim().parse::<IpAddr>()) else {
            return false;
        };
        let (fa, va) = ip_to_u128(a);
        let (fb, vb) = ip_to_u128(b);
        let (fi, vi) = ip_to_u128(ip);
        return fa == fi && fb == fi && va <= vi && vi <= vb;
    }
    if let Some((base, bits)) = spec.split_once('/') {
        let (Ok(base), Ok(bits)) = (base.parse::<IpAddr>(), bits.parse::<u32>()) else {
            return false;
        };
        let (fb, vb) = ip_to_u128(base);
        let (fi, vi) = ip_to_u128(ip);
        let width = if fb { 128 } else { 32 };
        if fb != fi || bits > width {
            return false;
        }
        if bits == 0 {
            return true;
        }
        let shift = width - bits;
        return (vb >> shift) == (vi >> shift);
    }
    spec.parse::<IpAddr>().is_ok_and(|a| a == ip)
}

pub fn ports_match(spec: &str, port: u16) -> bool {
    spec.split(',').any(|part| {
        let part = part.trim();
        match part.split_once('-') {
            Some((a, b)) => match (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                (Ok(a), Ok(b)) => a <= port && port <= b,
                _ => false,
            },
            None => part.parse::<u16>() == Ok(port),
        }
    })
}

impl Target {
    pub fn matches(&self, a: &Attempt) -> bool {
        if self.web {
            let web = matches!((a.proto, a.port), (Some(Proto::Tcp), 80 | 443) | (Some(Proto::Udp), 443));
            if !web {
                return false;
            }
        }
        if let Some(p) = self.proto {
            if a.proto != Some(p) {
                return false;
            }
        }
        if let Some(ports) = &self.ports {
            // A rule about ports is about TCP and UDP: ping (ICMP) has none.
            if a.proto.is_some_and(|p| !p.has_ports()) || !ports_match(ports, a.port) {
                return false;
            }
        }
        if let Some(addr) = &self.address {
            if !address_matches(addr, a.ip) {
                return false;
            }
        }
        if let Some(host) = &self.host {
            if !a.hosts.iter().any(|h| host_matches(host, h)) {
                return false;
            }
        }
        true
    }
}

impl Program {
    /// Rules that are in force now.
    /// Blocks by host name that cannot hold: traffic of the same kind (protocol and port) is
    /// allowed anyway, by "everything else: allowed" or by an allow rule for any destination, so a
    /// new address of that host (not learned yet) would pass. Returns those host names.
    pub fn unsafe_name_blocks(&self) -> Vec<String> {
        // Which (protocol, port) a target covers: None = any.
        fn kinds(t: &Target) -> Vec<(Option<Proto>, Option<String>)> {
            if t.web {
                return vec![(Some(Proto::Tcp), Some("80,443".into())), (Some(Proto::Udp), Some("443".into()))];
            }
            vec![(t.proto, t.ports.clone())]
        }
        fn ports_overlap(a: &Option<String>, b: &Option<String>) -> bool {
            match (a, b) {
                (Some(a), Some(b)) => (0..=u16::MAX).step_by(1).any(|p| ports_match(a, p) && ports_match(b, p)),
                _ => true,
            }
        }
        fn overlap(a: &Target, b: &Target) -> bool {
            kinds(a).iter().any(|(pa, xa)| kinds(b).iter().any(|(pb, xb)| {
                let proto = pa.is_none() || pb.is_none() || pa == pb;
                // A port rule says nothing about ping.
                proto && ports_overlap(xa, xb)
            }))
        }
        let broad_allows: Vec<&Rule> = self.rules.iter()
            .filter(|r| r.allow && !r.inbound && r.target.host.is_none() && r.target.address.is_none())
            .collect();
        self.rules.iter()
            .filter(|r| !r.allow && !r.inbound)
            .filter_map(|r| r.target.host.as_ref().map(|h| (r, h)))
            .filter(|(r, _)| self.fallback == Fallback::Allow || broad_allows.iter().any(|a| overlap(&a.target, &r.target)))
            .map(|(_, h)| h.clone())
            .collect()
    }

    pub fn active_rules(&self, now: u64, boot: u64) -> impl Iterator<Item = &Rule> {
        self.rules.iter().filter(move |r| r.expiry.active(now, boot))
    }

    /// For connections from outside (`a.ip` the other computer, `a.port` the port here).
    /// Only inbound rules count; with none matching, the answer is to ask.
    pub fn verdict_in(&self, a: &Attempt, now: u64, boot: u64) -> Verdict {
        let mut allowed = false;
        for r in self.active_rules(now, boot).filter(|r| r.inbound) {
            if r.target.matches(a) {
                if !r.allow {
                    return Verdict::Block;
                }
                allowed = true;
            }
        }
        if allowed { Verdict::Allow } else { Verdict::Ask }
    }

    pub fn verdict(&self, a: &Attempt, now: u64, boot: u64) -> Verdict {
        let mut allowed = false;
        for r in self.active_rules(now, boot).filter(|r| !r.inbound) {
            if r.target.matches(a) {
                if !r.allow {
                    return Verdict::Block;
                }
                allowed = true;
            }
        }
        if allowed {
            return Verdict::Allow;
        }
        match self.fallback {
            Fallback::Allow => Verdict::Allow,
            Fallback::Block => Verdict::Block,
            Fallback::Ask => Verdict::Ask,
        }
    }

    /// Drops rules that ran out, and learned addresses not seen for `ADDRESS_KEEP`. Returns true
    /// if anything changed.
    pub fn prune(&mut self, now: u64, boot: u64) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.expiry.active(now, boot));
        let mut changed = before != self.rules.len();
        for r in self.rules.iter_mut() {
            // Addresses from before this was kept start their clock now.
            for ip in &r.seen_addresses {
                if !r.seen_at.contains_key(ip) {
                    r.seen_at.insert(ip.clone(), now);
                    changed = true;
                }
            }
            let n = r.seen_addresses.len();
            let seen_at = &r.seen_at;
            r.seen_addresses.retain(|ip| seen_at.get(ip).is_some_and(|t| now.saturating_sub(*t) < ADDRESS_KEEP));
            if r.seen_addresses.len() != n {
                changed = true;
                let keep: std::collections::HashSet<String> = r.seen_addresses.iter().cloned().collect();
                r.seen_at.retain(|ip, _| keep.contains(ip));
            }
        }
        changed
    }
}

/// Everything that is saved to disk.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Store {
    #[serde(default)]
    pub programs: BTreeMap<String, Program>,
    /// Used to make rule ids unique.
    #[serde(default)]
    pub next_id: u64,
    /// Set once the user chose to keep protection on after the first trial run.
    #[serde(default)]
    pub trial_confirmed: bool,
    /// The user's on/off choice; the engine starts in this state. Off until first turned on.
    #[serde(default)]
    pub protection_on: bool,
    /// "Only our rules": other programs' allow rules in Windows Firewall do not count
    /// (kept after the user confirmed it; see win/layer.rs).
    #[serde(default)]
    pub only_ours: bool,
}

impl Store {
    pub fn new_rule_id(&mut self) -> String {
        self.next_id += 1;
        format!("r{}", self.next_id)
    }

    pub fn program_mut(&mut self, path: &str, service: Option<&str>) -> &mut Program {
        self.programs.entry(program_key(path, service)).or_insert_with(|| Program {
            path: path.to_string(),
            service: service.map(str::to_string),
            fallback: Fallback::Ask,
            fallback_source: None,
            fallback_at: None,
            rules: Vec::new(),
            seen_paths: Vec::new(),
        })
    }

    pub fn prune(&mut self, now: u64, boot: u64) -> bool {
        let mut changed = false;
        for p in self.programs.values_mut() {
            changed |= p.prune(now, boot);
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attempt<'a>(ip: &str, port: u16, proto: Proto, hosts: &'a [String]) -> Attempt<'a> {
        Attempt { ip: ip.parse().unwrap(), port, proto: Some(proto), hosts }
    }

    fn rule(allow: bool, target: Target) -> Rule {
        Rule {
            id: "r".into(),
            allow,
            target,
            expiry: Expiry::Never,
            source: Source::User,
            seen_addresses: vec![],
            seen_at: BTreeMap::new(),
            inbound: false,
            created: None,
        }
    }

    fn program(fallback: Fallback, rules: Vec<Rule>) -> Program {
        Program { path: "c:\\a.exe".into(), service: None, fallback, fallback_source: None, fallback_at: None, rules, seen_paths: vec![] }
    }

    #[test]
    fn web_allowed_rest_asks_and_host_block_wins() {
        let p = program(
            Fallback::Ask,
            vec![
                rule(true, Target::web()),
                rule(false, Target { host: Some("bugsense.com".into()), ..Target::any() }),
            ],
        );
        let api = ["api.strem.io".to_string()];
        let bug = ["bugsense.com".to_string()];
        assert_eq!(p.verdict(&attempt("1.2.3.4", 443, Proto::Tcp, &api), 0, 0), Verdict::Allow);
        assert_eq!(p.verdict(&attempt("1.2.3.4", 443, Proto::Udp, &api), 0, 0), Verdict::Allow);
        assert_eq!(p.verdict(&attempt("5.6.7.8", 443, Proto::Tcp, &bug), 0, 0), Verdict::Block);
        assert_eq!(p.verdict(&attempt("1.2.3.4", 8080, Proto::Tcp, &api), 0, 0), Verdict::Ask);
    }

    #[test]
    fn inbound_and_outbound_rules_stay_apart() {
        let mut lan = rule(true, Target { address: Some("192.168.1.0/24".into()), ports: Some("8080".into()), proto: Some(Proto::Tcp), ..Target::any() });
        lan.inbound = true;
        let p = program(Fallback::Allow, vec![lan]);
        let none: Vec<String> = vec![];
        // From the LAN to port 8080: allowed; from elsewhere or another port: ask.
        assert_eq!(p.verdict_in(&attempt("192.168.1.20", 8080, Proto::Tcp, &none), 0, 0), Verdict::Allow);
        assert_eq!(p.verdict_in(&attempt("10.0.0.5", 8080, Proto::Tcp, &none), 0, 0), Verdict::Ask);
        assert_eq!(p.verdict_in(&attempt("192.168.1.20", 22, Proto::Tcp, &none), 0, 0), Verdict::Ask);
        // The program's outbound "allow everything" does not open it to the outside.
        let q = program(Fallback::Allow, vec![]);
        assert_eq!(q.verdict_in(&attempt("192.168.1.20", 8080, Proto::Tcp, &none), 0, 0), Verdict::Ask);
        // And an inbound rule does not count for outbound connections.
        let mut block_in = rule(false, Target::any());
        block_in.inbound = true;
        let r = program(Fallback::Allow, vec![block_in]);
        assert_eq!(r.verdict(&attempt("1.1.1.1", 443, Proto::Tcp, &none), 0, 0), Verdict::Allow);
    }

    #[test]
    fn address_lists_match() {
        let lan = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";
        assert!(address_matches(lan, "192.168.1.23".parse().unwrap()));
        assert!(address_matches(lan, "172.20.0.1".parse().unwrap()));
        assert!(!address_matches(lan, "8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn rule_ids_in_filter_names() {
        let id = |n: &str| rule_id_in_filter_name(n, "NetVeto ");
        assert_eq!(id("NetVeto: NetVeto WireGuard: Fast, Modern, Secure VPN Tunnel · r257").as_deref(), Some("r257"));
        assert_eq!(id("NetVeto node · in · r12").as_deref(), Some("r12"));
        assert_eq!(id("NetVeto Edge · r3 · a1b2").as_deref(), Some("r3"));
        assert_eq!(id("NetVeto Edge · all · a1b2"), None);
        assert_eq!(id("Core Networking - DNS (UDP-Out) · r5"), None);
    }

    #[test]
    fn name_blocks_that_cannot_hold() {
        let block = |host: &str, proto: Option<Proto>, ports: Option<&str>| Rule { allow: false, ..rule(false, Target { host: Some(host.into()), proto, ports: ports.map(Into::into), ..Target::any() }) };
        let allow = |proto: Option<Proto>, ports: Option<&str>| rule(true, Target { proto, ports: ports.map(Into::into), ..Target::any() });
        // WireGuard: asks for the rest, all UDP allowed, a TCP block by name: safe.
        let wg = program(Fallback::Ask, vec![allow(Some(Proto::Udp), None), block("download.wireguard.com", Some(Proto::Tcp), Some("443"))]);
        assert!(wg.unsafe_name_blocks().is_empty());
        // Everything else allowed: not safe.
        let open = program(Fallback::Allow, vec![block("download.wireguard.com", None, None)]);
        assert_eq!(open.unsafe_name_blocks(), vec!["download.wireguard.com".to_string()]);
        // A broad allow of TCP 443 beside a block of the host on 443: not safe.
        let web = program(Fallback::Ask, vec![allow(Some(Proto::Tcp), Some("443")), block("tracker.example", Some(Proto::Tcp), Some("443"))]);
        assert_eq!(web.unsafe_name_blocks().len(), 1);
        // A broad allow of other ports does not touch it.
        let other = program(Fallback::Ask, vec![allow(Some(Proto::Tcp), Some("22")), block("tracker.example", Some(Proto::Tcp), Some("443"))]);
        assert!(other.unsafe_name_blocks().is_empty());
    }

    #[test]
    fn remote_paths_are_recognized() {
        for remote in [r"\\server\share\x.exe", r"\\?\UNC\server\share\x.exe", r"\Device\Mup\server\x.exe", r"\\.\pipe\x"] {
            assert!(is_remote_path(remote), "{remote}");
        }
        for local in [r"C:\Program Files\x.exe", r"\\?\C:\very\long\x.exe", r"\device\harddiskvolume3\x.exe", "node.exe", "System"] {
            assert!(!is_remote_path(local), "{local}");
        }
    }

    #[test]
    fn learned_addresses_leave_after_a_week_unseen() {
        let mut r = rule(true, Target { host: Some("example.com".into()), ..Target::any() });
        r.seen_addresses = vec!["1.1.1.1".into(), "2.2.2.2".into(), "3.3.3.3".into()];
        r.seen_at.insert("1.1.1.1".into(), 1_000);
        r.seen_at.insert("2.2.2.2".into(), 1_000 + ADDRESS_KEEP);
        // 3.3.3.3 has no time yet: its clock starts now.
        let mut p = program(Fallback::Ask, vec![r]);
        let now = 1_000 + ADDRESS_KEEP + 10;
        assert!(p.prune(now, 0));
        assert_eq!(p.rules[0].seen_addresses, vec!["2.2.2.2".to_string(), "3.3.3.3".to_string()]);
        assert_eq!(p.rules[0].seen_at.get("3.3.3.3"), Some(&now));
        assert!(!p.rules[0].seen_at.contains_key("1.1.1.1"));
    }

    #[test]
    fn addresses_are_checked() {
        for ok in ["8.8.8.8", "192.168.1.0/24", "10.0.0.1-10.0.0.9", "1.1.1.1, 2001:db8::1", "2001:db8::/32"] {
            assert!(valid_addresses(ok), "{ok}");
        }
        for bad in ["", "8.8.8", "1.2.3.4/33", "example.com", "1.2.3.4-x"] {
            assert!(!valid_addresses(bad), "{bad}");
        }
    }

    #[test]
    fn ping_is_matched_by_protocol_not_port() {
        let none: Vec<String> = vec![];
        let ping = Attempt { ip: "8.8.8.8".parse().unwrap(), port: 0, proto: Some(Proto::Icmp), hosts: &none };
        // Allowing ping to an address works with no port in the rule.
        let allow_ping = rule(true, Target { address: Some("8.8.8.8".into()), proto: Some(Proto::Icmp), ..Target::any() });
        assert_eq!(program(Fallback::Ask, vec![allow_ping]).verdict(&ping, 0, 0), Verdict::Allow);
        // A rule about port 443 (any protocol) is not about ping.
        let web = rule(true, Target { ports: Some("443".into()), ..Target::any() });
        assert_eq!(program(Fallback::Ask, vec![web]).verdict(&ping, 0, 0), Verdict::Ask);
        // A rule for the whole address covers ping too.
        let addr = rule(true, Target { address: Some("8.8.8.8".into()), ..Target::any() });
        assert_eq!(program(Fallback::Ask, vec![addr]).verdict(&ping, 0, 0), Verdict::Allow);
    }

    #[test]
    fn fallback_decides_when_no_rule_matches() {
        let none: [String; 0] = [];
        let a = attempt("1.2.3.4", 22, Proto::Tcp, &none);
        assert_eq!(program(Fallback::Allow, vec![]).verdict(&a, 0, 0), Verdict::Allow);
        assert_eq!(program(Fallback::Block, vec![]).verdict(&a, 0, 0), Verdict::Block);
    }

    #[test]
    fn wildcard_hosts() {
        assert!(host_matches("*.docker.io", "registry-1.docker.io"));
        assert!(host_matches("*.docker.io", "docker.io"));
        assert!(!host_matches("*.docker.io", "notdocker.io"));
        assert!(host_matches("Login.Live.com.", "login.live.com"));
    }

    #[test]
    fn addresses_and_ports() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(address_matches("20.190.181.0/24", ip("20.190.181.200")));
        assert!(!address_matches("20.190.181.0/24", ip("20.190.182.1")));
        assert!(address_matches("10.0.0.1-10.0.0.9", ip("10.0.0.5")));
        assert!(!address_matches("10.0.0.1-10.0.0.9", ip("::1")));
        assert!(address_matches("fe80::/10", ip("fe80::1")));
        assert!(ports_match("22", 22));
        assert!(ports_match("80, 443", 443));
        assert!(ports_match("8000-8100", 8080));
        assert!(!ports_match("8000-8100", 22));
    }

    #[test]
    fn expiry_and_prune() {
        let mut p = program(Fallback::Ask, vec![]);
        let mut timed = rule(true, Target::any());
        timed.expiry = Expiry::At { unix: 100 };
        let mut boot = rule(true, Target::any());
        boot.expiry = Expiry::UntilRestart { boot: 7 };
        p.rules = vec![timed, boot];
        let none: [String; 0] = [];
        let a = attempt("1.2.3.4", 22, Proto::Tcp, &none);
        assert_eq!(p.verdict(&a, 50, 7), Verdict::Allow);
        assert_eq!(p.verdict(&a, 150, 8), Verdict::Ask);
        assert!(p.prune(150, 7));
        assert_eq!(p.rules.len(), 1);
    }
}
