use serde::{Deserialize, Serialize};
use std::{fmt, net::Ipv4Addr, str::FromStr};

/// One connection slot, `vpn1` to `vpn250`. The number names the session folder and the WSL
/// namespace (`vpnrelay-vpnN`), and fixes the relay link (`vrN-host`), the transit /30 and the
/// full-tunnel policy table (`21000 + 10·N`); session.sh and cleanup.sh derive them the same way.
/// A number is free again once its connection is removed.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Profile(u16);

impl Profile {
    /// The transit /30s fit in 169.254.231.0 to 169.254.234.255.
    pub const MAX: u16 = 250;

    pub fn new(number: u16) -> Option<Self> {
        (1..=Self::MAX).contains(&number).then_some(Self(number))
    }

    /// Every possible slot, lowest first.
    pub fn all() -> impl Iterator<Item = Self> {
        (1..=Self::MAX).map(Self)
    }

    /// 1 to `MAX`.
    pub fn number(self) -> u16 {
        self.0
    }

    pub fn id(self) -> String {
        format!("vpn{}", self.0)
    }

    /// The WSL side of the slot's relay veth, as `ip route` names it.
    pub fn from_link(device: &str) -> Option<Self> {
        device.strip_prefix("vr")?.strip_suffix("-host").and_then(Self::parse_number)
    }

    fn parse_number(text: &str) -> Option<Self> {
        if text.is_empty() || text.len() > 3 || text.starts_with('0') || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        Self::new(text.parse().ok()?)
    }
}

impl FromStr for Profile {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value.strip_prefix("vpn").and_then(Self::parse_number).ok_or_else(|| format!("Unknown VPN profile: {value}"))
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "vpn{}", self.0)
    }
}

impl Serialize for Profile {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Profile {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cidr {
    start: u32,
    prefix: u8,
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let invalid = || format!("Invalid IPv4 CIDR: {value}");
        let (address, prefix) = value.split_once('/').ok_or_else(invalid)?;
        let address: Ipv4Addr = address.parse().map_err(|_| invalid())?;
        let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
        if prefix > 32 {
            return Err(invalid());
        }
        let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
        let start = u32::from(address) & mask;
        Ok(Self { start, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}/{}", Ipv4Addr::from(self.start), self.prefix)
    }
}

impl Cidr {
    fn low(self) -> u64 {
        u64::from(self.start)
    }

    fn high(self) -> u64 {
        self.low() + (1 << (32 - self.prefix))
    }

    pub fn prefix(self) -> u8 {
        self.prefix
    }

    pub fn network(self) -> Ipv4Addr {
        Ipv4Addr::from(self.start)
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.low() < other.high() && other.low() < self.high()
    }

    pub fn contains(self, other: Self) -> bool {
        self.low() <= other.low() && other.high() <= self.high()
    }

    /// The enclosing network of the given prefix length (at most this one's).
    pub fn supernet(self, prefix: u8) -> Self {
        let prefix = prefix.min(self.prefix);
        let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
        Self { start: self.start & mask, prefix }
    }

    pub fn host(address: Ipv4Addr) -> Self {
        Self { start: u32::from(address), prefix: 32 }
    }

    /// This range minus the given ones, as the fewest aligned CIDRs.
    pub fn subtract(self, removed: &[Cidr]) -> Vec<Cidr> {
        let routes: Vec<ExistingRoute> = removed.iter()
            .map(|cidr| ExistingRoute { cidr: *cidr, source: String::new(), owner: None }).collect();
        partition(self, &routes.iter().collect::<Vec<_>>()).into_iter()
            .filter(|(_, covered)| !covered).map(|(cidr, _)| cidr).collect()
    }
}

/// What the automatic route learner may claim for one connection.
pub struct LearnLimits<'a> {
    /// The connection's manual and gateway ranges: already routed, never re-learned.
    pub own: &'a [Cidr],
    /// Manual exclusions of this connection, and ranges other connections claim by hand or by
    /// gateway push. They take priority: nothing learned may overlap them.
    pub reserved: &'a [Cidr],
    /// Routes other software or profiles hold now. A merge must not swallow them; a /24 that
    /// overlaps one stays and the planner translates it.
    pub foreign: &'a [Cidr],
}

/// Addresses seen often enough (packets, or a DNS answer) become /24 routes; three or more /24s in
/// a /16 merge into the /16 when nothing reserved or foreign lies inside it. When a foreign route
/// appears inside a merged /16, the merge splits back into the /24s that were actually used.
pub fn learned_networks(observed: &[(Ipv4Addr, u64)], limits: &LearnLimits) -> Vec<Cidr> {
    const MINIMUM_HITS: u64 = 3;
    const MAXIMUM: usize = 64;
    let mut narrow: Vec<Cidr> = Vec::new();
    for (address, hits) in observed {
        let host = Cidr::host(*address);
        if *hits < MINIMUM_HITS || limits.own.iter().chain(limits.reserved).any(|net| net.overlaps(host)) {
            continue;
        }
        let block = host.supernet(24);
        if !narrow.contains(&block) {
            narrow.push(block);
        }
    }
    narrow.sort_by_key(|cidr| cidr.start);
    let mut result: Vec<Cidr> = Vec::new();
    let mut index = 0;
    while index < narrow.len() {
        let wide = narrow[index].supernet(16);
        let members: Vec<Cidr> = narrow[index..].iter().take_while(|cidr| wide.contains(**cidr)).copied().collect();
        index += members.len();
        let blocked = limits.reserved.iter().chain(limits.foreign).any(|net| net.overlaps(wide) && !net.contains(wide))
            || limits.own.iter().any(|net| wide.overlaps(*net) && !wide.contains(*net));
        if members.len() >= 3 && !blocked {
            result.push(wide);
        } else {
            // A /24 may still hold a reserved address: keep the rest of it.
            for member in members {
                result.extend(member.subtract(limits.reserved));
            }
        }
    }
    result.truncate(MAXIMUM);
    result
}

#[derive(Clone, Debug)]
pub struct ExistingRoute {
    pub cidr: Cidr,
    pub source: String,
    pub owner: Option<Profile>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lease {
    pub profile: Profile,
    pub original: String,
    pub alias: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Mapping {
    pub profile: Profile,
    pub original: String,
    pub alias: Option<String>,
    pub conflicts: Vec<String>,
    pub blocked: Option<String>,
}

impl Mapping {
    pub fn access_cidr(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.original)
    }
}

// Partition a half-open IPv4 interval into the fewest aligned CIDRs.
fn blocks(mut low: u64, high: u64) -> Vec<Cidr> {
    let mut result = Vec::new();
    while low < high {
        let alignment = low.trailing_zeros().min(32);
        let capacity = (high - low).ilog2();
        let host_bits = alignment.min(capacity);
        result.push(Cidr {
            start: low as u32,
            prefix: (32 - host_bits) as u8,
        });
        low += 1 << host_bits;
    }
    result
}

fn partition(target: Cidr, routes: &[&ExistingRoute]) -> Vec<(Cidr, bool)> {
    let mut overlaps: Vec<_> = routes
        .iter()
        .filter(|route| route.cidr.overlaps(target))
        .map(|route| (route.cidr.low().max(target.low()), route.cidr.high().min(target.high())))
        .collect();
    overlaps.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (low, high) in overlaps {
        if let Some(last) = merged.last_mut().filter(|last| low <= last.1) {
            last.1 = last.1.max(high);
        } else {
            merged.push((low, high));
        }
    }
    let mut cursor = target.low();
    let mut result = Vec::new();
    for (low, high) in merged {
        result.extend(blocks(cursor, low).into_iter().map(|cidr| (cidr, false)));
        result.extend(blocks(low, high).into_iter().map(|cidr| (cidr, true)));
        cursor = high;
    }
    result.extend(blocks(cursor, target.high()).into_iter().map(|cidr| (cidr, false)));
    result
}

fn alias_for(
    profile: Profile,
    original_name: &str,
    prefix: u8,
    reserved: &[Cidr],
    leases: &mut Vec<Lease>,
) -> (Option<String>, Option<String>) {
    if let Some(lease) = leases.iter().find(|lease| lease.profile == profile && lease.original == original_name) {
        let blocked = match lease.alias.parse::<Cidr>() {
            Ok(alias) if alias.prefix == prefix && !reserved.iter().any(|net| net.overlaps(alias)) => None,
            _ => Some("The reserved alias overlaps an active route or profile range. Reassign it explicitly.".into()),
        };
        return (Some(lease.alias.clone()), blocked);
    }

    let taken: Vec<Cidr> = leases.iter().filter_map(|lease| lease.alias.parse().ok()).collect();
    for pool in ["10.250.0.0/16", "172.30.0.0/16", "192.168.240.0/20"] {
        let pool: Cidr = pool.parse().expect("static pool");
        if prefix < pool.prefix {
            continue;
        }
        let increment = 1u64 << (32 - prefix);
        let mut start = pool.low();
        while start < pool.high() {
            let candidate = Cidr { start: start as u32, prefix };
            if let Some(collision) = reserved.iter().chain(&taken).find(|net| net.overlaps(candidate)) {
                start = collision.high().max(start + increment).div_ceil(increment) * increment;
                continue;
            }
            let alias = candidate.to_string();
            leases.push(Lease { profile, original: original_name.into(), alias: alias.clone() });
            return (Some(alias), None);
        }
    }
    (None, Some("No collision-free alias is available in the private alias pools.".into()))
}

pub const DNS_RESERVATION: &str = "dns-resolver";

pub fn resolver_address(
    profile: Profile,
    inventory: &[ExistingRoute],
    wanted: &[(Profile, Cidr)],
    leases: &mut Vec<Lease>,
) -> (Option<String>, Option<String>) {
    let reserved = inventory.iter().map(|route| route.cidr).filter(|net| net.prefix > 1)
        .chain(wanted.iter().map(|(_, cidr)| *cidr))
        .collect::<Vec<_>>();
    alias_for(profile, DNS_RESERVATION, 32, &reserved, leases)
}

pub fn plan(inventory: &[ExistingRoute], wanted: &[(Profile, Cidr)], leases: &mut Vec<Lease>) -> Vec<Mapping> {
    let mut routes: Vec<_> = inventory.iter().filter(|route| route.cidr.prefix > 1).cloned().collect();
    let mut output = Vec::new();
    for (profile, target) in wanted.iter().copied() {
        let first = output.len();
        let other_routes: Vec<_> = routes.iter().filter(|route| route.owner != Some(profile)).collect();
        let pieces = partition(target, &other_routes);
        for (original, conflicting) in pieces {
            let mut mapping = Mapping {
                profile,
                original: original.to_string(),
                alias: None,
                conflicts: Vec::new(),
                blocked: None,
            };
            if conflicting {
                mapping.conflicts = other_routes.iter().filter(|route| {
                    route.cidr.overlaps(original) && !other_routes.iter().any(|other| {
                        other.source == route.source && other.cidr.prefix < route.cidr.prefix
                            && other.cidr.low() <= route.cidr.low() && other.cidr.high() >= route.cidr.high()
                    })
                })
                    .map(|route| format!("{} · {}", route.source, route.cidr)).collect();
                mapping.conflicts.sort();
                mapping.conflicts.dedup();
                let reserved = wanted.iter().map(|(_, cidr)| *cidr)
                    .chain(routes.iter().map(|route| route.cidr))
                    .collect::<Vec<_>>();
                (mapping.alias, mapping.blocked) = alias_for(profile, &mapping.original, original.prefix, &reserved, leases);
            }
            output.push(mapping);
        }
        // Only direct addresses are owned by this profile in the shared routing table.
        routes.extend(output[first..].iter().filter(|row| row.alias.is_none() && row.blocked.is_none())
            .filter_map(|row| row.original.parse().ok())
            .map(|cidr| ExistingRoute { cidr, owner: Some(profile), source: profile.id() }));
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vpn(number: u16) -> Profile {
        Profile::new(number).unwrap()
    }

    #[test]
    fn profiles_use_numbered_slots() {
        assert_eq!("vpn37".parse::<Profile>().unwrap().id(), "vpn37");
        for bad in ["vpn0", "vpn251", "vpn01", "vpn", "vpn1 ", "../vpn1", "other"] {
            assert!(bad.parse::<Profile>().is_err(), "{bad}");
        }
        assert_eq!(serde_json::to_string(&vpn(3)).unwrap(), r#""vpn3""#);
        assert_eq!(serde_json::from_str::<Profile>(r#""vpn1""#).unwrap(), vpn(1));
        assert_eq!(Profile::from_link("vra-host"), None);
        assert_eq!(Profile::from_link("vr12-host"), Some(vpn(12)));
        assert_eq!(Profile::from_link("vr0-host"), None);
        assert_eq!(Profile::all().count(), usize::from(Profile::MAX));
    }

    fn requested() -> Vec<(Profile, Cidr)> {
        [
            (vpn(1), "10.77.0.0/16"),
            (vpn(1), "10.42.1.0/24"),
            (vpn(2), "192.168.110.2/32"),
            (vpn(2), "192.168.56.0/24"),
        ].into_iter().map(|(profile, cidr)| (profile, cidr.parse().unwrap())).collect()
    }

    fn plan(inventory: &[ExistingRoute], leases: &mut Vec<Lease>) -> Vec<Mapping> {
        super::plan(inventory, &requested(), leases)
    }

    fn route(cidr: &str, owner: Option<Profile>) -> ExistingRoute {
        ExistingRoute { cidr: cidr.parse().unwrap(), source: "Test adapter".into(), owner }
    }

    #[test]
    fn smallest_conflict_leaves_neighboring_addresses_direct() {
        let mut leases = Vec::new();
        let plan = plan(&[route("192.168.56.64/26", None)], &mut leases);
        let translated: Vec<_> = plan.iter().filter(|row| row.alias.is_some()).collect();
        assert_eq!(translated.len(), 1);
        assert_eq!(translated[0].original, "192.168.56.64/26");
        assert_eq!(translated[0].alias.as_deref(), Some("10.250.0.0/26"));
        assert!(plan.iter().any(|row| row.original == "192.168.56.128/25" && row.alias.is_none()));
        assert!(plan.iter().any(|row| row.original == "192.168.110.2/32" && row.alias.is_none()));
    }

    #[test]
    fn adjacent_collisions_are_coalesced() {
        let plan = plan(&[route("192.168.56.0/25", None), route("192.168.56.128/25", None)], &mut Vec::new());
        let row = plan.iter().find(|row| row.alias.is_some()).unwrap();
        assert_eq!(row.original, "192.168.56.0/24");
        assert_eq!(row.conflicts.len(), 2);
    }

    #[test]
    fn conflicts_hide_redundant_host_routes_on_the_same_adapter() {
        let rows = plan(&[route("192.168.56.0/24", None), route("192.168.56.1/32", None)], &mut Vec::new());
        let translated = rows.iter().find(|row| row.original == "192.168.56.0/24").unwrap();
        assert_eq!(translated.conflicts, ["Test adapter · 192.168.56.0/24"]);
    }

    #[test]
    fn native_profile_and_defaults_are_not_conflicts() {
        // A full tunnel installs 0.0.0.0/1 and 128.0.0.0/1: they are defaults too.
        let plan = plan(&[route("0.0.0.0/0", None), route("0.0.0.0/1", None), route("128.0.0.0/1", None),
            route("192.168.110.0/24", Some(vpn(2)))], &mut Vec::new());
        assert!(plan.iter().all(|row| row.alias.is_none()));
    }

    #[test]
    fn reconnect_preserves_alias_and_collision_blocks_reassignment() {
        let mut leases = Vec::new();
        let collision = route("192.168.56.0/24", None);
        let first = plan(&[collision.clone(), route("10.250.0.0/16", None)], &mut leases);
        let preferred = first.iter().find(|row| row.original == "192.168.56.0/24").unwrap();
        assert_eq!(preferred.alias.as_deref(), Some("172.30.0.0/24"));
        let second = plan(std::slice::from_ref(&collision), &mut leases);
        assert!(second.contains(preferred));
        let clash = plan(&[collision, route("172.30.0.0/24", None)], &mut leases);
        let blocked = clash.iter().find(|row| row.original == preferred.original).unwrap();
        assert_eq!(blocked.alias, preferred.alias);
        assert!(blocked.blocked.is_some());
    }

    fn seen(rows: &[(&str, u64)]) -> Vec<(Ipv4Addr, u64)> {
        rows.iter().map(|(ip, hits)| (ip.parse().unwrap(), *hits)).collect()
    }

    fn cidrs(values: &[&str]) -> Vec<Cidr> {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

    fn names(result: Vec<Cidr>) -> Vec<String> {
        result.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn learned_traffic_merges_into_a_16_only_when_nothing_else_lives_there() {
        let traffic = seen(&[("10.77.1.5", 4), ("10.77.2.5", 3), ("10.77.9.1", 12), ("10.77.9.2", 1), ("172.16.4.4", 3), ("10.1.1.1", 2)]);
        let none = LearnLimits { own: &[], reserved: &[], foreign: &[] };
        assert_eq!(names(learned_networks(&traffic, &none)), ["10.77.0.0/16", "172.16.4.0/24"]);

        // FortiClient (or the other profile) now routes 10.77.50.0/24: the merge splits back.
        let foreign = cidrs(&["10.77.50.0/24"]);
        let split = LearnLimits { own: &[], reserved: &[], foreign: &foreign };
        assert_eq!(names(learned_networks(&traffic, &split)), ["10.77.1.0/24", "10.77.2.0/24", "10.77.9.0/24", "172.16.4.0/24"]);

        // A broad foreign route that contains the /16 does not block it: the planner translates.
        let broad = cidrs(&["10.0.0.0/8"]);
        let covering = LearnLimits { own: &[], reserved: &[], foreign: &broad };
        assert_eq!(names(learned_networks(&traffic, &covering))[0], "10.77.0.0/16");
    }

    #[test]
    fn manual_ranges_and_exclusions_take_priority_over_learning() {
        let traffic = seen(&[("10.77.1.5", 4), ("10.77.2.5", 3), ("10.77.9.1", 5), ("10.42.1.9", 8), ("192.168.5.7", 9)]);
        let own = cidrs(&["10.42.1.0/24"]);
        let reserved = cidrs(&["10.77.9.0/24", "192.168.5.7/32"]);
        let limits = LearnLimits { own: &own, reserved: &reserved, foreign: &[] };
        // 10.42.1.9 is already routed by hand; 10.77.9.x is excluded, which also blocks the /16.
        assert_eq!(names(learned_networks(&traffic, &limits)), ["10.77.1.0/24", "10.77.2.0/24"]);
    }

    #[test]
    fn subtraction_keeps_the_rest_of_a_range() {
        let rest = names("10.77.9.0/24".parse::<Cidr>().unwrap().subtract(&cidrs(&["10.77.9.128/25", "10.77.9.0/26"])));
        assert_eq!(rest, ["10.77.9.64/26"]);
    }

    #[test]
    fn a_single_ip_uses_a_host_alias() {
        let plan = plan(&[route("192.168.110.0/24", None)], &mut Vec::new());
        let row = plan.iter().find(|row| row.original == "192.168.110.2/32").unwrap();
        assert_eq!(row.alias.as_deref(), Some("10.250.0.0/32"));
    }

    #[test]
    fn resolver_addresses_are_stable_and_disjoint_from_aliases() {
        let inventory = [route("192.168.56.0/24", None)];
        let mut leases = Vec::new();
        let rows = plan(&inventory, &mut leases);
        let wanted = requested();
        let secondary = resolver_address(vpn(2), &inventory, &wanted, &mut leases);
        let primary = resolver_address(vpn(1), &inventory, &wanted, &mut leases);
        assert_ne!(secondary.0, primary.0);
        assert!(secondary.1.is_none());
        assert!(primary.1.is_none());
        let secondary_net: Cidr = secondary.0.as_deref().unwrap().parse().unwrap();
        assert!(rows.iter().filter_map(|row| row.alias.as_deref()).all(|alias|
            !secondary_net.overlaps(alias.parse().unwrap())));
        assert_eq!(resolver_address(vpn(2), &inventory, &wanted, &mut leases), secondary);
    }
}
