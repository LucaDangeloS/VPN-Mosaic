//! IPv4 ranges as plain numbers, for the address map.

use super::i18n::tf;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Range {
    pub start: u64,
    pub size: u64,
    pub prefix: u8,
}

impl Range {
    fn new(address: u64, prefix: u8) -> Self {
        let size = 1u64 << (32 - prefix);
        Self { start: address / size * size, size, prefix }
    }

    pub fn end(self) -> u64 {
        self.start + self.size
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.start < other.end() && other.start < self.end()
    }

    pub fn contains(self, inner: Self) -> bool {
        self.start <= inner.start && inner.end() <= self.end()
    }

    pub fn supernet(self, prefix: u8) -> Self {
        Self::new(self.start, prefix.min(self.prefix))
    }

    /// The private block (or, for public space, the /8) a range lives in: one ruler each.
    pub fn block(self) -> Self {
        ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"].into_iter().filter_map(parse)
            .find(|block| block.contains(self)).unwrap_or_else(|| self.supernet(8))
    }

    /// Addresses between two disjoint ranges.
    pub fn gap(self, other: Self) -> u64 {
        if self.start < other.start { other.start.saturating_sub(self.end()) } else { self.start.saturating_sub(other.end()) }
    }
}

impl std::fmt::Display for Range {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", address(self.start), self.prefix)
    }
}

pub fn parse(cidr: &str) -> Option<Range> {
    let (address, prefix) = cidr.trim().split_once('/')?;
    let address: std::net::Ipv4Addr = address.parse().ok()?;
    let prefix: u8 = prefix.parse().ok().filter(|prefix| *prefix <= 32)?;
    Some(Range::new(u64::from(u32::from(address)), prefix))
}

pub fn address(value: u64) -> String {
    std::net::Ipv4Addr::from(value.min(u64::from(u32::MAX)) as u32).to_string()
}

/// Whether an IPv4 address lies in a CIDR range.
pub fn inside(ip: &str, cidr: &str) -> bool {
    matches!((parse(&format!("{ip}/32")), parse(cidr)), (Some(host), Some(range)) if range.contains(host))
}

pub fn addresses(count: u64) -> String {
    let rounded = |unit: u64| (count + unit / 2) / unit;
    if count >= 1 << 20 {
        tf("{n} addresses", &[("n", &format!("{}M", rounded(1 << 20)))])
    } else if count >= 1 << 10 {
        tf("{n} addresses", &[("n", &format!("{}K", rounded(1 << 10)))])
    } else {
        super::i18n::count(count as usize, "{n} address", "{n} addresses")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(cidr: &str) -> Range {
        parse(cidr).unwrap()
    }

    #[test]
    fn ranges_are_aligned_and_reject_bad_input() {
        assert_eq!(range("10.20.30.40/16").to_string(), "10.20.0.0/16");
        assert_eq!(range("0.0.0.0/0").size, 1 << 32);
        for bad in ["", "10.0.0.0", "10.0.0/8", "10.0.0.256/8", "10.0.0.0/33", "host/24"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn blocks_gaps_and_overlaps() {
        assert_eq!(range("172.20.1.0/24").block().to_string(), "172.16.0.0/12");
        assert_eq!(range("8.8.8.0/24").block().to_string(), "8.0.0.0/8");
        assert_eq!(range("10.0.0.0/24").gap(range("10.0.2.0/24")), 256);
        assert_eq!(range("10.0.2.0/24").gap(range("10.0.0.0/24")), 256);
        assert!(range("10.0.0.0/8").overlaps(range("10.4.0.0/16")));
        assert!(!range("10.0.0.0/24").overlaps(range("10.0.1.0/24")));
        assert!(inside("10.4.1.2", "10.4.0.0/16") && !inside("name", "10.4.0.0/16"));
        assert_eq!(address(u64::from(u32::MAX) + 1), "255.255.255.255");
    }
}
