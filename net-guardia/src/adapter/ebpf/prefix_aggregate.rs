/// Collapses a set of CIDR prefixes into the smallest set of prefixes covering exactly the same
/// addresses: overlapping, contained and adjacent prefixes are merged into ranges, and each range
/// is split back into the fewest aligned CIDR blocks.
///
/// Prefixes are `(network, prefix_len)` in host byte order for an address family `bits` wide
/// (32 or 128). Host bits below the prefix length are ignored. The result is sorted by address.
pub fn aggregate(prefixes: impl IntoIterator<Item = (u128, u32)>, bits: u32) -> Vec<(u128, u32)> {
    let ranges = prefixes
        .into_iter()
        .map(|(network, prefix_len)| prefix_range(network, prefix_len, bits))
        .collect();
    aggregate_ranges(ranges, bits)
}

/// Same as [`aggregate`] for inclusive address ranges `(first, last)`.
pub fn aggregate_ranges(mut ranges: Vec<(u128, u128)>, bits: u32) -> Vec<(u128, u32)> {
    ranges.sort_unstable();

    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if last.1 == u128::MAX || start <= last.1 + 1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }

    let mut out = Vec::new();
    for (start, end) in merged {
        split_range(start, end, bits, &mut out);
    }
    out
}

/// Inclusive address range covered by a prefix, ignoring host bits of `network`.
pub fn prefix_range(network: u128, prefix_len: u32, bits: u32) -> (u128, u128) {
    let host = host_mask(bits - prefix_len.min(bits));
    let start = network & !host & host_mask(bits);
    (start, start | host)
}

fn split_range(mut start: u128, end: u128, bits: u32, out: &mut Vec<(u128, u32)>) {
    loop {
        let mut host_bits = if start == 0 {
            bits
        } else {
            start.trailing_zeros().min(bits)
        };
        while host_bits > 0 && start.saturating_add(host_mask(host_bits)) > end {
            host_bits -= 1;
        }
        let block_end = start + host_mask(host_bits);
        out.push((start, bits - host_bits));
        if block_end >= end {
            return;
        }
        start = block_end + 1;
    }
}

fn host_mask(host_bits: u32) -> u128 {
    if host_bits >= 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn covered(prefixes: &[(u128, u32)], bits: u32) -> BTreeSet<u128> {
        let mut out = BTreeSet::new();
        for &(network, prefix_len) in prefixes {
            let host = host_mask(bits - prefix_len);
            let start = network & !host;
            for address in start..=(start | host) {
                out.insert(address);
            }
        }
        out
    }

    #[test]
    fn aggregated_set_covers_exactly_the_same_addresses() {
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        for _ in 0..200 {
            let mut prefixes = Vec::new();
            for _ in 0..12 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let prefix_len = 4 + (seed % 9) as u32;
                let network = u128::from((seed >> 16) as u16 & 0x0FFF);
                prefixes.push((network, prefix_len));
            }

            let aggregated = aggregate(prefixes.clone(), 12);

            assert_eq!(covered(&aggregated, 12), covered(&prefixes, 12));
            assert!(aggregated.len() <= prefixes.len());
            for pair in aggregated.windows(2) {
                let end = pair[0].0 | host_mask(12 - pair[0].1);
                assert!(end < pair[1].0, "output overlaps: {pair:?}");
            }
        }
    }
}
