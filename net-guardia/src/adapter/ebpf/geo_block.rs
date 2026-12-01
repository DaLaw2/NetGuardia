use std::collections::{HashMap as StdHashMap, HashSet};
use std::hash::Hash;
use std::sync::Arc;

use arc_swap::ArcSwap;
use aya::maps::MapData;
use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::{Ebpf, Pod};
use ipnetwork::IpNetwork;
use macros::log;
use maxminddb::Reader;
use net_guardia_abi::define::setting::MAX_GEO_ENTRIES;
use parking_lot::RwLock;
use serde::Deserialize;

use crate::adapter::ebpf::prefix_aggregate::{aggregate, aggregate_ranges, prefix_range};
use crate::common::error::Error;
use crate::common::error::io::IOError;
use crate::domain::common::config::AppConfig;
use crate::domain::data_plane::error::EbpfError;
use crate::interface::data_plane::geo_block_api::GeoBlockPort;

/// Per-country prefixes in host byte order, already aggregated within each country.
struct GeoIndex {
    v4: StdHashMap<String, Vec<(u128, u32)>>,
    v6: StdHashMap<String, Vec<(u128, u32)>>,
}

#[derive(Default, Deserialize)]
struct GeoCountryRecord<'a> {
    #[serde(borrow, default)]
    country: GeoCountry<'a>,
}

#[derive(Default, Deserialize)]
struct GeoCountry<'a> {
    iso_code: Option<&'a str>,
}

type CountryRanges = StdHashMap<String, Vec<(u128, u128)>>;

/// The entries of one LPM trie, keyed by `(data, prefix_len)` exactly as stored in the map.
trait PrefixTable<K> {
    fn entries(&self) -> Result<HashSet<(K, u32)>, Error>;
    fn insert(&mut self, entry: (K, u32)) -> Result<(), Error>;
    fn remove(&mut self, entry: (K, u32)) -> Result<(), Error>;
}

impl<K: Pod + Eq + Hash> PrefixTable<K> for LpmTrie<MapData, K, u8> {
    fn entries(&self) -> Result<HashSet<(K, u32)>, Error> {
        let mut entries = HashSet::new();
        for key in self.keys() {
            let key = key.map_err(EbpfError::MapOperationError)?;
            entries.insert((key.data(), key.prefix_len()));
        }
        Ok(entries)
    }

    fn insert(&mut self, (data, prefix_len): (K, u32)) -> Result<(), Error> {
        LpmTrie::insert(self, &Key::new(prefix_len, data), &1u8, 0).map_err(EbpfError::MapOperationError)?;
        Ok(())
    }

    fn remove(&mut self, (data, prefix_len): (K, u32)) -> Result<(), Error> {
        LpmTrie::remove(self, &Key::new(prefix_len, data)).map_err(EbpfError::MapOperationError)?;
        Ok(())
    }
}

pub struct GeoBlock {
    geo_block_v4: RwLock<Option<LpmTrie<MapData, u32, u8>>>,
    geo_block_v6: RwLock<Option<LpmTrie<MapData, u128, u8>>>,
    blocked_countries: ArcSwap<HashSet<String>>,
    db_path: String,
    index: RwLock<Option<Arc<GeoIndex>>>,
}

impl GeoBlock {
    pub fn new(ebpf: &mut Ebpf, app_config: Arc<ArcSwap<AppConfig>>) -> Result<Self, Error> {
        let v4_map = ebpf.take_map("GEO_BLOCK_V4").ok_or(EbpfError::MapNotFound)?;
        let v4_trie = LpmTrie::try_from(v4_map).map_err(EbpfError::MapOperationError)?;

        let v6_map = ebpf.take_map("GEO_BLOCK_V6").ok_or(EbpfError::MapNotFound)?;
        let v6_trie = LpmTrie::try_from(v6_map).map_err(EbpfError::MapOperationError)?;

        let db_path = app_config.load().acl.geoip_db_path.clone();
        let _ = Reader::open_readfile(&db_path).map_err(|e| IOError::OpenFileFailed(db_path.clone(), e))?;

        Ok(Self {
            geo_block_v4: RwLock::new(Some(v4_trie)),
            geo_block_v6: RwLock::new(Some(v6_trie)),
            blocked_countries: ArcSwap::from_pointee(HashSet::new()),
            db_path,
            index: RwLock::new(None),
        })
    }

    pub fn unavailable(app_config: Arc<ArcSwap<AppConfig>>) -> Self {
        let db_path = app_config.load().acl.geoip_db_path.clone();
        Self {
            geo_block_v4: RwLock::new(None),
            geo_block_v6: RwLock::new(None),
            blocked_countries: ArcSwap::from_pointee(HashSet::new()),
            db_path,
            index: RwLock::new(None),
        }
    }

    fn index(&self) -> Result<Arc<GeoIndex>, Error> {
        if let Some(index) = self.index.read().as_ref() {
            return Ok(index.clone());
        }

        let mut guard = self.index.write();
        if let Some(index) = guard.as_ref() {
            return Ok(index.clone());
        }

        let reader =
            Reader::open_readfile(&self.db_path).map_err(|e| IOError::OpenFileFailed(self.db_path.clone(), e))?;
        let index = Arc::new(Self::build_index(&reader)?);
        *guard = Some(index.clone());
        Ok(index)
    }

    fn build_index(reader: &Reader<Vec<u8>>) -> Result<GeoIndex, Error> {
        Ok(GeoIndex {
            v4: aggregate_countries(collect_country_ranges(reader, "0.0.0.0/0", 32)?, 32),
            v6: aggregate_countries(collect_country_ranges(reader, "::/0", 128)?, 128),
        })
    }

    pub fn get_blocked_countries(&self) -> Vec<String> {
        self.blocked_countries.load().iter().cloned().collect()
    }

    pub fn block_countries(&self, country_codes: &[String]) -> Result<u64, Error> {
        let mut next: HashSet<String> = self.blocked_countries.load().as_ref().clone();
        for code in country_codes {
            let upper = code.trim().to_uppercase();
            if upper.len() == 2 && upper.chars().all(|c| c.is_ascii_alphabetic()) {
                next.insert(upper);
            }
        }
        let count = self.rebuild_tries_for(&next)?;
        self.blocked_countries.store(Arc::new(next));
        Ok(count)
    }

    pub fn unblock_countries(&self, country_codes: &[String]) -> Result<u64, Error> {
        let mut next: HashSet<String> = self.blocked_countries.load().as_ref().clone();
        for code in country_codes {
            next.remove(&code.trim().to_uppercase());
        }
        let count = self.rebuild_tries_for(&next)?;
        self.blocked_countries.store(Arc::new(next));
        Ok(count)
    }

    fn rebuild_tries_for(&self, countries: &HashSet<String>) -> Result<u64, Error> {
        {
            let v4_guard = self.geo_block_v4.read();
            let v6_guard = self.geo_block_v6.read();
            if v4_guard.is_none() || v6_guard.is_none() {
                Err(EbpfError::NotLoaded)?;
            }
        }

        let (v4_entries, v6_entries) = if countries.is_empty() {
            (HashSet::new(), HashSet::new())
        } else {
            let index = self.index()?;
            let v4 = union_prefixes(&index.v4, countries, 32);
            let v6 = union_prefixes(&index.v6, countries, 128);
            (
                v4.into_iter()
                    .filter_map(|(network, len)| u32::try_from(network).ok().map(|ip| (ip.to_be(), len)))
                    .collect(),
                v6.into_iter().map(|(network, len)| (network.to_be(), len)).collect(),
            )
        };

        let mut v4_guard = self.geo_block_v4.write();
        let mut v6_guard = self.geo_block_v6.write();
        let (v4_trie, v6_trie) = match (v4_guard.as_mut(), v6_guard.as_mut()) {
            (Some(v4), Some(v6)) => (v4, v6),
            _ => Err(EbpfError::NotLoaded)?,
        };

        replace_geo_prefixes(v4_trie, v6_trie, &v4_entries, &v6_entries, MAX_GEO_ENTRIES as usize)
    }
}

/// Collects the networks of one address family under `cidr` per country. Iterating `::/0` also
/// yields the IPv4 subtree as IPv4 networks; those are skipped because the IPv4 pass covers them.
fn collect_country_ranges(reader: &Reader<Vec<u8>>, cidr: &str, bits: u32) -> Result<CountryRanges, Error> {
    let mut ranges = CountryRanges::new();
    let Ok(iter) = reader.within(parse_geoip_network(cidr)?, Default::default()) else {
        return Ok(ranges);
    };
    for result in iter {
        let Ok(lookup) = result else { continue };
        let Ok(network) = lookup.network() else { continue };
        let Ok(Some(record)) = lookup.decode::<GeoCountryRecord>() else {
            continue;
        };
        let Some(code) = record.country.iso_code else {
            continue;
        };
        let range = match network {
            IpNetwork::V4(net) if bits == 32 => {
                prefix_range(u128::from(u32::from(net.ip())), u32::from(net.prefix()), bits)
            }
            IpNetwork::V6(net) if bits == 128 => prefix_range(u128::from(net.ip()), u32::from(net.prefix()), bits),
            _ => continue,
        };
        push_range(&mut ranges, code, range);
    }
    Ok(ranges)
}

/// Appends `range` to the country's ranges, extending the last one when they touch. The GeoIP
/// tree is walked in address order, so this keeps the index close to its aggregated size while
/// it is built instead of holding every raw network.
fn push_range(ranges: &mut CountryRanges, code: &str, range: (u128, u128)) {
    let entry = ranges.entry(code.to_uppercase()).or_default();
    match entry.last_mut() {
        Some(last) if last.1 != u128::MAX && last.1 + 1 == range.0 => last.1 = range.1,
        _ => entry.push(range),
    }
}

fn aggregate_countries(ranges: CountryRanges, bits: u32) -> StdHashMap<String, Vec<(u128, u32)>> {
    ranges
        .into_iter()
        .map(|(code, ranges)| (code, aggregate_ranges(ranges, bits)))
        .collect()
}

fn union_prefixes(
    index: &StdHashMap<String, Vec<(u128, u32)>>,
    countries: &HashSet<String>,
    bits: u32,
) -> Vec<(u128, u32)> {
    let selected = countries.iter().filter_map(|code| index.get(code)).flatten().copied();
    aggregate(selected, bits)
}

/// Replaces the contents of both tries with the desired entries. The capacity of both families is
/// checked before either map is touched; stale entries are removed before new ones are inserted so
/// a changed country set never needs more room than its final size. On failure both maps are put
/// back to their previous contents.
fn replace_geo_prefixes<V4, V6>(
    v4: &mut impl PrefixTable<V4>,
    v6: &mut impl PrefixTable<V6>,
    desired_v4: &HashSet<(V4, u32)>,
    desired_v6: &HashSet<(V6, u32)>,
    capacity: usize,
) -> Result<u64, Error>
where
    V4: Copy + Eq + Hash,
    V6: Copy + Eq + Hash,
{
    ensure_capacity("IPv4", desired_v4.len(), capacity)?;
    ensure_capacity("IPv6", desired_v6.len(), capacity)?;

    let previous_v4 = replace_entries(v4, desired_v4)?;
    if let Err(err) = replace_entries(v6, desired_v6) {
        restore_entries(v4, &previous_v4);
        return Err(err);
    }
    Ok((desired_v4.len() + desired_v6.len()) as u64)
}

fn ensure_capacity(family: &str, required: usize, capacity: usize) -> Result<(), Error> {
    if required > capacity {
        Err(EbpfError::GeoCapacityExceeded(family, required, capacity))?;
    }
    Ok(())
}

fn replace_entries<K: Copy + Eq + Hash>(
    table: &mut impl PrefixTable<K>,
    desired: &HashSet<(K, u32)>,
) -> Result<HashSet<(K, u32)>, Error> {
    let previous = table.entries()?;
    if let Err(err) = apply_diff(table, &previous, desired) {
        restore_entries(table, &previous);
        return Err(err);
    }
    Ok(previous)
}

fn restore_entries<K: Copy + Eq + Hash>(table: &mut impl PrefixTable<K>, previous: &HashSet<(K, u32)>) {
    let result = table
        .entries()
        .and_then(|current| apply_diff(table, &current, previous));
    if let Err(err) = result {
        log!(EbpfError::RollbackFailed(err));
    }
}

fn apply_diff<K: Copy + Eq + Hash>(
    table: &mut impl PrefixTable<K>,
    current: &HashSet<(K, u32)>,
    desired: &HashSet<(K, u32)>,
) -> Result<(), Error> {
    for &entry in current.difference(desired) {
        table.remove(entry)?;
    }
    for &entry in desired.difference(current) {
        table.insert(entry)?;
    }
    Ok(())
}

fn parse_geoip_network(cidr: &str) -> Result<IpNetwork, Error> {
    let network = cidr
        .parse::<IpNetwork>()
        .map_err(|err| EbpfError::InvalidGeoIpCidr(cidr, err))?;
    Ok(network)
}

impl GeoBlockPort for GeoBlock {
    fn list_blocked(&self) -> Vec<String> {
        self.get_blocked_countries()
    }

    fn block_countries(&self, codes: &[String]) -> Result<u64, Error> {
        self.block_countries(codes)
    }

    fn unblock_countries(&self, codes: &[String]) -> Result<u64, Error> {
        self.unblock_countries(codes)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use arc_swap::ArcSwap;

    use super::*;

    fn unavailable_geo_block() -> GeoBlock {
        GeoBlock::unavailable(Arc::new(ArcSwap::from_pointee(AppConfig::defaults())))
    }

    #[test]
    fn block_does_not_publish_state_when_rebuild_fails() {
        let geo_block = unavailable_geo_block();

        let result = geo_block.block_countries(&["US".to_string()]);

        assert!(result.is_err());
        assert!(geo_block.get_blocked_countries().is_empty());
    }

    #[test]
    fn unblock_does_not_publish_state_when_rebuild_fails() {
        let geo_block = unavailable_geo_block();
        geo_block
            .blocked_countries
            .store(Arc::new(HashSet::from(["US".to_string()])));

        let result = geo_block.unblock_countries(&["US".to_string()]);

        assert!(result.is_err());
        assert_eq!(geo_block.get_blocked_countries(), vec!["US".to_string()]);
    }
}
