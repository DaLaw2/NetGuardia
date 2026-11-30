use std::io::ErrorKind;

use aya::Ebpf;
use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{MapData, MapError};
use aya::sys::SyscallError;
use macros::log;
use net_guardia_abi::model::dns_suffix::DnsSuffix;
use parking_lot::Mutex;

use crate::common::log::data_plane::DataPlaneLog;
use crate::domain::data_plane::dns_blacklist::{blacklist_key, domain_from_key};
use crate::domain::data_plane::error::EbpfError;
use crate::interface::data_plane::dns_filter_api::DnsFilterPort;
use crate::interface::error::Error;

const MAP_NAME: &str = "DNS_BLACKLIST";
const LISTED: u8 = 1;

type DnsTrie = LpmTrie<MapData, DnsSuffix, u8>;

struct DnsTries {
    ingress: DnsTrie,
    egress: DnsTrie,
}

/// The DNS blacklist enforced by the XDP programs of both NICs. Each program owns a trie, and
/// every change is written to both so a query is filtered the same way whichever NIC it enters.
/// The mutex only serialises control-plane edits (map writes need `&mut`); packets never take it.
pub struct DnsBlacklist {
    tries: Mutex<Option<DnsTries>>,
}

impl DnsBlacklist {
    pub fn new(ingress_ebpf: &mut Ebpf, egress_ebpf: &mut Ebpf) -> Result<Self, Error> {
        Ok(Self {
            tries: Mutex::new(Some(DnsTries {
                ingress: take_trie(ingress_ebpf)?,
                egress: take_trie(egress_ebpf)?,
            })),
        })
    }

    pub fn unavailable() -> Self {
        Self {
            tries: Mutex::new(None),
        }
    }
}

impl DnsFilterPort for DnsBlacklist {
    fn list_domains(&self) -> Vec<String> {
        let guard = self.tries.lock();
        let Some(tries) = guard.as_ref() else {
            return Vec::new();
        };
        tries
            .ingress
            .keys()
            .filter_map(Result::ok)
            .filter_map(|key| domain_from_key(key.prefix_len(), &key.data()))
            .collect()
    }

    fn validate_domain(&self, domain: &str) -> Result<(), Error> {
        blacklist_key(domain)?;
        Ok(())
    }

    fn add_domain(&self, domain: &str) -> Result<(), Error> {
        let entry = blacklist_key(domain)?;
        let key = Key::new(entry.prefix_len, entry.suffix);
        let mut guard = self.tries.lock();
        let tries = guard.as_mut().ok_or(EbpfError::NotLoaded)?;
        tries
            .ingress
            .insert(&key, &LISTED, 0)
            .map_err(EbpfError::MapOperationError)?;
        if let Err(err) = tries.egress.insert(&key, &LISTED, 0) {
            // Undo the ingress half so both NICs keep enforcing the same list.
            if let Err(rollback_err) = remove_entry(&mut tries.ingress, &key) {
                log!(DataPlaneLog::DnsRollbackFailed(
                    domain.to_string(),
                    rollback_err.to_string()
                ));
            }
            Err(EbpfError::MapOperationError(err))?;
        }
        Ok(())
    }

    fn remove_domain(&self, domain: &str) -> Result<(), Error> {
        let entry = blacklist_key(domain)?;
        let key = Key::new(entry.prefix_len, entry.suffix);
        let mut guard = self.tries.lock();
        let tries = guard.as_mut().ok_or(EbpfError::NotLoaded)?;
        remove_entry(&mut tries.ingress, &key).map_err(EbpfError::MapOperationError)?;
        remove_entry(&mut tries.egress, &key).map_err(EbpfError::MapOperationError)?;
        Ok(())
    }
}

fn take_trie(ebpf: &mut Ebpf) -> Result<DnsTrie, Error> {
    let map = ebpf.take_map(MAP_NAME).ok_or(EbpfError::MapNotFound)?;
    let trie = LpmTrie::try_from(map).map_err(EbpfError::MapOperationError)?;
    Ok(trie)
}

/// Removes the exact entry; removing a domain that is not listed is not an error.
fn remove_entry(trie: &mut DnsTrie, key: &Key<DnsSuffix>) -> Result<(), MapError> {
    match trie.remove(key) {
        Err(MapError::SyscallError(SyscallError { io_error, .. })) if io_error.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}
