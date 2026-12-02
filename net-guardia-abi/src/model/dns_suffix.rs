use core::ptr;

#[cfg(feature = "user")]
use aya::Pod;

pub const DNS_MAX_NAME_LEN: usize = 255;
pub const DNS_MAX_LABEL_LEN: usize = 63;
pub const DNS_MAX_LABELS: usize = 128;
pub const DNS_SUFFIX_LEN: usize = 128;
pub const DNS_WIRE_CAPACITY: usize = 512;
pub const DNS_LABEL_MARK: u8 = 0x80;

const WIRE_OFFSET_MASK: usize = DNS_WIRE_CAPACITY - 1;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DnsSuffix {
    pub data: [u8; DNS_SUFFIX_LEN],
}

#[repr(C)]
pub struct DnsWireName {
    pub data: [u8; DNS_WIRE_CAPACITY],
    pub len: u32,
}

impl DnsSuffix {
    pub const fn zeroed() -> Self {
        Self {
            data: [0u8; DNS_SUFFIX_LEN],
        }
    }

    #[inline(always)]
    pub fn encode(&mut self, name: &mut DnsWireName) -> Option<u32> {
        let name_len = recall(&name.len) as usize;
        let mut terminator = 0usize;
        let mut terminated = false;
        for _ in 0..DNS_MAX_LABELS {
            if terminator >= name_len {
                return None;
            }
            let len = name.data[terminator & WIRE_OFFSET_MASK] as usize;
            if len == 0 {
                terminated = true;
                break;
            }
            if len > DNS_MAX_LABEL_LEN {
                return None;
            }
            name.data[terminator & WIRE_OFFSET_MASK] = len as u8 | DNS_LABEL_MARK;
            terminator += 1 + len;
            if terminator >= DNS_MAX_NAME_LEN {
                return None;
            }
        }
        if !terminated || terminator == 0 {
            return None;
        }

        let key_len = (terminator + 1).min(DNS_SUFFIX_LEN);
        for (index, slot) in self.data.iter_mut().enumerate() {
            if index >= key_len {
                break;
            }
            *slot = name.data[(terminator - index) & WIRE_OFFSET_MASK].to_ascii_lowercase();
        }
        Some((key_len * 8) as u32)
    }
}

impl DnsWireName {
    pub const fn zeroed() -> Self {
        Self {
            data: [0u8; DNS_WIRE_CAPACITY],
            len: 0,
        }
    }
}

#[inline(always)]
fn recall(slot: &u32) -> u32 {
    unsafe { ptr::read_volatile(slot) }
}

#[cfg(feature = "user")]
unsafe impl Pod for DnsSuffix {}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    fn wire(name: &str) -> Vec<u8> {
        let mut wire = Vec::new();
        for label in name.split('.') {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        wire
    }

    fn encode_wire(wire: &[u8]) -> Option<(DnsSuffix, u32)> {
        let mut name = DnsWireName::zeroed();
        name.data[..wire.len()].copy_from_slice(wire);
        name.data[wire.len()..].fill(0xaa);
        name.len = wire.len() as u32;
        let mut suffix = DnsSuffix::zeroed();
        let bits = suffix.encode(&mut name)?;
        Some((suffix, bits))
    }

    fn encode(name: &str) -> (DnsSuffix, u32) {
        encode_wire(&wire(name)).expect("encodable name")
    }

    fn trie_matches(entry: &(DnsSuffix, u32), query: &(DnsSuffix, u32)) -> bool {
        let len = (entry.1 / 8) as usize;
        entry.1 <= query.1 && entry.0.data[..len] == query.0.data[..len]
    }

    #[test]
    fn wire_name_is_byte_reversed_and_lower_cased() {
        let (suffix, bits) = encode("Evil.Example.COM");

        assert_eq!(bits, 18 * 8);
        assert_eq!(&suffix.data[..18], b"\x00moc\x83elpmaxe\x87live\x84");
    }

    #[test]
    fn entry_matches_itself_and_subdomains_only_at_label_boundaries() {
        let entry = encode("evil.example.com");

        for name in ["evil.example.com", "a.evil.example.com", "x.y.EVIL.example.com"] {
            assert!(trie_matches(&entry, &encode(name)), "{name} should match");
        }
        for name in [
            "xevil.example.com",
            "evil.example.co",
            "example.com",
            "evil.example.com.au",
        ] {
            assert!(!trie_matches(&entry, &encode(name)), "{name} must not match");
        }
    }

    #[test]
    fn label_bytes_equal_to_a_length_never_extend_a_label() {
        let label = "a".repeat(48);
        let entry = encode(&std::format!("{label}.com"));

        for name in [std::format!("0{label}.com"), std::format!("-{label}.com")] {
            assert!(!trie_matches(&entry, &encode(&name)), "{name} must not match");
        }
    }

    #[test]
    fn long_query_names_are_cut_but_still_match_their_blacklisted_parent() {
        let entry = encode("evil.example.com");
        let long_label = "a".repeat(63);
        let name = std::format!("{long_label}.{long_label}.{long_label}.evil.example.com");
        let query = encode(&name);

        assert_eq!(query.1, (DNS_SUFFIX_LEN * 8) as u32);
        assert!(trie_matches(&entry, &query));
    }

    #[test]
    fn many_short_labels_are_accepted() {
        let name = std::format!("{}evil.example.com", "a.".repeat(100));

        assert!(trie_matches(&encode("evil.example.com"), &encode(&name)));
    }

    #[test]
    fn malformed_names_are_rejected() {
        assert!(encode_wire(&[0]).is_none(), "root name");
        assert!(encode_wire(&[0xc0, 0x0c]).is_none(), "compression pointer");
        assert!(encode_wire(&[4, b'e', b'v']).is_none(), "truncated label");
        assert!(encode_wire(&[3, b'c', b'o', b'm']).is_none(), "missing terminator");

        let mut too_long = Vec::new();
        for _ in 0..5 {
            too_long.push(63);
            too_long.extend_from_slice(&[b'a'; 63]);
        }
        too_long.push(0);
        assert!(encode_wire(&too_long).is_none(), "name longer than 255 bytes");
    }
}
