#[cfg(feature = "user")]
use aya::Pod;

/// Longest wire-format name RFC 1035 allows, root terminator included.
pub const DNS_MAX_NAME_LEN: usize = 255;
pub const DNS_MAX_LABEL_LEN: usize = 63;
/// Label slots for the longest legal name: 127 one-byte labels and the terminator.
pub const DNS_MAX_LABELS: usize = 128;
/// Bytes of a name kept in its blacklist trie key.
pub const DNS_SUFFIX_LEN: usize = 128;

/// A DNS name in blacklist trie key form: its labels in reverse order (top-level label first),
/// each still prefixed by its length, lower-cased and cut after [`DNS_SUFFIX_LEN`] bytes.
///
/// A blacklisted `evil.example.com` is then a byte prefix of the key of every name at or below it
/// (`a.evil.example.com`) and of no other name, since the length bytes pin every label boundary
/// (`xevil.example.com` differs at the length byte). One longest-prefix-match lookup therefore
/// answers "is this name or one of its parents blacklisted". Cutting a long query name only drops
/// its leftmost bytes; a blacklisted name is always shorter than the key and still fits whole.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DnsSuffix {
    pub data: [u8; DNS_SUFFIX_LEN],
}

/// Scratch space for [`DnsSuffix::encode`]: the offset of every label of the name being encoded.
#[repr(C)]
pub struct DnsLabelOffsets {
    pub data: [u8; DNS_MAX_LABELS],
}

impl DnsSuffix {
    pub const fn zeroed() -> Self {
        Self {
            data: [0u8; DNS_SUFFIX_LEN],
        }
    }

    /// Encodes the uncompressed wire-format name whose byte `i` is `read(i)` and returns the
    /// key's prefix length in bits. Returns `None` for the root name, a compression pointer or
    /// reserved label type, a name longer than [`DNS_MAX_NAME_LEN`], or a name `read` cannot
    /// supply in full.
    ///
    /// The XDP programs and userspace both encode through this function, so blacklist entries
    /// and query names cannot disagree. Every loop is bounded and every index is a loop counter
    /// or masked, which keeps it acceptable to the eBPF verifier.
    #[inline(always)]
    pub fn encode(&mut self, labels: &mut DnsLabelOffsets, read: impl Fn(usize) -> Option<u8>) -> Option<u32> {
        let mut label_count = 0;
        let mut pos = 0usize;
        let mut terminated = false;
        for (index, offset) in labels.data.iter_mut().enumerate() {
            let len = read(pos)? as usize;
            if len == 0 {
                label_count = index;
                terminated = true;
                break;
            }
            if len > DNS_MAX_LABEL_LEN {
                return None;
            }
            *offset = pos as u8;
            pos += 1 + len;
            if pos >= DNS_MAX_NAME_LEN {
                return None;
            }
        }
        if !terminated || label_count == 0 {
            return None;
        }

        let mut label = label_count;
        let mut src = 0usize;
        let mut remaining = 0usize;
        for (out, byte) in self.data.iter_mut().enumerate() {
            if remaining == 0 {
                if label == 0 {
                    return Some((out * 8) as u32);
                }
                label -= 1;
                let start = labels.data[label & (DNS_MAX_LABELS - 1)] as usize;
                remaining = read(start)? as usize & DNS_MAX_LABEL_LEN;
                *byte = remaining as u8;
                src = start + 1;
            } else {
                *byte = read(src)?.to_ascii_lowercase();
                src += 1;
                remaining -= 1;
            }
        }
        Some((DNS_SUFFIX_LEN * 8) as u32)
    }
}

impl DnsLabelOffsets {
    pub const fn zeroed() -> Self {
        Self {
            data: [0u8; DNS_MAX_LABELS],
        }
    }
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
        let mut suffix = DnsSuffix::zeroed();
        let mut labels = DnsLabelOffsets::zeroed();
        let bits = suffix.encode(&mut labels, |i| wire.get(i).copied())?;
        Some((suffix, bits))
    }

    fn encode(name: &str) -> (DnsSuffix, u32) {
        encode_wire(&wire(name)).expect("encodable name")
    }

    /// Longest-prefix-match semantics of the kernel trie for one stored entry.
    fn trie_matches(entry: &(DnsSuffix, u32), query: &(DnsSuffix, u32)) -> bool {
        let len = (entry.1 / 8) as usize;
        entry.1 <= query.1 && entry.0.data[..len] == query.0.data[..len]
    }

    #[test]
    fn labels_are_reversed_length_prefixed_and_lower_cased() {
        let (suffix, bits) = encode("Evil.Example.COM");

        assert_eq!(bits, 17 * 8);
        assert_eq!(&suffix.data[..17], b"\x03com\x07example\x04evil");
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
