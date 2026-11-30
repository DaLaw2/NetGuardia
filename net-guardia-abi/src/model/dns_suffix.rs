use core::ptr;

#[cfg(feature = "user")]
use aya::Pod;

/// Longest wire-format name RFC 1035 allows, root terminator included.
pub const DNS_MAX_NAME_LEN: usize = 255;
pub const DNS_MAX_LABEL_LEN: usize = 63;
/// Label slots for the longest legal name: 127 one-byte labels and the terminator.
pub const DNS_MAX_LABELS: usize = 128;
/// Bytes of a name kept in its blacklist trie key.
pub const DNS_SUFFIX_LEN: usize = 128;
/// Key buffer size: room for a whole label written at any offset below [`DNS_SUFFIX_LEN`].
pub const DNS_SUFFIX_CAPACITY: usize = DNS_SUFFIX_LEN + DNS_MAX_LABEL_LEN + 1;
/// Name buffer size: a power of two above the last byte a label copy can touch.
pub const DNS_WIRE_CAPACITY: usize = 512;

const LABEL_SLOT_MASK: usize = DNS_MAX_LABELS - 1;
const SUFFIX_OFFSET_MASK: usize = DNS_SUFFIX_LEN - 1;
const WIRE_OFFSET_MASK: usize = DNS_WIRE_CAPACITY - 1;
/// Name bytes lower-cased before encoding: every byte a name of [`DNS_MAX_NAME_LEN`] can use.
const LOWERCASE_SPAN: usize = DNS_MAX_NAME_LEN + 1;
const BYTE_ONES: u64 = 0x0101_0101_0101_0101;
const BYTE_HIGH_BITS: u64 = 0x8080_8080_8080_8080;

/// A DNS name in blacklist trie key form: its labels in reverse order (top-level label first),
/// each still prefixed by its length, lower-cased and cut after [`DNS_SUFFIX_LEN`] bytes. Bytes
/// past the key's prefix length are not part of the key and may hold anything.
///
/// A blacklisted `evil.example.com` is then a byte prefix of the key of every name at or below it
/// (`a.evil.example.com`) and of no other name, since the length bytes pin every label boundary
/// (`xevil.example.com` differs at the length byte). One longest-prefix-match lookup therefore
/// answers "is this name or one of its parents blacklisted". Cutting a long query name only drops
/// its leftmost bytes; a blacklisted name is always shorter than the key and still fits whole.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DnsSuffix {
    pub data: [u8; DNS_SUFFIX_CAPACITY],
}

/// An uncompressed wire-format name copied out of a packet (or built from a domain); only the
/// first `len` bytes are part of it.
#[repr(C)]
pub struct DnsWireName {
    pub data: [u8; DNS_WIRE_CAPACITY],
    pub len: u32,
}

/// Scratch space for [`DnsSuffix::encode`]: the offset of every label of the name being encoded.
#[repr(C)]
pub struct DnsLabelOffsets {
    pub data: [u8; DNS_MAX_LABELS],
    pub count: u32,
}

impl DnsSuffix {
    pub const fn zeroed() -> Self {
        Self {
            data: [0u8; DNS_SUFFIX_CAPACITY],
        }
    }

    /// Encodes `name` and returns the key's prefix length in bits. Returns `None` for the root
    /// name, a compression pointer or reserved label type, a name longer than
    /// [`DNS_MAX_NAME_LEN`], or a name not terminated within `name.len` bytes.
    ///
    /// The XDP programs and userspace both encode through this function, so blacklist entries
    /// and query names cannot disagree. It is shaped for the eBPF verifier, which walks bounded
    /// loops path by path and can only merge paths whose tracked values agree:
    /// - every index is masked;
    /// - no branch depends on name bytes except loop exits: the name is lower-cased eight bytes
    ///   at a time with arithmetic ([`ascii_lowercase_word`]), and each label is copied as a
    ///   fixed [`DNS_MAX_LABEL_LEN`]` + 1` bytes; the excess past the label is overwritten by the
    ///   next label or lies past the prefix length;
    /// - the name length and label count are read back from map memory ([`recall`]), so the paths
    ///   that end the copy or the label walk at different points merge instead of each walking
    ///   the rest of the function.
    #[inline(always)]
    pub fn encode(&mut self, labels: &mut DnsLabelOffsets, name: &mut DnsWireName) -> Option<u32> {
        for chunk in name.data[..LOWERCASE_SPAN].as_chunks_mut::<8>().0 {
            *chunk = ascii_lowercase_word(u64::from_le_bytes(*chunk)).to_le_bytes();
        }
        let name_len = recall(&name.len) as usize;
        let mut label_count = 0;
        let mut pos = 0usize;
        let mut terminated = false;
        for (index, offset) in labels.data.iter_mut().enumerate() {
            if pos >= name_len {
                return None;
            }
            let len = name.data[pos & WIRE_OFFSET_MASK] as usize;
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

        labels.count = label_count as u32;
        let mut label = recall(&labels.count) as usize;
        let mut out = 0usize;
        for _ in 0..DNS_MAX_LABELS {
            if label == 0 || out >= DNS_SUFFIX_LEN {
                break;
            }
            label -= 1;
            let start = labels.data[label & LABEL_SLOT_MASK] as usize;
            let base = out & SUFFIX_OFFSET_MASK;
            for copied in 0..=DNS_MAX_LABEL_LEN {
                self.data[base + copied] = name.data[(start + copied) & WIRE_OFFSET_MASK];
            }
            out += 1 + (name.data[start & WIRE_OFFSET_MASK] as usize & DNS_MAX_LABEL_LEN);
        }
        Some((out.min(DNS_SUFFIX_LEN) * 8) as u32)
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

impl DnsLabelOffsets {
    pub const fn zeroed() -> Self {
        Self {
            data: [0u8; DNS_MAX_LABELS],
            count: 0,
        }
    }
}

/// Lower-cases the ASCII letters among the eight bytes of `word` without branching, which a
/// per-byte `to_ascii_lowercase` would compile to. Per byte: the low seven bits plus an offset
/// set the byte's high bit exactly when they are at least `A` (respectively above `Z`); neither
/// sum can carry into the next byte. A byte is upper case when it is ASCII (high bit clear), at
/// least `A` and not above `Z`; its high bit shifted down two places is the 0x20 case bit.
#[inline(always)]
fn ascii_lowercase_word(word: u64) -> u64 {
    let low_bits = word & !BYTE_HIGH_BITS;
    let at_least_a = low_bits + BYTE_ONES * (0x80 - b'A' as u64);
    let above_z = low_bits + BYTE_ONES * (0x80 - b'Z' as u64 - 1);
    let upper = at_least_a & !above_z & !word & BYTE_HIGH_BITS;
    word | (upper >> 2)
}

/// Reads `slot` from memory. In the XDP programs `slot` lives in a map value, whose contents the
/// verifier does not track, so the value read is just "some u32" on every path; the volatile
/// read keeps the compiler from reusing a value it still holds in a register.
#[inline(always)]
fn recall(slot: &u32) -> u32 {
    // SAFETY: `slot` is a valid, aligned reference.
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
        // Bytes past the name must not leak into the key.
        name.data[wire.len()..].fill(0xaa);
        name.len = wire.len() as u32;
        let mut suffix = DnsSuffix::zeroed();
        let mut labels = DnsLabelOffsets::zeroed();
        let bits = suffix.encode(&mut labels, &mut name)?;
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
    fn word_lowercasing_matches_ascii_lowercasing_for_every_byte() {
        for byte in 0..=255u8 {
            let word = u64::from_le_bytes([byte, 0, b'Q', byte, 0xff, byte, 0x80, byte]);
            let expected = u64::from_le_bytes([
                byte.to_ascii_lowercase(),
                0,
                b'q',
                byte.to_ascii_lowercase(),
                0xff,
                byte.to_ascii_lowercase(),
                0x80,
                byte.to_ascii_lowercase(),
            ]);
            assert_eq!(ascii_lowercase_word(word), expected, "byte {byte:#04x}");
        }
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
