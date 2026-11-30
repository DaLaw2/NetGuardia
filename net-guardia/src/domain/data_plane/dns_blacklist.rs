use std::str;

use net_guardia_abi::model::dns_suffix::{DNS_MAX_LABEL_LEN, DNS_SUFFIX_LEN, DnsLabelOffsets, DnsSuffix, DnsWireName};

use crate::domain::data_plane::error::EbpfError;

/// A blacklisted domain in the trie key form the XDP programs look query names up with.
pub struct DnsBlacklistKey {
    pub prefix_len: u32,
    pub suffix: DnsSuffix,
}

pub fn canonical_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_lowercase()
}

/// Validates `domain` as a hostname and encodes it through the same [`DnsSuffix::encode`] the XDP
/// programs use for query names, so an entry matches exactly the queries for it and its
/// subdomains.
pub fn blacklist_key(domain: &str) -> Result<DnsBlacklistKey, EbpfError> {
    let domain = canonical_domain(domain);
    let mut wire = DnsWireName::zeroed();
    let mut wire_len = 0;
    for label in domain.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > DNS_MAX_LABEL_LEN {
            Err(EbpfError::DnsLabelOutOfRange(bytes.len()))?;
        }
        if !is_valid_domain_label(bytes) {
            Err(EbpfError::InvalidDnsDomain(format!("invalid label '{label}'")))?;
        }
        // An entry must fit its key whole; only query names may be cut.
        if wire_len + 1 + bytes.len() >= DNS_SUFFIX_LEN {
            return Err(EbpfError::DnsDomainTooLong(domain));
        }
        wire.data[wire_len] = bytes.len() as u8;
        wire.data[wire_len + 1..wire_len + 1 + bytes.len()].copy_from_slice(bytes);
        wire_len += 1 + bytes.len();
    }
    wire.len = wire_len as u32 + 1;

    let mut suffix = DnsSuffix::zeroed();
    let mut labels = DnsLabelOffsets::zeroed();
    let prefix_len = suffix
        .encode(&mut labels, &mut wire)
        .ok_or_else(|| EbpfError::InvalidDnsDomain(format!("'{domain}' cannot be encoded")))?;
    // Bytes past the prefix are ignored by lookups; zero them so equal domains give equal keys.
    suffix.data[(prefix_len / 8) as usize..].fill(0);
    Ok(DnsBlacklistKey { prefix_len, suffix })
}

/// The domain a trie key was built from, or `None` if the key is not a well-formed entry.
pub fn domain_from_key(prefix_len: u32, suffix: &DnsSuffix) -> Option<String> {
    let len = (prefix_len / 8) as usize;
    let data = suffix.data.get(..len)?;
    let mut labels = Vec::new();
    let mut pos = 0;
    while pos < len {
        let label_len = data[pos] as usize;
        let label = data.get(pos + 1..pos + 1 + label_len)?;
        if label_len == 0 {
            return None;
        }
        labels.push(str::from_utf8(label).ok()?);
        pos += 1 + label_len;
    }
    labels.reverse();
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

fn is_valid_domain_label(label: &[u8]) -> bool {
    label.first().is_some_and(|byte| byte.is_ascii_alphanumeric())
        && label.last().is_some_and(|byte| byte.is_ascii_alphanumeric())
        && label.iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

#[cfg(test)]
mod tests {
    use net_guardia_abi::ebpf::dns::{DnsQueryScratch, encode_query_name};
    use net_guardia_abi::ebpf::parsing::parse_packet;
    use net_guardia_abi::model::parsed_packet::ParsedPacket;

    use super::*;

    fn dns_query_frame(name: &[u8]) -> Vec<u8> {
        let mut dns = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        dns.extend_from_slice(name);
        dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let udp_len = (8 + dns.len()) as u16;
        let ip_len = 20 + udp_len;

        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&[0x81, 0x00, 0x00, 0x0a]);
        frame.extend_from_slice(&[0x08, 0x00, 0x45, 0x00]);
        frame.extend_from_slice(&ip_len.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 53]);
        frame.extend_from_slice(&[0xc0, 0x00, 0x00, 0x35]);
        frame.extend_from_slice(&udp_len.to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&dns);
        frame
    }

    /// Runs `frame` through the parser and encoder the XDP programs use.
    fn kernel_query_key(frame: &[u8]) -> Option<(u32, DnsSuffix)> {
        let mut pkt = unsafe { std::mem::zeroed::<ParsedPacket>() };
        let start = frame.as_ptr() as usize;
        let end = start + frame.len();
        unsafe { parse_packet(start, end, &mut pkt) }?;
        let mut suffix = DnsSuffix::zeroed();
        let mut scratch = DnsQueryScratch {
            name: DnsWireName::zeroed(),
            labels: DnsLabelOffsets::zeroed(),
        };
        let prefix_len = encode_query_name(start, end, &pkt, &mut scratch, &mut suffix)?;
        Some((prefix_len, suffix))
    }

    fn trie_matches(entry: &DnsBlacklistKey, query: &(u32, DnsSuffix)) -> bool {
        let len = (entry.prefix_len / 8) as usize;
        entry.prefix_len <= query.0 && entry.suffix.data[..len] == query.1.data[..len]
    }

    #[test]
    fn entries_match_kernel_encoded_queries_for_the_name_and_its_subdomains() {
        let entry = blacklist_key(" Evil.Example.COM. ").expect("valid domain");

        let exact = kernel_query_key(&dns_query_frame(b"\x04evil\x07example\x03com\x00")).expect("query");
        let child = kernel_query_key(&dns_query_frame(b"\x03WWW\x04EVIL\x07example\x03com\x00")).expect("query");
        let other = kernel_query_key(&dns_query_frame(b"\x05xevil\x07example\x03com\x00")).expect("query");

        assert_eq!(entry.prefix_len, exact.0);
        assert!(trie_matches(&entry, &exact));
        assert!(trie_matches(&entry, &child));
        assert!(!trie_matches(&entry, &other));
    }

    #[test]
    fn key_round_trips_to_the_canonical_domain() {
        let key = blacklist_key("Sub.Example.COM.").expect("valid domain");

        assert_eq!(
            domain_from_key(key.prefix_len, &key.suffix).as_deref(),
            Some("sub.example.com")
        );
    }

    #[test]
    fn non_hostname_labels_are_rejected() {
        for domain in ["bad domain.test", "bad_domain.test", "-bad.test", "bad-.test"] {
            assert!(
                matches!(blacklist_key(domain), Err(EbpfError::InvalidDnsDomain { .. })),
                "{domain} should be rejected"
            );
        }
        assert!(matches!(
            blacklist_key("a..test"),
            Err(EbpfError::DnsLabelOutOfRange { .. })
        ));
    }

    #[test]
    fn entries_that_would_not_fit_the_key_are_rejected() {
        let label = "a".repeat(60);
        let domain = format!("{label}.{label}.{label}");

        assert!(matches!(
            blacklist_key(&domain),
            Err(EbpfError::DnsDomainTooLong { .. })
        ));
        blacklist_key("xn--bcher-kva.example").expect("punycode domain");
    }
}
