//! Blocklists for hostnames and IP addresses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::Ipv6Net;

use crate::Policy;

/// Hostnames that are always blocked (checked before DNS resolution).
const BLOCKED_HOSTNAMES: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "169.254.169.254", // Literal IP as hostname
    "instance-data",   // AWS alternate (EC2-Classic)
];

/// Check if a hostname is blocked.
pub fn is_hostname_blocked(host: &str) -> Option<&'static str> {
    let host_lower = host.to_lowercase();
    for &blocked in BLOCKED_HOSTNAMES {
        if host_lower == blocked || host_lower.ends_with(&format!(".{}", blocked)) {
            return Some(blocked);
        }
    }
    None
}

/// Check if an IP address is blocked by the given policy.
pub fn is_ip_blocked(ip: IpAddr, policy: Policy) -> Option<&'static str> {
    match ip {
        IpAddr::V4(ipv4) => is_ipv4_blocked(ipv4, policy),
        IpAddr::V6(ipv6) => is_ipv6_blocked(ipv6, policy),
    }
}

fn is_ipv4_blocked(ip: Ipv4Addr, policy: Policy) -> Option<&'static str> {
    // 0.0.0.0 is the unspecified address - always blocked
    if ip.is_unspecified() {
        return Some("unspecified address (0.0.0.0) - blocked in all policies");
    }

    if ip.is_loopback() {
        return Some("loopback address (127.0.0.0/8) - blocked in all policies");
    }

    if ip.is_link_local() {
        return Some("link-local address (169.254.0.0/16) - blocked in all policies");
    }

    if is_metadata_ipv4(ip) {
        return Some("cloud metadata endpoint - blocked in all policies");
    }

    if policy == Policy::PublicOnly {
        return non_public_ipv4(ip);
    }

    None
}

/// Why `ip` is not globally reachable, for the ranges not already blocked in
/// all policies. Follows the IANA IPv4 Special-Purpose Address Registry.
fn non_public_ipv4(ip: Ipv4Addr) -> Option<&'static str> {
    let [a, b, c, d] = ip.octets();
    match (a, b, c) {
        (10, _, _) | (172, 16..=31, _) | (192, 168, _) => {
            Some("private address - use AllowPrivate policy to permit")
        }
        (0, _, _) => Some("\"this network\" address (0.0.0.0/8) - not publicly routable"),
        (100, 64..=127, _) => {
            Some("shared address space (100.64.0.0/10) - use AllowPrivate policy to permit")
        }
        // 192.0.0.9 and 192.0.0.10 are globally reachable anycast services.
        (192, 0, 0) if d != 9 && d != 10 => {
            Some("IETF protocol assignment (192.0.0.0/24) - not publicly routable")
        }
        (192, 0, 2) | (198, 51, 100) | (203, 0, 113) => {
            Some("documentation address - not publicly routable")
        }
        (192, 88, 99) => Some("deprecated 6to4 relay anycast (192.88.99.0/24)"),
        (198, 18..=19, _) => {
            Some("benchmarking address (198.18.0.0/15) - use AllowPrivate policy to permit")
        }
        (224..=239, _, _) => Some("multicast address (224.0.0.0/4) - not a unicast destination"),
        (240..=255, _, _) => Some("reserved or broadcast address (240.0.0.0/4)"),
        _ => None,
    }
}

fn is_ipv6_blocked(ip: Ipv6Addr, policy: Policy) -> Option<&'static str> {
    // :: is the unspecified address - always blocked
    if ip.is_unspecified() {
        return Some("unspecified address (::) - blocked in all policies");
    }

    // Check loopback FIRST (::1) before any IPv4 embedding checks
    if ip.is_loopback() {
        return Some("loopback address (::1) - blocked in all policies");
    }

    // Check for IPv4-mapped IPv6 (::ffff:x.x.x.x)
    if let Some(ipv4) = ip.to_ipv4_mapped() {
        return is_ipv4_blocked(ipv4, policy);
    }

    // Check for IPv4-compatible IPv6 (::x.x.x.x) - deprecated but still works
    // This is different from mapped - it embeds IPv4 in the last 32 bits
    // Format: ::0000:0000:0000:0000:0000:0000:XXXX:XXXX where XXXX:XXXX is IPv4
    // Skip if it's a very small value (like ::1 which is loopback, already handled)
    let segments = ip.segments();
    if segments[0..6] == [0, 0, 0, 0, 0, 0] && (segments[6] != 0 || segments[7] > 1) {
        // Last 32 bits contain IPv4
        let ipv4 = Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            segments[6] as u8,
            (segments[7] >> 8) as u8,
            segments[7] as u8,
        );
        if !ipv4.is_unspecified() {
            return is_ipv4_blocked(ipv4, policy);
        }
    }

    // The local-use NAT64 prefix (RFC 8215) places the IPv4 address wherever
    // the operator's prefix length puts it, so it cannot be extracted reliably.
    if is_nat64_local_use(ip) {
        return Some("local-use NAT64 address (64:ff9b:1::/48) - blocked in all policies");
    }

    // Check for 6to4 (2002::/16), NAT64 (64:ff9b::/96) and Teredo (2001::/32),
    // which embed an IPv4 address that the host routes to when the transition
    // mechanism is configured. A blocked embedded address blocks the IPv6 one;
    // otherwise the IPv6 checks below still apply.
    if let Some(ipv4) = embedded_transition_ipv4(ip) {
        if ipv4.is_unspecified() {
            return Some("transition address embedding 0.0.0.0 - blocked in all policies");
        }
        if let Some(reason) = is_ipv4_blocked(ipv4, policy) {
            return Some(reason);
        }
    }

    // is_unicast_link_local is unstable, so we check manually
    if is_ipv6_link_local(ip) {
        return Some("link-local address (fe80::/10) - blocked in all policies");
    }

    if is_metadata_ipv6(ip) {
        return Some("cloud metadata endpoint - blocked in all policies");
    }

    if policy == Policy::PublicOnly {
        return non_public_ipv6(ip);
    }

    None
}

/// Why `ip` is not globally reachable, for the ranges not already blocked in
/// all policies. Follows the IANA IPv6 Special-Purpose Address Registry.
fn non_public_ipv6(ip: Ipv6Addr) -> Option<&'static str> {
    if is_ipv6_unique_local(ip) {
        return Some("private address (fc00::/7) - use AllowPrivate policy to permit");
    }
    let s = ip.segments();
    match s {
        [0x100, 0, 0, 0, ..] => Some("discard-only address (100::/64) - not publicly routable"),
        [0x100, 0, 0, 1, ..] => Some("dummy IPv6 prefix (100:0:0:1::/64) - not publicly routable"),
        [0x2001, 0xdb8, ..] => {
            Some("documentation address (2001:db8::/32) - not publicly routable")
        }
        [0x3fff, b, ..] if b < 0x1000 => {
            Some("documentation address (3fff::/20) - not publicly routable")
        }
        [0x2001, b, ..] if b < 0x200 && !is_global_ietf_assignment(ip) => {
            Some("IETF protocol assignment (2001::/23) - not publicly routable")
        }
        [0x5f00, ..] => Some("segment routing SID (5f00::/16) - not publicly routable"),
        [a, ..] if a & 0xffc0 == 0xfec0 => Some("deprecated site-local address (fec0::/10)"),
        [a, ..] if a & 0xff00 == 0xff00 => {
            Some("multicast address (ff00::/8) - not a unicast destination")
        }
        _ => None,
    }
}

/// The globally reachable exceptions inside 2001::/23.
fn is_global_ietf_assignment(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let bits = u128::from(ip);
    bits == 0x2001_0001_0000_0000_0000_0000_0000_0001 // Port Control Protocol anycast
        || bits == 0x2001_0001_0000_0000_0000_0000_0000_0002 // TURN anycast
        || bits == 0x2001_0001_0000_0000_0000_0000_0000_0003 // DNS-SD SRP anycast
        || s[1] == 3 // AMT (2001:3::/32)
        || (s[1] == 4 && s[2] == 0x112) // AS112-v6 (2001:4:112::/48)
        || (0x20..=0x3f).contains(&s[1]) // ORCHIDv2 and DRIP (2001:20::/27)
}

/// Check if IPv6 is in the local-use NAT64 prefix (64:ff9b:1::/48).
fn is_nat64_local_use(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1
}

/// Check if IPv4 is a cloud metadata endpoint.
fn is_metadata_ipv4(ip: Ipv4Addr) -> bool {
    // AWS/GCP/Azure: 169.254.169.254
    if ip == Ipv4Addr::new(169, 254, 169, 254) {
        return true;
    }

    // Alibaba Cloud: 100.100.100.200
    if ip == Ipv4Addr::new(100, 100, 100, 200) {
        return true;
    }

    false
}

/// Extract the embedded IPv4 from 6to4 (2002::/16), NAT64 well-known
/// (64:ff9b::/96) and Teredo (2001::/32) IPv6 transition addresses.
///
/// IPv4-mapped and IPv4-compatible addresses are handled separately via
/// `Ipv6Addr::to_ipv4_mapped` and the `::/96` segment check; this covers the
/// remaining transition families that embed a private IPv4 the host can route to.
fn embedded_transition_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();

    // 6to4: 2002:WWXX:YYZZ::/16 -> WW.XX.YY.ZZ (second + third 16-bit words)
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (s[1] >> 8) as u8,
            s[1] as u8,
            (s[2] >> 8) as u8,
            s[2] as u8,
        ));
    }

    // NAT64 well-known 64:ff9b::/96: the embedded IPv4 lives in the low 32 bits.
    if s[0..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            s[6] as u8,
            (s[7] >> 8) as u8,
            s[7] as u8,
        ));
    }

    // Teredo 2001:0::/32: the client's IPv4 is stored bit-inverted in the
    // low 32 bits (RFC 4380).
    if s[0] == 0x2001 && s[1] == 0 {
        let [a, b, c, d] = (((s[6] as u32) << 16) | s[7] as u32).to_be_bytes();
        return Some(Ipv4Addr::new(!a, !b, !c, !d));
    }

    None
}

/// Check if IPv6 is a cloud metadata endpoint.
fn is_metadata_ipv6(ip: Ipv6Addr) -> bool {
    // AWS: fd00:ec2::254
    let aws_metadata: Ipv6Net = "fd00:ec2::254/128".parse().unwrap();
    if aws_metadata.contains(&ip) {
        return true;
    }

    if let Some(ipv4) = ip.to_ipv4_mapped() {
        return is_metadata_ipv4(ipv4);
    }

    // 6to4 / NAT64 wrapper of a metadata IPv4 (e.g. 169.254.169.254).
    if let Some(ipv4) = embedded_transition_ipv4(ip) {
        return is_metadata_ipv4(ipv4);
    }

    false
}

/// Check if IPv6 is link-local (fe80::/10).
fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    (segments[0] & 0xffc0) == 0xfe80
}

/// Check if IPv6 is unique local (fc00::/7).
fn is_ipv6_unique_local(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    (segments[0] & 0xfe00) == 0xfc00
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hostname_blocklist() {
        assert!(is_hostname_blocked("metadata.google.internal").is_some());
        assert!(is_hostname_blocked("METADATA.GOOGLE.INTERNAL").is_some());
        assert!(is_hostname_blocked("metadata.azure.internal").is_some());
        assert!(is_hostname_blocked("example.com").is_none());
    }

    #[test]
    fn test_loopback_blocked() {
        assert!(is_ip_blocked("127.0.0.1".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("127.0.0.1".parse().unwrap(), Policy::AllowPrivate).is_some());
        assert!(is_ip_blocked("::1".parse().unwrap(), Policy::PublicOnly).is_some());
    }

    #[test]
    fn test_private_ip_policy() {
        let private_ip: IpAddr = "192.168.1.1".parse().unwrap();
        assert!(is_ip_blocked(private_ip, Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(private_ip, Policy::AllowPrivate).is_none());
    }

    #[test]
    fn test_metadata_endpoints() {
        assert!(is_ip_blocked("169.254.169.254".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("169.254.169.254".parse().unwrap(), Policy::AllowPrivate).is_some());
        assert!(is_ip_blocked("100.100.100.200".parse().unwrap(), Policy::PublicOnly).is_some());
    }

    #[test]
    fn test_ipv4_mapped_ipv6() {
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(is_ip_blocked(mapped, Policy::PublicOnly).is_some());
    }

    #[test]
    fn test_public_ip_allowed() {
        let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
        assert!(is_ip_blocked(public_ip, Policy::PublicOnly).is_none());
    }

    #[test]
    fn test_ipv6_link_local_blocked() {
        // fe80::/10 - link-local addresses blocked by both policies
        let link_local: IpAddr = "fe80::1".parse().unwrap();
        assert!(is_ip_blocked(link_local, Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(link_local, Policy::AllowPrivate).is_some());

        // Another link-local address
        let link_local2: IpAddr = "fe80::abcd:1234".parse().unwrap();
        assert!(is_ip_blocked(link_local2, Policy::PublicOnly).is_some());
    }

    #[test]
    fn test_ipv6_unique_local_blocked_by_public_only() {
        // fc00::/7 (unique local) - blocked by PublicOnly, allowed by AllowPrivate
        let ula_fc: IpAddr = "fc00::1".parse().unwrap();
        assert!(is_ip_blocked(ula_fc, Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(ula_fc, Policy::AllowPrivate).is_none());

        let ula_fd: IpAddr = "fd00::1".parse().unwrap();
        assert!(is_ip_blocked(ula_fd, Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(ula_fd, Policy::AllowPrivate).is_none());

        // Full ULA address
        let ula_full: IpAddr = "fd12:3456:789a::1".parse().unwrap();
        assert!(is_ip_blocked(ula_full, Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(ula_full, Policy::AllowPrivate).is_none());
    }

    #[test]
    fn test_aws_ipv6_metadata_blocked() {
        // fd00:ec2::254 - AWS IPv6 metadata endpoint, always blocked
        let aws_meta: IpAddr = "fd00:ec2::254".parse().unwrap();
        assert!(is_ip_blocked(aws_meta, Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(aws_meta, Policy::AllowPrivate).is_some());
    }

    #[test]
    fn test_ipv4_mapped_ipv6_metadata() {
        // ::ffff:169.254.169.254 - metadata via IPv4-mapped IPv6
        let mapped_meta: IpAddr = "::ffff:169.254.169.254".parse().unwrap();
        assert!(is_ip_blocked(mapped_meta, Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(mapped_meta, Policy::AllowPrivate).is_some());
    }

    #[test]
    fn test_ipv4_mapped_ipv6_private() {
        // ::ffff:192.168.1.1 - private via IPv4-mapped IPv6
        let mapped_private: IpAddr = "::ffff:192.168.1.1".parse().unwrap();
        assert!(is_ip_blocked(mapped_private, Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(mapped_private, Policy::AllowPrivate).is_none());
    }

    #[test]
    fn test_public_ipv6_allowed() {
        // Public IPv6 addresses should be allowed
        let google_dns: IpAddr = "2001:4860:4860::8888".parse().unwrap();
        assert!(is_ip_blocked(google_dns, Policy::PublicOnly).is_none());
    }

    #[test]
    fn test_hostname_blocklist_subdomain() {
        // Subdomains of blocked hostnames should also be blocked
        assert!(is_hostname_blocked("sub.metadata.google.internal").is_some());
        assert!(is_hostname_blocked("deep.sub.metadata.google.internal").is_some());
    }

    #[test]
    fn test_hostname_blocklist_instance_data() {
        // AWS EC2-Classic alternate hostname
        assert!(is_hostname_blocked("instance-data").is_some());
    }

    #[test]
    fn test_hostname_literal_ip_blocked() {
        // Literal IP as hostname should be blocked
        assert!(is_hostname_blocked("169.254.169.254").is_some());
    }

    #[test]
    fn test_ipv4_link_local_range() {
        // 169.254.0.0/16 is link-local (except metadata)
        let link_local: IpAddr = "169.254.1.1".parse().unwrap();
        assert!(is_ip_blocked(link_local, Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(link_local, Policy::AllowPrivate).is_some());
    }

    #[test]
    fn test_all_private_ranges() {
        // 10.0.0.0/8
        assert!(is_ip_blocked("10.0.0.1".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("10.255.255.255".parse().unwrap(), Policy::PublicOnly).is_some());

        // 172.16.0.0/12
        assert!(is_ip_blocked("172.16.0.1".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("172.31.255.255".parse().unwrap(), Policy::PublicOnly).is_some());
        // 172.15.x and 172.32.x are NOT private
        assert!(is_ip_blocked("172.15.0.1".parse().unwrap(), Policy::PublicOnly).is_none());
        assert!(is_ip_blocked("172.32.0.1".parse().unwrap(), Policy::PublicOnly).is_none());

        // 192.168.0.0/16
        assert!(is_ip_blocked("192.168.0.1".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("192.168.255.255".parse().unwrap(), Policy::PublicOnly).is_some());
    }

    #[test]
    fn test_loopback_full_range() {
        // Entire 127.0.0.0/8 is loopback
        assert!(is_ip_blocked("127.0.0.1".parse().unwrap(), Policy::AllowPrivate).is_some());
        assert!(is_ip_blocked("127.1.2.3".parse().unwrap(), Policy::AllowPrivate).is_some());
        assert!(is_ip_blocked("127.255.255.255".parse().unwrap(), Policy::AllowPrivate).is_some());
    }

    // ==================== Unspecified address tests ====================

    #[test]
    fn test_unspecified_ipv4_blocked() {
        // 0.0.0.0 is the unspecified address - always blocked
        assert!(is_ip_blocked("0.0.0.0".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("0.0.0.0".parse().unwrap(), Policy::AllowPrivate).is_some());
    }

    #[test]
    fn test_unspecified_ipv6_blocked() {
        // :: is the unspecified address - always blocked
        assert!(is_ip_blocked("::".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("::".parse().unwrap(), Policy::AllowPrivate).is_some());
    }

    // ==================== IPv4-compatible IPv6 tests ====================

    #[test]
    fn test_ipv4_compatible_ipv6_loopback() {
        // ::127.0.0.1 - deprecated IPv4-compatible format (different from mapped)
        // This format embeds IPv4 in last 32 bits with leading zeros
        let compat: IpAddr = "::127.0.0.1".parse().unwrap();
        // Note: Rust parses this as ::7f00:1, check if we catch it
        assert!(is_ip_blocked(compat, Policy::PublicOnly).is_some());
    }

    #[test]
    fn test_ipv4_compatible_ipv6_metadata() {
        // ::169.254.169.254 - metadata via IPv4-compatible
        let compat: IpAddr = "::169.254.169.254".parse().unwrap();
        assert!(is_ip_blocked(compat, Policy::PublicOnly).is_some());
    }

    // ==================== RED TEAM: IPv6 Bypass Attempts ====================

    #[test]
    fn test_redteam_ipv6_loopback_variations() {
        // Various representations of ::1
        assert!(is_ip_blocked("::1".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("0:0:0:0:0:0:0:1".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(
            "0000:0000:0000:0000:0000:0000:0000:0001".parse().unwrap(),
            Policy::PublicOnly
        )
        .is_some());
    }

    #[test]
    fn test_redteam_ipv4_mapped_loopback_variations() {
        // ::ffff:127.0.0.1 in different forms
        assert!(is_ip_blocked("::ffff:127.0.0.1".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("::ffff:7f00:1".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(
            "0:0:0:0:0:ffff:127.0.0.1".parse().unwrap(),
            Policy::PublicOnly
        )
        .is_some());
    }

    #[test]
    fn test_redteam_ipv4_mapped_private() {
        // Private ranges via IPv4-mapped
        assert!(is_ip_blocked("::ffff:10.0.0.1".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("::ffff:172.16.0.1".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("::ffff:192.168.0.1".parse().unwrap(), Policy::PublicOnly).is_some());
    }

    #[test]
    fn test_redteam_ipv4_mapped_link_local() {
        // Link-local via IPv4-mapped
        assert!(is_ip_blocked("::ffff:169.254.1.1".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(
            "::ffff:169.254.169.254".parse().unwrap(),
            Policy::PublicOnly
        )
        .is_some());
    }

    #[test]
    fn test_redteam_ipv6_link_local_variations() {
        // Link-local with various interface identifiers
        assert!(is_ip_blocked("fe80::1".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(
            "fe80::ffff:ffff:ffff:ffff".parse().unwrap(),
            Policy::PublicOnly
        )
        .is_some());
        assert!(is_ip_blocked("fe80:0:0:0:0:0:0:1".parse().unwrap(), Policy::PublicOnly).is_some());
    }

    #[test]
    fn test_redteam_ipv6_ula_edge_cases() {
        // Unique Local Address edge cases
        // fc00::/7 covers fc00::/8 and fd00::/8
        assert!(is_ip_blocked("fc00::1".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("fd00::1".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
            Policy::PublicOnly
        )
        .is_some());
    }

    // ==================== RED TEAM: Cloud Metadata Variations ====================

    #[test]
    fn test_redteam_aws_metadata_ipv6() {
        // AWS IPv6 metadata endpoint
        let aws_v6: IpAddr = "fd00:ec2::254".parse().unwrap();
        assert!(is_ip_blocked(aws_v6, Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(aws_v6, Policy::AllowPrivate).is_some());
    }

    #[test]
    fn test_redteam_alibaba_metadata() {
        // Alibaba Cloud metadata
        let alibaba: IpAddr = "100.100.100.200".parse().unwrap();
        assert!(is_ip_blocked(alibaba, Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(alibaba, Policy::AllowPrivate).is_some());
    }

    #[test]
    fn test_redteam_metadata_adjacent_ips() {
        // IPs near metadata endpoints - should NOT be blocked
        // 169.254.169.253 (one before metadata)
        let before: IpAddr = "169.254.169.253".parse().unwrap();
        // Still link-local, so blocked
        assert!(is_ip_blocked(before, Policy::PublicOnly).is_some());

        // 169.254.169.255 (one after metadata)
        let after: IpAddr = "169.254.169.255".parse().unwrap();
        // Still link-local
        assert!(is_ip_blocked(after, Policy::PublicOnly).is_some());
    }

    // ==================== RED TEAM: Private Range Boundaries ====================

    #[test]
    fn test_redteam_private_range_boundaries() {
        // Just inside 10.0.0.0/8
        assert!(is_ip_blocked("10.0.0.0".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("10.255.255.255".parse().unwrap(), Policy::PublicOnly).is_some());

        // Just outside 10.0.0.0/8
        assert!(is_ip_blocked("9.255.255.255".parse().unwrap(), Policy::PublicOnly).is_none());
        assert!(is_ip_blocked("11.0.0.0".parse().unwrap(), Policy::PublicOnly).is_none());
    }

    #[test]
    fn test_redteam_172_range_boundaries() {
        // 172.16.0.0/12 boundaries
        assert!(is_ip_blocked("172.16.0.0".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("172.31.255.255".parse().unwrap(), Policy::PublicOnly).is_some());

        // Just outside
        assert!(is_ip_blocked("172.15.255.255".parse().unwrap(), Policy::PublicOnly).is_none());
        assert!(is_ip_blocked("172.32.0.0".parse().unwrap(), Policy::PublicOnly).is_none());
    }

    #[test]
    fn test_redteam_192_168_boundaries() {
        // 192.168.0.0/16 boundaries
        assert!(is_ip_blocked("192.168.0.0".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("192.168.255.255".parse().unwrap(), Policy::PublicOnly).is_some());

        // Just outside
        assert!(is_ip_blocked("192.167.255.255".parse().unwrap(), Policy::PublicOnly).is_none());
        assert!(is_ip_blocked("192.169.0.0".parse().unwrap(), Policy::PublicOnly).is_none());
    }

    // ==================== RED TEAM: Loopback Range ====================

    #[test]
    fn test_redteam_loopback_full_range() {
        // Entire 127.0.0.0/8 should be blocked
        assert!(is_ip_blocked("127.0.0.0".parse().unwrap(), Policy::AllowPrivate).is_some());
        assert!(is_ip_blocked("127.0.0.1".parse().unwrap(), Policy::AllowPrivate).is_some());
        assert!(is_ip_blocked("127.255.255.255".parse().unwrap(), Policy::AllowPrivate).is_some());
        assert!(is_ip_blocked("127.1.2.3".parse().unwrap(), Policy::AllowPrivate).is_some());
    }

    // ==================== RED TEAM: Carrier-Grade NAT ====================

    #[test]
    fn test_redteam_cgnat_range() {
        // 100.64.0.0/10 (shared address space) is not globally reachable.
        let cgnat: IpAddr = "100.64.0.1".parse().unwrap();
        assert!(is_ip_blocked(cgnat, Policy::PublicOnly).is_some());
        assert!(is_ip_blocked(cgnat, Policy::AllowPrivate).is_none());
    }

    // ==================== RED TEAM: Broadcast Addresses ====================

    #[test]
    fn test_redteam_broadcast_addresses() {
        // Limited broadcast is in 240.0.0.0/4.
        let limited: IpAddr = "255.255.255.255".parse().unwrap();
        assert!(is_ip_blocked(limited, Policy::PublicOnly).is_some());

        // Directed broadcast (e.g., 192.168.1.255 for 192.168.1.0/24)
        // These are private, so blocked by PublicOnly anyway
        assert!(is_ip_blocked("192.168.1.255".parse().unwrap(), Policy::PublicOnly).is_some());
    }

    #[test]
    fn test_6to4_transition_blocked() {
        // 2002::/16 encodes IPv4 in the second + third 16-bit words.
        // 2002:7f00:0001:: -> 127.0.0.1
        assert!(is_ip_blocked("2002:7f00:0001::".parse().unwrap(), Policy::PublicOnly).is_some());
        // 2002:0a00:0001:: -> 10.0.0.1
        assert!(is_ip_blocked("2002:0a00:0001::".parse().unwrap(), Policy::PublicOnly).is_some());
        // 2002:c0a8:0001:: -> 192.168.0.1
        assert!(is_ip_blocked("2002:c0a8:0001::".parse().unwrap(), Policy::PublicOnly).is_some());
        // 2002:a9fe:a9fe:: -> 169.254.169.254 (cloud metadata), blocked by both policies
        assert!(is_ip_blocked("2002:a9fe:a9fe::".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(is_ip_blocked("2002:a9fe:a9fe::".parse().unwrap(), Policy::AllowPrivate).is_some());
    }

    #[test]
    fn test_nat64_transition_blocked() {
        // NAT64 well-known 64:ff9b::/96 embeds IPv4 in the low 32 bits.
        // 64:ff9b::7f00:1 -> 127.0.0.1
        assert!(is_ip_blocked("64:ff9b::7f00:1".parse().unwrap(), Policy::PublicOnly).is_some());
        // 64:ff9b::a00:1 -> 10.0.0.1
        assert!(is_ip_blocked("64:ff9b::a00:1".parse().unwrap(), Policy::PublicOnly).is_some());
        // 64:ff9b::a9fe:a9fe -> 169.254.169.254 (cloud metadata)
        assert!(is_ip_blocked("64:ff9b::a9fe:a9fe".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(
            is_ip_blocked("64:ff9b::a9fe:a9fe".parse().unwrap(), Policy::AllowPrivate).is_some()
        );
        // NAT64-discovery 64:ff9b:1::/48 (RFC 8215)
        assert!(is_ip_blocked("64:ff9b:1::7f00:1".parse().unwrap(), Policy::PublicOnly).is_some());
        assert!(
            is_ip_blocked("64:ff9b:1::a9fe:a9fe".parse().unwrap(), Policy::PublicOnly).is_some()
        );
    }

    #[test]
    fn test_transition_prefix_public_ipv4_still_allowed() {
        // 6to4 / NAT64 wrappers of a PUBLIC IPv4 (8.8.8.8) must remain dialable.
        // 2002:0808:0808:: -> 8.8.8.8
        assert!(is_ip_blocked("2002:0808:0808::".parse().unwrap(), Policy::PublicOnly).is_none());
        // 64:ff9b::808:808 -> 8.8.8.8
        assert!(is_ip_blocked("64:ff9b::808:808".parse().unwrap(), Policy::PublicOnly).is_none());
    }

    fn blocked(ip: &str, policy: Policy) -> bool {
        is_ip_blocked(ip.parse().unwrap(), policy).is_some()
    }

    #[test]
    fn test_public_only_rejects_non_global_ipv4() {
        // One address inside each IANA range that is not globally reachable,
        // plus the first and last address of the reported ranges.
        for ip in [
            "0.1.2.3",
            "100.64.0.0",
            "100.64.0.1",
            "100.127.255.255",
            "192.0.0.1",
            "192.0.0.170",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.0",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(blocked(ip, Policy::PublicOnly), "{ip} should be blocked");
        }
    }

    #[test]
    fn test_public_only_allows_neighbours_of_non_global_ipv4() {
        for ip in [
            "1.1.1.1",
            "100.63.255.255",
            "100.128.0.0",
            "192.0.0.9",
            "192.0.0.10",
            "192.0.3.1",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
        ] {
            assert!(!blocked(ip, Policy::PublicOnly), "{ip} should be allowed");
        }
    }

    #[test]
    fn test_allow_private_permits_shared_and_benchmarking_ranges() {
        assert!(!blocked("100.64.0.1", Policy::AllowPrivate));
        assert!(!blocked("198.18.0.1", Policy::AllowPrivate));
    }

    #[test]
    fn test_public_only_rejects_non_global_ipv6() {
        for ip in [
            "100::1",
            "100::ffff:ffff:ffff:ffff",
            "100:0:0:1::",
            "100:0:0:1:ffff:ffff:ffff:ffff",
            "2001:1::4",
            "2001:2::1",
            "2001:db8::1",
            "3fff::1",
            "5f00::1",
            "fec0::1",
            "ff02::1",
            "ff0e::1",
            "::ffff:100.64.0.1",
            "64:ff9b::6440:1",
            "2002:6440:1::",
        ] {
            assert!(blocked(ip, Policy::PublicOnly), "{ip} should be blocked");
        }
    }

    #[test]
    fn test_public_only_allows_global_ipv6_exceptions() {
        for ip in [
            "2001:1::1",
            "2001:1::2",
            "2001:1::3",
            "100:0:0:2::1",
            "2001:3::1",
            "2001:4:112::1",
            "2001:20::1",
            "2a00:1450::1",
        ] {
            assert!(!blocked(ip, Policy::PublicOnly), "{ip} should be allowed");
        }
    }

    #[test]
    fn test_nat64_local_use_blocked_in_all_policies() {
        // The embedded IPv4 is not at a fixed offset, so the prefix is blocked.
        assert!(blocked("64:ff9b:1:7f00:1::", Policy::PublicOnly));
        assert!(blocked("64:ff9b:1:7f00:1::", Policy::AllowPrivate));
    }

    #[test]
    fn test_teredo_embedded_ipv4() {
        // Teredo stores the client IPv4 bit-inverted in the low 32 bits.
        // !0x7f000001 = 0x80fffffe -> 127.0.0.1
        assert!(blocked(
            "2001:0:4136:e378:8000:63bf:80ff:fffe",
            Policy::AllowPrivate
        ));
        // !0xa9fea9fe = 0x56015601 -> 169.254.169.254
        assert!(blocked(
            "2001:0:4136:e378:8000:63bf:5601:5601",
            Policy::AllowPrivate
        ));
        // A Teredo address with a public client is still not globally
        // reachable under PublicOnly (2001::/23).
        assert!(blocked(
            "2001:0:4136:e378:8000:63bf:f7f7:f7f7",
            Policy::PublicOnly
        ));
        assert!(!blocked(
            "2001:0:4136:e378:8000:63bf:f7f7:f7f7",
            Policy::AllowPrivate
        ));
    }

    #[test]
    fn test_validate_sync_rejects_reported_ranges() {
        use crate::validate_sync;
        for url in ["http://100.64.0.1/", "http://198.18.0.1/"] {
            let err = validate_sync(url, Policy::PublicOnly).unwrap_err();
            assert!(err.is_blocked(), "{url}: {err}");
        }
    }
}
