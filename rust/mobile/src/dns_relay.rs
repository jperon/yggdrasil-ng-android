//! Local DNS relay for the Android VPN.
//!
//! Android cannot bind port 53, so the VPN advertises a virtual resolver
//! address `R = <subnet /64>::53` (inside `200::/7`, hence routed through the
//! TUN). `sendBuffer` intercepts UDP/53 packets destined to `R` and hands them
//! to an async task which forwards the query either to the local dhtdns
//! resolver (`127.0.0.1:<port>`) for names inside the configured zone, or to
//! the configured upstream resolvers otherwise. The response is rebuilt as an
//! IPv6/UDP packet sourced from `R:53` and injected back towards the TUN via a
//! clone of the reader's channel sender.
//!
//! This module holds the testable pure helpers (address parsing, UDP/IPv6
//! parsing and building, DNS QNAME extraction, zone matching) plus the shared
//! relay configuration state.

use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;

/// Runtime configuration of the relay, installed from JNI.
///
/// `addr` only makes sense in VPN mode, where `sendBuffer` intercepts packets
/// destined to the virtual resolver: it is `Some` there, `None` in SOCKS mode
/// (the local DNS listener never builds IPv6 packets). `resolve` and the
/// CONNECT-by-name resolver ignore it entirely.
#[derive(Clone)]
pub struct RelayConfig {
    /// Virtual resolver address (`<subnet>::53`), inside the TUN route.
    pub addr: Option<Ipv6Addr>,
    /// Zone whose names are answered by dhtdns (lowercase, no trailing dot).
    pub zone: String,
    /// Local dhtdns UDP endpoint (usually `127.0.0.1:<port>`).
    pub dhtdns: SocketAddr,
    /// Upstream resolvers tried in order for out-of-zone names. The JNI entry
    /// point installs them on UDP port 53; the explicit port here keeps the
    /// out-of-zone path testable without binding a privileged port.
    pub upstreams: Vec<SocketAddr>,
}

/// Global relay configuration. `None` means the relay is disabled and every
/// packet follows the normal mesh path unchanged.
pub static RELAY: Mutex<Option<RelayConfig>> = Mutex::new(None);

/// Snapshot the current relay configuration, cloning it so the lock is not
/// held while the (possibly slow) network work happens.
pub fn snapshot() -> Option<RelayConfig> {
    RELAY.lock().unwrap().clone()
}

/// Disable the relay (on node stop).
pub fn clear() {
    *RELAY.lock().unwrap() = None;
}

/// Turn a `/64` subnet string such as `"300:1234:5678:9abc::/64"` into the
/// virtual resolver address `300:1234:5678:9abc::53`. Returns `None` when the
/// subnet is empty or unparseable.
pub fn relay_address(subnet: &str) -> Option<Ipv6Addr> {
    let prefix = subnet.split('/').next()?.trim();
    if prefix.is_empty() {
        return None;
    }
    let base: Ipv6Addr = prefix.parse().ok()?;
    let mut octets = [0u8; 16];
    // Keep only the /64 prefix, then fix the low 16 bits to the hextet 0x53
    // (the address ends in `::53`).
    octets[..8].copy_from_slice(&base.octets()[..8]);
    octets[15] = 0x53;
    Some(Ipv6Addr::from(octets))
}

/// Parse a bare IPv6/UDP packet with no extension headers. Returns the source
/// address, the UDP source port and the UDP payload, or `None` when the packet
/// is truncated or does not match `dst`/`dport`.
pub fn parse_udp6_to(pkt: &[u8], dst: Ipv6Addr, dport: u16) -> Option<(Ipv6Addr, u16, &[u8])> {
    if pkt.len() < 40 {
        return None;
    }
    if pkt[0] >> 4 != 6 {
        return None;
    }
    // No extension headers: UDP must be the immediate next header.
    if pkt[6] != 17 {
        return None;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    if payload_len < 8 || pkt.len() < 40 + payload_len {
        return None;
    }

    let mut src = [0u8; 16];
    src.copy_from_slice(&pkt[8..24]);
    let src = Ipv6Addr::from(src);

    let mut d = [0u8; 16];
    d.copy_from_slice(&pkt[24..40]);
    let packet_dst = Ipv6Addr::from(d);
    if packet_dst != dst {
        return None;
    }

    let udp = &pkt[40..40 + payload_len];
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let udp_dport = u16::from_be_bytes([udp[2], udp[3]]);
    if udp_dport != dport {
        return None;
    }
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < 8 || udp_len > payload_len {
        return None;
    }
    Some((src, sport, &udp[8..udp_len]))
}

/// Extract the QNAME of the first question from a DNS message. Compression
/// pointers are rejected (they must not appear in a question), and all length
/// bounds are checked so a truncated message yields `None` instead of a panic.
pub fn query_name(dns: &[u8]) -> Option<String> {
    if dns.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    let mut labels: Vec<&str> = Vec::new();
    let mut total = 0usize;
    loop {
        if pos >= dns.len() {
            return None;
        }
        let len = dns[pos] as usize;
        if len == 0 {
            break;
        }
        // Top two bits set => compression pointer; not allowed in the question.
        if len & 0xC0 != 0 || len > 63 {
            return None;
        }
        pos += 1;
        if pos + len > dns.len() {
            return None;
        }
        total += len;
        if total > 253 {
            return None;
        }
        let label = std::str::from_utf8(&dns[pos..pos + len]).ok()?;
        labels.push(label);
        pos += len;
    }
    Some(labels.join("."))
}

/// Whether `name` belongs to `zone`: equal to it, or a label-boundary suffix.
/// Comparison is ASCII case-insensitive and ignores a trailing dot.
pub fn in_zone(name: &str, zone: &str) -> bool {
    let name = name.trim_end_matches('.');
    let zone = zone.trim_end_matches('.');
    if zone.is_empty() {
        return false;
    }
    if name.eq_ignore_ascii_case(zone) {
        return true;
    }
    let name_l = name.to_ascii_lowercase();
    let zone_l = zone.to_ascii_lowercase();
    name_l.len() > zone_l.len() && name_l.ends_with(&format!(".{}", zone_l))
}

/// One's-complement sum of a byte string, big-endian 16-bit words, with a
/// zero-padded final byte.
fn ones_complement_sum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [b] = chunks.remainder() {
        sum += (*b as u32) << 8;
    }
    sum
}

/// Fold carries down to 16 bits (without the final complement).
fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

/// UDP checksum over the IPv6 pseudo-header (RFC 8200 §8.1) and the UDP
/// segment (whose checksum field is included, initially zero).
fn udp6_checksum(src: Ipv6Addr, dst: Ipv6Addr, udp: &[u8]) -> u16 {
    let mut sum = ones_complement_sum(&src.octets());
    sum += ones_complement_sum(&dst.octets());
    let len = udp.len() as u32;
    sum += (len >> 16) + (len & 0xFFFF);
    sum += 17; // next header = UDP, 32-bit pseudo-header word 0x00000011
    sum += ones_complement_sum(udp);
    let csum = !fold(sum);
    // RFC 768: a computed zero checksum is transmitted as 0xFFFF.
    if csum == 0 { 0xFFFF } else { csum }
}

/// Build a bare IPv6/UDP packet (no extension headers, hop limit 64) with a
/// correct UDP checksum.
pub fn build_udp6(
    src: Ipv6Addr,
    sport: u16,
    dst: Ipv6Addr,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut pkt = vec![0u8; 40 + udp_len];
    pkt[0] = 0x60; // version 6
    pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[6] = 17; // next header UDP
    pkt[7] = 64; // hop limit
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());

    let udp = &mut pkt[40..];
    udp[0..2].copy_from_slice(&sport.to_be_bytes());
    udp[2..4].copy_from_slice(&dport.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let csum = udp6_checksum(src, dst, udp);
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Send `query` to `server` over UDP and wait up to `timeout` for one reply.
async fn udp_exchange(server: SocketAddr, query: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let bind = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = tokio::net::UdpSocket::bind(bind).await.ok()?;
    sock.send_to(query, server).await.ok()?;
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(timeout, sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => Some(buf[..n].to_vec()),
        _ => None,
    }
}

/// Resolve one raw DNS query: zone choice and UDP exchange, shared by the VPN
/// relay and the SOCKS-mode listener.
///
/// In-zone names are resolved by dhtdns only; out-of-zone names go to the
/// upstream list, each attempted for up to 2 s before moving to the next.
pub async fn resolve(cfg: &RelayConfig, query: &[u8]) -> Option<Vec<u8>> {
    match query_name(query) {
        Some(name) if in_zone(&name, &cfg.zone) => {
            udp_exchange(cfg.dhtdns, query, Duration::from_secs(2)).await
        }
        Some(_) => {
            let mut found = None;
            for server in &cfg.upstreams {
                if let Some(reply) = udp_exchange(*server, query, Duration::from_secs(2)).await {
                    found = Some(reply);
                    break;
                }
            }
            found
        }
        None => None,
    }
}

/// Handle one intercepted query and inject the reply (if any) into the VPN
/// pipeline. Runs as a spawned task, so it never blocks `sendBuffer`.
pub async fn relay(cfg: RelayConfig, pkt: Vec<u8>, inject: std::sync::mpsc::Sender<Vec<u8>>) {
    let Some(addr) = cfg.addr else {
        return;
    };
    let Some((src, sport, payload)) = parse_udp6_to(&pkt, addr, 53) else {
        return;
    };
    let query = payload.to_vec();

    if let Some(payload) = resolve(&cfg, &query).await {
        let out = build_udp6(addr, 53, src, sport, &payload);
        let _ = inject.send(out);
    }
}

// ---------------------------------------------------------------------------
// DNS query/answer helpers (CONNECT by name)
// ---------------------------------------------------------------------------

/// Build a DNS query for `name`/`qtype` (IN class), or `None` when the name is
/// empty, has an empty label or a label longer than 63 bytes. The question is
/// appended uncompressed, so `query_name` can always read it back.
pub fn build_query(name: &str, qtype: u16) -> Option<Vec<u8>> {
    let name = name.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut out = Vec::with_capacity(12 + name.len() + 6);
    out.extend_from_slice(&rand::random::<u16>().to_be_bytes()); // ID
    out.extend_from_slice(&[0x01, 0x00]); // flags: RD
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR counts
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // class IN
    Some(out)
}

/// Advance past a DNS name starting at `pos`. Compression pointers are
/// accepted (two bytes) since answers routinely use them; anything truncated
/// or malformed yields `None`.
fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        if pos >= buf.len() {
            return None;
        }
        let len = buf[pos] as usize;
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= buf.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if len == 0 {
            return Some(pos + 1);
        }
        if len > 63 {
            return None;
        }
        pos += 1 + len;
    }
}

/// Return the address of the first AAAA (type 28, class IN) record of a DNS
/// response, or `None` when the message is truncated or holds no such record.
pub fn parse_first_aaaa(response: &[u8]) -> Option<Ipv6Addr> {
    if response.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([response[4], response[5]]) as usize;
    let ancount = u16::from_be_bytes([response[6], response[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_name(response, pos)?;
        pos += 4;
        if pos > response.len() {
            return None;
        }
    }
    for _ in 0..ancount {
        pos = skip_name(response, pos)?;
        if pos + 10 > response.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([response[pos], response[pos + 1]]);
        let class = u16::from_be_bytes([response[pos + 2], response[pos + 3]]);
        let rdlength = u16::from_be_bytes([response[pos + 8], response[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > response.len() {
            return None;
        }
        if rtype == 28 && class == 1 && rdlength == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&response[pos..pos + 16]);
            return Some(Ipv6Addr::from(octets));
        }
        pos += rdlength;
    }
    None
}

/// Ask dhtdns for the AAAA record of `name`. Used by CONNECT by name.
pub async fn resolve_aaaa(cfg: &RelayConfig, name: &str) -> Option<Ipv6Addr> {
    let query = build_query(name, 28)?;
    let response = udp_exchange(cfg.dhtdns, &query, Duration::from_secs(2)).await?;
    parse_first_aaaa(&response)
}

// ---------------------------------------------------------------------------
// Local DNS listener (SOCKS mode)
// ---------------------------------------------------------------------------

/// A running SOCKS-mode DNS listener: a UDP socket answered by `resolve`.
///
/// In this mode the app does not run its own VPN, so RethinkDNS points its
/// "proxy DNS" at this socket; the listener needs no `RelayConfig.addr`.
pub struct DnsListener {
    #[allow(dead_code)]
    local_addr: SocketAddr,
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl DnsListener {
    /// Address actually bound (useful when port 0 was requested).
    #[allow(dead_code)]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stop accepting queries and abort the receive loop.
    pub fn shutdown(&self) {
        let _ = self.stop.send(true);
        self.task.abort();
    }
}

/// Bind a UDP socket on `listen` and answer each query with [`resolve`], in a
/// detached task so a slow upstream never stalls the receive loop.
pub async fn start_dns_listener(
    listen: SocketAddr,
    cfg: RelayConfig,
) -> Result<DnsListener, String> {
    let sock = Arc::new(
        UdpSocket::bind(listen)
            .await
            .map_err(|e| format!("dns listener bind {}: {}", listen, e))?,
    );
    let local_addr = sock
        .local_addr()
        .map_err(|e| format!("dns listener local_addr: {}", e))?;

    let (stop, mut stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                received = sock.recv_from(&mut buf) => {
                    match received {
                        Ok((n, peer)) => {
                            let cfg = cfg.clone();
                            let query = buf[..n].to_vec();
                            let sock = sock.clone();
                            tokio::spawn(async move {
                                if let Some(answer) = resolve(&cfg, &query).await {
                                    let _ = sock.send_to(&answer, peer).await;
                                }
                            });
                        }
                        Err(e) => tracing::warn!("dns listener recv: {}", e),
                    }
                }
            }
        }
    });

    Ok(DnsListener {
        local_addr,
        stop,
        task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_address_from_subnet() {
        let a = relay_address("300:1234:5678:9abc::/64").expect("valid subnet");
        assert_eq!(a, "300:1234:5678:9abc::53".parse::<Ipv6Addr>().unwrap());
        assert_eq!(relay_address(""), None);
        assert_eq!(relay_address("not-an-address"), None);
    }

    #[test]
    fn build_parse_roundtrip() {
        let src: Ipv6Addr = "200:aaaa:bbbb:cccc::1".parse().unwrap();
        let dst: Ipv6Addr = "300:1234:5678:9abc::53".parse().unwrap();
        let payload = b"\x12\x34\x01\x00hello".as_slice();
        let pkt = build_udp6(src, 44444, dst, 53, payload);

        let (p_src, p_sport, p_payload) = parse_udp6_to(&pkt, dst, 53).expect("parses back");
        assert_eq!(p_src, src);
        assert_eq!(p_sport, 44444);
        assert_eq!(p_payload, payload);

        // Next header != UDP (17) must be rejected.
        let mut tcp = pkt.clone();
        tcp[6] = 6;
        assert_eq!(parse_udp6_to(&tcp, dst, 53), None);

        // Truncated packet must not panic, only return None.
        assert_eq!(parse_udp6_to(&pkt[..30], dst, 53), None);
        assert_eq!(parse_udp6_to(&pkt[..pkt.len() - 1], dst, 53), None);
    }

    #[test]
    fn udp6_checksum_is_valid() {
        let src: Ipv6Addr = "300:1234:5678:9abc::53".parse().unwrap();
        let dst: Ipv6Addr = "200:1:2:3:4:5:6:7".parse().unwrap();
        let pkt = build_udp6(src, 53, dst, 5555, b"some dns answer bytes");
        let udp = &pkt[40..];

        let mut sum = ones_complement_sum(&src.octets());
        sum += ones_complement_sum(&dst.octets());
        let len = udp.len() as u32;
        sum += (len >> 16) + (len & 0xFFFF);
        sum += 17;
        sum += ones_complement_sum(udp);
        assert_eq!(fold(sum), 0xFFFF);
    }

    #[test]
    fn query_name_extracts_first_question() {
        let mut dns = vec![0u8; 12];
        dns[5] = 1; // qdcount = 1
        dns.extend_from_slice(&[5, b'p', b'e', b'r', b'o', b'n', 1, b'y', 0]);
        dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // type A, class IN
        assert_eq!(query_name(&dns).as_deref(), Some("peron.y"));

        // Truncated inside the first label.
        assert_eq!(query_name(&dns[..16]), None);
        // Too short for a DNS header.
        assert_eq!(query_name(&[0u8; 5]), None);
    }

    #[test]
    fn zone_matching() {
        assert!(in_zone("peron.y", "y"));
        assert!(in_zone("Peron.Y", "y"));
        assert!(in_zone("y", "y"));
        assert!(!in_zone("example.com", "y"));
        assert!(!in_zone("xy", "y"));
    }

    #[test]
    fn build_query_roundtrips_name() {
        let q = build_query("peron.y", 28).expect("valid name");
        assert_eq!(u16::from_be_bytes([q[4], q[5]]), 1, "qdcount = 1");
        assert_eq!(query_name(&q).as_deref(), Some("peron.y"));
        assert_eq!(u16::from_be_bytes([q[q.len() - 4], q[q.len() - 3]]), 28);
        assert_eq!(u16::from_be_bytes([q[q.len() - 2], q[q.len() - 1]]), 1);
        assert_eq!(build_query("", 28), None);
        assert_eq!(build_query("a..b", 28), None);
    }

    #[test]
    fn parse_first_aaaa_reads_answer() {
        let ip: Ipv6Addr = "200:1:2:3::9".parse().unwrap();
        let mut resp = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        resp.push(5);
        resp.extend_from_slice(b"peron");
        resp.extend_from_slice(&[1, b'y', 0]);
        resp.extend_from_slice(&28u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        // Answer: name compressed to the question at offset 12.
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&28u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&[0, 0, 0, 60]); // TTL
        resp.extend_from_slice(&16u16.to_be_bytes());
        resp.extend_from_slice(&ip.octets());
        assert_eq!(parse_first_aaaa(&resp), Some(ip));

        // Truncated record and empty answer section both yield None.
        assert_eq!(parse_first_aaaa(&resp[..resp.len() - 1]), None);
        assert_eq!(parse_first_aaaa(&[0u8; 12]), None);
    }
}
