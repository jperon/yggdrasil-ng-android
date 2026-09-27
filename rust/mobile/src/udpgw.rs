//! Local UDP gateway for dhtdns in SOCKS mode.
//!
//! In SOCKS mode the app does not install its own VPN: another VPN
//! (RethinkDNS) forwards the Yggdrasil traffic of the applications to the
//! SOCKS5 proxy. dhtdns is a subprocess of the app and has no route into the
//! mesh, so it sends its datagrams encapsulated in the SOCKS5 UDP datagram
//! format (RFC 1928 §7):
//!
//! ```text
//! RSV(2)=0  FRAG(1)=0  ATYP(1)=4  DST.ADDR(16)  DST.PORT(2)  DATA
//! ```
//!
//! to a local UDP socket owned by this module. The gateway decapsulates them
//! and sends them onto the mesh through a netstack socket bound to a fixed
//! mesh port (dhtdns' port, 5354). Replies coming back from the mesh are
//! re-encapsulated with their real source address/port and returned to the
//! local client.
//!
//! dhtdns identifies its contacts by the *source address* of the received
//! datagrams, so the gateway must emit from the fixed mesh port and restore
//! the true source of each inbound datagram.
//!
//! The gateway remembers a single local client: the source of the **most
//! recent** valid datagram is kept (rather than the first one). The gateway is
//! only ever meant to serve the local dhtdns process, so a stray sender
//! rebinding it is less of a concern than a first-client lockout after a
//! dhtdns restart.

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex};

use tokio::net::UdpSocket;

use yggdrasil::address::is_valid_address;

use crate::netstack::Netstack;

/// IPv6 address type (the SOCKS5 UDP header has no version field).
const ATYP_IPV6: u8 = 0x04;
/// Encapsulated datagram overhead: RSV(2) + FRAG(1) + ATYP(1) + ADDR(16) + PORT(2).
const UDP_HEADER: usize = 22;
/// Largest local datagram accepted, mirroring the netstack UDP packet size.
const MAX_DATAGRAM: usize = UDP_HEADER + 2048;

/// Parse a SOCKS5 UDP request datagram. Returns `(dst, dport, payload)`.
/// Rejects a non-zero RSV, a non-zero FRAG (fragmentation is not supported)
/// and any address type other than IPv6. `None` also covers truncation.
pub fn parse_udp_request(datagram: &[u8]) -> Option<(Ipv6Addr, u16, &[u8])> {
    if datagram.len() < UDP_HEADER {
        return None;
    }
    if datagram[0] != 0 || datagram[1] != 0 {
        return None;
    }
    if datagram[2] != 0 {
        return None;
    }
    if datagram[3] != ATYP_IPV6 {
        return None;
    }
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&datagram[4..20]);
    let port = u16::from_be_bytes([datagram[20], datagram[21]]);
    Some((Ipv6Addr::from(octets), port, &datagram[UDP_HEADER..]))
}

/// Encapsulate one mesh datagram for the local client: source address/port in
/// the SOCKS5 UDP header, FRAG always 0.
pub fn build_udp_datagram(src: Ipv6Addr, sport: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(UDP_HEADER + payload.len());
    out.extend_from_slice(&[0, 0, 0, ATYP_IPV6]);
    out.extend_from_slice(&src.octets());
    out.extend_from_slice(&sport.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A running UDP gateway. Dropping it does not stop the tasks; call
/// [`UdpGateway::shutdown`].
pub struct UdpGateway {
    #[allow(dead_code)]
    local_addr: SocketAddr,
    stop: tokio::sync::watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl UdpGateway {
    /// Address actually bound (useful when port 0 was requested).
    #[allow(dead_code)]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stop both relay directions and abort their tasks.
    pub fn shutdown(&self) {
        let _ = self.stop.send(true);
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Bind `local` (the socket the local dhtdns talks to) and a mesh UDP socket on
/// `mesh_port`, then relay in both directions. Requires a running
/// [`Netstack`]; a bind failure is reported as `Err`.
pub async fn start_gateway(
    local: SocketAddr,
    netstack: Arc<Netstack>,
    mesh_port: u16,
) -> Result<UdpGateway, String> {
    let sock = Arc::new(
        UdpSocket::bind(local)
            .await
            .map_err(|e| format!("udp gateway bind {}: {}", local, e))?,
    );
    let local_addr = sock
        .local_addr()
        .map_err(|e| format!("udp gateway local_addr: {}", e))?;
    let mesh = netstack
        .udp_bind(mesh_port)
        .await
        .map_err(|e| format!("udp gateway mesh bind {}: {}", mesh_port, e))?;
    let (mesh_tx, mut mesh_rx) = mesh.split();

    let client: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let (stop, stop_rx) = tokio::sync::watch::channel(false);

    // Local -> mesh: decapsulate and forward. Only a datagram whose
    // destination is a valid mesh address (200::/7) is accepted.
    let mut stop_local = stop_rx.clone();
    let sock_local = sock.clone();
    let client_local = client.clone();
    let local_task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            tokio::select! {
                _ = stop_local.changed() => break,
                received = sock_local.recv_from(&mut buf) => {
                    let Ok((n, peer)) = received else { break };
                    let Some((dst, dport, payload)) = parse_udp_request(&buf[..n]) else {
                        continue;
                    };
                    if !is_valid_address(&dst.octets()) {
                        continue;
                    }
                    *client_local.lock().unwrap() = Some(peer);
                    let _ = mesh_tx
                        .send_to(payload, SocketAddrV6::new(dst, dport, 0, 0))
                        .await;
                }
            }
        }
    });

    // Mesh -> local: re-encapsulate with the real source and send back.
    let mut stop_mesh = stop_rx;
    let sock_mesh = sock.clone();
    let client_mesh = client.clone();
    let mesh_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_mesh.changed() => break,
                received = mesh_rx.recv_from() => {
                    let Ok((data, src)) = received else { break };
                    let peer = *client_mesh.lock().unwrap();
                    let Some(peer) = peer else { continue };
                    let datagram = build_udp_datagram(*src.ip(), src.port(), &data);
                    let _ = sock_mesh.send_to(&datagram, peer).await;
                }
            }
        }
    });

    Ok(UdpGateway {
        local_addr,
        stop,
        tasks: vec![local_task, mesh_task],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_request_roundtrip() {
        let dst: Ipv6Addr = "200:aaaa:bbbb:cccc::5".parse().unwrap();
        let payload = b"dns query bytes";
        let datagram = build_udp_datagram(dst, 5354, payload);
        assert_eq!(datagram[0..4], [0, 0, 0, ATYP_IPV6]);

        let (addr, port, data) = parse_udp_request(&datagram).expect("parses back");
        assert_eq!(addr, dst);
        assert_eq!(port, 5354);
        assert_eq!(data, payload);
    }

    #[test]
    fn udp_request_truncated() {
        let dst: Ipv6Addr = "200::1".parse().unwrap();
        let datagram = build_udp_datagram(dst, 5354, b"x");
        assert_eq!(parse_udp_request(&datagram[..UDP_HEADER - 1]), None);
        // Header present but empty payload is still valid.
        assert_eq!(
            parse_udp_request(&datagram[..UDP_HEADER]),
            Some((dst, 5354, &[][..]))
        );
    }

    #[test]
    fn udp_request_rejects_frag() {
        let dst: Ipv6Addr = "200::1".parse().unwrap();
        let mut datagram = build_udp_datagram(dst, 1, b"x");
        datagram[2] = 1; // FRAG != 0
        assert_eq!(parse_udp_request(&datagram), None);
    }

    #[test]
    fn udp_request_rejects_other_atyp() {
        let dst: Ipv6Addr = "200::1".parse().unwrap();
        let mut datagram = build_udp_datagram(dst, 1, b"x");
        datagram[3] = 0x01; // ATYP IPv4
        assert_eq!(parse_udp_request(&datagram), None);
        datagram[3] = 0x03; // ATYP domain
        assert_eq!(parse_udp_request(&datagram), None);
    }
}
