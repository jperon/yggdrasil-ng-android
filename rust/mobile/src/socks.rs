//! SOCKS5 server (RFC 1928) acting as a direct Internet gateway plus a mesh
//! entry point.
//!
//! Only the "no authentication" method is offered. CONNECT routes each
//! destination as follows: IPv6 inside `200::/7` is forwarded to the netstack
//! (mesh); in-zone names are resolved to an AAAA record through dhtdns and
//! then forwarded to the mesh; IPv4, out-of-zone IPv6 and out-of-zone names
//! are connected to **directly** by the process (the host application is
//! excluded from the external VPN, so its own sockets go straight to the
//! network). This keeps the whole device online when another VPN points every
//! application at this SOCKS proxy while excluding the app itself.
//!
//! UDP ASSOCIATE relays datagrams to the mesh for `200::/7` destinations and
//! to direct UDP sockets for everything else (including DNS on port 53).
//! BIND is reported as command not supported.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

use crate::dns_relay;
use crate::netstack::{Netstack, TcpConn};

pub const VERSION: u8 = 0x05;

pub const METHOD_NO_AUTH: u8 = 0x00;
pub const METHOD_NO_ACCEPTABLE: u8 = 0xFF;

pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_BIND: u8 = 0x02;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

pub const REP_SUCCEEDED: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
#[allow(dead_code)]
pub const REP_NOT_ALLOWED: u8 = 0x02;
pub const REP_NETWORK_UNREACHABLE: u8 = 0x03;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_CONNECTION_REFUSED: u8 = 0x05;
pub const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
pub const REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

/// How long a CONNECT attempt is allowed to take before being reported as a
/// host-unreachable failure.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a system name lookup may take (CONNECT by out-of-zone name and
/// domain-form UDP datagrams).
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// Size of the buffers used by the two copy directions.
const COPY_BUFFER: usize = 16 * 1024;

/// Errors from the pure frame parsers. `Incomplete` is represented by
/// `Ok(None)` to keep the callers simple.
#[derive(Debug, PartialEq, Eq)]
pub enum SocksError {
    BadVersion,
    BadReserved,
    UnknownAddressType(u8),
}

/// Destination address of a CONNECT request.
#[derive(Debug, PartialEq, Eq)]
pub enum Address {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Domain(String),
}

/// Parsed SOCKS5 request (after the method negotiation).
#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Connect(Address, u16),
    Bind,
    UdpAssociate,
    Unsupported(u8),
}

/// Parse the client greeting. Returns the chosen method and the number of
/// bytes consumed, or `Ok(None)` when more bytes are needed.
pub fn parse_greeting(buf: &[u8]) -> Result<Option<(u8, usize)>, SocksError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    if buf[0] != VERSION {
        return Err(SocksError::BadVersion);
    }
    let count = buf[1] as usize;
    if buf.len() < 2 + count {
        return Ok(None);
    }
    let methods = &buf[2..2 + count];
    let chosen = if methods.contains(&METHOD_NO_AUTH) {
        METHOD_NO_AUTH
    } else {
        METHOD_NO_ACCEPTABLE
    };
    Ok(Some((chosen, 2 + count)))
}

/// Parse a full request frame. Returns the request and bytes consumed, or
/// `Ok(None)` when the frame is truncated.
pub fn parse_request(buf: &[u8]) -> Result<Option<(Request, usize)>, SocksError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    if buf[0] != VERSION {
        return Err(SocksError::BadVersion);
    }
    if buf[2] != 0 {
        return Err(SocksError::BadReserved);
    }
    let command = buf[1];
    match command {
        CMD_CONNECT => match buf[3] {
            ATYP_IPV4 => {
                if buf.len() < 10 {
                    return Ok(None);
                }
                let addr = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
                let port = u16::from_be_bytes([buf[8], buf[9]]);
                Ok(Some((Request::Connect(Address::Ipv4(addr), port), 10)))
            }
            ATYP_IPV6 => {
                if buf.len() < 22 {
                    return Ok(None);
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[4..20]);
                let port = u16::from_be_bytes([buf[20], buf[21]]);
                Ok(Some((
                    Request::Connect(Address::Ipv6(Ipv6Addr::from(octets)), port),
                    22,
                )))
            }
            ATYP_DOMAIN => {
                if buf.len() < 5 {
                    return Ok(None);
                }
                let len = buf[4] as usize;
                if buf.len() < 5 + len + 2 {
                    return Ok(None);
                }
                let name = String::from_utf8_lossy(&buf[5..5 + len]).into_owned();
                let port = u16::from_be_bytes([buf[5 + len], buf[6 + len]]);
                Ok(Some((
                    Request::Connect(Address::Domain(name), port),
                    7 + len,
                )))
            }
            other => Err(SocksError::UnknownAddressType(other)),
        },
        CMD_BIND => Ok(Some((Request::Bind, 4))),
        CMD_UDP_ASSOCIATE => Ok(Some((Request::UdpAssociate, 4))),
        other => Ok(Some((Request::Unsupported(other), 4))),
    }
}

/// The method-selection reply (two bytes).
pub fn method_reply(method: u8) -> [u8; 2] {
    [VERSION, method]
}

/// A request reply with an unspecified IPv6 bound address. RFC 1928 fixes the
/// BND.ADDR/BND.PORT fields; zeroes are accepted by every client.
pub fn reply(rep: u8) -> [u8; 22] {
    let mut out = [0u8; 22];
    out[0] = VERSION;
    out[1] = rep;
    out[2] = 0;
    out[3] = ATYP_IPV6;
    out
}

/// A request reply carrying a concrete BND.ADDR/BND.PORT (UDP ASSOCIATE). The
/// address family of `addr` picks the ATYP.
pub fn reply_with(rep: u8, addr: SocketAddr) -> Vec<u8> {
    match addr {
        SocketAddr::V4(a) => {
            let mut out = vec![0u8; 10];
            out[0] = VERSION;
            out[1] = rep;
            out[2] = 0;
            out[3] = ATYP_IPV4;
            out[4..8].copy_from_slice(&a.ip().octets());
            out[8..10].copy_from_slice(&a.port().to_be_bytes());
            out
        }
        SocketAddr::V6(a) => {
            let mut out = vec![0u8; 22];
            out[0] = VERSION;
            out[1] = rep;
            out[2] = 0;
            out[3] = ATYP_IPV6;
            out[4..20].copy_from_slice(&a.ip().octets());
            out[20..22].copy_from_slice(&a.port().to_be_bytes());
            out
        }
    }
}

/// True when the IPv6 address belongs to the mesh prefix `200::/7`. The prefix
/// covers first bytes `0x02` and `0x03` (the first seven bits are `0000001`).
pub fn is_mesh_prefix(ip: &Ipv6Addr) -> bool {
    ip.octets()[0] & 0xfe == 0x02
}

/// True when the destination is an IPv6 address inside the mesh `200::/7`.
pub fn is_mesh_address(addr: &Address) -> bool {
    match addr {
        Address::Ipv6(ip) => is_mesh_prefix(ip),
        _ => false,
    }
}

/// Where a CONNECT destination must be sent.
#[derive(Debug, PartialEq, Eq)]
pub enum Route {
    /// IPv6 inside `200::/7`: forwarded to the netstack.
    Mesh,
    /// Any other IP literal: connected to directly by this process.
    Direct,
    /// Domain name inside the configured dhtdns zone: resolved to AAAA then
    /// forwarded to the mesh.
    Dhtdns,
    /// Any other domain name: resolved through the system resolver, then each
    /// address is connected to (mesh if `200::/7`, direct otherwise).
    System,
}

/// Decide how a CONNECT destination is routed. `zone` is the dhtdns zone, or
/// `None` when no relay configuration is installed (every name is then
/// out-of-zone and follows the system resolver).
pub fn route_for(address: &Address, zone: Option<&str>) -> Route {
    match address {
        Address::Ipv4(_) => Route::Direct,
        Address::Ipv6(_) => {
            if is_mesh_address(address) {
                Route::Mesh
            } else {
                Route::Direct
            }
        }
        Address::Domain(name) => match zone {
            Some(zone) if dns_relay::in_zone(name, zone) => Route::Dhtdns,
            _ => Route::System,
        },
    }
}

/// Parse a SOCKS5 UDP request datagram (RFC 1928 §7). Returns the destination
/// and the payload, or `None` on truncation, non-zero RSV or non-zero FRAG.
/// Unlike [`crate::udpgw::parse_udp_request`], every address type is accepted:
/// UDP ASSOCIATE must relay IPv4 and domain destinations directly too.
pub fn parse_udp_datagram(datagram: &[u8]) -> Option<(Address, u16, &[u8])> {
    if datagram.len() < 4 || datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0 {
        return None;
    }
    match datagram[3] {
        ATYP_IPV4 => {
            if datagram.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(datagram[4], datagram[5], datagram[6], datagram[7]);
            let port = u16::from_be_bytes([datagram[8], datagram[9]]);
            Some((Address::Ipv4(ip), port, &datagram[10..]))
        }
        ATYP_IPV6 => {
            if datagram.len() < 22 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&datagram[4..20]);
            let port = u16::from_be_bytes([datagram[20], datagram[21]]);
            Some((Address::Ipv6(Ipv6Addr::from(octets)), port, &datagram[22..]))
        }
        ATYP_DOMAIN => {
            if datagram.len() < 5 {
                return None;
            }
            let len = datagram[4] as usize;
            if datagram.len() < 5 + len + 2 {
                return None;
            }
            let name = String::from_utf8_lossy(&datagram[5..5 + len]).into_owned();
            let port = u16::from_be_bytes([datagram[5 + len], datagram[6 + len]]);
            Some((Address::Domain(name), port, &datagram[7 + len..]))
        }
        _ => None,
    }
}

/// Encapsulate a reply datagram for the SOCKS client, with the real source
/// address/port in the header and FRAG always 0. The address family picks the
/// ATYP.
pub fn build_udp_reply(src: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = match src {
        SocketAddr::V4(a) => {
            let mut o = Vec::with_capacity(10 + payload.len());
            o.extend_from_slice(&[0, 0, 0, ATYP_IPV4]);
            o.extend_from_slice(&a.ip().octets());
            o.extend_from_slice(&a.port().to_be_bytes());
            o
        }
        SocketAddr::V6(a) => {
            let mut o = Vec::with_capacity(22 + payload.len());
            o.extend_from_slice(&[0, 0, 0, ATYP_IPV6]);
            o.extend_from_slice(&a.ip().octets());
            o.extend_from_slice(&a.port().to_be_bytes());
            o
        }
    };
    out.extend_from_slice(payload);
    out
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// A running SOCKS5 listener backed by a [`Netstack`].
pub struct SocksServer {
    local_addr: SocketAddr,
    #[allow(dead_code)]
    netstack: Arc<Netstack>,
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl SocksServer {
    /// Bind and start serving on `listen_addr`.
    pub async fn start(
        listen_addr: SocketAddr,
        netstack: Arc<Netstack>,
    ) -> Result<SocksServer, String> {
        let listener = TcpListener::bind(listen_addr)
            .await
            .map_err(|e| format!("socks bind {}: {}", listen_addr, e))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("socks local_addr: {}", e))?;

        let (stop, mut stop_rx) = tokio::sync::watch::channel(false);
        let server_stack = netstack.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let stack = server_stack.clone();
                                tokio::spawn(async move {
                                    if let Err(e) = handle_client(stream, stack).await {
                                        tracing::debug!("socks client ended: {}", e);
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::warn!("socks accept: {}", e);
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(SocksServer {
            local_addr,
            netstack,
            stop,
            task,
        })
    }

    /// Address actually bound (useful when port 0 was requested).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stop accepting and abort the accept loop.
    pub fn shutdown(&self) {
        let _ = self.stop.send(true);
        self.task.abort();
    }
}

async fn handle_client(mut stream: TcpStream, netstack: Arc<Netstack>) -> io::Result<()> {
    // Method negotiation.
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    let count = header[1] as usize;
    let mut methods = vec![0u8; count];
    stream.read_exact(&mut methods).await?;
    let mut greeting = Vec::with_capacity(2 + count);
    greeting.extend_from_slice(&header);
    greeting.extend_from_slice(&methods);

    let chosen = match parse_greeting(&greeting) {
        Ok(Some((method, _))) => method,
        Ok(None) => METHOD_NO_ACCEPTABLE,
        Err(_) => METHOD_NO_ACCEPTABLE,
    };
    stream.write_all(&method_reply(chosen)).await?;
    if chosen == METHOD_NO_ACCEPTABLE {
        return Ok(());
    }

    // Request header.
    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    let mut raw = request.to_vec();
    let address_len = match request[3] {
        ATYP_IPV4 => 4 + 2,
        ATYP_IPV6 => 16 + 2,
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            raw.push(len[0]);
            len[0] as usize + 2
        }
        _ => 0,
    };
    if address_len > 0 {
        let mut rest = vec![0u8; address_len];
        stream.read_exact(&mut rest).await?;
        raw.extend_from_slice(&rest);
    }

    let parsed = match parse_request(&raw) {
        Ok(Some((request, _))) => request,
        Ok(None) => {
            stream.write_all(&reply(REP_GENERAL_FAILURE)).await?;
            return Ok(());
        }
        Err(SocksError::UnknownAddressType(_)) => {
            stream.write_all(&reply(REP_ATYP_NOT_SUPPORTED)).await?;
            return Ok(());
        }
        Err(_) => {
            stream.write_all(&reply(REP_GENERAL_FAILURE)).await?;
            return Ok(());
        }
    };

    match parsed {
        Request::Connect(address, port) => {
            let relay = dns_relay::snapshot();
            let route = route_for(&address, relay.as_ref().map(|c| c.zone.as_str()));
            tracing::debug!("socks connect route: {:?}", route);
            match route {
                Route::Mesh => {
                    let Address::Ipv6(ip) = address else {
                        unreachable!("mesh route only accepts IPv6");
                    };
                    serve_mesh(stream, netstack, SocketAddrV6::new(ip, port, 0, 0)).await?;
                }
                Route::Direct => {
                    let addr = match address {
                        Address::Ipv4(ip) => SocketAddr::new(IpAddr::V4(ip), port),
                        Address::Ipv6(ip) => SocketAddr::new(IpAddr::V6(ip), port),
                        Address::Domain(_) => unreachable!("direct route only accepts IP literals"),
                    };
                    serve_direct(stream, addr).await?;
                }
                Route::Dhtdns => {
                    let Address::Domain(name) = address else {
                        unreachable!("dhtdns route only accepts domains");
                    };
                    let cfg = relay.expect("dhtdns route requires a relay configuration");
                    match dns_relay::resolve_aaaa(&cfg, &name).await {
                        Some(ip) => {
                            serve_mesh(stream, netstack, SocketAddrV6::new(ip, port, 0, 0)).await?;
                        }
                        None => {
                            tracing::debug!("socks connect: in-zone name not resolvable");
                            stream.write_all(&reply(REP_HOST_UNREACHABLE)).await?;
                        }
                    }
                }
                Route::System => {
                    let Address::Domain(name) = address else {
                        unreachable!("system route only accepts domains");
                    };
                    serve_domain(stream, netstack, name, port).await?;
                }
            }
        }
        Request::UdpAssociate => {
            handle_udp_associate(stream, netstack).await?;
        }
        Request::Bind | Request::Unsupported(_) => {
            stream.write_all(&reply(REP_CMD_NOT_SUPPORTED)).await?;
        }
    }
    Ok(())
}

/// Open a mesh TCP connection to `dst`, bounded by [`CONNECT_TIMEOUT`].
/// Returns the SOCKS5 reply code to use on failure.
async fn connect_mesh(netstack: &Netstack, dst: SocketAddrV6) -> Result<TcpConn, u8> {
    match tokio::time::timeout(CONNECT_TIMEOUT, netstack.connect_tcp(dst)).await {
        Ok(Ok(conn)) => Ok(conn),
        Ok(Err(e)) => {
            tracing::debug!("socks mesh connect refused: {}", e);
            Err(REP_CONNECTION_REFUSED)
        }
        Err(_) => {
            tracing::debug!("socks mesh connect timed out");
            Err(REP_HOST_UNREACHABLE)
        }
    }
}

/// Map a direct-connect error to the matching SOCKS5 reply code.
fn direct_reply_code(e: &io::Error) -> u8 {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => REP_CONNECTION_REFUSED,
        io::ErrorKind::NetworkUnreachable => REP_NETWORK_UNREACHABLE,
        _ => REP_HOST_UNREACHABLE,
    }
}

/// Open a direct TCP connection to `addr`, bounded by [`CONNECT_TIMEOUT`].
async fn connect_direct(addr: SocketAddr) -> Result<TcpStream, u8> {
    match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) => Err(direct_reply_code(&e)),
        Err(_) => Err(REP_HOST_UNREACHABLE),
    }
}

/// Relay one CONNECT through the mesh: connect to `dst`, report the outcome,
/// then copy both ways.
async fn serve_mesh(
    mut stream: TcpStream,
    netstack: Arc<Netstack>,
    dst: SocketAddrV6,
) -> io::Result<()> {
    match connect_mesh(&netstack, dst).await {
        Ok(conn) => {
            stream.write_all(&reply(REP_SUCCEEDED)).await?;
            copy_mesh(stream, conn).await;
        }
        Err(rep) => stream.write_all(&reply(rep)).await?,
    }
    Ok(())
}

/// Relay one CONNECT directly: connect to `addr`, report success with the
/// local address of the outgoing socket as BND.ADDR/BND.PORT, then copy both
/// ways with [`tokio::io::copy_bidirectional`].
async fn serve_direct(mut stream: TcpStream, addr: SocketAddr) -> io::Result<()> {
    match connect_direct(addr).await {
        Ok(mut remote) => {
            let reply_bytes = match remote.local_addr() {
                Ok(bound) => reply_with(REP_SUCCEEDED, bound),
                Err(_) => reply(REP_SUCCEEDED).to_vec(),
            };
            stream.write_all(&reply_bytes).await?;
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
        }
        Err(rep) => stream.write_all(&reply(rep)).await?,
    }
    Ok(())
}

/// Resolve an out-of-zone name through the system resolver and try each
/// address in order: a `200::/7` address goes through the mesh, every other
/// one is dialled directly. The client only sees a failure once every address
/// has been tried.
async fn serve_domain(
    mut stream: TcpStream,
    netstack: Arc<Netstack>,
    name: String,
    port: u16,
) -> io::Result<()> {
    let addrs = match tokio::time::timeout(
        DNS_TIMEOUT,
        tokio::net::lookup_host((name.as_str(), port)),
    )
    .await
    {
        Ok(Ok(iter)) => iter.collect::<Vec<_>>(),
        Ok(Err(e)) => {
            tracing::debug!("socks system resolve failed: {}", e);
            Vec::new()
        }
        Err(_) => {
            tracing::debug!("socks system resolve timed out");
            Vec::new()
        }
    };

    let mut last = REP_HOST_UNREACHABLE;
    for addr in addrs {
        if let SocketAddr::V6(v6) = addr {
            if is_mesh_prefix(v6.ip()) {
                match connect_mesh(&netstack, v6).await {
                    Ok(conn) => {
                        stream.write_all(&reply(REP_SUCCEEDED)).await?;
                        copy_mesh(stream, conn).await;
                        return Ok(());
                    }
                    Err(rep) => {
                        last = rep;
                        continue;
                    }
                }
            }
        }
        match connect_direct(addr).await {
            Ok(mut remote) => {
                let reply_bytes = match remote.local_addr() {
                    Ok(bound) => reply_with(REP_SUCCEEDED, bound),
                    Err(_) => reply(REP_SUCCEEDED).to_vec(),
                };
                stream.write_all(&reply_bytes).await?;
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
                return Ok(());
            }
            Err(rep) => last = rep,
        }
    }
    stream.write_all(&reply(last)).await?;
    Ok(())
}

/// Destination of one relayed UDP datagram.
enum UdpRoute {
    /// `200::/7`: sent through the netstack.
    Mesh(SocketAddrV6),
    /// Any other destination: sent through a direct UDP socket.
    Direct(SocketAddr),
}

/// Decide where one UDP datagram goes. Domain names are resolved through the
/// system resolver (dhtdns has its own dedicated gateway and never rides the
/// SOCKS UDP association). A `200::/7` result goes to the mesh, everything
/// else to a direct socket.
async fn udp_route(dst: &Address, port: u16) -> Option<UdpRoute> {
    match dst {
        Address::Ipv4(ip) => Some(UdpRoute::Direct(SocketAddr::new(IpAddr::V4(*ip), port))),
        Address::Ipv6(ip) if is_mesh_prefix(ip) => {
            Some(UdpRoute::Mesh(SocketAddrV6::new(*ip, port, 0, 0)))
        }
        Address::Ipv6(ip) => Some(UdpRoute::Direct(SocketAddr::new(IpAddr::V6(*ip), port))),
        Address::Domain(name) => {
            let mut addrs = tokio::time::timeout(
                DNS_TIMEOUT,
                tokio::net::lookup_host((name.as_str(), port)),
            )
            .await
            .ok()?
            .ok()?;
            let addr = addrs.next()?;
            match addr {
                SocketAddr::V6(v6) if is_mesh_prefix(v6.ip()) => Some(UdpRoute::Mesh(v6)),
                _ => Some(UdpRoute::Direct(addr)),
            }
        }
    }
}

/// Return the direct UDP socket for one address family, binding it on first
/// use and starting the task that re-encapsulates its replies towards the
/// client. The socket is remembered in `slot` for the association's lifetime.
async fn ensure_direct(
    slot: &Mutex<Option<Arc<UdpSocket>>>,
    downlinks: &Mutex<Vec<JoinHandle<()>>>,
    client_udp: &Arc<UdpSocket>,
    client: &Arc<Mutex<Option<SocketAddr>>>,
    v6: bool,
) -> Option<Arc<UdpSocket>> {
    if let Some(sock) = slot.lock().unwrap().clone() {
        return Some(sock);
    }
    let bind: SocketAddr = if v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = Arc::new(UdpSocket::bind(bind).await.ok()?);
    *slot.lock().unwrap() = Some(sock.clone());

    let reader = sock.clone();
    let client_udp = client_udp.clone();
    let client = client.clone();
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match reader.recv_from(&mut buf).await {
                Ok((n, src)) => {
                    let Some(peer) = *client.lock().unwrap() else {
                        continue;
                    };
                    let datagram = build_udp_reply(src, &buf[..n]);
                    let _ = client_udp.send_to(&datagram, peer).await;
                }
                Err(_) => break,
            }
        }
    });
    downlinks.lock().unwrap().push(handle);
    Some(sock)
}

/// Relay one UDP ASSOCIATE session. A client-facing UDP socket is bound on the
/// SOCKS listener's IP; datagrams to `200::/7` destinations go through an
/// ephemeral mesh socket, every other destination (IPv4, out-of-zone IPv6,
/// domain names, DNS) through a direct UDP socket created on demand, one per
/// address family per association. Replies are re-encapsulated with their real
/// source. Only datagrams from the client's TCP IP are accepted, and the
/// association ends when the control TCP connection closes.
async fn handle_udp_associate(mut stream: TcpStream, netstack: Arc<Netstack>) -> io::Result<()> {
    let local_ip = stream.local_addr()?.ip();
    let client_ip = stream.peer_addr()?.ip();

    // Bind on the same IP the SOCKS listener accepted on, port 0; the
    // resulting endpoint is reported back as BND.ADDR/BND.PORT.
    let udp = Arc::new(UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?);
    let bound = udp.local_addr()?;

    let mesh = match netstack.udp_bind(0).await {
        Ok(handle) => handle,
        Err(e) => {
            tracing::debug!("socks udp associate mesh bind: {}", e);
            stream.write_all(&reply(REP_GENERAL_FAILURE)).await?;
            return Ok(());
        }
    };

    stream.write_all(&reply_with(REP_SUCCEEDED, bound)).await?;
    tracing::debug!("socks udp associate on {}", bound);

    let (mesh_tx, mut mesh_rx) = mesh.split();
    let client: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

    // Direct sockets, created on demand, one per address family.
    let direct4: Arc<Mutex<Option<Arc<UdpSocket>>>> = Arc::new(Mutex::new(None));
    let direct6: Arc<Mutex<Option<Arc<UdpSocket>>>> = Arc::new(Mutex::new(None));
    let downlinks: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));

    // Client -> destination.
    let udp_rx = udp.clone();
    let client_rx = client.clone();
    let d4 = direct4.clone();
    let d6 = direct6.clone();
    let dl = downlinks.clone();
    let uplink = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, peer)) = udp_rx.recv_from(&mut buf).await else {
                break;
            };
            if peer.ip() != client_ip {
                continue;
            }
            let Some((dst, dport, payload)) = parse_udp_datagram(&buf[..n]) else {
                continue;
            };
            *client_rx.lock().unwrap() = Some(peer);
            match udp_route(&dst, dport).await {
                Some(UdpRoute::Mesh(dst6)) => {
                    let _ = mesh_tx.send_to(payload, dst6).await;
                }
                Some(UdpRoute::Direct(addr)) => {
                    let slot = if addr.is_ipv6() { d6.clone() } else { d4.clone() };
                    let Some(sock) =
                        ensure_direct(&slot, &dl, &udp_rx, &client_rx, addr.is_ipv6()).await
                    else {
                        continue;
                    };
                    let _ = sock.send_to(payload, addr).await;
                }
                None => {}
            }
        }
    });

    // Mesh -> client.
    let udp_tx = udp.clone();
    let client_tx = client.clone();
    let downlink = tokio::spawn(async move {
        loop {
            let Ok((data, src)) = mesh_rx.recv_from().await else {
                break;
            };
            let Some(peer) = *client_tx.lock().unwrap() else {
                continue;
            };
            let datagram = build_udp_reply(SocketAddr::V6(src), &data);
            let _ = udp_tx.send_to(&datagram, peer).await;
        }
    });

    // The association ends when the control connection closes. The client is
    // not expected to send anything on it, so a read until EOF is enough.
    let (mut read_half, _write_half) = stream.into_split();
    let mut byte = [0u8; 1];
    let _ = read_half.read(&mut byte).await;

    uplink.abort();
    downlink.abort();
    for handle in downlinks.lock().unwrap().drain(..) {
        handle.abort();
    }
    Ok(())
}

/// Copy data both ways until either side closes. The two halves of the mesh
/// connection and of the client stream are independent, so the copies run
/// concurrently.
async fn copy_mesh(stream: TcpStream, conn: TcpConn) {
    let (mut mesh_read, mut mesh_write) = conn.split();
    let (mut client_read, mut client_write) = stream.into_split();

    let client_to_mesh = async {
        let mut buffer = vec![0u8; COPY_BUFFER];
        loop {
            match client_read.read(&mut buffer).await {
                Ok(0) => {
                    mesh_write.close();
                    break;
                }
                Ok(n) => {
                    if mesh_write.write(&buffer[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => {
                    mesh_write.close();
                    break;
                }
            }
        }
    };

    let mesh_to_client = async {
        let mut buffer = vec![0u8; COPY_BUFFER];
        loop {
            match mesh_read.read(&mut buffer).await {
                Ok(0) => {
                    let _ = client_write.shutdown().await;
                    break;
                }
                Ok(n) => {
                    if client_write.write_all(&buffer[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => {
                    let _ = client_write.shutdown().await;
                    break;
                }
            }
        }
    };

    tokio::join!(client_to_mesh, mesh_to_client);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greeting_selects_no_auth() {
        let buf = [VERSION, 1, METHOD_NO_AUTH];
        assert_eq!(parse_greeting(&buf).unwrap(), Some((METHOD_NO_AUTH, 3)));
    }

    #[test]
    fn greeting_rejects_unknown_methods() {
        let buf = [VERSION, 2, 0x02, 0x80];
        assert_eq!(
            parse_greeting(&buf).unwrap(),
            Some((METHOD_NO_ACCEPTABLE, 4))
        );
    }

    #[test]
    fn greeting_incomplete() {
        assert_eq!(parse_greeting(&[VERSION]).unwrap(), None);
        assert_eq!(parse_greeting(&[VERSION, 2, METHOD_NO_AUTH]).unwrap(), None);
    }

    #[test]
    fn greeting_bad_version() {
        assert_eq!(parse_greeting(&[0x04, 1, 0]).unwrap_err(), SocksError::BadVersion);
    }

    #[test]
    fn request_connect_ipv6() {
        let ip = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 1);
        let mut buf = vec![VERSION, CMD_CONNECT, 0, ATYP_IPV6];
        buf.extend_from_slice(&ip.octets());
        buf.extend_from_slice(&8080u16.to_be_bytes());
        let (request, consumed) = parse_request(&buf).unwrap().unwrap();
        assert_eq!(request, Request::Connect(Address::Ipv6(ip), 8080));
        assert_eq!(consumed, 22);
        assert!(is_mesh_address(&Address::Ipv6(ip)));
    }

    #[test]
    fn request_connect_ipv4() {
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        let mut buf = vec![VERSION, CMD_CONNECT, 0, ATYP_IPV4];
        buf.extend_from_slice(&ip.octets());
        buf.extend_from_slice(&443u16.to_be_bytes());
        let (request, consumed) = parse_request(&buf).unwrap().unwrap();
        assert_eq!(request, Request::Connect(Address::Ipv4(ip), 443));
        assert_eq!(consumed, 10);
        assert!(!is_mesh_address(&Address::Ipv4(ip)));
    }

    #[test]
    fn request_connect_domain() {
        let mut buf = vec![VERSION, CMD_CONNECT, 0, ATYP_DOMAIN, 11];
        buf.extend_from_slice(b"example.com");
        buf.extend_from_slice(&80u16.to_be_bytes());
        let (request, consumed) = parse_request(&buf).unwrap().unwrap();
        assert_eq!(
            request,
            Request::Connect(Address::Domain("example.com".to_string()), 80)
        );
        assert_eq!(consumed, 5 + 11 + 2);
        assert!(!is_mesh_address(&Address::Domain("example.com".into())));
    }

    #[test]
    fn request_bind_udp_and_unknown_command() {
        let bind = [VERSION, CMD_BIND, 0, ATYP_IPV6];
        assert_eq!(
            parse_request(&bind).unwrap(),
            Some((Request::Bind, 4))
        );
        let udp = [VERSION, CMD_UDP_ASSOCIATE, 0, ATYP_IPV6];
        assert_eq!(
            parse_request(&udp).unwrap(),
            Some((Request::UdpAssociate, 4))
        );
        let unknown = [VERSION, 0x09, 0, ATYP_IPV6];
        assert_eq!(
            parse_request(&unknown).unwrap(),
            Some((Request::Unsupported(0x09), 4))
        );
    }

    #[test]
    fn request_truncated_returns_none() {
        assert_eq!(parse_request(&[VERSION, CMD_CONNECT]).unwrap(), None);
        // IPv6 address missing its last byte.
        let mut buf = vec![VERSION, CMD_CONNECT, 0, ATYP_IPV6];
        buf.extend_from_slice(&[0u8; 15]);
        assert_eq!(parse_request(&buf).unwrap(), None);
        // Domain without its length-terminated payload.
        assert_eq!(
            parse_request(&[VERSION, CMD_CONNECT, 0, ATYP_DOMAIN, 4, b'a']).unwrap(),
            None
        );
    }

    #[test]
    fn request_bad_reserved_and_atyp() {
        assert_eq!(
            parse_request(&[VERSION, CMD_CONNECT, 1, ATYP_IPV6]).unwrap_err(),
            SocksError::BadReserved
        );
        assert_eq!(
            parse_request(&[VERSION, CMD_CONNECT, 0, 0x09]).unwrap_err(),
            SocksError::UnknownAddressType(0x09)
        );
    }

    #[test]
    fn replies_are_well_formed() {
        assert_eq!(method_reply(METHOD_NO_AUTH), [VERSION, METHOD_NO_AUTH]);
        let success = reply(REP_SUCCEEDED);
        assert_eq!(success.len(), 22);
        assert_eq!(&success[..4], &[VERSION, REP_SUCCEEDED, 0, ATYP_IPV6]);
        assert_eq!(&success[4..], &[0u8; 18]);
        let refused = reply(REP_CONNECTION_REFUSED);
        assert_eq!(refused[1], REP_CONNECTION_REFUSED);
    }

    #[test]
    fn reply_with_carries_bound_endpoint() {
        let v4: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let r = reply_with(REP_SUCCEEDED, v4);
        assert_eq!(r.len(), 10);
        assert_eq!(&r[..4], &[VERSION, REP_SUCCEEDED, 0, ATYP_IPV4]);
        assert_eq!(&r[4..8], &[127, 0, 0, 1]);
        assert_eq!(&r[8..10], &1234u16.to_be_bytes());

        let v6: SocketAddr = "[::1]:5353".parse().unwrap();
        let r = reply_with(REP_SUCCEEDED, v6);
        assert_eq!(r.len(), 22);
        assert_eq!(&r[..4], &[VERSION, REP_SUCCEEDED, 0, ATYP_IPV6]);
        assert_eq!(&r[20..22], &5353u16.to_be_bytes());
    }

    #[test]
    fn route_decision() {
        // IPv4 literals are always direct.
        let ipv4 = Address::Ipv4(Ipv4Addr::new(93, 184, 216, 34));
        assert_eq!(route_for(&ipv4, Some("y")), Route::Direct);

        // Global IPv6 is direct, even with a zone configured.
        let global6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert!(!is_mesh_prefix(&global6));
        assert_eq!(route_for(&Address::Ipv6(global6), Some("y")), Route::Direct);

        // Both ends of 200::/7 are mesh.
        let mesh_low: Ipv6Addr = "200::1".parse().unwrap();
        let mesh_high: Ipv6Addr = "3ff::1".parse().unwrap();
        assert!(is_mesh_prefix(&mesh_low));
        assert!(is_mesh_prefix(&mesh_high));
        assert_eq!(route_for(&Address::Ipv6(mesh_low), Some("y")), Route::Mesh);
        assert_eq!(route_for(&Address::Ipv6(mesh_high), Some("y")), Route::Mesh);

        // In-zone names go to dhtdns, out-of-zone ones to the system resolver.
        let in_zone = Address::Domain("host.y".to_string());
        assert_eq!(route_for(&in_zone, Some("y")), Route::Dhtdns);
        // No relay configuration: no zone, hence the system resolver.
        assert_eq!(route_for(&in_zone, None), Route::System);

        let out_zone = Address::Domain("example.com".to_string());
        assert_eq!(route_for(&out_zone, Some("y")), Route::System);
    }

    #[test]
    fn udp_datagram_parses_every_atyp() {
        let mut dg = vec![0, 0, 0, ATYP_IPV4, 127, 0, 0, 1, 0x00, 0x35];
        dg.extend_from_slice(b"dns");
        let (addr, port, payload) = parse_udp_datagram(&dg).unwrap();
        assert_eq!(addr, Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(port, 53);
        assert_eq!(payload, b"dns");

        let mut dg = vec![0, 0, 0, ATYP_DOMAIN, 11];
        dg.extend_from_slice(b"example.com");
        dg.extend_from_slice(&443u16.to_be_bytes());
        dg.extend_from_slice(b"x");
        let (addr, port, payload) = parse_udp_datagram(&dg).unwrap();
        assert_eq!(addr, Address::Domain("example.com".to_string()));
        assert_eq!(port, 443);
        assert_eq!(payload, b"x");

        // Non-zero FRAG and truncated frames are rejected.
        assert_eq!(parse_udp_datagram(&[0, 0, 1, ATYP_IPV6]), None);
        assert_eq!(parse_udp_datagram(&[0, 0, 0, ATYP_IPV4, 1, 2, 3]), None);
    }

    #[test]
    fn udp_reply_carries_real_source() {
        let src: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let dg = build_udp_reply(src, b"abc");
        assert_eq!(&dg[..4], &[0, 0, 0, ATYP_IPV4]);
        assert_eq!(&dg[4..8], &[127, 0, 0, 1]);
        assert_eq!(&dg[8..10], &53u16.to_be_bytes());
        assert_eq!(&dg[10..], b"abc");

        let src6: SocketAddr = "[2001:db8::1]:5353".parse().unwrap();
        let dg = build_udp_reply(src6, b"z");
        assert_eq!(dg[3], ATYP_IPV6);
        assert_eq!(&dg[20..22], &5353u16.to_be_bytes());
        assert_eq!(&dg[22..], b"z");
    }
}
