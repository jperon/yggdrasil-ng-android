//! SOCKS5 server (RFC 1928) terminating TCP connections inside the mesh.
//!
//! Only the "no authentication" method is offered. CONNECT is supported for
//! IPv6 destinations inside `200::/7` (forwarded to the netstack); IPv4 and
//! IPv6 outside the mesh are rejected as not allowed, domains as address type
//! not supported (the `.y` resolver lands in a later step), BIND and
//! UDP ASSOCIATE as command not supported.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use yggdrasil::address::is_valid_address;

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
pub const REP_NOT_ALLOWED: u8 = 0x02;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_CONNECTION_REFUSED: u8 = 0x05;
pub const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
pub const REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

/// How long a CONNECT attempt is allowed to take before being reported as a
/// host-unreachable failure.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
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

/// True when the destination is an IPv6 address inside the mesh `200::/7`.
pub fn is_mesh_address(addr: &Address) -> bool {
    match addr {
        Address::Ipv6(ip) => is_valid_address(&ip.octets()),
        _ => false,
    }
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
        Request::Connect(address, port) if is_mesh_address(&address) => {
            let Address::Ipv6(ip) = address else {
                unreachable!("is_mesh_address only accepts IPv6");
            };
            let dst = SocketAddrV6::new(ip, port, 0, 0);
            match tokio::time::timeout(CONNECT_TIMEOUT, netstack.connect_tcp(dst)).await {
                Ok(Ok(conn)) => {
                    stream.write_all(&reply(REP_SUCCEEDED)).await?;
                    copy_bidirectional(stream, conn).await;
                }
                Ok(Err(e)) => {
                    tracing::debug!("socks connect refused: {}", e);
                    stream.write_all(&reply(REP_CONNECTION_REFUSED)).await?;
                }
                Err(_) => {
                    tracing::debug!("socks connect timed out");
                    stream.write_all(&reply(REP_HOST_UNREACHABLE)).await?;
                }
            }
        }
        Request::Connect(Address::Domain(_), _) => {
            stream.write_all(&reply(REP_ATYP_NOT_SUPPORTED)).await?;
        }
        Request::Connect(_, _) => {
            stream.write_all(&reply(REP_NOT_ALLOWED)).await?;
        }
        Request::Bind | Request::UdpAssociate | Request::Unsupported(_) => {
            stream.write_all(&reply(REP_CMD_NOT_SUPPORTED)).await?;
        }
    }
    Ok(())
}

/// Copy data both ways until either side closes. The two halves of the mesh
/// connection and of the client stream are independent, so the copies run
/// concurrently.
async fn copy_bidirectional(stream: TcpStream, conn: TcpConn) {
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
}
