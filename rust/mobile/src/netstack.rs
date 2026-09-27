//! Userspace TCP/IP stack for the SOCKS mode, built on smoltcp.
//!
//! In SOCKS mode nothing pumps the mesh packets through the Kotlin VPN
//! threads: the packets coming out of the mesh (`ReadWriteCloser::read`) are
//! fed into a smoltcp interface (`Medium::Ip`) and the packets smoltcp wants
//! to emit are written back with `ReadWriteCloser::write`. The node's single
//! "reader" task decides between the two destinations depending on whether a
//! netstack is active (see `lib.rs`).
//!
//! A dedicated tokio task owns the `Interface`, the `SocketSet` and the
//! `Device`. Every other task talks to it through a command queue and through
//! bounded channels, one pair per connection, so back-pressure is preserved
//! (a slow writer fills the socket buffers, a slow reader fills the receive
//! channel and the poll task stops draining the socket until there is room).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv6Address};
use tokio::sync::{mpsc, oneshot, Notify};

use yggdrasil::ipv6rwc::ReadWriteCloser;

/// Per-socket circular buffer (receive and transmit each).
const TCP_BUFFER: usize = 64 * 1024;
/// Per-direction channel capacity between a connection and the poll task.
const CHANNEL_CAPACITY: usize = 16;
/// Upper bound on the packets awaiting processing by the poll task. Beyond
/// this the oldest packet is dropped, mirroring the VPN writer channel policy.
const MAX_RX_QUEUE: usize = 2048;
/// UDP datagrams buffered per socket (metadata entries).
const UDP_PACKET_COUNT: usize = 64;
/// Maximum UDP datagram size accepted.
const UDP_PACKET_SIZE: usize = 2048;
/// Longest wait before the poll task wakes up to service TCP timers.
const POLL_MAX_MS: u64 = 50;
/// The mesh reader hands the stack a packet that must fit, with its one-byte
/// session type prefix, in a 65535-byte buffer. Capping the interface MTU at
/// 65534 guarantees every packet the stack emits can be read back by the peer.
const MAX_IP_PACKET: usize = 65534;

/// The interface address is the node address inside `200::/7`; treating the
/// whole prefix as on-link avoids any gateway/route setup on `Medium::Ip`.
const YGGDRASIL_PREFIX_LEN: u8 = 7;

fn now() -> SmolInstant {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    let start = START.get_or_init(std::time::Instant::now);
    SmolInstant::from_millis(start.elapsed().as_millis() as i64)
}

fn tcp_buffer() -> tcp::SocketBuffer<'static> {
    tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER])
}

fn udp_buffer() -> udp::PacketBuffer<'static> {
    udp::PacketBuffer::new(
        vec![udp::PacketMetadata::EMPTY; UDP_PACKET_COUNT],
        vec![0u8; UDP_PACKET_COUNT * UDP_PACKET_SIZE],
    )
}

// ---------------------------------------------------------------------------
// Shared state and device
// ---------------------------------------------------------------------------

/// Commands sent to the poll task. Each one carries the reply channel because
/// only the poll task is allowed to touch the interface and the socket set.
enum Command {
    TcpConnect {
        dst: SocketAddrV6,
        reply: oneshot::Sender<Result<TcpConn, String>>,
    },
    #[allow(dead_code)]
    TcpListen {
        port: u16,
        reply: oneshot::Sender<Result<TcpListener, String>>,
    },
    #[allow(dead_code)]
    UdpBind {
        port: u16,
        reply: oneshot::Sender<Result<UdpHandle, String>>,
    },
}

/// State shared between the netstack handle, the device and the poll task.
struct Inner {
    /// Packets coming out of the mesh, waiting for the device to pick them up.
    rx: Mutex<VecDeque<Vec<u8>>>,
    /// Packets emitted by the stack, heading back into the mesh.
    tx: mpsc::UnboundedSender<Vec<u8>>,
    /// Pending commands for the poll task.
    commands: Mutex<VecDeque<Command>>,
    /// Wakes the poll task: new mesh packet, new command or new connection data.
    notify: Arc<Notify>,
    /// Interface MTU, from `core.mtu()`.
    mtu: usize,
}

/// smoltcp device: reads the mesh queue, writes to the mesh channel.
struct NetDevice {
    inner: Arc<Inner>,
}

impl Device for NetDevice {
    type RxToken<'a> = NetRxToken;
    type TxToken<'a> = NetTxToken;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.inner.rx.lock().unwrap().pop_front()?;
        Some((
            NetRxToken(packet),
            NetTxToken {
                inner: self.inner.clone(),
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(NetTxToken {
            inner: self.inner.clone(),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.inner.mtu;
        caps
    }
}

struct NetRxToken(Vec<u8>);

impl RxToken for NetRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

struct NetTxToken {
    inner: Arc<Inner>,
}

impl TxToken for NetTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        let _ = self.inner.tx.send(buffer);
        result
    }
}

// ---------------------------------------------------------------------------
// Public connection handles
// ---------------------------------------------------------------------------

/// A TCP connection terminated by the netstack on behalf of a SOCKS client.
///
/// Read and write halves can be used concurrently after [`TcpConn::split`];
/// using `read`/`write` on the same value from two tasks is not possible
/// (they take `&mut self`), which is why the split halves exist.
pub struct TcpConn {
    out_tx: Option<mpsc::Sender<Vec<u8>>>,
    in_rx: mpsc::Receiver<Vec<u8>>,
    connected_rx: Option<oneshot::Receiver<Result<(), String>>>,
    wake: Arc<Notify>,
    leftover: Vec<u8>,
}

#[allow(dead_code)]
impl TcpConn {
    /// Read up to `buf.len()` bytes. Returns `Ok(0)` on clean EOF.
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.leftover.is_empty() {
            match self.in_rx.recv().await {
                Some(chunk) => self.leftover = chunk,
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.leftover.len());
        buf[..n].copy_from_slice(&self.leftover[..n]);
        self.leftover.drain(..n);
        Ok(n)
    }

    /// Queue `data` for transmission (bounded channel: awaits for room).
    pub async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        let tx = self
            .out_tx
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "connection closed"))?;
        tx.send(data.to_vec())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "netstack stopped"))?;
        self.wake.notify_one();
        Ok(())
    }

    /// Close the transmit half (sends a FIN once the buffer drains).
    #[allow(dead_code)]
    pub fn close(&mut self) {
        self.out_tx = None;
        self.wake.notify_one();
    }

    /// Split into concurrently usable halves.
    pub fn split(mut self) -> (TcpReadHalf, TcpWriteHalf) {
        let read = TcpReadHalf {
            in_rx: self.in_rx,
            leftover: std::mem::take(&mut self.leftover),
        };
        let write = TcpWriteHalf {
            out_tx: self.out_tx.take(),
            wake: self.wake.clone(),
        };
        (read, write)
    }
}

/// Read half of a split [`TcpConn`].
pub struct TcpReadHalf {
    in_rx: mpsc::Receiver<Vec<u8>>,
    leftover: Vec<u8>,
}

impl TcpReadHalf {
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.leftover.is_empty() {
            match self.in_rx.recv().await {
                Some(chunk) => self.leftover = chunk,
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.leftover.len());
        buf[..n].copy_from_slice(&self.leftover[..n]);
        self.leftover.drain(..n);
        Ok(n)
    }
}

/// Write half of a split [`TcpConn`].
pub struct TcpWriteHalf {
    out_tx: Option<mpsc::Sender<Vec<u8>>>,
    wake: Arc<Notify>,
}

impl TcpWriteHalf {
    pub async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        let tx = self
            .out_tx
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "connection closed"))?;
        tx.send(data.to_vec())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "netstack stopped"))?;
        self.wake.notify_one();
        Ok(())
    }

    pub fn close(&mut self) {
        self.out_tx = None;
        self.wake.notify_one();
    }
}

/// A TCP listener inside the mesh.
#[allow(dead_code)]
pub struct TcpListener {
    incoming: mpsc::Receiver<TcpConn>,
}

#[allow(dead_code)]
impl TcpListener {
    /// Wait for the next inbound connection.
    pub async fn accept(&mut self) -> Option<TcpConn> {
        self.incoming.recv().await
    }
}

/// A UDP socket bound on the mesh. Unused until the SOCKS UDP ASSOCIATE step,
/// hence the targeted `dead_code` allow.
#[allow(dead_code)]
pub struct UdpHandle {
    out_tx: mpsc::Sender<(Vec<u8>, SocketAddrV6)>,
    in_rx: mpsc::Receiver<(Vec<u8>, SocketAddrV6)>,
    wake: Arc<Notify>,
}

#[allow(dead_code)]
impl UdpHandle {
    /// Send one datagram to `dst` (bounded channel: awaits for room).
    pub async fn send_to(&self, data: &[u8], dst: SocketAddrV6) -> io::Result<()> {
        self.out_tx
            .send((data.to_vec(), dst))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "netstack stopped"))?;
        self.wake.notify_one();
        Ok(())
    }

    /// Wait for the next inbound datagram and its real source.
    pub async fn recv_from(&mut self) -> io::Result<(Vec<u8>, SocketAddrV6)> {
        self.in_rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "netstack stopped"))
    }

    /// Split into independently usable sender and receiver. Both directions
    /// need the handle at the same time (a gateway relays while it waits for
    /// the next datagram), so a `&mut self` API cannot serve them.
    pub fn split(self) -> (UdpSender, UdpReceiver) {
        (
            UdpSender {
                out_tx: self.out_tx,
                wake: self.wake,
            },
            UdpReceiver { in_rx: self.in_rx },
        )
    }
}

/// Send half of a split [`UdpHandle`].
pub struct UdpSender {
    out_tx: mpsc::Sender<(Vec<u8>, SocketAddrV6)>,
    wake: Arc<Notify>,
}

impl UdpSender {
    pub async fn send_to(&self, data: &[u8], dst: SocketAddrV6) -> io::Result<()> {
        self.out_tx
            .send((data.to_vec(), dst))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "netstack stopped"))?;
        self.wake.notify_one();
        Ok(())
    }
}

/// Receive half of a split [`UdpHandle`].
pub struct UdpReceiver {
    in_rx: mpsc::Receiver<(Vec<u8>, SocketAddrV6)>,
}

impl UdpReceiver {
    pub async fn recv_from(&mut self) -> io::Result<(Vec<u8>, SocketAddrV6)> {
        self.in_rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "netstack stopped"))
    }
}

// ---------------------------------------------------------------------------
// Netstack handle
// ---------------------------------------------------------------------------

/// Handle to a running netstack. Dropping it does not stop the poll task;
/// call [`Netstack::shutdown`] or drop every clone then rely on the node
/// teardown, which calls `shutdown`.
pub struct Netstack {
    inner: Arc<Inner>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Netstack {
    /// Start the stack. `addr` is the node address (`core.address()`), `mtu`
    /// the mesh MTU (`core.mtu()`). Packets emitted by the stack are written
    /// straight back into `rwc`.
    pub fn new(rwc: Arc<ReadWriteCloser>, addr: Ipv6Addr, mtu: usize) -> Arc<Netstack> {
        let mtu = mtu.clamp(1280, MAX_IP_PACKET);
        let (tx, mut tx_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let notify = Arc::new(Notify::new());
        let inner = Arc::new(Inner {
            rx: Mutex::new(VecDeque::new()),
            tx,
            commands: Mutex::new(VecDeque::new()),
            notify: notify.clone(),
            mtu,
        });

        let writer_rwc = rwc.clone();
        let writer = tokio::spawn(async move {
            while let Some(packet) = tx_rx.recv().await {
                if let Err(e) = writer_rwc.write(&packet).await {
                    tracing::trace!("netstack writer stopped: {}", e);
                    break;
                }
            }
        });

        let state = PollState::new(inner.clone(), addr);
        let poll = tokio::spawn(state.run());

        Arc::new(Netstack {
            inner,
            tasks: Mutex::new(vec![writer, poll]),
        })
    }

    /// Feed one complete IPv6 packet from the mesh into the stack.
    pub fn inject(&self, packet: &[u8]) {
        {
            let mut queue = self.inner.rx.lock().unwrap();
            if queue.len() >= MAX_RX_QUEUE {
                queue.pop_front();
            }
            queue.push_back(packet.to_vec());
        }
        self.inner.notify.notify_one();
    }

    fn push(&self, command: Command) {
        self.inner.commands.lock().unwrap().push_back(command);
        self.inner.notify.notify_one();
    }

    /// Open a TCP connection to a remote mesh endpoint. Resolves once the
    /// handshake completes (or fails).
    pub async fn connect_tcp(&self, dst: SocketAddrV6) -> Result<TcpConn, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.push(Command::TcpConnect {
            dst,
            reply: reply_tx,
        });
        let mut conn = reply_rx
            .await
            .map_err(|_| "netstack stopped".to_string())??;
        if let Some(connected) = conn.connected_rx.take() {
            match connected.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err("connection attempt cancelled".to_string()),
            }
        }
        Ok(conn)
    }

    /// Listen for TCP connections on the given mesh port.
    #[allow(dead_code)]
    pub async fn listen_tcp(&self, port: u16) -> Result<TcpListener, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.push(Command::TcpListen {
            port,
            reply: reply_tx,
        });
        reply_rx
            .await
            .map_err(|_| "netstack stopped".to_string())?
    }

    /// Bind a UDP socket on the given mesh port.
    #[allow(dead_code)]
    pub async fn udp_bind(&self, port: u16) -> Result<UdpHandle, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.push(Command::UdpBind {
            port,
            reply: reply_tx,
        });
        reply_rx
            .await
            .map_err(|_| "netstack stopped".to_string())?
    }

    /// Abort the poll and writer tasks.
    pub fn shutdown(&self) {
        for task in self.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// Poll task
// ---------------------------------------------------------------------------

/// Per-connection state owned by the poll task.
struct Conn {
    handle: SocketHandle,
    /// Data from the connection (SOCKS/client) heading into the socket.
    out_rx: mpsc::Receiver<Vec<u8>>,
    /// Data read from the socket heading to the connection.
    in_tx: Option<mpsc::Sender<Vec<u8>>>,
    /// Current outbound packet, partially written to the socket.
    pending_out: Option<Vec<u8>>,
    /// Inbound packets waiting for room in `in_tx`.
    pending_in: VecDeque<Vec<u8>>,
    /// Resolves when the handshake completes; only set for outbound connects.
    connected: Option<oneshot::Sender<Result<(), String>>>,
}

struct Listener {
    port: u16,
    handle: SocketHandle,
    incoming_tx: mpsc::Sender<TcpConn>,
}

struct UdpSock {
    handle: SocketHandle,
    out_rx: mpsc::Receiver<(Vec<u8>, SocketAddrV6)>,
    in_tx: mpsc::Sender<(Vec<u8>, SocketAddrV6)>,
    pending_in: VecDeque<(Vec<u8>, SocketAddrV6)>,
}

struct PollState {
    inner: Arc<Inner>,
    iface: Interface,
    device: NetDevice,
    sockets: SocketSet<'static>,
    conns: HashMap<u64, Conn>,
    listeners: HashMap<u64, Listener>,
    udps: HashMap<u64, UdpSock>,
    next_id: u64,
    next_local_port: u16,
}

impl PollState {
    fn new(inner: Arc<Inner>, addr: Ipv6Addr) -> Self {
        let mut device = NetDevice {
            inner: inner.clone(),
        };
        let mut config = IfaceConfig::new(HardwareAddress::Ip);
        config.random_seed = rand::random::<u64>();
        let mut iface = Interface::new(config, &mut device, now());
        let address = IpAddress::Ipv6(Ipv6Address::from(addr));
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(address, YGGDRASIL_PREFIX_LEN))
                .expect("a single interface address always fits");
        });
        PollState {
            inner,
            iface,
            device,
            sockets: SocketSet::new(Vec::new()),
            conns: HashMap::new(),
            listeners: HashMap::new(),
            udps: HashMap::new(),
            next_id: 1,
            next_local_port: 49152,
        }
    }

    async fn run(mut self) {
        loop {
            let had_command = self.drain_commands();

            let timestamp = now();
            self.iface.poll(timestamp, &mut self.device, &mut self.sockets);
            self.accept_connections();
            self.drive_conns();
            self.drive_udps();
            self.iface.poll(now(), &mut self.device, &mut self.sockets);

            if had_command {
                continue;
            }

            let wait = self
                .iface
                .poll_delay(now(), &self.sockets)
                .map(|d| Duration::from_millis(d.total_millis().clamp(0, POLL_MAX_MS) as u64))
                .unwrap_or(Duration::from_millis(POLL_MAX_MS));

            tokio::select! {
                _ = self.inner.notify.notified() => {}
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn alloc_local_port(&mut self) -> u16 {
        let port = self.next_local_port;
        self.next_local_port = if port >= 65000 { 49152 } else { port + 1 };
        port
    }

    fn drain_commands(&mut self) -> bool {
        let mut handled = false;
        loop {
            let command = self.inner.commands.lock().unwrap().pop_front();
            match command {
                Some(command) => {
                    handled = true;
                    self.handle_command(command);
                }
                None => break,
            }
        }
        handled
    }

    fn handle_command(&mut self, command: Command) {
        match command {
            Command::TcpConnect { dst, reply } => {
                let mut socket = tcp::Socket::new(tcp_buffer(), tcp_buffer());
                let local_port = self.alloc_local_port();
                match socket.connect(self.iface.context(), dst, local_port) {
                    Ok(()) => {
                        let handle = self.sockets.add(socket);
                        let (out_tx, out_rx) = mpsc::channel(CHANNEL_CAPACITY);
                        let (in_tx, in_rx) = mpsc::channel(CHANNEL_CAPACITY);
                        let (connected_tx, connected_rx) = oneshot::channel();
                        let id = self.alloc_id();
                        self.conns.insert(
                            id,
                            Conn {
                                handle,
                                out_rx,
                                in_tx: Some(in_tx),
                                pending_out: None,
                                pending_in: VecDeque::new(),
                                connected: Some(connected_tx),
                            },
                        );
                        let conn = TcpConn {
                            out_tx: Some(out_tx),
                            in_rx,
                            connected_rx: Some(connected_rx),
                            wake: self.inner.notify.clone(),
                            leftover: Vec::new(),
                        };
                        let _ = reply.send(Ok(conn));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(format!("connect: {:?}", e)));
                    }
                }
            }
            Command::TcpListen { port, reply } => {
                let mut socket = tcp::Socket::new(tcp_buffer(), tcp_buffer());
                if let Err(e) = socket.listen(port) {
                    let _ = reply.send(Err(format!("listen: {:?}", e)));
                    return;
                }
                let handle = self.sockets.add(socket);
                let (incoming_tx, incoming_rx) = mpsc::channel(CHANNEL_CAPACITY);
                let id = self.alloc_id();
                self.listeners.insert(
                    id,
                    Listener {
                        port,
                        handle,
                        incoming_tx,
                    },
                );
                let _ = reply.send(Ok(TcpListener {
                    incoming: incoming_rx,
                }));
            }
            Command::UdpBind { port, reply } => {
                // smoltcp rejects port 0 ("Unaddressable"): allocate an
                // ephemeral mesh port, one per association.
                let port = if port == 0 { self.alloc_local_port() } else { port };
                let mut socket = udp::Socket::new(udp_buffer(), udp_buffer());
                if let Err(e) = socket.bind(port) {
                    let _ = reply.send(Err(format!("bind: {:?}", e)));
                    return;
                }
                let handle = self.sockets.add(socket);
                let (out_tx, out_rx) = mpsc::channel(CHANNEL_CAPACITY);
                let (in_tx, in_rx) = mpsc::channel(CHANNEL_CAPACITY);
                let id = self.alloc_id();
                self.udps.insert(
                    id,
                    UdpSock {
                        handle,
                        out_rx,
                        in_tx,
                        pending_in: VecDeque::new(),
                    },
                );
                let _ = reply.send(Ok(UdpHandle {
                    out_tx,
                    in_rx,
                    wake: self.inner.notify.clone(),
                }));
            }
        }
    }

    /// Turn a listening socket that just accepted a connection into a
    /// registered connection, and install a fresh listener for the next one.
    fn accept_connections(&mut self) {
        let mut replacements: Vec<(u64, SocketHandle)> = Vec::new();
        let ids: Vec<u64> = self.listeners.keys().copied().collect();
        for id in ids {
            let (port, handle, incoming_tx) = match self.listeners.get(&id) {
                Some(listener) => (listener.port, listener.handle, listener.incoming_tx.clone()),
                None => continue,
            };
            enum Action {
                None,
                Accepted,
                Relisten,
            }
            let action = {
                let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                if socket.is_active() {
                    Action::Accepted
                } else if !socket.is_open() {
                    Action::Relisten
                } else {
                    Action::None
                }
            };
            match action {
                Action::Accepted => {
                    let (out_tx, out_rx) = mpsc::channel(CHANNEL_CAPACITY);
                    let (in_tx, in_rx) = mpsc::channel(CHANNEL_CAPACITY);
                    let conn_id = self.alloc_id();
                    self.conns.insert(
                        conn_id,
                        Conn {
                            handle,
                            out_rx,
                            in_tx: Some(in_tx),
                            pending_out: None,
                            pending_in: VecDeque::new(),
                            connected: None,
                        },
                    );
                    let conn = TcpConn {
                        out_tx: Some(out_tx),
                        in_rx,
                        connected_rx: None,
                        wake: self.inner.notify.clone(),
                        leftover: Vec::new(),
                    };
                    if incoming_tx.try_send(conn).is_err() {
                        tracing::warn!("netstack: listener queue full, dropping accepted connection");
                    }
                    let mut fresh = tcp::Socket::new(tcp_buffer(), tcp_buffer());
                    let _ = fresh.listen(port);
                    let new_handle = self.sockets.add(fresh);
                    replacements.push((id, new_handle));
                }
                Action::Relisten => {
                    let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                    let _ = socket.listen(port);
                }
                Action::None => {}
            }
        }
        for (id, handle) in replacements {
            if let Some(listener) = self.listeners.get_mut(&id) {
                listener.handle = handle;
            }
        }
    }

    fn drive_conns(&mut self) {
        let mut finished = Vec::new();
        for (id, conn) in self.conns.iter_mut() {
            if drive_conn(conn, &mut self.sockets) {
                finished.push(*id);
            }
        }
        for id in finished {
            if let Some(conn) = self.conns.remove(&id) {
                let _ = self.sockets.remove(conn.handle);
            }
        }
    }

    fn drive_udps(&mut self) {
        let mut finished = Vec::new();
        for (id, sock) in self.udps.iter_mut() {
            if drive_udp(sock, &mut self.sockets) {
                finished.push(*id);
            }
        }
        for id in finished {
            if let Some(sock) = self.udps.remove(&id) {
                let _ = self.sockets.remove(sock.handle);
            }
        }
    }
}

/// Bridge one TCP connection between its channels and its socket.
/// Returns true when the connection is fully closed and should be removed.
fn drive_conn(conn: &mut Conn, sockets: &mut SocketSet<'static>) -> bool {
    use mpsc::error::{TryRecvError, TrySendError};

    let socket = sockets.get_mut::<tcp::Socket>(conn.handle);

    // Report handshake outcome, or abort if the waiter gave up.
    if let Some(reply) = conn.connected.as_ref() {
        if reply.is_closed() {
            socket.abort();
        } else {
            match socket.state() {
                tcp::State::Established => {
                    if let Some(reply) = conn.connected.take() {
                        let _ = reply.send(Ok(()));
                    }
                }
                tcp::State::Closed => {
                    if let Some(reply) = conn.connected.take() {
                        let _ = reply.send(Err("connection refused".to_string()));
                    }
                }
                _ => {}
            }
        }
    }

    // Outbound: connection -> socket.
    loop {
        if conn.pending_out.is_none() {
            match conn.out_rx.try_recv() {
                Ok(packet) => {
                    conn.pending_out = Some(packet)
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    socket.close();
                    break;
                }
            }
        }
        let Some(buffer) = conn.pending_out.as_mut() else {
            break;
        };
        if !socket.can_send() {
            break;
        }
        match socket.send_slice(buffer) {
            Ok(0) => break,
            Ok(n) => {
                if n == buffer.len() {
                    conn.pending_out = None;
                } else {
                    let rest = buffer[n..].to_vec();
                    *buffer = rest;
                }
            }
            Err(_) => break,
        }
    }

    // Inbound: socket -> connection.
    loop {
        if let Some(packet) = conn.pending_in.front() {
            match conn.in_tx.as_ref() {
                Some(tx) => match tx.try_send(packet.clone()) {
                    Ok(()) => {
                        conn.pending_in.pop_front();
                        continue;
                    }
                    Err(TrySendError::Full(_)) => break,
                    Err(TrySendError::Closed(_)) => {
                        conn.in_tx = None;
                        conn.pending_in.clear();
                        break;
                    }
                },
                None => {
                    conn.pending_in.clear();
                    break;
                }
            }
        }
        if !socket.can_recv() {
            break;
        }
        let mut buffer = vec![0u8; TCP_BUFFER];
        match socket.recv_slice(&mut buffer) {
            Ok(n) if n > 0 => {
                buffer.truncate(n);
                match conn.in_tx.as_ref() {
                    Some(tx) => match tx.try_send(buffer) {
                        Ok(()) => {}
                        Err(TrySendError::Full(packet)) => conn.pending_in.push_back(packet),
                        Err(TrySendError::Closed(_)) => conn.in_tx = None,
                    },
                    None => {}
                }
            }
            _ => break,
        }
    }

    // Signal EOF to the reader once the receive half is definitively done
    // (remote FIN processed and its data drained). The connection-handshake
    // states (SynSent/SynReceived) also report `may_recv == false` but must
    // not be mistaken for EOF.
    let state = socket.state();
    let receive_done = matches!(
        state,
        tcp::State::CloseWait
            | tcp::State::Closing
            | tcp::State::LastAck
            | tcp::State::Closed
            | tcp::State::TimeWait
    ) && !socket.can_recv();
    if receive_done {
        conn.in_tx = None;
    }

    let finished = matches!(state, tcp::State::Closed | tcp::State::TimeWait)
        && conn.pending_out.is_none()
        && conn.pending_in.is_empty();
    if finished {
        conn.in_tx = None;
    }
    finished
}

/// Bridge one UDP socket between its channels and its socket.
/// Returns true when the socket should be removed.
fn drive_udp(sock: &mut UdpSock, sockets: &mut SocketSet<'static>) -> bool {
    use mpsc::error::TrySendError;

    let socket = sockets.get_mut::<udp::Socket>(sock.handle);
    if !socket.is_open() {
        return true;
    }

    loop {
        match sock.out_rx.try_recv() {
            Ok((data, dst)) if socket.can_send() => {
                if socket.send_slice(&data, dst).is_err() {
                    break;
                }
            }
            Ok(_) => break,
            Err(mpsc::error::TryRecvError::Empty) => break,
            Err(mpsc::error::TryRecvError::Disconnected) => break,
        }
    }

    loop {
        if let Some((data, dst)) = sock.pending_in.front() {
            match sock.in_tx.try_send((data.clone(), *dst)) {
                Ok(()) => {
                    sock.pending_in.pop_front();
                    continue;
                }
                Err(TrySendError::Full(_)) => break,
                Err(TrySendError::Closed(_)) => return true,
            }
        }
        let mut buffer = vec![0u8; UDP_PACKET_SIZE];
        match socket.recv_slice(&mut buffer) {
            Ok((n, meta)) => {
                let IpAddress::Ipv6(addr) = meta.endpoint.addr;
                buffer.truncate(n);
                let dst = SocketAddrV6::new(Ipv6Addr::from(addr), meta.endpoint.port, 0, 0);
                match sock.in_tx.try_send((buffer, dst)) {
                    Ok(()) => {}
                    Err(TrySendError::Full(packet)) => sock.pending_in.push_back(packet),
                    Err(TrySendError::Closed(_)) => return true,
                }
            }
            Err(_) => break,
        }
    }

    false
}
