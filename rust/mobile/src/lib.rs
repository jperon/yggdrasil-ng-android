#![deny(unsafe_op_in_unsafe_fn)]

//! Real Yggdrasil node core for Android (JNI bridge from `NativeBridge`).
//!
//! The Kotlin side owns the TUN fd and pumps IPv6 packets in Java:
//! `sendBuffer` delivers one complete IPv6 packet *into* the mesh, `recvBuffer`
//! takes one complete IPv6 packet *out of* the mesh. There is no TUN device
//! here, hence no `tun` feature: this mirrors what `contrib/mobile/mobile.go`
//! does with `iprwc.Write` / `iprwc.Read`.

mod dns_relay;
mod netstack;
mod socks;
mod udpgw;

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once, OnceLock, mpsc};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use jni::JNIEnv;
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{JNI_FALSE, JNI_TRUE, JNI_VERSION_1_6, jboolean, jint, jstring};

use yggdrasil::address::addr_for_key;
use yggdrasil::config::Config;
use yggdrasil::core::Core;
use yggdrasil::firewall::Firewall;
use yggdrasil::ipv6rwc::ReadWriteCloser;

use crate::netstack::Netstack;
use crate::socks::SocksServer;

/// Bounded Java -> native queue. When full, `sendBuffer` drops the packet
/// (returns JNI_FALSE) instead of blocking the Java reader thread.
const WRITER_CHANNEL_CAPACITY: usize = 1024;

/// An IPv6 packet cannot exceed 65535 bytes (16-bit payload length + header),
/// and the VPN buffer is sized accordingly. Anything larger is bogus input.
const MAX_PACKET_LEN: jint = 65535;

/// Shared multi-threaded tokio runtime. Two workers are enough: the data path
/// is a chain of small per-packet tasks (same conclusion as the daemon, which
/// caps at WORKER_THREADS=3 on a 32-core box).
static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

/// The live node, serialized behind this Mutex. Every command entry point
/// (start/stop/retryPeers/getPeers/getAddress/...) locks it.
static NODE: Mutex<Option<Node>> = Mutex::new(None);

/// Convenience flag mirroring `NODE.is_some()`, readable without the lock.
static RUNNING: AtomicBool = AtomicBool::new(false);

/// Mesh -> Java receiver, kept out of `NODE` so `recvBuffer` can wait on it
/// without ever touching the global node lock. Installed in `build_node`,
/// taken (and dropped) in `stop_node`.
static RX: Mutex<Option<mpsc::Receiver<Vec<u8>>>> = Mutex::new(None);

/// Everything needed to bridge a running node to the Kotlin VPN threads.
struct Node {
    core: Arc<Core>,
    rwc: Arc<ReadWriteCloser>,
    /// Clone of the reader's sender, used by the DNS relay to inject replies
    /// straight to `recvBuffer` (bypassing the mesh). The matching receiver
    /// lives in the `RX` global, not here.
    java_tx: mpsc::Sender<Vec<u8>>,
    /// Java -> native writer task: packets heading into the mesh. Cloned out
    /// under `NODE`, released, then `try_send`-ed.
    writer_tx: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    /// Background tasks spawned for this node (reader, writer, key seed).
    tasks: Vec<tokio::task::JoinHandle<()>>,
    /// Active smoltcp stack shared with the reader task; `None` means the
    /// node is in VPN mode and packets go to the Java `recvBuffer`.
    netstack_slot: Arc<Mutex<Option<Arc<Netstack>>>>,
    /// Running SOCKS5 server, if any.
    socks: Option<SocksServer>,
    /// SOCKS-mode local DNS listener, if any.
    dns_listener: Option<dns_relay::DnsListener>,
    /// SOCKS-mode dhtdns UDP gateway, if any.
    udp_gateway: Option<udpgw::UdpGateway>,
    /// Local TCP port of the SOCKS5 listener (0 when stopped).
    port: u16,
}

fn runtime() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("failed to build tokio runtime")
    })
}

/// Extract a readable message from a `catch_unwind` panic payload.
fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// Run a JNI entry point body under `catch_unwind`. Panicking out of an
/// `extern "system"` function is UB and aborts the process
/// (`panic_cannot_unwind`), so every export wraps its body here: on unwind it
/// logs and returns `neutral` instead of killing the app.
fn jni_guard<T>(what: &str, neutral: T, f: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(value) => value,
        Err(payload) => {
            tracing::error!("{} panicked: {}", what, panic_message(&*payload));
            neutral
        }
    }
}

fn init_logging() {
    static LOG_INIT: Once = Once::new();
    LOG_INIT.call_once(|| {
        let builder = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO);
        // On Android, stderr is invisible: forward to logcat instead. Host
        // builds and tests keep stderr so their output stays observable.
        #[cfg(target_os = "android")]
        let builder = builder.with_writer(android_log::AndroidLog);
        #[cfg(not(target_os = "android"))]
        let builder = builder.with_writer(std::io::stderr);
        let _ = builder.try_init();
    });
}

/// `tracing` writer that forwards each formatted log line to Android's logcat
/// (tag `yggdrasil`) through `liblog`. One `__android_log_write` call per line.
#[cfg(target_os = "android")]
mod android_log {
    use std::ffi::CString;
    use std::io::{self, Write};
    use std::os::raw::{c_char, c_int};

    /// `android_LogPriority` value for `ANDROID_LOG_INFO`; also what the
    /// default subscriber level filters on.
    const ANDROID_LOG_INFO: c_int = 4;
    const LOG_TAG: &str = "yggdrasil";

    #[link(name = "log")]
    unsafe extern "C" {
        fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }

    /// Emit one line, dropping any embedded NUL that would truncate the C
    /// string instead of panicking.
    fn write_line(line: &[u8]) {
        let mut text: Vec<u8> = line.iter().copied().filter(|&b| b != 0).collect();
        text.push(0);
        let tag = CString::new(LOG_TAG).expect("static tag has no NUL");
        // SAFETY: `tag` and `text` are valid NUL-terminated C strings that
        // outlive the call, which only reads them.
        unsafe {
            __android_log_write(
                ANDROID_LOG_INFO,
                tag.as_ptr(),
                text.as_ptr() as *const c_char,
            );
        }
    }

    /// `MakeWriter` handed to `tracing_subscriber`.
    #[derive(Clone, Copy)]
    pub struct AndroidLog;

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for AndroidLog {
        type Writer = AndroidLogWriter;

        fn make_writer(&'a self) -> Self::Writer {
            AndroidLogWriter { buf: Vec::new() }
        }
    }

    /// Buffers partial writes and emits one logcat line per `\n`.
    pub struct AndroidLogWriter {
        buf: Vec<u8>,
    }

    impl Write for AndroidLogWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.buf.extend_from_slice(data);
            while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                write_line(&line[..line.len() - 1]);
            }
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            if !self.buf.is_empty() {
                let line = std::mem::take(&mut self.buf);
                write_line(&line);
            }
            Ok(())
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn JNI_OnLoad(
    _vm: jni::JavaVM,
    _reserved: *mut std::ffi::c_void,
) -> jint {
    init_logging();
    JNI_VERSION_1_6
}

// ---------------------------------------------------------------------------
// start / build / stop
// ---------------------------------------------------------------------------

/// Full lifecycle of one node: core wiring (same order as the daemon's
/// `async_main`, minus TUN and admin socket), then the two VPN bridge tasks.
async fn build_node(toml: String) -> Result<Node, String> {
    let config: Config =
        toml::from_str(&toml).map_err(|e| format!("invalid config TOML: {}", e))?;

    let signing_key = match config.signing_key() {
        Ok(sk) => sk,
        Err(_) => {
            tracing::warn!("no private key configured; using ephemeral key");
            SigningKey::generate(&mut rand::rngs::OsRng)
        }
    };

    let core = Core::new(signing_key, config.clone());
    tracing::info!("node address {}, subnet {}", core.address(), core.subnet());

    // Initialize links with core reference, then start listeners/peers.
    core.init_links().await;
    core.start().await;

    // Construct firewall (if enabled). Default-off; matches main.rs.
    let firewall = if config.firewall.enable {
        match Firewall::new(&config.firewall) {
            Ok(fw) => {
                let fw = Arc::new(fw);
                fw.spawn_gc();
                Some(fw)
            }
            Err(e) => return Err(format!("invalid firewall config: {}", e)),
        }
    } else {
        None
    };

    // Create the IPv6 RWC bridge and wire up path_notify.
    let mtu = core.mtu();
    let rwc = ReadWriteCloser::new(core.clone(), mtu, firewall);
    core.set_path_notify(rwc.clone());

    let mut tasks = Vec::new();

    // Seed the key store with keys of directly-connected peers, re-running on a
    // 2s timer (main.rs reuses this ticker to keep entries fresh).
    let seed_core = core.clone();
    let seed_rwc = rwc.clone();
    tasks.push(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(2));
        loop {
            ticker.tick().await;
            for key in seed_core.get_peer_keys().await {
                seed_rwc.update_key(key).await;
            }
        }
    }));

    // Multicast peer discovery; tolerated failure (same as main.rs).
    if let Err(e) = core.start_multicast().await {
        tracing::warn!("multicast peer discovery disabled: {}", e);
    }

    // Bridge channels. rx_to_java is unbounded (reader never blocks); the
    // Java-side queue is bounded so sendBuffer can drop instead of stalling.
    // The writer queue is a *tokio* channel so its `recv().await` yields to the
    // runtime instead of blocking a worker thread.
    let (tx_to_java, rx_to_java) = mpsc::channel::<Vec<u8>>();
    let (writer_tx, mut writer_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(WRITER_CHANNEL_CAPACITY);

    // Slot shared with the reader task: when a netstack is installed (SOCKS
    // mode) the reader feeds it instead of the Java packet queue. Left `None`
    // in VPN mode so the existing data path is unchanged.
    let netstack_slot: Arc<Mutex<Option<Arc<Netstack>>>> = Arc::new(Mutex::new(None));

    // Reader: mesh -> Java (VPN mode) or -> smoltcp (SOCKS mode). Breaks on
    // core shutdown, dropping the sender so recvBuffer reports Disconnected
    // (-> 0). `java_tx` is kept as a separate clone for the DNS relay.
    let java_tx = tx_to_java.clone();
    let reader_rwc = rwc.clone();
    let reader_slot = netstack_slot.clone();
    tasks.push(tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match reader_rwc.read(&mut buf).await {
                Ok(pkt) => {
                    if let Some(netstack) = reader_slot.lock().unwrap().clone() {
                        netstack.inject(pkt);
                    } else if let Err(e) = tx_to_java.send(pkt.to_vec()) {
                        tracing::warn!("mesh->Java reader stopped: receiver gone: {}", e);
                        break;
                    }
                }
                Err(e) => {
                    tracing::warn!("RWC reader stopped: {}", e);
                    break;
                }
            }
        }
    }));

    // Writer: Java -> mesh. `recv().await` yields to the runtime. A write
    // failure drops *this* packet but must NOT kill the task: Android's tun0
    // emits link-local (`fe80::…`) source addresses that `ReadWriteCloser`
    // rejects with "invalid source address", and stopping on the first such
    // packet silenced the whole node. The loop only ends when the channel is
    // closed (all senders dropped).
    let writer_rwc = rwc.clone();
    tasks.push(tokio::spawn(async move {
        // Rate-limit the (very frequent) invalid-source noise to one line per
        // 10 s while keeping every other error at `warn`.
        let mut last_invalid_log: Option<std::time::Instant> = None;
        while let Some(pkt) = writer_rx.recv().await {
            if let Err(e) = writer_rwc.write(&pkt).await {
                if e.contains("invalid source address") {
                    let now = std::time::Instant::now();
                    let due = last_invalid_log
                        .map(|last| now.duration_since(last) >= Duration::from_secs(10))
                        .unwrap_or(true);
                    if due {
                        tracing::debug!("RWC writer: dropped packet: {}", e);
                        last_invalid_log = Some(now);
                    }
                } else {
                    tracing::warn!("RWC writer error (packet dropped): {}", e);
                }
            }
        }
        tracing::warn!("Java->mesh writer stopped: all senders dropped");
    }));

    // Hand the mesh -> Java receiver to `recvBuffer`. `build_node` runs before
    // `NODE` is published, and `start_node` has already cleared any stale `RX`.
    *RX.lock().unwrap() = Some(rx_to_java);

    Ok(Node {
        core,
        rwc,
        java_tx,
        writer_tx: Some(writer_tx),
        tasks,
        netstack_slot,
        socks: None,
        dns_listener: None,
        udp_gateway: None,
        port: 0,
    })
}

/// Stop the node currently stored in NODE, if any. Safe to call repeatedly and
/// safe when nothing ever started.
fn stop_current() {
    let node = NODE.lock().unwrap().take();
    RUNNING.store(false, Ordering::SeqCst);
    dns_relay::clear();
    if let Some(mut node) = node {
        stop_node(&mut node);
    }
}

fn stop_node(node: &mut Node) {
    // Stop the SOCKS server and the smoltcp stack before the node tasks, so
    // the reader cannot inject into a stack being torn down.
    if let Some(server) = node.socks.take() {
        server.shutdown();
    }
    if let Some(listener) = node.dns_listener.take() {
        listener.shutdown();
    }
    if let Some(gateway) = node.udp_gateway.take() {
        gateway.shutdown();
    }
    if let Some(netstack) = node.netstack_slot.lock().unwrap().take() {
        netstack.shutdown();
    }
    node.port = 0;
    // Abort the bridge tasks first so nothing is mid-read/write when the core
    // goes away (avoids spurious "RWC read error" noise on shutdown).
    for task in node.tasks.drain(..) {
        task.abort();
    }
    // Drop the mesh -> Java receiver: a `recvBuffer` currently waiting on it
    // wakes immediately instead of running out its 100 ms timeout.
    RX.lock().unwrap().take();
    let core = node.core.clone();
    let rwc = node.rwc.clone();
    let close_res = runtime().block_on(async move {
        core.close_multicast().await;
        let res = core.close().await;
        rwc.cleanup().await;
        res
    });
    if let Err(e) = close_res {
        tracing::warn!("core close: {}", e);
    }
}

fn start_node(toml: String) -> Result<(), String> {
    // If a node is already running, stop it cleanly first (the app serializes
    // start/stop on the main thread, so this is a restart path).
    if NODE.lock().unwrap().is_some() {
        stop_current();
    }
    let node = runtime().block_on(build_node(toml))?;
    *NODE.lock().unwrap() = Some(node);
    RUNNING.store(true, Ordering::SeqCst);
    Ok(())
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_start(
    mut env: JNIEnv,
    _class: JClass,
    config_toml: JString,
) -> jboolean {
    jni_guard("start", JNI_FALSE, || {
        let toml: String = match env.get_string(&config_toml) {
            Ok(s) => s.into(),
            Err(e) => {
                tracing::error!("start: cannot read config string: {:?}", e);
                return JNI_FALSE;
            }
        };
        match start_node(toml) {
            Ok(()) => JNI_TRUE,
            Err(e) => {
                tracing::error!("start: failed to start node: {}", e);
                JNI_FALSE
            }
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_stop(
    _env: JNIEnv,
    _class: JClass,
) {
    stop_current();
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_retryPeersNow(
    _env: JNIEnv,
    _class: JClass,
) {
    jni_guard("retryPeersNow", (), retry_peers_now)
}

/// Kick the running node's peer manager. Safe (and a no-op) outside the
/// runtime: the `block_on` below enters it. Extracted from the JNI export so
/// `#[cfg(test)]` exercises the exact same path from a non-runtime thread.
fn retry_peers_now() {
    if !RUNNING.load(Ordering::SeqCst) {
        return;
    }
    // Clone the core out and drop `NODE` before the `block_on`: holding the
    // node lock across an await parks every other JNI entry point behind us.
    let core = NODE.lock().unwrap().as_ref().map(|node| node.core.clone());
    let Some(core) = core else {
        return;
    };
    // The `timeout` future (and thus its `Sleep`) must be *constructed* inside
    // the runtime context: building it outside `block_on` calls
    // `Handle::current()` before a reactor exists -> "no reactor running"
    // panic from the JNI entry point (which then aborts the app).
    match runtime().block_on(async move {
        tokio::time::timeout(Duration::from_secs(5), core.retry_peers_now()).await
    }) {
        Ok(()) => {}
        Err(_) => tracing::warn!("retryPeersNow: timed out after 5s"),
    }
}

// ---------------------------------------------------------------------------
// VPN data path (never blocks a Java thread)
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_sendBuffer(
    env: JNIEnv,
    _class: JClass,
    buf: JByteArray,
    length: jint,
) -> jboolean {
    jni_guard("sendBuffer", JNI_FALSE, || {
        if length <= 0 || length > MAX_PACKET_LEN {
            return JNI_FALSE;
        }
        let mut tmp = vec![0i8; length as usize];
        if env.get_byte_array_region(buf, 0, &mut tmp).is_err() {
            return JNI_FALSE;
        }
        let pkt: Vec<u8> = tmp.into_iter().map(|b| b as u8).collect();

        // Intercept UDP/53 packets addressed to the virtual resolver. Such a
        // packet must NOT go into the mesh: it is handled asynchronously and
        // resumes its life through `recvBuffer` once the answer is ready.
        if let Some(cfg) = dns_relay::snapshot() {
            if let Some(addr) = cfg.addr {
                if dns_relay::parse_udp6_to(&pkt, addr, 53).is_some() {
                    let inject = NODE.lock().unwrap().as_ref().map(|n| n.java_tx.clone());
                    if let Some(inject) = inject {
                        runtime().spawn(dns_relay::relay(cfg, pkt, inject));
                    }
                    return JNI_TRUE;
                }
            }
        }

        // Clone the sender under `NODE`, release the lock, then `try_send` (the
        // sender clone is cheap and the bounded channel drops when full).
        let tx = NODE
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|n| n.writer_tx.clone());
        match tx {
            Some(tx) => {
                if tx.try_send(pkt).is_ok() {
                    JNI_TRUE
                } else {
                    JNI_FALSE
                }
            }
            None => JNI_FALSE,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_recvBuffer(
    env: JNIEnv,
    _class: JClass,
    buf: JByteArray,
) -> jint {
    jni_guard("recvBuffer", 0, || {
        // Never takes `NODE`: wait up to 100 ms on the dedicated receiver so an
        // idle Kotlin writer thread parks in native code instead of spinning.
        let pkt = {
            let guard = RX.lock().unwrap();
            match guard.as_ref() {
                Some(rx) => match rx.recv_timeout(Duration::from_millis(100)) {
                    Ok(pkt) => Some(pkt),
                    // Timeout or all senders gone: report "no packet right now".
                    Err(_) => None,
                },
                // Node stopped: no packets will ever arrive again.
                None => None,
            }
        };
        let Some(pkt) = pkt else {
            return 0;
        };
        let array_len = env.get_array_length(&buf).unwrap_or(0) as usize;
        let n = pkt.len().min(array_len);
        if n == 0 {
            return 0;
        }
        let data: Vec<i8> = pkt[..n].iter().map(|&b| b as i8).collect();
        if env.set_byte_array_region(buf, 0, &data).is_err() {
            return 0;
        }
        n as jint
    })
}

// ---------------------------------------------------------------------------
// Status queries
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_getPeersJSON(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let json = peers_json();
    env.new_string(json).unwrap().into_raw()
}

fn peers_json() -> String {
    // Clone the core out and drop `NODE` before the `block_on`: `get_peers`
    // can wait on link/router locks, and holding `NODE` across it starves
    // every other JNI entry point (observed: recvBuffer stuck on the mutex).
    let core = match NODE.lock().unwrap().as_ref() {
        Some(node) => node.core.clone(),
        None => return "[]".to_string(),
    };
    // Build the `timeout` *inside* the runtime context (see retryPeersNow).
    let peers = match runtime().block_on(async move {
        tokio::time::timeout(Duration::from_secs(2), core.get_peers()).await
    }) {
        Ok(peers) => peers,
        Err(_) => {
            tracing::warn!("get_peers: timed out after 2s");
            Vec::new()
        }
    };
    let arr: Vec<serde_json::Value> = peers
        .into_iter()
        .map(|p| {
            let ip = if p.key != [0u8; 32] {
                addr_for_key(&p.key).to_string()
            } else {
                String::new()
            };
            serde_json::json!({
                "URI": p.uri,
                "IP": ip,
                "Up": p.up,
                "Inbound": p.inbound,
                "Port": 0,
                "Priority": p.priority,
                "Cost": p.cost,
                "RXBytes": p.rx_bytes,
                "TXBytes": p.tx_bytes,
                "RXRate": p.rx_rate,
                "TXRate": p.tx_rate,
                "Uptime": p.uptime_secs,
                "Latency": p.latency_ms,
                "LastError": p.last_error,
            })
        })
        .collect();
    serde_json::Value::Array(arr).to_string()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_getAddress(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    env.new_string(node_address()).unwrap().into_raw()
}

fn node_address() -> String {
    let guard = NODE.lock().unwrap();
    guard
        .as_ref()
        .map(|n| n.core.address().to_string())
        .unwrap_or_default()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_getSubnet(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    env.new_string(node_subnet()).unwrap().into_raw()
}

fn node_subnet() -> String {
    let guard = NODE.lock().unwrap();
    guard
        .as_ref()
        .map(|n| n.core.subnet().to_string())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// DNS relay configuration
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_getDnsRelayAddress(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let empty = env
        .new_string("")
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut());
    jni_guard("getDnsRelayAddress", empty, || {
        let addr = dns_relay::relay_address(&node_subnet())
            .map(|a| a.to_string())
            .unwrap_or_default();
        env.new_string(addr).unwrap().into_raw()
    })
}

/// Parse the comma-separated upstream list used by `setDnsRelay` and
/// `startDnsListener`: IPv4/IPv6 addresses on UDP port 53, invalid entries
/// ignored.
fn parse_upstreams(upstreams: &str) -> Vec<SocketAddr> {
    upstreams
        .split(',')
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

/// Local dhtdns endpoint on `[::1]`, or `None` for a port outside 1..=65535.
fn dhtdns_addr(dhtdns_port: i32) -> Option<SocketAddr> {
    if (1..=65535).contains(&dhtdns_port) {
        Some(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            dhtdns_port as u16,
        ))
    } else {
        None
    }
}

/// Install the relay configuration. `upstreams` is a comma-separated list of
/// IPv4/IPv6 addresses; invalid entries are ignored. Returns false when no
/// node is running or the relay address cannot be derived.
fn set_dns_relay(zone: String, dhtdns_port: i32, upstreams: String) -> bool {
    let Some(addr) = dns_relay::relay_address(&node_subnet()) else {
        return false;
    };
    let Some(dhtdns) = dhtdns_addr(dhtdns_port) else {
        return false;
    };
    *dns_relay::RELAY.lock().unwrap() = Some(dns_relay::RelayConfig {
        addr: Some(addr),
        zone,
        dhtdns,
        upstreams: parse_upstreams(&upstreams),
    });
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_setDnsRelay(
    mut env: JNIEnv,
    _class: JClass,
    zone: JString,
    dhtdns_port: jint,
    upstreams: JString,
) -> jboolean {
    jni_guard("setDnsRelay", JNI_FALSE, || {
        let zone: String = match env.get_string(&zone) {
            Ok(s) => s.into(),
            Err(_) => return JNI_FALSE,
        };
        let upstreams: String = match env.get_string(&upstreams) {
            Ok(s) => s.into(),
            Err(_) => return JNI_FALSE,
        };
        if set_dns_relay(zone, dhtdns_port, upstreams) {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_clearDnsRelay(
    _env: JNIEnv,
    _class: JClass,
) {
    dns_relay::clear();
}

// ---------------------------------------------------------------------------
// SOCKS-mode local DNS listener
// ---------------------------------------------------------------------------

/// Start the local UDP DNS listener (RethinkDNS "proxy DNS" in SOCKS mode) on
/// `listen`. The zone/dhtdns/upstream configuration is installed globally too,
/// so CONNECT by name can resolve in-zone names without the VPN relay.
/// Returns false when no node is running or the arguments are invalid.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_startDnsListener(
    mut env: JNIEnv,
    _class: JClass,
    listen: JString,
    zone: JString,
    dhtdns_port: jint,
    upstreams: JString,
) -> jboolean {
    jni_guard("startDnsListener", JNI_FALSE, || {
        let listen_str: String = match env.get_string(&listen) {
            Ok(s) => s.into(),
            Err(e) => {
                tracing::error!("startDnsListener: cannot read listen string: {:?}", e);
                return JNI_FALSE;
            }
        };
        let addr: SocketAddr = match listen_str.parse() {
            Ok(addr) => addr,
            Err(e) => {
                tracing::error!("startDnsListener: invalid listen address {:?}: {}", listen_str, e);
                return JNI_FALSE;
            }
        };
        let zone: String = match env.get_string(&zone) {
            Ok(s) => s.into(),
            Err(_) => return JNI_FALSE,
        };
        let upstreams: String = match env.get_string(&upstreams) {
            Ok(s) => s.into(),
            Err(_) => return JNI_FALSE,
        };
        let Some(dhtdns) = dhtdns_addr(dhtdns_port) else {
            return JNI_FALSE;
        };

        // Keep the VPN virtual resolver address if one is already installed;
        // in SOCKS mode there is none and `resolve` ignores it anyway.
        let existing_addr = dns_relay::snapshot().and_then(|c| c.addr);
        let cfg = dns_relay::RelayConfig {
            addr: existing_addr,
            zone,
            dhtdns,
            upstreams: parse_upstreams(&upstreams),
        };

        // Build the listener without holding `NODE` (rule: no `block_on` under
        // the lock).
        let listener = match runtime()
            .block_on(dns_relay::start_dns_listener(addr, cfg.clone()))
        {
            Ok(listener) => listener,
            Err(e) => {
                tracing::error!("startDnsListener: {}", e);
                return JNI_FALSE;
            }
        };

        // Publish the resolver configuration (used by CONNECT by name), then
        // store the listener under the node lock.
        *dns_relay::RELAY.lock().unwrap() = Some(cfg);
        let mut guard = NODE.lock().unwrap();
        match guard.as_mut() {
            Some(node) => {
                if let Some(old) = node.dns_listener.replace(listener) {
                    old.shutdown();
                }
                tracing::info!("DNS listener on {}", listen_str);
                JNI_TRUE
            }
            None => {
                tracing::warn!("startDnsListener: no running node");
                listener.shutdown();
                JNI_FALSE
            }
        }
    })
}

/// Stop the SOCKS-mode local DNS listener, if any.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_stopDnsListener(
    _env: JNIEnv,
    _class: JClass,
) {
    jni_guard("stopDnsListener", (), || {
        let mut guard = NODE.lock().unwrap();
        if let Some(node) = guard.as_mut() {
            if let Some(listener) = node.dns_listener.take() {
                listener.shutdown();
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Config / version generation
// ---------------------------------------------------------------------------

/// Pure helper (also exercised by `#[cfg(test)]`): a full TOML config with a
/// fresh keypair, no TUN and no admin socket. Mirrors the Go
/// `GenerateConfigJSON` (which sets IfName="none") plus admin_listen="none"
/// since no admin socket ever exists on mobile.
fn generated_config_toml() -> String {
    let mut c = Config::generate();
    // Config::generate() already mints a fresh keypair; re-mint explicitly to
    // make the generated private key independent of that implementation detail.
    c.private_key = hex::encode(SigningKey::generate(&mut rand::rngs::OsRng).to_keypair_bytes());
    c.if_name = "none".to_string();
    c.admin_listen = "none".to_string();
    match toml::to_string(&c) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("generateConfig: serialization failed: {}", e);
            String::new()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_generateConfig(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    env.new_string(generated_config_toml()).unwrap().into_raw()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_getVersion(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    env.new_string(format!("ng-mobile-{}", env!("CARGO_PKG_VERSION")))
        .unwrap()
        .into_raw()
}

// ---------------------------------------------------------------------------
// SOCKS5 mode (Phase C)
// ---------------------------------------------------------------------------

/// Start the smoltcp stack (if not already running) and the SOCKS5 listener.
/// Returns true when the listener is open. Requires a running node.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_startSocks(
    mut env: JNIEnv,
    _class: JClass,
    listen_addr: JString,
) -> jboolean {
    jni_guard("startSocks", JNI_FALSE, || {
        let addr_str: String = match env.get_string(&listen_addr) {
            Ok(s) => s.into(),
            Err(e) => {
                tracing::error!("startSocks: cannot read address string: {:?}", e);
                return JNI_FALSE;
            }
        };
        let addr: SocketAddr = match addr_str.parse() {
            Ok(addr) => addr,
            Err(e) => {
                tracing::error!("startSocks: invalid listen address {:?}: {}", addr_str, e);
                return JNI_FALSE;
            }
        };

        // Take the handles we need under a short lock, then drop `NODE` before
        // any `block_on`. Holding it across `Netstack::new`/`SocksServer::start`
        // would freeze every other JNI call for the lifetime of those awaits.
        let (core, rwc, netstack_slot, cached_netstack) = {
            let mut guard = NODE.lock().unwrap();
            let Some(node) = guard.as_mut() else {
                tracing::warn!("startSocks: no node running");
                return JNI_FALSE;
            };
            // A previous server, if any, is replaced.
            if let Some(server) = node.socks.take() {
                server.shutdown();
            }
            let cached = node.netstack_slot.lock().unwrap().clone();
            (
                node.core.clone(),
                node.rwc.clone(),
                node.netstack_slot.clone(),
                cached,
            )
        };

        let netstack = match cached_netstack {
            Some(netstack) => netstack,
            None => {
                let address = Ipv6Addr::from(core.address().0);
                let mtu = core.mtu() as usize;
                let netstack = runtime().block_on(async move { Netstack::new(rwc, address, mtu) });
                *netstack_slot.lock().unwrap() = Some(netstack.clone());
                netstack
            }
        };

        let server = match runtime().block_on(SocksServer::start(addr, netstack.clone())) {
            Ok(server) => server,
            Err(e) => {
                tracing::error!("startSocks: {}", e);
                if let Some(netstack) = netstack_slot.lock().unwrap().take() {
                    netstack.shutdown();
                }
                return JNI_FALSE;
            }
        };

        // The node may have been stopped while we were awaiting; re-check
        // before publishing the server.
        let mut guard = NODE.lock().unwrap();
        match guard.as_mut() {
            Some(node) => {
                node.port = server.local_addr().port();
                node.socks = Some(server);
                tracing::info!("SOCKS5 listening on {}", addr_str);
                JNI_TRUE
            }
            None => {
                tracing::warn!("startSocks: no running node");
                server.shutdown();
                if let Some(netstack) = netstack_slot.lock().unwrap().take() {
                    netstack.shutdown();
                }
                JNI_FALSE
            }
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_stopSocks(
    _env: JNIEnv,
    _class: JClass,
) {
    jni_guard("stopSocks", (), || {
        let mut guard = NODE.lock().unwrap();
        let Some(node) = guard.as_mut() else {
            return;
        };
        if let Some(server) = node.socks.take() {
            server.shutdown();
        }
        // The gateway relays through the netstack: stop it before the stack.
        if let Some(gateway) = node.udp_gateway.take() {
            gateway.shutdown();
        }
        if let Some(netstack) = node.netstack_slot.lock().unwrap().take() {
            netstack.shutdown();
        }
        node.port = 0;
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_socksAddress(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let address = {
        let guard = NODE.lock().unwrap();
        guard
            .as_ref()
            .and_then(|node| node.socks.as_ref())
            .map(|server| server.local_addr().to_string())
            .unwrap_or_default()
    };
    env.new_string(address).unwrap().into_raw()
}

// ---------------------------------------------------------------------------
// SOCKS-mode dhtdns UDP gateway
// ---------------------------------------------------------------------------

/// Start the local UDP gateway that relays dhtdns' encapsulated datagrams
/// through the mesh, from the fixed `mesh_port`. Requires the SOCKS-mode
/// netstack to be running (startSocks first). Returns false otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_startUdpGateway(
    mut env: JNIEnv,
    _class: JClass,
    local: JString,
    mesh_port: jint,
) -> jboolean {
    jni_guard("startUdpGateway", JNI_FALSE, || {
        let local_str: String = match env.get_string(&local) {
            Ok(s) => s.into(),
            Err(e) => {
                tracing::error!("startUdpGateway: cannot read address string: {:?}", e);
                return JNI_FALSE;
            }
        };
        let addr: SocketAddr = match local_str.parse() {
            Ok(addr) => addr,
            Err(e) => {
                tracing::error!("startUdpGateway: invalid address {:?}: {}", local_str, e);
                return JNI_FALSE;
            }
        };
        if !(1..=65535).contains(&mesh_port) {
            return JNI_FALSE;
        }

        // Take the netstack handle under a short lock and drop `NODE` before
        // the `block_on` (rule: never block_on under the node lock).
        let netstack = {
            let guard = NODE.lock().unwrap();
            let Some(node) = guard.as_ref() else {
                tracing::warn!("startUdpGateway: no node running");
                return JNI_FALSE;
            };
            match node.netstack_slot.lock().unwrap().clone() {
                Some(netstack) => netstack,
                None => {
                    tracing::warn!("startUdpGateway: SOCKS/netstack not running");
                    return JNI_FALSE;
                }
            }
        };

        let gateway = match runtime().block_on(udpgw::start_gateway(
            addr,
            netstack,
            mesh_port as u16,
        )) {
            Ok(gateway) => gateway,
            Err(e) => {
                tracing::error!("startUdpGateway: {}", e);
                return JNI_FALSE;
            }
        };

        let mut guard = NODE.lock().unwrap();
        match guard.as_mut() {
            Some(node) => {
                if let Some(old) = node.udp_gateway.replace(gateway) {
                    old.shutdown();
                }
                tracing::info!("UDP gateway on {}", local_str);
                JNI_TRUE
            }
            None => {
                tracing::warn!("startUdpGateway: no running node");
                gateway.shutdown();
                JNI_FALSE
            }
        }
    })
}

/// Stop the SOCKS-mode dhtdns UDP gateway, if any.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_stopUdpGateway(
    _env: JNIEnv,
    _class: JClass,
) {
    jni_guard("stopUdpGateway", (), || {
        let mut guard = NODE.lock().unwrap();
        if let Some(node) = guard.as_mut() {
            if let Some(gateway) = node.udp_gateway.take() {
                gateway.shutdown();
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_signing_key_and_address() {
        let cfg = Config::generate();
        let text = toml::to_string(&cfg).expect("fresh config serializes");
        let back: Config = toml::from_str(&text).expect("serialized config reparses");

        let sk = back.signing_key().expect("fresh config has a usable key");
        let pk = sk.verifying_key().to_bytes();
        let addr = addr_for_key(&pk);
        // Yggdrasil addresses live in 200::/7: first byte is always 0x02. The
        // literal "200:" text form requires ones==0 in the leading-bit count,
        // which is only 1/256 of random keys, so assert the real invariant the
        // crate itself uses (`Address::is_valid` / `addr.0[0] == ADDRESS_PREFIX`).
        assert!(addr.is_valid(), "address must be in 200::/7");
        assert_eq!(addr.0[0], 0x02);
        assert!(addr.to_string().starts_with('2'));
        // Same key must also produce a well-formed /64 subnet prefix.
        let subnet = yggdrasil::address::subnet_for_key(&pk);
        assert_eq!(subnet.0[0], 0x03, "subnet must carry the 0x03 prefix");
        assert!(subnet.to_string().ends_with("/64"));
    }

    #[test]
    fn generated_config_is_valid_toml_with_key() {
        let text = generated_config_toml();
        let cfg: Config = toml::from_str(&text).expect("generated config parses");
        assert!(
            cfg.signing_key().is_ok(),
            "generated config must contain a usable private key"
        );
        assert_eq!(cfg.if_name, "none");
        assert_eq!(cfg.admin_listen, "none");
    }

    /// Regression: `peers_json` / `retry_peers_now` used to build their
    /// `tokio::time::timeout` *outside* `block_on`, which calls
    /// `Handle::current()` before any reactor exists and panics with
    /// "no reactor running". Called on a JNI (non-runtime) thread this panicked
    /// out of `extern "system"` and aborted the app. Run both from a plain std
    /// thread, with and without a live node, and require valid JSON / no panic.
    #[test]
    fn peers_json_and_retry_peers_now_from_non_runtime_thread() {
        let handle = std::thread::spawn(|| {
            // No node: neutral `[]`, still valid JSON.
            let without_node = peers_json();
            assert_eq!(without_node, "[]");
            assert!(
                serde_json::from_str::<serde_json::Value>(&without_node).is_ok(),
                "empty peers must be valid JSON"
            );

            // Real node started through the JNI-facing path, no peers.
            start_node(generated_config_toml()).expect("node starts");
            assert!(RUNNING.load(Ordering::SeqCst));

            let with_node = peers_json();
            let parsed: serde_json::Value =
                serde_json::from_str(&with_node).expect("peers_json must return valid JSON");
            assert!(parsed.is_array(), "peers JSON must be an array");

            // Must not panic now that a node is running (the buggy order
            // panicked here even with the runtime existing, from this thread).
            retry_peers_now();

            stop_current();
            assert!(!RUNNING.load(Ordering::SeqCst));
        });
        handle.join().expect("non-runtime thread must not panic");
    }

    // -----------------------------------------------------------------------
    // end-to-end: two real nodes, two netstacks, real SOCKS5 client
    // -----------------------------------------------------------------------

    use crate::netstack::Netstack;
    use crate::socks::SocksServer;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    /// Build a node (core + RWC + netstack) with multicast off and no TUN,
    /// and pump the mesh packets into the netstack.
    async fn start_test_node(
        listen: Vec<String>,
        peers: Vec<String>,
    ) -> (Arc<Core>, Arc<ReadWriteCloser>, Arc<Netstack>) {
        let mut config = Config::generate();
        config.listen = listen;
        config.peers = peers;
        config.admin_listen = "none".to_string();
        config.if_name = "none".to_string();
        config.multicast_interfaces = Vec::new();

        let signing_key = config.signing_key().expect("fresh config has a key");
        let core = Core::new(signing_key, config);
        core.init_links().await;
        core.start().await;

        let rwc = ReadWriteCloser::new(core.clone(), core.mtu(), None);
        core.set_path_notify(rwc.clone());

        let ip = Ipv6Addr::from(core.address().0);
        let netstack = Netstack::new(rwc.clone(), ip, core.mtu() as usize);

        let reader_netstack = netstack.clone();
        let reader_rwc = rwc.clone();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 65535];
            loop {
                match reader_rwc.read(&mut buffer).await {
                    Ok(packet) => reader_netstack.inject(packet),
                    Err(_) => break,
                }
            }
        });

        (core, rwc, netstack)
    }

    fn free_tcp_port() -> u16 {
        let listener = std::net::TcpListener::bind("[::1]:0").expect("bind probe");
        listener.local_addr().expect("probe addr").port()
    }

    fn free_udp_port() -> u16 {
        let sock = std::net::UdpSocket::bind("[::1]:0").expect("bind probe");
        sock.local_addr().expect("probe addr").port()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn socks_connect_roundtrip_through_mesh() {
        let outcome = tokio::time::timeout(Duration::from_secs(60), async {
            let listen_port = free_tcp_port();
            let (core_a, _rwc_a, netstack_a) =
                start_test_node(vec![format!("tcp://[::1]:{}", listen_port)], Vec::new()).await;
            let (core_b, _rwc_b, netstack_b) =
                start_test_node(Vec::new(), vec![format!("tcp://[::1]:{}", listen_port)]).await;

            // Wait for the ironwood session to come up so the key store is
            // populated before the first mesh packet is written.
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            loop {
                if core_b.get_peers().await.iter().any(|p| p.up) {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "peering never came up"
                );
                tokio::time::sleep(Duration::from_millis(200)).await;
            }

            // Echo server on B's stack.
            let echo_port = 7777u16;
            let mut listener = netstack_b.listen_tcp(echo_port).await.expect("listen");
            tokio::spawn(async move {
                if let Some(mut conn) = listener.accept().await {
                    let mut buffer = vec![0u8; 16 * 1024];
                    loop {
                        match conn.read(&mut buffer).await {
                            Ok(0) => break,
                            Ok(n) => {
                                if conn.write(&buffer[..n]).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            });

            // SOCKS5 server on A.
            let socks = SocksServer::start("127.0.0.1:0".parse().unwrap(), netstack_a.clone())
                .await
                .expect("socks start");
            let socks_addr = socks.local_addr();

            // SOCKS5 client: negotiate no-auth and CONNECT to B's mesh address.
            let mut client = TcpStream::connect(socks_addr).await.expect("socks connect");
            client.write_all(&[5, 1, 0]).await.expect("greeting");
            let mut selection = [0u8; 2];
            client
                .read_exact(&mut selection)
                .await
                .expect("method reply");
            assert_eq!(selection, [5, 0], "server should pick no-auth");

            let b_address = Ipv6Addr::from(core_b.address().0);
            let mut request = vec![5, 1, 0, 4];
            request.extend_from_slice(&b_address.octets());
            request.extend_from_slice(&echo_port.to_be_bytes());
            client.write_all(&request).await.expect("request");
            let mut response = [0u8; 22];
            client
                .read_exact(&mut response)
                .await
                .expect("connect reply");
            assert_eq!(
                response[1], 0,
                "CONNECT must succeed, got {:#x}",
                response[1]
            );

            // 100 KiB in, exactly the same 100 KiB back. Write and read
            // concurrently so the two 64 KiB socket buffers cannot deadlock.
            const TOTAL: usize = 100 * 1024;
            let data: Vec<u8> = (0..TOTAL).map(|i| (i.wrapping_mul(31) + 7) as u8).collect();
            let (mut client_read, mut client_write) = client.into_split();
            let outgoing = data.clone();
            let writer = tokio::spawn(async move {
                client_write.write_all(&outgoing).await.expect("client write");
                client_write.shutdown().await.expect("client shutdown");
            });
            let mut received = vec![0u8; TOTAL];
            client_read
                .read_exact(&mut received)
                .await
                .expect("client read");
            writer.await.expect("writer task");
            assert_eq!(received, data, "echoed bytes must match exactly");

            socks.shutdown();
            netstack_a.shutdown();
            netstack_b.shutdown();
            let _ = core_a.close().await;
            let _ = core_b.close().await;
        })
        .await;

        assert!(outcome.is_ok(), "e2e test timed out after 60s");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_gateway_roundtrip_through_mesh() {
        let outcome = tokio::time::timeout(Duration::from_secs(90), async {
            let listen_port = free_tcp_port();
            let (core_a, _rwc_a, netstack_a) =
                start_test_node(vec![format!("tcp://[::1]:{}", listen_port)], Vec::new()).await;
            let (core_b, _rwc_b, netstack_b) =
                start_test_node(Vec::new(), vec![format!("tcp://[::1]:{}", listen_port)]).await;

            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            loop {
                if core_b.get_peers().await.iter().any(|p| p.up) {
                    break;
                }
                assert!(std::time::Instant::now() < deadline, "peering never came up");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }

            // Echo server on B's mesh port 5354, recording the sources seen.
            let mut echo = netstack_b.udp_bind(5354).await.expect("mesh udp bind");
            let seen: Arc<Mutex<Vec<std::net::SocketAddrV6>>> = Arc::new(Mutex::new(Vec::new()));
            let seen_echo = seen.clone();
            tokio::spawn(async move {
                loop {
                    match echo.recv_from().await {
                        Ok((data, src)) => {
                            seen_echo.lock().unwrap().push(src);
                            let _ = echo.send_to(&data, src).await;
                        }
                        Err(_) => break,
                    }
                }
            });

            // Gateway on A: local socket on [::1], fixed mesh port 5354.
            let gateway = crate::udpgw::start_gateway(
                format!("[::1]:{}", free_udp_port()).parse().unwrap(),
                netstack_a.clone(),
                5354,
            )
            .await
            .expect("gateway start");

            let b_address = Ipv6Addr::from(core_b.address().0);
            let a_address = Ipv6Addr::from(core_a.address().0);
            let client = tokio::net::UdpSocket::bind("[::1]:0")
                .await
                .expect("client bind");
            let mut buf = [0u8; 512];

            // UDP has no retransmit: unlike the TCP tests (saved by SYN
            // retries), a datagram sent before the key store is populated is
            // dropped for good. Warm the path up with a probe until it answers.
            let warmup_deadline = std::time::Instant::now() + Duration::from_secs(20);
            loop {
                let probe = crate::udpgw::build_udp_datagram(b_address, 5354, b"warmup");
                let _ = client.send_to(&probe, gateway.local_addr()).await;
                if let Ok(Ok(_)) =
                    tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut buf)).await
                {
                    break;
                }
                assert!(
                    std::time::Instant::now() < warmup_deadline,
                    "mesh UDP path never became ready"
                );
            }
            seen.lock().unwrap().clear();

            for i in 0..3u8 {
                let payload = vec![i, i.wrapping_add(1), i.wrapping_add(2)];
                let datagram = crate::udpgw::build_udp_datagram(b_address, 5354, &payload);
                client
                    .send_to(&datagram, gateway.local_addr())
                    .await
                    .expect("client send");
                let (n, _) = tokio::time::timeout(Duration::from_secs(10), client.recv_from(&mut buf))
                    .await
                    .expect("gateway reply timeout")
                    .expect("gateway reply");
                let (src, sport, data) =
                    crate::udpgw::parse_udp_request(&buf[..n]).expect("parse reply");
                assert_eq!(src, b_address, "reply source must be B");
                assert_eq!(sport, 5354, "reply source port must be 5354");
                assert_eq!(data, &payload[..], "payload must round-trip");
            }

            // On B the source must be A's address and the fixed port 5354.
            let sources = seen.lock().unwrap().clone();
            assert!(sources.len() >= 3, "B must have seen all three datagrams");
            for src in &sources {
                assert_eq!(*src.ip(), a_address, "source address must be A");
                assert_eq!(src.port(), 5354, "source port must be the fixed 5354");
            }

            gateway.shutdown();
            netstack_a.shutdown();
            netstack_b.shutdown();
            let _ = core_a.close().await;
            let _ = core_b.close().await;
        })
        .await;

        assert!(outcome.is_ok(), "gateway e2e test timed out after 90s");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn socks_udp_associate_roundtrip() {
        let outcome = tokio::time::timeout(Duration::from_secs(90), async {
            let listen_port = free_tcp_port();
            let (core_a, _rwc_a, netstack_a) =
                start_test_node(vec![format!("tcp://[::1]:{}", listen_port)], Vec::new()).await;
            let (core_b, _rwc_b, netstack_b) =
                start_test_node(Vec::new(), vec![format!("tcp://[::1]:{}", listen_port)]).await;

            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            loop {
                if core_b.get_peers().await.iter().any(|p| p.up) {
                    break;
                }
                assert!(std::time::Instant::now() < deadline, "peering never came up");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }

            // Echo server on B's mesh port 7778.
            let mut echo = netstack_b.udp_bind(7778).await.expect("mesh udp bind");
            tokio::spawn(async move {
                while let Ok((data, src)) = echo.recv_from().await {
                    let _ = echo.send_to(&data, src).await;
                }
            });

            let socks = SocksServer::start("127.0.0.1:0".parse().unwrap(), netstack_a.clone())
                .await
                .expect("socks start");
            let mut client = TcpStream::connect(socks.local_addr())
                .await
                .expect("socks connect");
            client.write_all(&[5, 1, 0]).await.expect("greeting");
            let mut selection = [0u8; 2];
            client.read_exact(&mut selection).await.expect("method reply");
            assert_eq!(selection, [5, 0]);

            // UDP ASSOCIATE with an unspecified IPv6 address.
            let mut request = vec![5, 3, 0, 4];
            request.extend_from_slice(&[0u8; 16]);
            request.extend_from_slice(&[0, 0]);
            client.write_all(&request).await.expect("associate request");
            let mut head = [0u8; 4];
            client.read_exact(&mut head).await.expect("associate reply head");
            assert_eq!(head[0], 5);
            assert_eq!(head[1], 0, "UDP ASSOCIATE must succeed");
            let rest_len = match head[3] {
                1 => 4 + 2,
                4 => 16 + 2,
                other => panic!("unexpected ATYP {:#x}", other),
            };
            let mut rest = vec![0u8; rest_len];
            client.read_exact(&mut rest).await.expect("associate reply body");
            let bnd = match head[3] {
                1 => SocketAddr::new(
                    IpAddr::V4(std::net::Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3])),
                    u16::from_be_bytes([rest[4], rest[5]]),
                ),
                4 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&rest[..16]);
                    SocketAddr::new(
                        IpAddr::V6(Ipv6Addr::from(octets)),
                        u16::from_be_bytes([rest[16], rest[17]]),
                    )
                }
                _ => unreachable!(),
            };

            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("client udp bind");
            let b_address = Ipv6Addr::from(core_b.address().0);
            let mut buf = [0u8; 512];

            // Warm up the mesh path (see the gateway test).
            let warmup_deadline = std::time::Instant::now() + Duration::from_secs(20);
            loop {
                let probe = crate::udpgw::build_udp_datagram(b_address, 7778, b"warmup");
                let _ = udp.send_to(&probe, bnd).await;
                if let Ok(Ok(_)) =
                    tokio::time::timeout(Duration::from_secs(1), udp.recv_from(&mut buf)).await
                {
                    break;
                }
                assert!(
                    std::time::Instant::now() < warmup_deadline,
                    "mesh UDP path never became ready"
                );
            }
            while udp.try_recv_from(&mut buf).is_ok() {}

            let payload = b"association";
            let datagram = crate::udpgw::build_udp_datagram(b_address, 7778, payload);
            udp.send_to(&datagram, bnd).await.expect("udp send");
            let (n, _) = tokio::time::timeout(Duration::from_secs(10), udp.recv_from(&mut buf))
                .await
                .expect("association reply timeout")
                .expect("association reply");
            let (src, sport, data) =
                crate::udpgw::parse_udp_request(&buf[..n]).expect("parse reply");
            assert_eq!(src, b_address, "reply source must be B");
            assert_eq!(sport, 7778, "reply source port must be the echo port");
            assert_eq!(data, payload, "payload must round-trip");

            drop(client);
            socks.shutdown();
            netstack_a.shutdown();
            netstack_b.shutdown();
            let _ = core_a.close().await;
            let _ = core_b.close().await;
        })
        .await;

        assert!(outcome.is_ok(), "associate e2e test timed out after 90s");
    }

    // -----------------------------------------------------------------------
    // direct Internet gateway (no VPN on the process' own sockets)
    // -----------------------------------------------------------------------

    /// Accept connections on `listener` and echo every byte back, one task per
    /// connection, until the listener dies.
    async fn echo_accept_loop(listener: tokio::net::TcpListener) {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 16 * 1024];
                loop {
                    match conn.read(&mut buffer).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if conn.write_all(&buffer[..n]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    }

    /// SOCKS5 CONNECT with the raw `request` (header + address + port), then
    /// echo `total` bytes and require an exact round-trip.
    async fn socks_connect_echo_roundtrip(socks: SocketAddr, request: Vec<u8>, total: usize) {
        let mut client = TcpStream::connect(socks).await.expect("socks connect");
        client.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut selection = [0u8; 2];
        client.read_exact(&mut selection).await.expect("method reply");
        assert_eq!(selection, [5, 0]);
        client.write_all(&request).await.expect("connect request");

        let mut head = [0u8; 4];
        client.read_exact(&mut head).await.expect("connect reply head");
        assert_eq!(head[0], 5);
        assert_eq!(head[1], 0, "CONNECT must succeed, got {:#x}", head[1]);
        let body_len = match head[3] {
            1 => 6,
            4 => 18,
            other => panic!("unexpected ATYP {:#x}", other),
        };
        let mut body = vec![0u8; body_len];
        client.read_exact(&mut body).await.expect("connect reply body");

        let data: Vec<u8> = (0..total).map(|i| (i.wrapping_mul(31) + 7) as u8).collect();
        let (mut reader, mut writer) = client.into_split();
        let outgoing = data.clone();
        let writer_task = tokio::spawn(async move {
            writer.write_all(&outgoing).await.expect("client write");
            writer.shutdown().await.expect("client shutdown");
        });
        let mut received = vec![0u8; total];
        reader.read_exact(&mut received).await.expect("client read");
        writer_task.await.expect("writer task");
        assert_eq!(received, data, "echoed bytes must match exactly");
    }

    /// CONNECT to a local IPv4 echo server and to the same server through the
    /// system resolver (`localhost`), both direct, with a 10 KiB round-trip.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn socks_connect_direct_ipv4_and_name() {
        let outcome = tokio::time::timeout(Duration::from_secs(30), async {
            // Local TCP echo server bound on both loopback families, so the
            // `localhost` name reaches a listening socket whichever address the
            // resolver yields first.
            let echo4 = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("echo bind v4");
            let port = echo4.local_addr().expect("echo addr").port();
            let echo6 = tokio::net::TcpListener::bind(("::1", port)).await.ok();
            tokio::spawn(echo_accept_loop(echo4));
            if let Some(echo6) = echo6 {
                tokio::spawn(echo_accept_loop(echo6));
            }

            let (core, _rwc, netstack) = start_test_node(Vec::new(), Vec::new()).await;
            let socks = SocksServer::start("127.0.0.1:0".parse().unwrap(), netstack.clone())
                .await
                .expect("socks start");

            // CONNECT by IPv4 literal: direct.
            let mut request = vec![5, 1, 0, 1];
            request.extend_from_slice(&[127, 0, 0, 1]);
            request.extend_from_slice(&port.to_be_bytes());
            socks_connect_echo_roundtrip(socks.local_addr(), request, 10 * 1024).await;

            // CONNECT by out-of-zone name: system resolution then direct.
            let name = b"localhost";
            let mut request = vec![5, 1, 0, 3, name.len() as u8];
            request.extend_from_slice(name);
            request.extend_from_slice(&port.to_be_bytes());
            socks_connect_echo_roundtrip(socks.local_addr(), request, 10 * 1024).await;

            socks.shutdown();
            netstack.shutdown();
            let _ = core.close().await;
        })
        .await;

        assert!(outcome.is_ok(), "direct CONNECT e2e test timed out after 30s");
    }

    /// UDP ASSOCIATE to a local IPv4 UDP echo server: the reply must carry the
    /// real source address/port in its header and the same payload.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn socks_udp_associate_direct_roundtrip() {
        let outcome = tokio::time::timeout(Duration::from_secs(30), async {
            let echo = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("udp echo bind");
            let echo_addr = echo.local_addr().expect("udp echo addr");
            let echo_ip = match echo_addr.ip() {
                IpAddr::V4(ip) => ip,
                IpAddr::V6(_) => panic!("echo must be IPv4"),
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                    let _ = echo.send_to(&buf[..n], peer).await;
                }
            });

            let (core, _rwc, netstack) = start_test_node(Vec::new(), Vec::new()).await;
            let socks = SocksServer::start("127.0.0.1:0".parse().unwrap(), netstack.clone())
                .await
                .expect("socks start");

            // Negotiate, then UDP ASSOCIATE with an unspecified IPv6 address.
            let mut client = TcpStream::connect(socks.local_addr())
                .await
                .expect("socks connect");
            client.write_all(&[5, 1, 0]).await.expect("greeting");
            let mut selection = [0u8; 2];
            client.read_exact(&mut selection).await.expect("method reply");
            assert_eq!(selection, [5, 0]);
            let mut request = vec![5, 3, 0, 4];
            request.extend_from_slice(&[0u8; 16]);
            request.extend_from_slice(&[0, 0]);
            client.write_all(&request).await.expect("associate request");

            let mut head = [0u8; 4];
            client.read_exact(&mut head).await.expect("associate reply head");
            assert_eq!(head[1], 0, "UDP ASSOCIATE must succeed");
            let rest_len = match head[3] {
                1 => 6,
                4 => 18,
                other => panic!("unexpected ATYP {:#x}", other),
            };
            let mut rest = vec![0u8; rest_len];
            client.read_exact(&mut rest).await.expect("associate reply body");
            let bnd = match head[3] {
                1 => SocketAddr::new(
                    IpAddr::V4(std::net::Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3])),
                    u16::from_be_bytes([rest[4], rest[5]]),
                ),
                4 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&rest[..16]);
                    SocketAddr::new(
                        IpAddr::V6(Ipv6Addr::from(octets)),
                        u16::from_be_bytes([rest[16], rest[17]]),
                    )
                }
                _ => unreachable!(),
            };

            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("client udp bind");
            let payload = b"direct-udp";
            let mut datagram = vec![0, 0, 0, 1];
            datagram.extend_from_slice(&echo_ip.octets());
            datagram.extend_from_slice(&echo_addr.port().to_be_bytes());
            datagram.extend_from_slice(payload);
            udp.send_to(&datagram, bnd).await.expect("udp send");

            let mut buf = [0u8; 2048];
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
                .await
                .expect("direct udp reply timeout")
                .expect("direct udp reply");
            assert_eq!(&buf[..4], &[0, 0, 0, 1], "reply must carry an IPv4 source");
            assert_eq!(&buf[4..8], &echo_ip.octets());
            assert_eq!(
                u16::from_be_bytes([buf[8], buf[9]]),
                echo_addr.port(),
                "reply must carry the echo port"
            );
            assert_eq!(&buf[10..n], payload, "payload must round-trip");

            drop(client);
            socks.shutdown();
            netstack.shutdown();
            let _ = core.close().await;
        })
        .await;

        assert!(
            outcome.is_ok(),
            "direct UDP ASSOCIATE e2e test timed out after 30s"
        );
    }

    /// Minimal uncompressed DNS query (IN class) for `name`.
    fn dns_query(name: &str, qtype: u16) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out
    }

    /// A minimal positive AAAA response for `name` (question echoed, one
    /// compressed answer). `parse_first_aaaa` ignores the transaction ID, so
    /// no need to track it.
    fn aaaa_response(name: &str, ip: Ipv6Addr) -> Vec<u8> {
        let mut resp = dns_query(name, 28);
        resp[2] = 0x81; // QR = 1
        resp[3] = 0x80; // RA
        resp[6] = 0;
        resp[7] = 1; // ANCOUNT = 1
        resp.extend_from_slice(&[0xC0, 0x0C]); // name -> question at offset 12
        resp.extend_from_slice(&28u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&[0, 0, 0, 60]); // TTL
        resp.extend_from_slice(&16u16.to_be_bytes());
        resp.extend_from_slice(&ip.octets());
        resp
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn socks_connect_by_name_through_dhtdns() {
        let outcome = tokio::time::timeout(Duration::from_secs(90), async {
            let listen_port = free_tcp_port();
            let (core_a, _rwc_a, netstack_a) =
                start_test_node(vec![format!("tcp://[::1]:{}", listen_port)], Vec::new()).await;
            let (core_b, _rwc_b, netstack_b) =
                start_test_node(Vec::new(), vec![format!("tcp://[::1]:{}", listen_port)]).await;

            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            loop {
                if core_b.get_peers().await.iter().any(|p| p.up) {
                    break;
                }
                assert!(std::time::Instant::now() < deadline, "peering never came up");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }

            // TCP echo server on B.
            let echo_port = 7777u16;
            let mut listener = netstack_b.listen_tcp(echo_port).await.expect("listen");
            tokio::spawn(async move {
                if let Some(mut conn) = listener.accept().await {
                    let mut buffer = vec![0u8; 4096];
                    while let Ok(n) = conn.read(&mut buffer).await {
                        if n == 0 || conn.write(&buffer[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            });

            // Fake dhtdns answering "peron.y" with B's mesh address.
            let b_address = Ipv6Addr::from(core_b.address().0);
            let dhtdns = tokio::net::UdpSocket::bind("[::1]:0")
                .await
                .expect("dhtdns bind");
            let dhtdns_addr = dhtdns.local_addr().expect("dhtdns addr");
            let response = aaaa_response("peron.y", b_address);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((_n, peer)) = dhtdns.recv_from(&mut buf).await {
                    let _ = dhtdns.send_to(&response, peer).await;
                }
            });
            *crate::dns_relay::RELAY.lock().unwrap() = Some(crate::dns_relay::RelayConfig {
                addr: None,
                zone: "y".to_string(),
                dhtdns: dhtdns_addr,
                upstreams: Vec::new(),
            });

            let socks = SocksServer::start("127.0.0.1:0".parse().unwrap(), netstack_a.clone())
                .await
                .expect("socks start");
            let mut client = TcpStream::connect(socks.local_addr())
                .await
                .expect("socks connect");
            client.write_all(&[5, 1, 0]).await.expect("greeting");
            let mut selection = [0u8; 2];
            client.read_exact(&mut selection).await.expect("method reply");
            assert_eq!(selection, [5, 0]);

            // CONNECT by name: "peron.y" is in the zone, resolved via dhtdns.
            let mut request = vec![5, 1, 0, 3, 7];
            request.extend_from_slice(b"peron.y");
            request.extend_from_slice(&echo_port.to_be_bytes());
            client.write_all(&request).await.expect("connect request");
            let mut response = [0u8; 22];
            client
                .read_exact(&mut response)
                .await
                .expect("connect reply");
            assert_eq!(
                response[1], 0,
                "CONNECT by name must succeed, got {:#x}",
                response[1]
            );

            client.write_all(b"hello").await.expect("client write");
            let mut echoed = [0u8; 5];
            client
                .read_exact(&mut echoed)
                .await
                .expect("client read");
            assert_eq!(&echoed, b"hello", "echoed bytes must match");

            drop(client);
            crate::dns_relay::clear();
            socks.shutdown();
            netstack_a.shutdown();
            netstack_b.shutdown();
            let _ = core_a.close().await;
            let _ = core_b.close().await;
        })
        .await;

        assert!(outcome.is_ok(), "connect-by-name e2e test timed out after 90s");
    }

    /// Fake UDP resolver that answers every query with fixed `answer`.
    async fn fake_resolver(answer: Vec<u8>) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let sock = tokio::net::UdpSocket::bind("[::1]:0").await.expect("fake bind");
        let addr = sock.local_addr().expect("fake addr");
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((_n, peer)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&answer, peer).await;
            }
        });
        (addr, task)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_listener_zone_and_upstream() {
        // dhtdns answers in-zone names...
        let in_zone = vec![0xAA, 0xBB, 0xCC];
        let (dhtdns, dhtdns_task) = fake_resolver(in_zone.clone()).await;
        // ...and a separate upstream answers out-of-zone names.
        let out_zone = vec![0x11, 0x22, 0x33];
        let (upstream, upstream_task) = fake_resolver(out_zone.clone()).await;

        let cfg = crate::dns_relay::RelayConfig {
            addr: None,
            zone: "y".to_string(),
            dhtdns,
            upstreams: vec![upstream],
        };
        let listener = crate::dns_relay::start_dns_listener("[::1]:0".parse().unwrap(), cfg)
            .await
            .expect("listener start");
        let client = tokio::net::UdpSocket::bind("[::1]:0").await.expect("client bind");
        let mut buf = [0u8; 4096];

        let query = dns_query("x.y", 1);
        client
            .send_to(&query, listener.local_addr())
            .await
            .expect("send in-zone");
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("in-zone timeout")
            .expect("in-zone recv");
        assert_eq!(&buf[..n], &in_zone[..], "in-zone answer must come from dhtdns");

        let query = dns_query("example.com", 1);
        client
            .send_to(&query, listener.local_addr())
            .await
            .expect("send out-of-zone");
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("out-of-zone timeout")
            .expect("out-of-zone recv");
        assert_eq!(&buf[..n], &out_zone[..], "out-of-zone answer must come from upstream");

        listener.shutdown();
        dhtdns_task.abort();
        upstream_task.abort();
    }
}