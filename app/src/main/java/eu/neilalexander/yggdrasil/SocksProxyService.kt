package eu.neilalexander.yggdrasil

import android.app.Notification
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.wifi.WifiManager
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.edit
import androidx.preference.PreferenceManager
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean

const val KEY_SOCKS_ENABLED = "socks_enabled"
const val KEY_SOCKS_PORT = "socks_port"
const val DEFAULT_SOCKS_PORT = "1080"

/**
 * Single entry point used by both MainActivity and SettingsActivity to turn the
 * SOCKS5 mode on or off. The VPN and SOCKS modes share the same node config
 * (and keys), so starting one stops the other to avoid two nodes running with
 * the same identity.
 */
fun setSocksProxyEnabled(context: Context, enabled: Boolean) {
    val preferences = PreferenceManager.getDefaultSharedPreferences(context)
    preferences.edit(commit = true) { putBoolean(KEY_SOCKS_ENABLED, enabled) }
    if (enabled) {
        if (preferences.getBoolean(PREF_KEY_ENABLED, false)) {
            val vpnIntent = Intent(context, PacketTunnelProvider::class.java)
            vpnIntent.action = PacketTunnelProvider.ACTION_STOP
            startServiceSafely(context, vpnIntent)
            preferences.edit(commit = true) { putBoolean(PREF_KEY_ENABLED, false) }
        }
        SocksProxyService.start(context)
    } else {
        SocksProxyService.stop(context)
    }
}

private const val TAG = "SocksProxyService"
private const val SOCKS_NOTIFICATION_ID = 1001

/**
 * Runs the Yggdrasil node as a local SOCKS5 proxy on 127.0.0.1:<port> without
 * using VpnService, mirroring the config/lifecycle of PacketTunnelProvider.
 * This allows a regular VPN (e.g. RethinkDNS) to stay active while individual
 * apps point their SOCKS5 proxy setting at Yggdrasil.
 */
class SocksProxyService : Service() {
    companion object {
        const val ACTION_START = "eu.neilalexander.yggdrasil.SocksProxyService.START"
        const val ACTION_STOP = "eu.neilalexander.yggdrasil.SocksProxyService.STOP"

        fun start(context: Context) {
            val intent = Intent(context, SocksProxyService::class.java)
            intent.action = ACTION_START
            startServiceSafely(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, SocksProxyService::class.java)
            intent.action = ACTION_STOP
            startServiceSafely(context, intent)
        }
    }

    private val started = AtomicBoolean(false)

    private lateinit var config: ConfigurationProxy
    private var multicastLock: WifiManager.MulticastLock? = null

    @Volatile
    private var dhtdnsActive = false
    private var dhtdnsUpstreams: String? = null
    private var dhtdnsMonitorThread: Thread? = null

    override fun onCreate() {
        super.onCreate()
        config = ConfigurationProxy(applicationContext)
    }

    override fun onDestroy() {
        super.onDestroy()
        stopProxy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_STOP -> {
                stopProxy()
                START_NOT_STICKY
            }
            ACTION_START -> {
                startForeground(SOCKS_NOTIFICATION_ID, createNotification())
                startProxy()
                START_NOT_STICKY
            }
            else -> START_NOT_STICKY
        }
    }

    private fun startProxy() {
        if (!started.compareAndSet(false, true)) {
            return
        }

        NodeOwner.acquire(NodeOwner.Mode.SOCKS) { onEvicted() }

        val wifi = applicationContext.getSystemService(WIFI_SERVICE) as WifiManager
        multicastLock = wifi.createMulticastLock("Yggdrasil").apply {
            setReferenceCounted(false)
            acquire()
        }

        val preferences = PreferenceManager.getDefaultSharedPreferences(this.baseContext)
        val port = preferences.getString(KEY_SOCKS_PORT, DEFAULT_SOCKS_PORT)
            ?.toIntOrNull()
            ?.takeIf { it in 1..65535 }
            ?: DEFAULT_SOCKS_PORT.toInt()

        try {
            // Copy before masking: getJSON() returns the live object, and
            // mutating it would persist the masked key back to yggdrasil.conf.
            val logConfig = JSONObject(config.getJSON().toString())
            logConfig.put("PrivateKey", "<masqué>")
            Log.d(TAG, logConfig.toString())
            NativeBridge.start(config.getToml())
            val socksStarted = NativeBridge.startSocks("127.0.0.1:$port")
            if (!socksStarted) {
                Log.e(TAG, "Failed to start SOCKS5 listener on 127.0.0.1:$port")
                stopProxy()
                return
            }
            Log.i(TAG, "SOCKS5 proxy listening on ${NativeBridge.socksAddress()}")

            if (DhtdnsManager.isEnabled(this) &&
                DhtdnsManager.isAvailable(this) &&
                DhtdnsManager.validate(this) == null
            ) {
                val gatewayStarted = NativeBridge.startUdpGateway(
                    DhtdnsManager.DHTDNS_GATEWAY, DhtdnsManager.DHTDNS_MESH_PORT
                )
                Log.i(TAG, "startUdpGateway -> $gatewayStarted")
                val upstreams = DhtdnsManager.upstreamServers(this)
                val listenerStarted = NativeBridge.startDnsListener(
                    DhtdnsManager.SOCKS_DNS_LISTEN,
                    DhtdnsManager.zone(this),
                    DhtdnsManager.DHTDNS_DNS_PORT,
                    upstreams
                )
                Log.i(TAG, "startDnsListener -> $listenerStarted")
                if (gatewayStarted && listenerStarted) {
                    DhtdnsManager.start(this, NativeBridge.getAddress(), DhtdnsManager.DHTDNS_GATEWAY)
                    dhtdnsActive = true
                    dhtdnsUpstreams = upstreams
                    startDhtdnsMonitor()
                    Log.i(TAG, "dhtdns active in SOCKS mode (upstreams: $upstreams)")
                } else {
                    Log.e(TAG, "dhtdns not started in SOCKS mode (gateway=$gatewayStarted, listener=$listenerStarted)")
                    if (listenerStarted) {
                        NativeBridge.stopDnsListener()
                    }
                    if (gatewayStarted) {
                        NativeBridge.stopUdpGateway()
                    }
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start SOCKS5 proxy", e)
            stopProxy()
        }
    }

    private fun startDhtdnsMonitor() {
        dhtdnsMonitorThread = Thread {
            while (started.get() && dhtdnsActive) {
                try {
                    Thread.sleep(30000)
                } catch (_: InterruptedException) {
                    break
                }
                if (!started.get() || !dhtdnsActive) {
                    break
                }
                if (NativeBridge.socksAddress().isEmpty()) {
                    // node gone behind our back: do not pretend to be running
                    Log.w(TAG, "SOCKS5 node lost, stopping the proxy service")
                    android.os.Handler(android.os.Looper.getMainLooper()).post { stopProxy() }
                    break
                }
                val upstreams = DhtdnsManager.upstreamServers(this)
                if (upstreams != dhtdnsUpstreams) {
                    NativeBridge.stopDnsListener()
                    val restarted = NativeBridge.startDnsListener(
                        DhtdnsManager.SOCKS_DNS_LISTEN,
                        DhtdnsManager.zone(this),
                        DhtdnsManager.DHTDNS_DNS_PORT,
                        upstreams
                    )
                    Log.i(TAG, "Updated dhtdns upstreams: $upstreams (listener restarted: $restarted)")
                    if (restarted) {
                        dhtdnsUpstreams = upstreams
                    }
                }
            }
        }
        dhtdnsMonitorThread?.start()
    }

    private fun stopProxy(evicted: Boolean = false) {
        if (!started.compareAndSet(true, false)) {
            return
        }
        // evicted: the VPN mode took the node over; leave node and dhtdns alone
        val ownsNode = !evicted && NodeOwner.release(NodeOwner.Mode.SOCKS)
        dhtdnsMonitorThread?.interrupt()
        dhtdnsMonitorThread = null
        if (dhtdnsActive) {
            if (ownsNode) {
                DhtdnsManager.stop()
                NativeBridge.stopDnsListener()
                NativeBridge.stopUdpGateway()
            }
            dhtdnsActive = false
            dhtdnsUpstreams = null
        }
        if (ownsNode) {
            try {
                NativeBridge.stopSocks()
            } catch (e: Exception) {
                Log.e(TAG, "Failed to stop SOCKS5 proxy", e)
            }
            NativeBridge.stop()
        }
        multicastLock?.release()
        multicastLock = null
        stopForeground(true)
        stopSelf()
    }

    /** The VPN mode took the shared node over: switch the SOCKS mode off. */
    private fun onEvicted() {
        Log.w(TAG, "VPN mode started: stopping SOCKS5 proxy")
        PreferenceManager.getDefaultSharedPreferences(this).edit(commit = true) {
            putBoolean(KEY_SOCKS_ENABLED, false)
        }
        stopProxy(evicted = true)
    }

    private fun createNotification(): Notification {
        createNotificationChannels(this)
        val intent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
        }
        val pendingIntent = android.app.PendingIntent.getActivity(
            this, 0, intent,
            android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, MAIN_CHANNEL_ID)
            .setShowWhen(false)
            .setContentTitle(getText(R.string.socks_notification_title))
            .setContentText(getText(R.string.socks_notification_text))
            .setSmallIcon(R.drawable.ic_tile_icon)
            .setContentIntent(pendingIntent)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .build()
    }
}
