package eu.neilalexander.yggdrasil

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.util.Log
import androidx.preference.PreferenceManager
import java.io.BufferedReader
import java.io.File
import java.util.ArrayDeque
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

const val KEY_DHTDNS_ENABLED = "dhtdns_enabled"
const val KEY_DHTDNS_NAME = "dhtdns_name"
const val KEY_DHTDNS_PSK = "dhtdns_psk"
const val KEY_DHTDNS_PEERS = "dhtdns_peers"
const val KEY_DHTDNS_ZONE = "dhtdns_zone"
const val KEY_DHTDNS_RELAY = "dhtdns_relay"

object DhtdnsManager {
    private const val TAG = "dhtdns"

    const val DHTDNS_DNS_PORT = 8053
    const val DHTDNS_GATEWAY = "[::1]:5355"
    const val DHTDNS_MESH_PORT = 5354
    // Pas 5353, qui est le port mDNS du système.
    const val SOCKS_DNS_LISTEN = "127.0.0.1:5553"

    private val NAME_RE = Regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
    private val PSK_RE = Regex("^[0-9a-fA-F]{64}$")
    private val PEER_RE = Regex("^\\[[0-9a-fA-F:]+\\]:[0-9]{1,5}$")

    private const val DEFAULT_UPSTREAMS = "9.9.9.9,1.1.1.1"
    private const val MAX_LOG_LINES = 100
    private const val RESTART_DELAY_MS = 5000L

    private val running = AtomicBoolean(false)

    @Volatile
    private var process: Process? = null

    @Volatile
    private var generation = 0

    private var restartThread: Thread? = null

    private val logLines = ArrayDeque<String>()

    private fun preferences(context: Context) =
        PreferenceManager.getDefaultSharedPreferences(context.applicationContext)

    fun isEnabled(context: Context): Boolean =
        preferences(context).getBoolean(KEY_DHTDNS_ENABLED, false)

    fun name(context: Context): String =
        preferences(context).getString(KEY_DHTDNS_NAME, "") ?: ""

    fun zone(context: Context): String =
        preferences(context).getString(KEY_DHTDNS_ZONE, "y") ?: "y"

    fun psk(context: Context): String =
        preferences(context).getString(KEY_DHTDNS_PSK, "") ?: ""

    fun peers(context: Context): List<String> =
        (preferences(context).getString(KEY_DHTDNS_PEERS, "") ?: "")
            .lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() }

    fun binary(context: Context): File =
        File(context.applicationInfo.nativeLibraryDir, "libdhtdns.so")

    fun isAvailable(context: Context): Boolean = binary(context).exists()

    fun validate(context: Context): String? {
        if (!NAME_RE.matches(name(context))) {
            return context.getString(R.string.dhtdns_invalid_name)
        }
        if (!NAME_RE.matches(zone(context))) {
            return context.getString(R.string.dhtdns_invalid_zone)
        }
        if (!PSK_RE.matches(psk(context))) {
            return context.getString(R.string.dhtdns_invalid_psk)
        }
        peers(context).forEach { peer ->
            if (!PEER_RE.matches(peer)) {
                return context.getString(R.string.dhtdns_invalid_peer, peer)
            }
        }
        return null
    }

    fun writeConfig(context: Context, address: String, socksGateway: String? = null): File {
        val dir = File(context.filesDir, "dhtdns")
        val stateDir = File(dir, "state")
        stateDir.mkdirs()
        val cfg = File(dir, "config.toml")
        val peerList = peers(context).joinToString(", ") { "\"$it\"" }
        val listen = if (socksGateway != null) "::1" else "::"
        val socks5Udp = if (socksGateway != null) "socks5_udp = \"$socksGateway\"\n" else ""
        val text = "" +
            "[node]\n" +
            "name = \"${name(context)}\"\n" +
            "address = \"$address\"\n" +
            "listen = \"$listen\"\n" +
            socks5Udp +
            "port = $DHTDNS_MESH_PORT\n" +
            "state_dir = \"${stateDir.path}\"\n" +
            "id_file = \"${File(stateDir, "node.id").path}\"\n" +
            "\n" +
            "[group]\n" +
            "psk = \"${psk(context)}\"\n" +
            "peers = [ $peerList ]\n" +
            "\n" +
            "[dns]\n" +
            "listen = \"::1\"\n" +
            "port = $DHTDNS_DNS_PORT\n" +
            "zone = \"${zone(context)}\"\n" +
            "ttl = 300\n" +
            "\n" +
            "[host]\n" +
            "name = \"${name(context)}\"\n"
        cfg.writeText(text)
        return cfg
    }

    fun start(context: Context, address: String, socksGateway: String? = null) {
        val appContext = context.applicationContext
        if (!isEnabled(appContext) || !isAvailable(appContext) || validate(appContext) != null) {
            return
        }
        if (restartThread != null) {
            stop()
        }
        val cfg = writeConfig(appContext, address, socksGateway)
        generation++
        val gen = generation
        running.set(true)
        restartThread = thread(name = "dhtdns") {
            while (gen == generation) {
                var p: Process? = null
                try {
                    p = ProcessBuilder(binary(appContext).path, "run", "--config", cfg.path)
                        .directory(File(appContext.filesDir, "dhtdns"))
                        .redirectErrorStream(true)
                        .start()
                    process = p
                    if (gen != generation) {
                        p.destroy()
                        break
                    }
                    readOutput(p)
                    p.waitFor()
                } catch (e: Exception) {
                    Log.i(TAG, "dhtdns process error: $e")
                } finally {
                    if (process === p) {
                        process = null
                    }
                }
                if (gen != generation) {
                    break
                }
                try {
                    Thread.sleep(RESTART_DELAY_MS)
                } catch (_: InterruptedException) {
                    break
                }
            }
            if (gen == generation) {
                running.set(false)
            }
        }
    }

    private fun readOutput(p: Process) {
        try {
            val reader: BufferedReader = p.inputStream.bufferedReader()
            reader.use { r ->
                while (true) {
                    val line = r.readLine() ?: break
                    Log.i(TAG, line)
                    synchronized(logLines) {
                        logLines.addLast(line)
                        while (logLines.size > MAX_LOG_LINES) {
                            logLines.removeFirst()
                        }
                    }
                }
            }
        } catch (e: Exception) {
            Log.i(TAG, "dhtdns output error: $e")
        }
    }

    fun stop() {
        generation++
        restartThread?.interrupt()
        val p = process
        process = null
        if (p != null) {
            p.destroy()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                try {
                    if (!p.waitFor(2, TimeUnit.SECONDS)) {
                        p.destroyForcibly()
                    }
                } catch (_: InterruptedException) {
                    // Rien de plus : le processus est déjà détruit.
                }
            }
        }
        restartThread = null
        running.set(false)
    }

    fun isRunning(): Boolean = running.get() && process?.isAlive == true

    fun recentLog(): List<String> = synchronized(logLines) {
        logLines.toList()
    }

    fun upstreamServers(context: Context): String {
        val configured =
            preferences(context).getString(KEY_DNS_SERVERS, "") ?: ""
        if (configured.isNotEmpty()) {
            return configured
        }
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val servers = LinkedHashSet<String>()
        try {
            for (network in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(network) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    continue
                }
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    continue
                }
                val lp = cm.getLinkProperties(network) ?: continue
                for (address in lp.dnsServers) {
                    val host = address.hostAddress ?: continue
                    servers.add(host.substringBefore("%"))
                }
            }
        } catch (e: Exception) {
            Log.i(TAG, "Failed to enumerate underlying DNS servers: $e")
        }
        if (servers.isEmpty()) {
            return DEFAULT_UPSTREAMS
        }
        return servers.joinToString(",")
    }
}
