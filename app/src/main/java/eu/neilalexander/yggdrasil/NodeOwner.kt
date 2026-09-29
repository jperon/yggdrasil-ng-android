package eu.neilalexander.yggdrasil

/**
 * The VPN (PacketTunnelProvider) and SOCKS (SocksProxyService) modes share a
 * single native node (NativeBridge) and a single dhtdns process
 * (DhtdnsManager). NativeBridge.start() silently replaces a running node, so
 * a mode takes ownership before starting the node (evicting the other mode
 * first) and only tears the node down while it still owns it.
 */
object NodeOwner {
    enum class Mode { VPN, SOCKS }

    private var owner: Mode? = null
    private val evictors = HashMap<Mode, () -> Unit>()

    /** Take ownership for [mode]; the previous owner, if any, is evicted first. */
    fun acquire(mode: Mode, onEvicted: () -> Unit) {
        val evict: (() -> Unit)?
        synchronized(this) {
            val previous = owner
            evict = if (previous != null && previous != mode) evictors.remove(previous) else null
            owner = mode
            evictors[mode] = onEvicted
        }
        // outside the lock: the evicted service tears down its own state
        evict?.invoke()
    }

    /** Give up ownership; true when [mode] still owned the node (caller stops it). */
    @Synchronized
    fun release(mode: Mode): Boolean {
        if (owner != mode) return false
        owner = null
        evictors.remove(mode)
        return true
    }
}
