package eu.neilalexander.yggdrasil

object NativeBridge {
    init {
        System.loadLibrary("yggdrasil_mobile")
    }

    external fun start(configToml: String): Boolean
    external fun sendBuffer(buf: ByteArray, length: Int): Boolean
    external fun recvBuffer(buf: ByteArray): Int
    external fun stop()
    external fun retryPeersNow()
    external fun startSocks(listenAddr: String): Boolean
    external fun stopSocks()
    external fun socksAddress(): String
    external fun getPeersJSON(): String
    external fun getAddress(): String
    external fun getSubnet(): String
    external fun getDnsRelayAddress(): String
    external fun setDnsRelay(zone: String, dhtdnsPort: Int, upstreams: String): Boolean
    external fun clearDnsRelay()
    external fun startDnsListener(listen: String, zone: String, dhtdnsPort: Int, upstreams: String): Boolean
    external fun stopDnsListener()
    external fun startUdpGateway(local: String, meshPort: Int): Boolean
    external fun stopUdpGateway()
    external fun generateConfig(): String
    external fun getVersion(): String
}