package eu.neilalexander.yggdrasil

import android.content.ClipData
import android.content.ClipboardManager
import android.content.SharedPreferences
import androidx.appcompat.app.AppCompatActivity
import android.os.Bundle
import android.widget.EditText
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.edit
import androidx.core.widget.doOnTextChanged
import androidx.preference.PreferenceManager

class DhtdnsActivity : AppCompatActivity() {
    private lateinit var preferences: SharedPreferences

    private lateinit var enabledSwitch: Switch
    private lateinit var nameEntry: EditText
    private lateinit var zoneEntry: EditText
    private lateinit var pskEntry: EditText
    private lateinit var peersEntry: EditText
    private lateinit var localEnabledSwitch: Switch
    private lateinit var localZoneEntry: EditText
    private lateinit var localPskEntry: EditText
    private lateinit var statusView: TextView
    private lateinit var logView: TextView
    private lateinit var socksHintView: TextView
    private lateinit var relayView: TextView
    private lateinit var relayHintView: TextView

    private val nameRe = Regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
    private val pskRe = Regex("^[0-9a-fA-F]{64}$")
    private val peerRe = Regex("^\\[[0-9a-fA-F:]+\\]:[0-9]{1,5}$")

    // « local » et « localhost » sont réservés à mDNS (RFC 6762) : un groupe de
    // ce nom entrerait en conflit avec la résolution locale du système.
    private fun isReservedZone(zone: String) = zone == "local" || zone == "localhost"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_dhtdns)

        preferences = PreferenceManager.getDefaultSharedPreferences(this.baseContext)

        enabledSwitch = findViewById(R.id.dhtdnsEnabled)
        nameEntry = findViewById(R.id.dhtdnsName)
        zoneEntry = findViewById(R.id.dhtdnsZone)
        pskEntry = findViewById(R.id.dhtdnsPsk)
        peersEntry = findViewById(R.id.dhtdnsPeers)
        localEnabledSwitch = findViewById(R.id.dhtdnsLocalEnabled)
        localZoneEntry = findViewById(R.id.dhtdnsLocalZone)
        localPskEntry = findViewById(R.id.dhtdnsLocalPsk)
        statusView = findViewById(R.id.dhtdnsStatus)
        logView = findViewById(R.id.dhtdnsLog)
        socksHintView = findViewById(R.id.dhtdnsSocksHint)
        relayView = findViewById(R.id.dhtdnsRelay)
        relayHintView = findViewById(R.id.dhtdnsRelayHint)

        val available = DhtdnsManager.isAvailable(this)

        nameEntry.setText(preferences.getString(KEY_DHTDNS_NAME, ""), TextView.BufferType.EDITABLE)
        zoneEntry.setText(preferences.getString(KEY_DHTDNS_ZONE, "y"), TextView.BufferType.EDITABLE)
        pskEntry.setText(preferences.getString(KEY_DHTDNS_PSK, ""), TextView.BufferType.EDITABLE)
        peersEntry.setText(preferences.getString(KEY_DHTDNS_PEERS, ""), TextView.BufferType.EDITABLE)
        enabledSwitch.isChecked = preferences.getBoolean(KEY_DHTDNS_ENABLED, false)
        localEnabledSwitch.isChecked = preferences.getBoolean(KEY_DHTDNS_LOCAL_ENABLED, false)
        localZoneEntry.setText(preferences.getString(KEY_DHTDNS_LOCAL_ZONE, "p"), TextView.BufferType.EDITABLE)
        localPskEntry.setText(preferences.getString(KEY_DHTDNS_LOCAL_PSK, ""), TextView.BufferType.EDITABLE)

        if (!available) {
            enabledSwitch.isEnabled = false
            nameEntry.isEnabled = false
            zoneEntry.isEnabled = false
            pskEntry.isEnabled = false
            peersEntry.isEnabled = false
            localEnabledSwitch.isEnabled = false
            localZoneEntry.isEnabled = false
            localPskEntry.isEnabled = false
        }

        enabledSwitch.setOnCheckedChangeListener { _, isChecked ->
            preferences.edit { putBoolean(KEY_DHTDNS_ENABLED, isChecked) }
            refreshStatus()
        }
        findViewById<android.view.View>(R.id.dhtdnsEnableRow).setOnClickListener {
            if (enabledSwitch.isEnabled) {
                enabledSwitch.toggle()
            }
        }

        nameEntry.doOnTextChanged { text, _, _, _ ->
            preferences.edit { putString(KEY_DHTDNS_NAME, text.toString()) }
            nameEntry.error = if (nameRe.matches(text.toString())) null
                else getString(R.string.dhtdns_invalid_name)
            refreshStatus()
        }
        zoneEntry.doOnTextChanged { text, _, _, _ ->
            preferences.edit { putString(KEY_DHTDNS_ZONE, text.toString()) }
            zoneEntry.error = if (nameRe.matches(text.toString())) null
                else getString(R.string.dhtdns_invalid_zone)
            refreshStatus()
        }
        pskEntry.doOnTextChanged { text, _, _, _ ->
            preferences.edit { putString(KEY_DHTDNS_PSK, text.toString()) }
            pskEntry.error = if (pskRe.matches(text.toString())) null
                else getString(R.string.dhtdns_invalid_psk)
            refreshStatus()
        }
        peersEntry.doOnTextChanged { text, _, _, _ ->
            preferences.edit { putString(KEY_DHTDNS_PEERS, text.toString()) }
            val invalid = text.toString().lines()
                .map { it.trim() }
                .firstOrNull { it.isNotEmpty() && !peerRe.matches(it) }
            peersEntry.error = if (invalid == null) null
                else getString(R.string.dhtdns_invalid_peer, invalid)
            refreshStatus()
        }

        findViewById<android.view.View>(R.id.dhtdnsLocalEnableRow).setOnClickListener {
            if (localEnabledSwitch.isEnabled) {
                localEnabledSwitch.toggle()
            }
        }
        localEnabledSwitch.setOnCheckedChangeListener { _, isChecked ->
            preferences.edit { putBoolean(KEY_DHTDNS_LOCAL_ENABLED, isChecked) }
            refreshStatus()
        }
        localZoneEntry.doOnTextChanged { text, _, _, _ ->
            preferences.edit { putString(KEY_DHTDNS_LOCAL_ZONE, text.toString()) }
            localZoneEntry.error = if (nameRe.matches(text.toString()) && !isReservedZone(text.toString()))
                null
                else getString(R.string.dhtdns_invalid_local_zone, text.toString())
            refreshStatus()
        }
        localPskEntry.doOnTextChanged { text, _, _, _ ->
            preferences.edit { putString(KEY_DHTDNS_LOCAL_PSK, text.toString()) }
            localPskEntry.error = if (pskRe.matches(text.toString()))
                null
                else getString(R.string.dhtdns_invalid_local_psk)
            refreshStatus()
        }

        relayView.setOnLongClickListener {
            val clipboard = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
            clipboard.setPrimaryClip(ClipData.newPlainText("dhtdns relay", relayView.text))
            Toast.makeText(applicationContext, R.string.copied_to_clipboard, Toast.LENGTH_SHORT).show()
            true
        }

        refreshSocksHint()
        refreshRelay()
        refreshStatus()
    }

    override fun onResume() {
        super.onResume()
        refreshSocksHint()
        refreshRelay()
        refreshStatus()
        refreshLog()
    }

    private fun refreshSocksHint() {
        val port = preferences.getString(KEY_SOCKS_PORT, DEFAULT_SOCKS_PORT) ?: DEFAULT_SOCKS_PORT
        socksHintView.text = getString(R.string.dhtdns_socks_hint, port)
    }

    private fun refreshRelay() {
        val socksEnabled = preferences.getBoolean(KEY_SOCKS_ENABLED, false)
        val address = if (socksEnabled) {
            DhtdnsManager.SOCKS_DNS_LISTEN
        } else {
            val live = try {
                NativeBridge.getDnsRelayAddress()
            } catch (e: Throwable) {
                ""
            }
            if (live.isNotEmpty()) {
                live
            } else {
                val saved = preferences.getString(KEY_DHTDNS_RELAY, "") ?: ""
                if (saved.isNotEmpty()) {
                    getString(R.string.dhtdns_relay_stopped, saved)
                } else {
                    "—"
                }
            }
        }
        relayView.text = address
        relayHintView.text = getString(R.string.dhtdns_relay_hint, address)
    }

    private fun refreshLog() {
        val lines = DhtdnsManager.recentLog()
        logView.text = if (lines.isEmpty()) "" else lines.joinToString("\n")
    }

    private fun refreshStatus() {
        if (!DhtdnsManager.isAvailable(this)) {
            statusView.text = getString(R.string.dhtdns_status_unavailable)
            return
        }
        if (!DhtdnsManager.isEnabled(this)) {
            statusView.text = getString(R.string.dhtdns_status_stopped)
            return
        }
        val error = DhtdnsManager.validate(this)
        if (error != null) {
            statusView.text = getString(R.string.dhtdns_status_invalid, error)
            return
        }
        statusView.text = if (DhtdnsManager.isRunning()) {
            getString(R.string.dhtdns_status_running)
        } else {
            getString(R.string.dhtdns_status_stopped)
        }
    }
}
