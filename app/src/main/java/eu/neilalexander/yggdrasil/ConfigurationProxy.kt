package eu.neilalexander.yggdrasil

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.regex.Pattern

object ConfigurationProxy {
    private lateinit var json: JSONObject
    private lateinit var file: File

    operator fun invoke(applicationContext: Context): ConfigurationProxy {
        file = File(applicationContext.filesDir, "yggdrasil.conf")
        if (!file.exists()) {
            val conf = NativeBridge.generateConfig()
            if (file.createNewFile()) {
                file.writeText(conf)
            }
        }
        json = parseToml(file.readText())
        fix()
        return this
    }

    fun resetJSON() {
        if (file.exists()) {
            json = parseToml(file.readText())
        } else {
            val conf = NativeBridge.generateConfig()
            file.writeText(conf)
            json = parseToml(conf)
        }
        fix()
    }

    fun resetKeys() {
        val conf = NativeBridge.generateConfig()
        val m = Regex("""private_key\s*=\s*"([^"]*)"""").find(conf)
        val privateKey = m?.groupValues?.getOrNull(1) ?: ""
        setKeys(privateKey)
    }

    fun setKeys(privateKey: String) {
        updateJSON { json ->
            json.put("PrivateKey", privateKey)
        }
    }

    fun updateJSON(fn: (JSONObject) -> Unit) {
        fn(json)
        file.writeText(jsonToToml(json))
    }

    private fun fix() {
        updateJSON { json ->
            json.put("AdminListen", "none")
            json.put("IfName", "none")
            json.put("IfMTU", 65535)

            if (json.optJSONArray("MulticastInterfaces") == null) {
                val ar = JSONArray()
                ar.put(0, JSONObject("""
                    {
                        "Regex": ".*",
                        "Beacon": true,
                        "Listen": true,
                        "Password": ""
                    }
                """.trimIndent()))
                json.put("MulticastInterfaces", ar)
            }
        }
    }

    fun getJSON(): JSONObject {
        fix()
        return json
    }

    // temporary, replaced by native config in Phase B
    private fun jsonToToml(j: JSONObject): String {
        val sb = StringBuilder()

        sb.append("private_key = \"${escapeToml(j.optString("PrivateKey", ""))}\"").append("\n")

        val peers = j.optJSONArray("Peers")
        if (peers != null && peers.length() > 0) {
            val items = mutableListOf<String>()
            for (i in 0 until peers.length()) {
                items.add("\"${escapeToml(peers.getString(i))}\"")
            }
            sb.append("peers = [${items.joinToString(", ")}]\n")
        } else {
            sb.append("peers = []\n")
        }

        val listen = j.optJSONArray("Listen")
        if (listen != null && listen.length() > 0) {
            val items = mutableListOf<String>()
            for (i in 0 until listen.length()) {
                items.add("\"${escapeToml(listen.getString(i))}\"")
            }
            sb.append("listen = [${items.joinToString(", ")}]\n")
        } else {
            sb.append("listen = []\n")
        }

        sb.append("admin_listen = \"${escapeToml(j.optString("AdminListen", "none"))}\"").append("\n")
        sb.append("if_name = \"${escapeToml(j.optString("IfName", "none"))}\"").append("\n")
        sb.append("if_mtu = ${j.optInt("IfMTU", 65535)}").append("\n")
        sb.append("node_info_privacy = ${j.optBoolean("NodeInfoPrivacy", false)}").append("\n")

        val allowedPublicKeys = j.optJSONArray("AllowedPublicKeys")
        if (allowedPublicKeys != null && allowedPublicKeys.length() > 0) {
            val items = mutableListOf<String>()
            for (i in 0 until allowedPublicKeys.length()) {
                items.add("\"${escapeToml(allowedPublicKeys.getString(i))}\"")
            }
            sb.append("allowed_public_keys = [${items.joinToString(", ")}]\n")
        } else {
            sb.append("allowed_public_keys = []\n")
        }

        sb.append("[node_info]\n")
        val nodeInfo = j.optJSONObject("NodeInfo")
        sb.append("name = \"${escapeToml(nodeInfo?.optString("name", "") ?: "")}\"").append("\n")

        val multicastInterfaces = j.optJSONArray("MulticastInterfaces")
        if (multicastInterfaces != null && multicastInterfaces.length() > 0) {
            for (i in 0 until multicastInterfaces.length()) {
                sb.append("[[multicast_interfaces]]\n")
                val m = multicastInterfaces.getJSONObject(i)
                sb.append("regex = \"${escapeToml(m.optString("Regex", ".*"))}\"").append("\n")
                sb.append("beacon = ${m.optBoolean("Beacon", true)}").append("\n")
                sb.append("listen = ${m.optBoolean("Listen", true)}").append("\n")
                sb.append("password = \"${escapeToml(m.optString("Password", ""))}\"").append("\n")
            }
        } else {
            sb.append("[[multicast_interfaces]]\n")
            sb.append("regex = \".*\"\n")
            sb.append("beacon = true\n")
            sb.append("listen = true\n")
            sb.append("password = \"\"\n")
        }

        return sb.toString()
    }

    private fun escapeToml(s: String): String {
        return s.replace("\\", "\\\\").replace("\"", "\\\"")
    }

    // temporary, replaced by native config in Phase B
    private fun parseToml(toml: String): JSONObject {
        val j = JSONObject()

        j.put("PrivateKey", "")
        j.put("Peers", JSONArray())
        j.put("Listen", JSONArray())
        j.put("AdminListen", "none")
        j.put("IfName", "none")
        j.put("IfMTU", 65535)
        j.put("NodeInfoPrivacy", false)
        j.put("AllowedPublicKeys", JSONArray())
        j.put("NodeInfo", JSONObject().put("name", ""))
        j.put("MulticastInterfaces", JSONArray())

        var inNodeInfo = false
        var inMulticast = false
        var currentMulticast: JSONObject? = null

        val privateKeyPattern = Pattern.compile("""^private_key\s*=\s*"([^"]*(?:\\.[^"]*)*)"\s*$""")
        val peersPattern = Pattern.compile("""^peers\s*=\s*(\[.*\])\s*$""")
        val listenArrayPattern = Pattern.compile("""^listen\s*=\s*(\[.*\])\s*$""")
        val adminListenPattern = Pattern.compile("""^admin_listen\s*=\s*"([^"]*(?:\\.[^"]*)*)"\s*$""")
        val ifNamePattern = Pattern.compile("""^if_name\s*=\s*"([^"]*(?:\\.[^"]*)*)"\s*$""")
        val ifMtuPattern = Pattern.compile("""^if_mtu\s*=\s*(\d+)\s*$""")
        val nodeInfoPrivacyPattern = Pattern.compile("""^node_info_privacy\s*=\s*(true|false)\s*$""")
        val allowedPublicKeysPattern = Pattern.compile("""^allowed_public_keys\s*=\s*(\[.*\])\s*$""")
        val nodeInfoNamePattern = Pattern.compile("""^name\s*=\s*"([^"]*(?:\\.[^"]*)*)"\s*$""")
        val multicastSectionPattern = Pattern.compile("""^\[\[multicast_interfaces\]\]\s*$""")
        val nodeInfoSectionPattern = Pattern.compile("""^\[node_info\]\s*$""")
        val multicastRegexPattern = Pattern.compile("""^regex\s*=\s*"([^"]*(?:\\.[^"]*)*)"\s*$""")
        val multicastBeaconPattern = Pattern.compile("""^beacon\s*=\s*(true|false)\s*$""")
        val multicastListenPattern = Pattern.compile("""^listen\s*=\s*(true|false)\s*$""")
        val multicastPasswordPattern = Pattern.compile("""^password\s*=\s*"([^"]*(?:\\.[^"]*)*)"\s*$""")

        for (line in toml.lines()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue

            when {
                nodeInfoSectionPattern.matcher(trimmed).matches() -> {
                    inNodeInfo = true
                    inMulticast = false
                    currentMulticast = null
                }
                multicastSectionPattern.matcher(trimmed).matches() -> {
                    inMulticast = true
                    inNodeInfo = false
                    currentMulticast = JSONObject("""
                        {
                            "Regex": ".*",
                            "Beacon": true,
                            "Listen": true,
                            "Password": ""
                        }
                    """.trimIndent())
                    val multicastArray = j.getJSONArray("MulticastInterfaces")
                    multicastArray.put(currentMulticast)
                }
                trimmed == "]" -> {
                    inNodeInfo = false
                    inMulticast = false
                    currentMulticast = null
                }
                privateKeyPattern.matcher(trimmed).matches() -> {
                    val m = privateKeyPattern.matcher(trimmed)
                    if (m.matches()) j.put("PrivateKey", unquoteToml(m.group(1)!!))
                }
                peersPattern.matcher(trimmed).matches() -> {
                    val m = peersPattern.matcher(trimmed)
                    if (m.matches()) parseTomlArray(m.group(1)!!).forEach { j.getJSONArray("Peers").put(it) }
                }
                listenArrayPattern.matcher(trimmed).matches() -> {
                    val m = listenArrayPattern.matcher(trimmed)
                    if (m.matches()) parseTomlArray(m.group(1)!!).forEach { j.getJSONArray("Listen").put(it) }
                }
                adminListenPattern.matcher(trimmed).matches() -> {
                    val m = adminListenPattern.matcher(trimmed)
                    if (m.matches()) j.put("AdminListen", unquoteToml(m.group(1)!!))
                }
                ifNamePattern.matcher(trimmed).matches() -> {
                    val m = ifNamePattern.matcher(trimmed)
                    if (m.matches()) j.put("IfName", unquoteToml(m.group(1)!!))
                }
                ifMtuPattern.matcher(trimmed).matches() -> {
                    val m = ifMtuPattern.matcher(trimmed)
                    if (m.matches()) j.put("IfMTU", m.group(1)!!.toIntOrNull() ?: 65535)
                }
                nodeInfoPrivacyPattern.matcher(trimmed).matches() -> {
                    val m = nodeInfoPrivacyPattern.matcher(trimmed)
                    if (m.matches()) j.put("NodeInfoPrivacy", m.group(1)!!.toBoolean())
                }
                allowedPublicKeysPattern.matcher(trimmed).matches() -> {
                    val m = allowedPublicKeysPattern.matcher(trimmed)
                    if (m.matches()) parseTomlArray(m.group(1)!!).forEach { j.getJSONArray("AllowedPublicKeys").put(it) }
                }
                inNodeInfo && nodeInfoNamePattern.matcher(trimmed).matches() -> {
                    val m = nodeInfoNamePattern.matcher(trimmed)
                    if (m.matches()) {
                        val ni = j.optJSONObject("NodeInfo") ?: JSONObject()
                        ni.put("name", unquoteToml(m.group(1)!!))
                        j.put("NodeInfo", ni)
                    }
                }
                inMulticast && currentMulticast != null && multicastRegexPattern.matcher(trimmed).matches() -> {
                    val m = multicastRegexPattern.matcher(trimmed)
                    if (m.matches()) currentMulticast.put("Regex", unquoteToml(m.group(1)!!))
                }
                inMulticast && currentMulticast != null && multicastBeaconPattern.matcher(trimmed).matches() -> {
                    val m = multicastBeaconPattern.matcher(trimmed)
                    if (m.matches()) currentMulticast.put("Beacon", m.group(1)!!.toBoolean())
                }
                inMulticast && currentMulticast != null && multicastListenPattern.matcher(trimmed).matches() -> {
                    val m = multicastListenPattern.matcher(trimmed)
                    if (m.matches()) currentMulticast.put("Listen", m.group(1)!!.toBoolean())
                }
                inMulticast && currentMulticast != null && multicastPasswordPattern.matcher(trimmed).matches() -> {
                    val m = multicastPasswordPattern.matcher(trimmed)
                    if (m.matches()) currentMulticast.put("Password", unquoteToml(m.group(1)!!))
                }
            }
        }

        val multicastInterfaces = j.getJSONArray("MulticastInterfaces")
        if (multicastInterfaces.length() == 0) {
            multicastInterfaces.put(JSONObject("""
                {
                    "Regex": ".*",
                    "Beacon": true,
                    "Listen": true,
                    "Password": ""
                }
            """.trimIndent()))
        }

        return j
    }

    private fun parseTomlArray(arrayStr: String): List<String> {
        val result = mutableListOf<String>()
        val content = arrayStr.trim()
            .removePrefix("[")
            .removeSuffix("]")
            .trim()
        if (content.isEmpty()) return result

        val pattern = Pattern.compile("\"((?:[^\"\\\\]|\\\\.)*)\"")
        val matcher = pattern.matcher(content)
        while (matcher.find()) {
            result.add(unquoteToml(matcher.group(1)!!))
        }
        return result
    }

    private fun unquoteToml(s: String): String {
        return s.replace("\\\"", "\"").replace("\\\\", "\\")
    }

    fun getToml(): String {
        return jsonToToml(json)
    }

    var multicastListen: Boolean
        get() = (json.optJSONArray("MulticastInterfaces")!!.get(0) as JSONObject).getBoolean("Listen")
        set(value) {
            updateJSON { json ->
                (json.optJSONArray("MulticastInterfaces")!!.get(0) as JSONObject).put("Listen", value)
            }
        }

    var multicastBeacon: Boolean
        get() = (json.optJSONArray("MulticastInterfaces")!!.get(0) as JSONObject).getBoolean("Beacon")
        set(value) {
            updateJSON { json ->
                (json.optJSONArray("MulticastInterfaces")!!.get(0) as JSONObject).put("Beacon", value)
            }
        }

    var multicastPassword: String
        get() = (json.optJSONArray("MulticastInterfaces")!!.get(0) as JSONObject).optString("Password")
        set(value) {
            updateJSON { json ->
                (json.optJSONArray("MulticastInterfaces")!!.get(0) as JSONObject).put("Password", value)
            }
        }
}