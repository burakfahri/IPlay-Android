package com.iplay.androidtvaudio

/**
 * Pure Kotlin utility functions — zero Android SDK dependencies.
 *
 * Extracted here so all logic can be tested on the plain JVM (no device,
 * no Robolectric, no Android emulator required).
 *
 * Every function here has a corresponding unit test in AirPlayUtilsTest.kt.
 */
object AirPlayUtils {

    // ── Device identity ───────────────────────────────────────────────────────

    /**
     * Derives a stable fake MAC address from an arbitrary seed string.
     * The same seed always produces the same address, so the device is
     * consistently identifiable across app restarts.
     *
     * Format: "XX:XX:XX:XX:XX:XX" (uppercase hex, colon-separated)
     */
    /**
     * Derives a stable pairing identifier (UUID) from a device MAC address.
     * Must match the `pi` field in the mDNS TXT record — iOS checks both match.
     * Format mirrors the bridge script's PI_UUID generation.
     */
    fun generatePairingId(deviceId: String): String {
        val hex = deviceId.replace(":", "").lowercase().padEnd(12, '0').take(12)
        val src = hex + hex + hex                          // 36 chars
        return "${src.substring(0, 8)}-${src.substring(8, 12)}" +
               "-4${src.substring(13, 16)}" +
               "-a${src.substring(17, 20)}" +
               "-${src.substring(20, 32)}"
    }

    fun generateDeviceId(seed: String): String {
        val hash = seed.hashCode().toLong() and 0xFFFFFFFFFFFFL
        return String.format(
            "%02X:%02X:%02X:%02X:%02X:%02X",
            (hash shr 40) and 0xFF,
            (hash shr 32) and 0xFF,
            (hash shr 24) and 0xFF,
            (hash shr 16) and 0xFF,
            (hash shr  8) and 0xFF,
             hash         and 0xFF
        )
    }

    // ── Validation ────────────────────────────────────────────────────────────

    /** True if mac matches "XX:XX:XX:XX:XX:XX" with uppercase hex digits. */
    fun isValidMacAddress(mac: String): Boolean =
        mac.matches(Regex("^([0-9A-F]{2}:){5}[0-9A-F]{2}$"))

    /** True if port is in the usable range (1024–65535). */
    fun isValidPort(port: Int): Boolean = port in 1024..65535

    /** True if the AirPlay feature flag string has the expected format. */
    fun isValidFeatureFlags(flags: String): Boolean =
        flags.matches(Regex("^0x[0-9A-Fa-f]+(,0x[0-9A-Fa-f]+)*$"))

    /** True if srcvers looks like a version string (digits and dots). */
    fun isValidSrcvers(srcvers: String): Boolean =
        srcvers.matches(Regex("^[0-9]+(\\.[0-9]+)*$"))

    // ── Plist builder ─────────────────────────────────────────────────────────

    /**
     * Builds the Apple property list XML that macOS reads from GET /info.
     *
     * Required keys and why macOS needs them:
     *   deviceID    — identifies this device; must match mDNS TXT "deviceid"
     *   features    — bitmask of AirPlay capabilities macOS checks
     *   model       — model string macOS uses to select the icon / compatibility
     *   srcvers     — AirPlay source version
     *   statusFlags — 68 = device ready and powered on
     *   vv          — AirPlay version hint (2 = AirPlay 2 capable)
     */
    fun buildInfoPlist(
        deviceId:   String,
        deviceName: String,
        model:      String  = Constants.AIRPLAY_MODEL,
        srcvers:    String  = Constants.AIRPLAY_SRCVERS,
        pkHex:      String  = ""          // Ed25519 public key — required by macOS
    ): String {
        val pi      = generatePairingId(deviceId)
        // pk must be <data> (raw 32 bytes as base64), NOT <string> (hex).
        // Python plistlib converts <data> → binary plist data type (NSData, 32 bytes).
        // The iPhone compares this directly against the 32-byte serverLtPub in pair-verify M2.
        // If sent as <string> (hex), the binary plist carries NSString (64 chars) which doesn't
        // match the 32-byte serverLtPub, causing iOS to silently drop the connection.
        val pkEntry = if (pkHex.isNotEmpty()) {
            val pkBytes = pkHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            val pkB64   = java.util.Base64.getEncoder().encodeToString(pkBytes)
            "    <key>pk</key>\n    <data>$pkB64</data>\n"
        } else ""
        return """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>deviceID</key>
    <string>$deviceId</string>
    <key>features</key>
    <integer>1518337783</integer>
    <key>model</key>
    <string>$model</string>
    <key>pi</key>
    <string>$pi</string>
    <key>srcvers</key>
    <string>$srcvers</string>
    <key>vv</key>
    <integer>2</integer>
    <key>statusFlags</key>
    <integer>4</integer>
    <key>deviceName</key>
    <string>$deviceName</string>
$pkEntry</dict>
</plist>"""
    }

    // ── Plist parser (for tests) ───────────────────────────────────────────────

    /**
     * Extracts a string or integer value from a simple plist XML by key.
     * Used in tests to assert specific fields without an XML library.
     */
    fun extractPlistValue(plist: String, key: String): String? {
        val regex = Regex(
            "<key>${Regex.escape(key)}</key>\\s*<(?:string|integer)>(.*?)</(?:string|integer)>",
            RegexOption.DOT_MATCHES_ALL
        )
        return regex.find(plist)?.groupValues?.get(1)?.trim()
    }

    /** Returns true if the plist string is well-formed (has required wrapper tags). */
    fun isWellFormedPlist(plist: String): Boolean =
        plist.contains("<?xml") &&
        plist.contains("<plist version=\"1.0\">") &&
        plist.contains("</plist>") &&
        plist.contains("<dict>") &&
        plist.contains("</dict>")

    // ── Service name ──────────────────────────────────────────────────────────

    /** Sanitises a device model string into a valid mDNS service name. */
    fun buildServiceName(model: String): String =
        "FireTV-${model.replace(" ", "-")}"

    /**
     * Name shown in the sender's AirPlay list. Set once at service start from the
     * Fire TV's own device name (Settings → My Fire TV → About), e.g. "Burak's Fire TV".
     */
    @Volatile var receiverName: String = ""

    /** The user's device name if set, else "FireTV-<model>". */
    fun pickReceiverName(userName: String?, model: String?): String =
        userName?.trim()?.takeIf { it.isNotEmpty() }
            ?: buildServiceName(model?.takeIf { it.isNotEmpty() } ?: "FireTV")

    /** [receiverName], falling back to the model-based name before it is set. */
    fun currentReceiverName(): String =
        receiverName.ifEmpty { pickReceiverName(null, android.os.Build.MODEL) }
}

/**
 * In-memory ring buffer of the last 500 protocol trace lines,
 * served over `GET /debug-log` so Fire TV's 256KB logcat buffer
 * never drops iPhone handshake details.
 */
object AirPlayDebugLog {
    private const val MAX_LINES = 500
    private val lines = ArrayDeque<String>(MAX_LINES)
    private val fmt = java.text.SimpleDateFormat("HH:mm:ss.SSS", java.util.Locale.US)

    @Synchronized
    fun log(tag: String, msg: String) {
        val ts = fmt.format(java.util.Date())
        if (lines.size >= MAX_LINES) lines.removeFirst()
        lines.addLast("$ts [$tag] $msg")
    }

    @Synchronized
    fun dump(): String = lines.joinToString("\n")
}
