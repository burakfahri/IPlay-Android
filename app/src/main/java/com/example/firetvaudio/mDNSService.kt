package com.example.firetvaudio

import android.content.Context
import android.os.Build
import android.util.Log
import java.net.Inet4Address
import java.net.NetworkInterface

/**
 * Registers the Fire Stick as an _airplay._tcp mDNS service so macOS can
 * discover it in Control Center → Screen Mirroring.
 *
 * The TXT record fields (deviceid, features, flags, model, srcvers) are ALL
 * required — macOS ignores the device if any are missing or malformed.
 */
class mDNSService(private val context: Context) {

    private val TAG = "mDNSService"

    private var responder: MdnsResponder? = null
    private var multicastLock: android.net.wifi.WifiManager.MulticastLock? = null

    // Our own responder instead of NsdManager: see MdnsResponder for why.

    // ── Public API ───────────────────────────────────────────────────────────

    fun startAdvertising(
        port: Int,
        pkHex: String = "",
        onRegistered: (serviceName: String) -> Unit,
        onFailed: (errorCode: Int) -> Unit
    ) {
        val deviceId    = generateDeviceId()
        val serviceName = AirPlayUtils.currentReceiverName()

        Log.d(TAG, "Registering mDNS service: $serviceName on port $port")
        Log.d(TAG, "  deviceid = $deviceId")
        Log.d(TAG, "  features = ${Constants.AIRPLAY_FEATURES}")
        Log.d(TAG, "  model    = ${Constants.AIRPLAY_MODEL}")

        try {
            val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? android.net.wifi.WifiManager
            multicastLock = wifi?.createMulticastLock("FireTVAirPlayMulticastLock")?.apply {
                setReferenceCounted(false)
                acquire()
            }
        } catch (e: Exception) {
            Log.w(TAG, "MulticastLock acquire warning: ${e.message}")
        }

        // TXT keys — all must be present for macOS/iOS to show the device.
        val txt = listOf(
            "deviceid"  to deviceId,
            "features"  to Constants.AIRPLAY_FEATURES,
            "flags"     to Constants.AIRPLAY_FLAGS,
            "model"     to Constants.AIRPLAY_MODEL,
            "srcvers"   to Constants.AIRPLAY_SRCVERS,
            "vv"        to "2",
            // pi = "Accessory Pairing Identifier"; must match /info and pair-verify.
            "pi"        to AirPlayUtils.generatePairingId(deviceId),
            "acl"       to "0",
            "rsf"       to "0x3",
            "protovers" to "1.1",
            "fv"        to "p20.10.00.4102",
            "gcgl"      to "0",
            "gid"       to AirPlayUtils.generatePairingId(deviceId),
        ) + (if (pkHex.isNotEmpty()) listOf("pk" to pkHex) else emptyList())  // macOS needs pk

        try {
            responder?.stop()
            // A '.' would split the DNS label, so the instance name must not contain one.
            val instance = serviceName.replace('.', ' ').trim().take(63)
            responder = MdnsResponder(
                instance  = instance,
                hostLabel = "FireTV-" + deviceId.replace(":", ""),
                port      = port,
                txt       = txt,
                ipv4      = { getLocalIPAddress() }
            ).also { it.start() }
            onRegistered(instance)
        } catch (e: Exception) {
            Log.e(TAG, "mDNS responder failed: ${e.message}")
            AirPlayDebugLog.log(TAG, "mDNS responder failed: ${e.message}")
            onFailed(-1)
        }
    }

    /** Withdraw the record while the device sleeps (Wi-Fi suspended); re-announce on wake. */
    fun setAsleep(asleep: Boolean) { responder?.setPaused(asleep) }

    fun stopAdvertising() {
        responder?.stop()
        responder = null
        try {
            if (multicastLock?.isHeld == true) {
                multicastLock?.release()
            }
            multicastLock = null
        } catch (e: Exception) {
            Log.w(TAG, "MulticastLock release warning: ${e.message}")
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    /**
     * Generates a stable fake MAC address derived from the device fingerprint.
     * macOS uses this as the device identity in the Screen Mirroring list.
     */
    fun generateDeviceId(): String {
        // Build fields return null in JVM unit tests — fall back to a stable default
        val serial      = Build.SERIAL?.takeIf { it.isNotEmpty() && it != "unknown" }
        val fingerprint = Build.FINGERPRINT?.takeIf { it.isNotEmpty() }
        val seed        = serial ?: fingerprint ?: "default-device-seed"
        return AirPlayUtils.generateDeviceId(seed)
    }

    /** Returns the device's current IPv4 LAN address (not loopback). */
    fun getLocalIPAddress(): String {
        return try {
            NetworkInterface.getNetworkInterfaces()
                ?.asSequence()
                ?.flatMap { it.inetAddresses.asSequence() }
                ?.filter { it is Inet4Address && !it.isLoopbackAddress }
                ?.firstOrNull()
                ?.hostAddress
                ?: "0.0.0.0"
        } catch (e: Exception) {
            "0.0.0.0"
        }
    }
}
