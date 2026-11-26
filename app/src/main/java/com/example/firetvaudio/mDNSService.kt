package com.example.firetvaudio

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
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

    private val nsdManager: NsdManager =
        context.getSystemService(Context.NSD_SERVICE) as NsdManager

    private var registrationListener: NsdManager.RegistrationListener? = null
    private var multicastLock: android.net.wifi.WifiManager.MulticastLock? = null

    // Register once and leave it. Periodic re-registration was tried (Nov 2026) and
    // made things worse: each unregister multicasts a goodbye, and on Wi-Fi that loses
    // multicast the sender can get the goodbye but miss the re-announce. The
    // "disappears after a few minutes" symptom was multicast loss on the Wi-Fi
    // (TV answered ~10–30% of queries), not mdnsd dropping the record.
    private var serviceInfo: NsdServiceInfo? = null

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

        val serviceInfo = NsdServiceInfo().apply {
            this.serviceName = serviceName
            this.serviceType = Constants.SERVICE_TYPE
            this.port        = port
            // All fields must be present for macOS Screen Mirroring to recognise the device
            setAttribute("deviceid",  deviceId)
            setAttribute("features",  Constants.AIRPLAY_FEATURES)
            setAttribute("flags",     Constants.AIRPLAY_FLAGS)
            setAttribute("model",     Constants.AIRPLAY_MODEL)
            setAttribute("srcvers",   Constants.AIRPLAY_SRCVERS)
            setAttribute("vv",        "2")   // AirPlay version hint
            // pi = pairing UUID — the "Accessory Pairing Identifier" used in pair-verify
            // signatures. Must match the pi in /info and the identifier signed in HAP.
            setAttribute("pi",        AirPlayUtils.generatePairingId(deviceId))
            // Extra AirPlay 2 TXT attributes
            setAttribute("acl",       "0")
            setAttribute("rsf",       "0x3")
            setAttribute("protovers", "1.1")
            setAttribute("fv",        "p20.10.00.4102")
            setAttribute("gcgl",      "0")
            setAttribute("gid",       AirPlayUtils.generatePairingId(deviceId))
            // pk = Ed25519 public key (64 hex chars).
            // macOS Ventura/Sonoma REQUIRES this field to show the device in Screen
            // Mirroring. iOS does not require it (AirPlay 1 path), which is why the
            // device appears on iPhone but not on Mac without this field.
            if (pkHex.isNotEmpty()) setAttribute("pk", pkHex)
        }

        this.serviceInfo = serviceInfo
        this.onRegistered = onRegistered
        this.onFailed = onFailed
        register(first = true)
    }

    private var onRegistered: (String) -> Unit = {}
    private var onFailed: (Int) -> Unit = {}

    private fun register(first: Boolean) {
        val info = serviceInfo ?: return
        val listener = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(info: NsdServiceInfo) {
                Log.d(TAG, "Service registered as: ${info.serviceName}")
                AirPlayDebugLog.log(TAG, "mDNS registered as ${info.serviceName}")
                if (first) onRegistered(info.serviceName)
            }
            override fun onRegistrationFailed(info: NsdServiceInfo?, errorCode: Int) {
                Log.e(TAG, "Registration failed: $errorCode")
                AirPlayDebugLog.log(TAG, "mDNS registration failed: $errorCode")
                if (first) onFailed(errorCode)
            }
            override fun onServiceUnregistered(info: NsdServiceInfo) {
                Log.d(TAG, "Service unregistered: ${info.serviceName}")
            }
            override fun onUnregistrationFailed(info: NsdServiceInfo?, errorCode: Int) {
                Log.e(TAG, "Unregistration failed: $errorCode")
            }
        }

        registrationListener = listener
        try {
            nsdManager.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener)
        } catch (e: Exception) {
            Log.e(TAG, "Exception registering service: ${e.message}")
            AirPlayDebugLog.log(TAG, "mDNS register exception: ${e.message}")
            if (first) onFailed(-1)
        }
    }

    fun stopAdvertising() {
        registrationListener?.let {
            try {
                nsdManager.unregisterService(it)
                Log.d(TAG, "Service unregistered")
            } catch (e: Exception) {
                Log.e(TAG, "Error unregistering: ${e.message}")
            }
            registrationListener = null
        }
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
