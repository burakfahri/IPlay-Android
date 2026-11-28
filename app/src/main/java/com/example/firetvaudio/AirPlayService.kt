package com.example.firetvaudio

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.Security
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/**
 * Foreground service that keeps the AirPlay receiver alive even when the
 * user navigates away from MainActivity.
 *
 * START_STICKY ensures Android restarts it if the process is killed.
 * The persistent notification lets the user tap back into the status screen.
 */
class AirPlayService : Service() {

    private val TAG = "AirPlayService"

    private lateinit var receiver: AirPlayReceiver
    private val scope = CoroutineScope(Dispatchers.IO)
    private var job: Job? = null

    // Static fields so MainActivity can pass data into the service
    companion object {
        /** Live status callback — set by MainActivity to update the UI. */
        @Volatile var statusCallback: ((String, String?) -> Unit)? = null

        /**
         * The Surface created by the SurfaceView in MainActivity.
         * AirPlayReceiver reads this when RTSP RECORD arrives to start
         * the Phase 3 video decoder.
         */
        @Volatile var videoSurface: android.view.Surface? = null

        /** Optional callback invoked when the Surface is created/recreated. */
        @Volatile var onSurfaceAvailable: ((android.view.Surface) -> Unit)? = null

        /** Optional callback invoked when the decoded video crop dimensions change. */
        @Volatile var onVideoSizeChanged: ((width: Int, height: Int) -> Unit)? = null

        /** AirPlay video mode (URL handoff): the player and its on/off callback for MainActivity. */
        @Volatile var videoPlayer: ExoVideoPlayer? = null
        @Volatile var onVideoActiveChanged: ((Boolean) -> Unit)? = null
    }

    // ── Service lifecycle ─────────────────────────────────────────────────────

    override fun onCreate() {
        super.onCreate()
        installBouncyCastle()
        AirPlayUtils.receiverName = AirPlayUtils.pickReceiverName(
            try { android.provider.Settings.Global.getString(contentResolver, "device_name") } catch (_: Exception) { null },
            Build.MODEL
        )
        createNotificationChannel()
        setupVideoMode()
        setupWebOpen()
        AirPlayControlServer.onSessionStart = { wakeForSession(it) }
        val nprefs = getSharedPreferences("neighbors", MODE_PRIVATE)
        NeighborKeeper.load(nprefs.getString("ips", "")!!.split(',').filter { it.isNotBlank() })
        NeighborKeeper.onChanged = { ips -> nprefs.edit().putString("ips", ips.joinToString(",")).apply() }
        NeighborKeeper.start()
        registerReceiver(screenReceiver, android.content.IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF); addAction(Intent.ACTION_SCREEN_ON)
        })
        Log.d(TAG, "Service created")
    }

    /**
     * The Fire TV sleeps when the TV sends HDMI-CEC <Standby>, and its Wi-Fi is suspended.
     * Like an Apple TV, we stay reachable while asleep (CPU + Wi-Fi locks) and wake the
     * device when a sender starts a session; waking makes Fire OS turn the TV on over CEC.
     */
    private val screenReceiver = object : android.content.BroadcastReceiver() {
        override fun onReceive(c: android.content.Context, i: Intent) {
            val asleep = i.action == Intent.ACTION_SCREEN_OFF
            AirPlayDebugLog.log(TAG, "screen ${if (asleep) "off: holding Wi-Fi for wake-on-AirPlay" else "on"}")
            setStayReachable(asleep)
        }
    }

    private var cpuLock: android.os.PowerManager.WakeLock? = null
    private var wifiLock: android.net.wifi.WifiManager.WifiLock? = null

    @Suppress("DEPRECATION")
    private fun setStayReachable(on: Boolean) {
        try {
            if (on) {
                val pm = getSystemService(POWER_SERVICE) as android.os.PowerManager
                val wm = applicationContext.getSystemService(WIFI_SERVICE) as android.net.wifi.WifiManager
                if (cpuLock == null) cpuLock = pm.newWakeLock(android.os.PowerManager.PARTIAL_WAKE_LOCK,
                    "FireTVAirPlay:reachable").apply { setReferenceCounted(false) }
                if (wifiLock == null) wifiLock = wm.createWifiLock(android.net.wifi.WifiManager.WIFI_MODE_FULL_HIGH_PERF,
                    "FireTVAirPlay:reachable").apply { setReferenceCounted(false) }
                cpuLock?.acquire(); wifiLock?.acquire()
            } else {
                cpuLock?.takeIf { it.isHeld }?.release()
                wifiLock?.takeIf { it.isHeld }?.release()
            }
        } catch (e: Exception) { AirPlayDebugLog.log(TAG, "reachable locks: ${e.message}") }
    }

    /** A sender is starting a session while we sleep: turn the screen (and the TV) on. */
    @Suppress("DEPRECATION")
    private fun wakeForSession(clientIp: String) {
        val pm = getSystemService(POWER_SERVICE) as android.os.PowerManager
        if (pm.isInteractive) return
        AirPlayDebugLog.log(TAG, "waking up for session from $clientIp")
        pm.newWakeLock(android.os.PowerManager.SCREEN_BRIGHT_WAKE_LOCK or
            android.os.PowerManager.ACQUIRE_CAUSES_WAKEUP, "FireTVAirPlay:wake").acquire(10_000)
    }

    /**
     * Replace Android's stripped BouncyCastle with the full provider so that
     * ChaCha20-Poly1305, Ed25519, and X25519 are available on all API levels.
     * Must be called before any HapPairing crypto operation.
     */
    private fun installBouncyCastle() {
        try {
            Security.removeProvider("BC")
            Security.insertProviderAt(BouncyCastleProvider(), 1)
            Log.d(TAG, "BouncyCastle provider installed")
        } catch (e: Exception) {
            Log.w(TAG, "BouncyCastle install warning: ${e.message}")
        }
    }

    /** Pair code for the browser extension (persisted) and the launcher for WebPlayerActivity. */
    private fun setupWebOpen() {
        val prefs = getSharedPreferences("web_open", MODE_PRIVATE)
        WebOpen.pairCode = prefs.getString("pair_code", null)
            ?: WebOpen.newPairCode().also { prefs.edit().putString("pair_code", it).apply() }
        WebOpen.launcher = {
            try {
                startActivity(Intent(this, WebPlayerActivity::class.java).addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP))
            } catch (e: Exception) {
                Log.w(TAG, "Could not open WebPlayerActivity: ${e.message}")
            }
        }
    }

    private fun setupVideoMode() {
        val player = ExoVideoPlayer(applicationContext)
        videoPlayer = player
        AirPlayVideo.player = player
        AirPlayVideo.onActiveChanged = { active ->
            statusCallback?.invoke(if (active) "▶ AirPlay video" else "Ready for AirPlay", null)
            onVideoActiveChanged?.invoke(active)
            if (active) {
                // Bring the player to the front like an Apple TV does; harmless if already visible.
                try {
                    startActivity(Intent(this, MainActivity::class.java).addFlags(
                        Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_REORDER_TO_FRONT))
                } catch (e: Exception) {
                    Log.w(TAG, "Could not bring MainActivity to front: ${e.message}")
                }
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Log.d(TAG, "onStartCommand")

        startForeground(Constants.NOTIFICATION_ID, buildNotification("Initializing…"))

        // Idempotent: MainActivity calls startForegroundService on every launch.
        // A second AirPlayReceiver fails to bind port 7000 (EADDRINUSE) and
        // re-registers mDNS while the first one keeps running orphaned.
        if (::receiver.isInitialized) {
            Log.d(TAG, "Receiver already running — ignoring duplicate start")
            return START_STICKY
        }

        receiver = AirPlayReceiver(this) { status, device ->
            statusCallback?.invoke(status, device)
            updateNotification(status)
        }

        job = scope.launch {
            receiver.startMdnsAdvertisement()
            receiver.startControlServer()
        }

        return START_STICKY
    }

    override fun onDestroy() {
        Log.d(TAG, "onDestroy — stopping receiver")
        job?.cancel()
        try { unregisterReceiver(screenReceiver) } catch (_: Exception) {}
        AirPlayControlServer.onSessionStart = null
        NeighborKeeper.stop(); NeighborKeeper.onChanged = null
        setStayReachable(false)
        if (::receiver.isInitialized) receiver.stop()
        AirPlayVideo.stop("service destroyed")
        AirPlayVideo.player = null
        AirPlayVideo.onActiveChanged = null
        WebOpen.launcher = null
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    // ── Notification ──────────────────────────────────────────────────────────

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                Constants.NOTIFICATION_CHANNEL_ID,
                "AirPlay Receiver",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Fire TV is active as an AirPlay screen mirror receiver"
                setShowBadge(false)
            }
            getSystemService(NotificationManager::class.java)
                .createNotificationChannel(channel)
        }
    }

    private fun buildNotification(status: String): Notification {
        val pendingIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, Constants.NOTIFICATION_CHANNEL_ID)
            .setContentTitle("AirPlay Receiver")
            .setContentText(status)
            .setSmallIcon(android.R.drawable.ic_media_play)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun updateNotification(status: String) {
        getSystemService(NotificationManager::class.java)
            .notify(Constants.NOTIFICATION_ID, buildNotification(status))
    }
}
