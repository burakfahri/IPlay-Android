package com.example.firetvaudio

import android.content.Context
import android.content.Intent
import android.util.Log
import android.view.Surface

/**
 * Orchestrator for the full AirPlay mirroring pipeline.
 *
 * Phase 1  — mDNS advertisement (device visible in Screen Mirroring)
 * Phase 2  — AirPlayControlServer: HTTP /info + RTSP ANNOUNCE/SETUP/RECORD
 * Phase 3  — RtpReceiver + VideoDecoder: H.264 video stream → Surface
 *
 * Started and stopped by [AirPlayService] (the foreground service).
 */
class AirPlayReceiver(
    private val context: Context,
    private val onStatusChange: (status: String, clientIP: String?) -> Unit
) {
    private val TAG = "AirPlayReceiver"

    // Shared HAP pairing instance — mDNS advertises its public key,
    // and AirPlayControlServer uses it for pair-setup / pair-verify.
    private val hapPairing: HapPairing = run {
        val prefs = context.getSharedPreferences("airplay_prefs", Context.MODE_PRIVATE)
        val savedHex = prefs.getString("ed25519_priv_hex", null)
        val savedBytes = if (savedHex != null && savedHex.length == 64) {
            savedHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        } else {
            null
        }
        HapPairing(savedBytes).also { pairing ->
            if (savedBytes == null) {
                val hex = pairing.privateKeyBytes.joinToString("") { "%02x".format(it) }
                prefs.edit().putString("ed25519_priv_hex", hex).apply()
            }
        }
    }

    private val mDNS              = mDNSService(context)
    private val sideChannels      = AirPlaySideChannels()
    private val mirroringReceiver = MirroringVideoReceiver()
    private val audioReceiver     = AudioReceiver()
    private val controlServer     = AirPlayControlServer(
        port             = Constants.HTTP_PORT,
        hapPairing       = hapPairing,
        onStatusChange   = { status, clientIp ->
            val streamingActive = activeSession?.phase == RtspSessionState.Phase.RECORDING || videoDecoder.isRunning
            if (streamingActive && !status.startsWith("▶") && status != "Session ended" && status != "Ready for AirPlay") {
                Log.d(TAG, "Ignoring background status '$status' while stream is active")
            } else {
                onStatusChange(status, clientIp)
            }
        },
        onSessionReady   = { session -> onSessionReady(session) },
        onSessionEnded   = { session -> onSessionEnded(session) },
        onSessionUpdated = { session -> onSessionUpdated(session) },
        onVolumeChange   = { db -> audioReceiver.setVolumeDb(db) }
    )

    // Phase 3 components — created on demand when a session starts
    private val rtpReceiver  = RtpReceiver()
    private val videoDecoder = VideoDecoder()

    @Volatile private var isRunning = false
    @Volatile private var activeSession: RtspSessionState? = null

    // ── Lifecycle ─────────────────────────────────────────────────────────────

    /** Step 1: Register mDNS so macOS can discover this device. */
    fun startMdnsAdvertisement() {
        Log.d(TAG, "Starting mDNS advertisement on port ${Constants.HTTP_PORT}")
        // Keep deviceId in sync so pair-setup responses use the same ID as mDNS
        hapPairing.deviceId = mDNS.generateDeviceId()

        mDNS.startAdvertising(
            port         = Constants.HTTP_PORT,
            pkHex        = hapPairing.publicKeyHex,
            onRegistered = { serviceName ->
                Log.d(TAG, "Advertising as: $serviceName")
                onStatusChange("Advertising as $serviceName", null)
            },
            onFailed = { errorCode ->
                Log.e(TAG, "mDNS failed: $errorCode")
                onStatusChange("Error: mDNS registration failed ($errorCode)", null)
            }
        )
    }

    /** Step 2: Start the control server (HTTP + RTSP) on port 7000. */
    fun startControlServer() {
        try {
            sideChannels.start()
            controlServer.start()
            isRunning = true
            val ip = mDNS.getLocalIPAddress()
            Log.d(TAG, "Control server started → $ip:${Constants.HTTP_PORT}")
            onStatusChange("Ready for AirPlay", null)
        } catch (e: Exception) {
            Log.e(TAG, "Control server failed to start: ${e.message}")
            onStatusChange("Error: Server failed (${e.message})", null)
        }
    }

    fun stop() {
        if (!isRunning) return
        AirPlayService.onSurfaceAvailable = null
        activeSession = null
        mirroringReceiver.stop()
        audioReceiver.stop()
        sideChannels.stop()
        rtpReceiver.stop()
        videoDecoder.release()
        controlServer.stop()
        mDNS.stopAdvertising()
        isRunning = false
        Log.d(TAG, "All services stopped")
    }

    /** Called on screen off/on; see [MdnsResponder.setPaused]. */
    fun setAsleep(asleep: Boolean) = mDNS.setAsleep(asleep)

    // ── Session callbacks ─────────────────────────────────────────────────────

    private fun onSessionUpdated(session: RtspSessionState) {
        Log.i(TAG, "Session updated: ${session.sessionId} scid=${session.streamConnectionID} timingPort=${session.clientTimingPort}")
        activeSession = session
        mirroringReceiver.updateSession(session)

        if (session.clientIp.isNotBlank() && session.clientTimingPort > 0) {
            sideChannels.startClientTimingSync(session.clientIp, session.clientTimingPort)
        }

        val w = session.sdpInfo?.videoWidth  ?: SdpParser.DEFAULT_WIDTH
        val h = session.sdpInfo?.videoHeight ?: SdpParser.DEFAULT_HEIGHT
        val surface = AirPlayService.videoSurface
        if (surface != null && !videoDecoder.isRunning) {
            videoDecoder.configure(surface, w, h)
            videoDecoder.start()
        } else if (surface == null) {
            bringActivityToFront()
        }
        mirroringReceiver.start(session, videoDecoder)
        if (session.audioActive) {
            if (!audioReceiver.isRunning) {
                audioReceiver.start(session)
            } else {
                audioReceiver.updateSession(session)
            }
        } else {
            if (audioReceiver.isRunning) {
                audioReceiver.stop()
            }
            audioReceiver.updateSession(session)
        }
    }

    /**
     * Called by [AirPlayControlServer] when RTSP RECORD is received.
     * Starts the Phase 3 video pipeline if a [Surface] is available.
     */
    private fun onSessionReady(session: RtspSessionState) {
        Log.i(TAG, "Session ready (RECORD): ${session.sessionId} — starting mirroring receiver")
        onSessionUpdated(session)

        val w = session.sdpInfo?.videoWidth  ?: SdpParser.DEFAULT_WIDTH
        val h = session.sdpInfo?.videoHeight ?: SdpParser.DEFAULT_HEIGHT
        val surface = AirPlayService.videoSurface
        val displayClient = session.clientName.ifBlank { session.clientIp.ifBlank { null } }
        if (surface != null) {
            onStatusChange("▶ Streaming ${w}×$h", displayClient)
        } else {
            Log.w(TAG, "No surface available yet — bringing MainActivity to front")
            onStatusChange("▶ Streaming (waiting for display surface)", displayClient)
            bringActivityToFront()
            AirPlayService.onSurfaceAvailable = { newSurface ->
                if (activeSession != null && !videoDecoder.isRunning) {
                    videoDecoder.configure(newSurface, w, h)
                    videoDecoder.start()
                    onStatusChange("▶ Streaming ${w}×$h", displayClient)
                }
            }
        }
    }

    private fun bringActivityToFront() {
        try {
            val intent = Intent(context, MainActivity::class.java).apply {
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or
                        Intent.FLAG_ACTIVITY_REORDER_TO_FRONT
                )
            }
            context.startActivity(intent)
            AirPlayDebugLog.log(TAG, "Brought MainActivity to foreground for incoming AirPlay stream")
        } catch (e: Exception) {
            Log.w(TAG, "Could not bring MainActivity to front: ${e.message}")
            AirPlayDebugLog.log(TAG, "bringActivityToFront failed: ${e.message}")
        }
    }

    /** Called by [AirPlayControlServer] when RTSP TEARDOWN is received. */
    private fun onSessionEnded(session: RtspSessionState) {
        val current = activeSession
        if (current != null && current.sessionId != session.sessionId) {
            // A stale connection closing must not tear down a newer session.
            AirPlayDebugLog.log(TAG, "Ignoring end of stale session ${session.sessionId} (active=${current.sessionId})")
            return
        }
        Log.d(TAG, "Session ended: ${session.sessionId}")
        AirPlayDebugLog.log(TAG, "Session ended: ${session.sessionId}")
        AirPlayService.onSurfaceAvailable = null
        activeSession = null
        sideChannels.stopClientTimingSync()
        mirroringReceiver.stop()
        audioReceiver.stop()
        rtpReceiver.stop()
        videoDecoder.stop()
        onStatusChange("Ready for AirPlay", null)
    }

    // ── Accessors ──────────────────────────────────────────────────────────────

    fun getLocalIP(): String  = mDNS.getLocalIPAddress()
    fun getDeviceId(): String = mDNS.generateDeviceId()

    // Keep the old method name for backward compatibility with AirPlayService
    @Deprecated("Use startMdnsAdvertisement()", ReplaceWith("startMdnsAdvertisement()"))
    fun startmDNSAdvertisement() = startMdnsAdvertisement()
}
