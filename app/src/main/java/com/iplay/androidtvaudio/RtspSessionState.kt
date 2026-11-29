package com.iplay.androidtvaudio

import java.util.UUID

/**
 * Holds the negotiated parameters for one AirPlay mirroring session.
 *
 * Lifecycle:
 *   IDLE → ANNOUNCED (RTSP ANNOUNCE received, SDP parsed)
 *        → SETUP_DONE (RTSP SETUP received, RTP ports negotiated)
 *        → RECORDING  (RTSP RECORD received, stream active)
 *        → TORN_DOWN  (RTSP TEARDOWN or connection closed)
 *
 * Pure Kotlin data class — no Android SDK. Safe to unit-test on the JVM.
 */
data class RtspSessionState(

    /** Random 8-character hex session ID sent in RTSP Session headers. */
    val sessionId: String = UUID.randomUUID().toString()
        .replace("-", "").take(8),

    /** Current position in the RTSP handshake. */
    val phase: Phase = Phase.IDLE,

    /** SDP parameters extracted from the ANNOUNCE body. */
    val sdpInfo: SdpParser.SdpInfo? = null,

    /** RTP port on which macOS will send video (from SETUP Transport header). */
    val clientVideoPort: Int = 0,

    /** RTP port on which macOS will send audio (clientVideoPort + 2 by default). */
    val clientAudioPort: Int = 0,

    /** UDP port the Fire TV listens on for video RTP packets. */
    val serverVideoPort: Int = Constants.VIDEO_PORT,

    /** UDP port the Fire TV listens on for audio RTP packets. */
    val serverAudioPort: Int = Constants.AUDIO_PORT,

    /** IP address of the macOS client. */
    val clientIp: String = "",

    /** Random 64-bit token included in SETUP stream dict; iPhone echoes it at video TCP connect. */
    val streamConnectionID: Long = 0L,

    val ekey: ByteArray? = null,
    val eiv: ByteArray? = null,
    val decryptedAesKey: ByteArray? = null,
    val sharedSecret: ByteArray? = null,
    val clientTimingPort: Int = 0,
    val audioCompressionType: Int = 8,
    val audioActive: Boolean = false,
    val clientName: String = ""

) {
    // ── Phase enum ────────────────────────────────────────────────────────────

    enum class Phase {
        IDLE,        // No session yet
        ANNOUNCED,   // ANNOUNCE received and SDP parsed
        SETUP_DONE,  // SETUP received, transport ports agreed
        RECORDING,   // RECORD received — stream is live
        TORN_DOWN    // TEARDOWN received or connection closed
    }

    // ── Convenience properties ────────────────────────────────────────────────

    /** True if SDP info was parsed from an ANNOUNCE body. */
    val hasValidSdp: Boolean get() = sdpInfo != null

    /** True only while the session is actively streaming. */
    val isStreaming: Boolean get() = phase == Phase.RECORDING

    /** True if the SDP negotiated AES-128 encryption for the video stream. */
    val isEncrypted: Boolean get() = sdpInfo?.hasEncryption == true

    /** Human-readable phase name for status messages. */
    val phaseName: String get() = phase.name.lowercase()
        .replace('_', ' ')
        .replaceFirstChar { it.uppercase() }
}
