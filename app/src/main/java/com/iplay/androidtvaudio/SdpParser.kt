package com.iplay.androidtvaudio

import java.util.Base64

/**
 * Parses the SDP (Session Description Protocol) body that macOS sends in the
 * RTSP ANNOUNCE request to describe the AirPlay mirroring stream.
 *
 * Key fields extracted:
 *   a=aeskey:   AES-128 key (base64, 16 bytes) — absent if stream is unencrypted
 *   a=aesiv:    AES-128 IV  (base64, 16 bytes)
 *   a=frameSize:96 <width> <height>
 *   m=video / m=audio — RTP payload type for each stream
 *
 * Pure Kotlin — no Android SDK. Fully testable on the JVM.
 *
 * Example SDP excerpt from macOS:
 *   v=0
 *   o=airplay 3871736682 0 IN IP4 192.168.1.100
 *   s=AirTunes
 *   t=0 0
 *   m=video 0 RTP/AVP 96
 *   a=rtpmap:96 H264/90000
 *   a=frameSize:96 1920 1080
 *   a=aeskey:AAAAAAAAAAAAAAAAAAAAAA==
 *   a=aesiv:BBBBBBBBBBBBBBBBBBBBBB==
 */
object SdpParser {

    // ── Result type ───────────────────────────────────────────────────────────

    /**
     * Parsed result from an SDP body.
     *
     * @param aesKey         16-byte AES-128 key; null if stream is unencrypted
     * @param aesIv          16-byte AES-128 IV; null if stream is unencrypted
     * @param videoWidth     negotiated video width  (default 1920)
     * @param videoHeight    negotiated video height (default 1080)
     * @param videoPayloadType  RTP payload type for video (usually 96)
     * @param audioPayloadType  RTP payload type for audio (usually 96)
     */
    data class SdpInfo(
        val aesKey: ByteArray?,
        val aesIv: ByteArray?,
        val videoWidth: Int,
        val videoHeight: Int,
        val videoPayloadType: Int = 96,
        val audioPayloadType: Int = 96
    ) {
        /** True only when both key and IV were successfully decoded. */
        val hasEncryption: Boolean get() = aesKey != null && aesIv != null

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is SdpInfo) return false
            return videoWidth      == other.videoWidth  &&
                   videoHeight     == other.videoHeight &&
                   videoPayloadType == other.videoPayloadType &&
                   audioPayloadType == other.audioPayloadType &&
                   (aesKey == null) == (other.aesKey == null) &&
                   (aesIv  == null) == (other.aesIv  == null) &&
                   (aesKey?.contentEquals(other.aesKey!!) != false) &&
                   (aesIv?.contentEquals(other.aesIv!!)   != false)
        }

        override fun hashCode(): Int {
            var result = aesKey?.contentHashCode() ?: 0
            result = 31 * result + (aesIv?.contentHashCode() ?: 0)
            result = 31 * result + videoWidth
            result = 31 * result + videoHeight
            return result
        }
    }

    // ── Parser ────────────────────────────────────────────────────────────────

    /**
     * Parses an SDP body and returns the extracted stream parameters.
     * Malformed or missing lines are silently ignored (AES fields → null,
     * dimensions → defaults). This makes the parser tolerant of
     * unencrypted or future AirPlay variants.
     */
    fun parse(sdpBody: String): SdpInfo {
        var aesKey: ByteArray?  = null
        var aesIv:  ByteArray?  = null
        var videoWidth          = DEFAULT_WIDTH
        var videoHeight         = DEFAULT_HEIGHT
        var videoPayloadType    = DEFAULT_PAYLOAD_TYPE
        var audioPayloadType    = DEFAULT_PAYLOAD_TYPE

        for (line in sdpBody.lines()) {
            val trimmed = line.trim()
            when {
                // a=aeskey:<base64>
                trimmed.startsWith("a=aeskey:") -> {
                    aesKey = tryBase64(trimmed.removePrefix("a=aeskey:").trim())
                }

                // a=aesiv:<base64>
                trimmed.startsWith("a=aesiv:") -> {
                    aesIv = tryBase64(trimmed.removePrefix("a=aesiv:").trim())
                }

                // a=frameSize:96 1920 1080
                trimmed.startsWith("a=frameSize:") -> {
                    val rest  = trimmed.removePrefix("a=frameSize:").trim()
                    val parts = rest.split(Regex("\\s+"))
                    // parts[0] = payload type, parts[1] = width, parts[2] = height
                    if (parts.size >= 3) {
                        videoWidth  = parts[1].toIntOrNull() ?: videoWidth
                        videoHeight = parts[2].toIntOrNull() ?: videoHeight
                    }
                }

                // m=video 0 RTP/AVP 96
                trimmed.startsWith("m=video") -> {
                    val parts = trimmed.split(Regex("\\s+"))
                    if (parts.size >= 4) {
                        videoPayloadType = parts[3].toIntOrNull() ?: videoPayloadType
                    }
                }

                // m=audio 0 RTP/AVP 96
                trimmed.startsWith("m=audio") -> {
                    val parts = trimmed.split(Regex("\\s+"))
                    if (parts.size >= 4) {
                        audioPayloadType = parts[3].toIntOrNull() ?: audioPayloadType
                    }
                }
            }
        }

        return SdpInfo(aesKey, aesIv, videoWidth, videoHeight, videoPayloadType, audioPayloadType)
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private fun tryBase64(s: String): ByteArray? = try {
        Base64.getDecoder().decode(s)
    } catch (_: Exception) {
        null
    }

    const val DEFAULT_WIDTH        = 1920
    const val DEFAULT_HEIGHT       = 1080
    const val DEFAULT_PAYLOAD_TYPE = 96
}
