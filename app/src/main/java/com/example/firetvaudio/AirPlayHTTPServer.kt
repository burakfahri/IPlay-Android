package com.example.firetvaudio

import android.os.Build
import android.util.Log
import fi.iki.elonen.NanoHTTPD

/**
 * Phase 1 HTTP server.
 *
 * macOS hits GET /info as the very first thing after mDNS discovery to read
 * the device's AirPlay capabilities. We respond with a minimal plist that
 * identifies us as an AirPlay receiver.
 *
 * Phase 2 will add proper RTSP handling (ANNOUNCE / SETUP / RECORD) to actually
 * establish a streaming session.
 */
class AirPlayHTTPServer(
    port: Int,
    private val onStatusChange: (status: String, clientIP: String?) -> Unit
) : NanoHTTPD(port) {

    private val TAG = "AirPlayHTTPServer"

    override fun serve(session: IHTTPSession?): Response {
        if (session == null) {
            return newFixedLengthResponse(Response.Status.BAD_REQUEST, MIME_PLAINTEXT, "Bad Request")
        }

        val method   = session.method
        val uri      = session.uri
        val clientIP = session.remoteIpAddress ?: "Unknown"

        Log.d(TAG, "← $method $uri  from $clientIP")

        return when {

            // ── GET /info ────────────────────────────────────────────────────
            // macOS fetches this immediately after connecting to verify
            // we speak AirPlay and to read our capability flags.
            (uri == "/info" || uri == "/server-info") && method == Method.GET -> {
                Log.d(TAG, "Serving /info to $clientIP")
                onStatusChange("Mac is reading device info…", clientIP)
                newFixedLengthResponse(
                    Response.Status.OK,
                    "text/x-apple-plist+xml",
                    buildInfoPlist()
                )
            }

            // ── Phase 2 placeholder ──────────────────────────────────────────
            // macOS will try POST /pair-setup and RTSP ANNOUNCE after /info.
            // Acknowledge so the connection doesn't hard-fail, but we don't
            // do anything useful yet.
            method == Method.POST -> {
                Log.d(TAG, "POST $uri — Phase 2 (RTSP handshake) not yet implemented")
                onStatusChange("Handshake started (Phase 2 needed)", clientIP)
                newFixedLengthResponse(Response.Status.OK, MIME_PLAINTEXT, "OK")
            }

            // ── OPTIONS ──────────────────────────────────────────────────────
            method == Method.OPTIONS -> {
                val response = newFixedLengthResponse(Response.Status.OK, MIME_PLAINTEXT, "OK")
                response.addHeader(
                    "Public",
                    "ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, TEARDOWN, OPTIONS, GET_PARAMETER, SET_PARAMETER"
                )
                response
            }

            else -> {
                Log.d(TAG, "404: $method $uri")
                newFixedLengthResponse(Response.Status.NOT_FOUND, MIME_PLAINTEXT, "Not Found")
            }
        }
    }

    // ── Info plist ────────────────────────────────────────────────────────────

    /**
     * Returns an Apple property list describing this AirPlay receiver.
     *
     * Key fields macOS validates:
     *   deviceID    — must match the mDNS deviceid TXT record
     *   features    — capability bitmask (119480319 = 0x71F4000)
     *   model       — must be a known Apple TV model string
     *   srcvers     — AirPlay version string
     *   statusFlags — 68 = connected and powered on
     */
    private fun buildInfoPlist(): String {
        // Build.FINGERPRINT / Build.MODEL are Android system fields that return null
        // in JVM unit tests even though Kotlin types them as non-null String.
        val seed  = Build.FINGERPRINT?.takeIf { it.isNotEmpty() } ?: "test-fingerprint"
        val model = Build.MODEL?.takeIf { it.isNotEmpty() } ?: "FireTV"
        val deviceId   = AirPlayUtils.generateDeviceId(seed)
        val deviceName = AirPlayUtils.buildServiceName(model)
        return AirPlayUtils.buildInfoPlist(deviceId, deviceName)
    }
}
