package com.iplay.androidtvaudio

import android.util.Log
import java.io.InputStream
import java.io.OutputStream
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import kotlin.concurrent.thread

/**
 * Phase 2+ TCP server for the AirPlay control channel on port 7000.
 *
 * Why raw byte I/O instead of BufferedReader?
 * ───────────────────────────────────────────
 * pair-setup and pair-verify carry binary TLV8 payloads.  A UTF-8 (or even
 * UTF-16) text reader corrupts byte sequences that are not valid in that
 * encoding.  We therefore read the socket as raw bytes:
 *   • Request line + headers : read byte-by-byte until we find \r\n\r\n
 *   • Body                   : read exactly Content-Length bytes from the
 *                              same InputStream — no charset conversion
 *
 * The [HapPairing] instance is shared with mDNSService so both advertise
 * and use the same Ed25519 long-term key pair.
 */
class AirPlayControlServer(
    private val port:           Int,
    private val hapPairing:     HapPairing,
    private val onStatusChange: (String, String?) -> Unit = { _, _ -> },
    private val onSessionReady: (RtspSessionState) -> Unit = {},
    private val onSessionEnded: (RtspSessionState) -> Unit = {},
    private val onSessionUpdated: (RtspSessionState) -> Unit = {},
    private val onVolumeChange: (Float) -> Unit = {}
) {
    private val TAG = "AirPlayControlServer"

    companion object {
        /** Set by AirPlayService to wake the device when a sender starts a session. */
        @Volatile var onSessionStart: ((clientIp: String) -> Unit)? = null
    }

    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile var isRunning: Boolean = false
        private set

    // ── Lifecycle ──────────────────────────────────────────────────────────────

    fun start() {
        check(!isRunning) { "Server already running on port $port" }
        serverSocket = ServerSocket(port)
        isRunning    = true
        Log.d(TAG, "Control server started on port $port")
        thread(name = "AirPlay-Accept", isDaemon = true) { acceptLoop() }
    }

    fun stop() {
        isRunning = false
        try { serverSocket?.close() } catch (_: Exception) {}
        serverSocket = null
        Log.d(TAG, "Control server stopped")
    }

    // ── Accept loop ────────────────────────────────────────────────────────────

    private fun acceptLoop() {
        while (isRunning) {
            try {
                val client = serverSocket?.accept() ?: break
                val ip     = client.inetAddress?.hostAddress ?: "unknown"
                Log.d(TAG, "Client connected: $ip")
                thread(name = "AirPlay-$ip", isDaemon = true) {
                    handleConnection(client, ip)
                }
            } catch (e: SocketException) {
                if (isRunning) Log.e(TAG, "Accept error: ${e.message}")
                break
            } catch (e: Exception) {
                Log.e(TAG, "Unexpected accept error: ${e.message}")
            }
        }
    }

    // ── Connection handler ─────────────────────────────────────────────────────

    private fun handleConnection(socket: Socket, clientIp: String) {
        val handler = RtspHandler(hapPairing, onStatusChange, onSessionReady, onSessionEnded, onSessionUpdated, onVolumeChange)
        AirPlayDebugLog.log(TAG, "Client connected: $clientIp")
        Log.i(TAG, "Client connected: $clientIp")
        val connStart = System.currentTimeMillis()
        var reqCount = 0
        var lastReq = "-"
        var endReason = "loop ended"
        try {
            socket.use { s ->
                val rawIn  = s.inputStream
                val rawOut = s.outputStream

                // Active streams — swapped for HAP-encrypted ones after pair-verify.
                var input:  java.io.InputStream  = rawIn
                var output: java.io.OutputStream = rawOut

                while (isRunning && !s.isClosed) {
                    val request = readRequest(input, clientIp)
                    if (request == null) { endReason = "peer closed / unreadable request"; break }
                    reqCount++
                    if (request.uri != "/feedback") lastReq = "${request.method} ${request.uri}"

                    val msgIn = "← ${request.method} ${request.uri} [${request.protocol}] ct=${request.contentType} len=${request.bodyBytes.size}"
                    Log.i(TAG, msgIn)
                    AirPlayDebugLog.log(TAG, msgIn)
                    // A sender starting a session (not a status probe like /info or /debug-log).
                    if (request.uri.startsWith("/pair-") || request.method == "SETUP" ||
                        request.uri == "/play" || request.uri == "/web/open") {
                        onSessionStart?.invoke(clientIp)
                        NeighborKeeper.remember(clientIp)
                    }

                    val response = handler.handle(request)

                    val respLen = response.bodyBytes?.size ?: response.body.toByteArray(Charsets.UTF_8).size
                    val msgOut = "→ ${response.statusCode} ${response.statusMessage} len=$respLen ct=${response.headers["Content-Type"] ?: ""}"
                    Log.i(TAG, msgOut)
                    AirPlayDebugLog.log(TAG, msgOut)

                    output.write(response.toWireBytes())
                    output.flush()

                    // ── PTTH upgrade (AirPlay video) ───────────────────────────
                    // After 101 the direction flips: we send POST /event (FCUP)
                    // requests and the sender answers with HTTP responses, which
                    // are only logged. This connection never carries requests again.
                    if (response.statusCode == 101) {
                        AirPlayVideo.setReverseChannel(output)
                        try {
                            while (isRunning && !s.isClosed) {
                                val reply = readRequest(input, clientIp) ?: break
                                reqCount++
                                AirPlayDebugLog.log(TAG, "reverse ← ${reply.method} ${reply.uri} ${reply.protocol}")
                            }
                        } finally {
                            AirPlayVideo.clearReverseChannel(output)
                        }
                        endReason = "reverse channel closed"
                        break
                    }

                    // ── HAP session upgrade ────────────────────────────────────
                    // After pair-verify M4 is sent, all subsequent traffic is
                    // encrypted with ChaCha20-Poly1305 using per-direction keys.
                    hapPairing.consumeHapSessionKeys()?.let { keys ->
                        val hap = HapSocket(keys.outKey, keys.inKey, rawIn, rawOut)
                        input  = hap.inputStream
                        output = hap.outputStream
                        Log.d(TAG, "→ HAP encrypted session started for $clientIp")
                    }

                    if (request.headers["connection"]?.lowercase() == "close") { endReason = "Connection: close"; break }
                }
            }
        } catch (e: Exception) {
            endReason = "${e.javaClass.simpleName}: ${e.message}"
        }
        if (isRunning) handler.connectionClosed(clientIp)
        val summary = "Client disconnected: $clientIp after ${(System.currentTimeMillis() - connStart) / 1000}s, " +
            "$reqCount reqs, last=$lastReq, reason=$endReason"
        Log.i(TAG, summary)
        AirPlayDebugLog.log(TAG, summary)
    }

    // ── Request parser (raw bytes, no charset conversion) ─────────────────────

    /**
     * Reads one HTTP/RTSP request from [input].
     *
     * Headers are read byte-by-byte until the blank-line delimiter (\r\n\r\n).
     * The body is then read as raw bytes using the Content-Length value.
     * The body is stored as both ByteArray (for binary TLV8) and an
     * ISO-8859-1 String (lossless, for text bodies such as SDP).
     */
    internal fun readRequest(input: InputStream, clientIp: String): RtspRequest? {
        // ── Read header block ──────────────────────────────────────────────────
        val headerBuf = ByteArray(8192)
        var headerLen = 0
        var prev0 = 0; var prev1 = 0; var prev2 = 0

        while (true) {
            val b = input.read()
            if (b == -1) return null                      // EOF
            if (headerLen >= headerBuf.size) return null  // header too large

            headerBuf[headerLen++] = b.toByte()

            // Detect \r\n\r\n end of headers
            if (prev2 == '\r'.code && prev1 == '\n'.code &&
                prev0 == '\r'.code && b     == '\n'.code) break

            prev2 = prev1; prev1 = prev0; prev0 = b
        }

        val headerText = String(headerBuf, 0, headerLen, Charsets.ISO_8859_1)
        val lines      = headerText.split("\r\n")

        // ── Parse request line ─────────────────────────────────────────────────
        val firstNonBlank = lines.firstOrNull { it.isNotBlank() } ?: return null
        val parts    = firstNonBlank.trim().split(" ", limit = 3)
        val method   = parts[0]
        val uri      = parts.getOrElse(1) { "/" }
        val protocol = parts.getOrElse(2) { "HTTP/1.1" }

        // ── Parse headers ──────────────────────────────────────────────────────
        val headers = mutableMapOf<String, String>()
        for (line in lines.drop(1)) {
            if (line.isBlank()) break
            val colon = line.indexOf(':')
            if (colon > 0) {
                headers[line.substring(0, colon).trim().lowercase()] =
                    line.substring(colon + 1).trim()
            }
        }

        // ── Read body as raw bytes ─────────────────────────────────────────────
        val contentLength = headers["content-length"]?.toIntOrNull() ?: 0
        val bodyBytes = if (contentLength > 0) {
            val buf  = ByteArray(contentLength)
            var read = 0
            while (read < contentLength) {
                val n = input.read(buf, read, contentLength - read)
                if (n == -1) break
                read += n
            }
            buf.copyOf(read)
        } else ByteArray(0)

        // ISO-8859-1 gives a lossless string view of binary data
        val bodyString = String(bodyBytes, Charsets.ISO_8859_1)

        return RtspRequest(method, uri, protocol, headers, bodyString, clientIp, bodyBytes)
    }
}
