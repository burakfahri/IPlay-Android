package com.iplay.androidtvaudio

import android.util.Log
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread

/**
 * Hosts the AirPlay 2 side-channel servers:
 *  - UDP NTP Timing server on [timingPort] (default 7011) + optional client timing sync
 *  - TCP Event server on [eventPort] (default 7010)
 */
class AirPlaySideChannels(
    private val timingPort: Int = Constants.TIMING_PORT,
    private val eventPort: Int = Constants.EVENT_PORT
) {
    private val TAG = "AirPlaySideChannels"

    @Volatile
    var isRunning: Boolean = false
        private set

    @Volatile private var timingSocket: DatagramSocket? = null
    @Volatile private var eventServerSocket: ServerSocket? = null
    @Volatile private var controlSinkSocket: DatagramSocket? = null
    @Volatile private var clientTimingSyncActive: Boolean = false

    private val eventSockets = ConcurrentHashMap<String, Socket>()

    // ── Lifecycle ─────────────────────────────────────────────────────────────

    fun start() {
        stop()
        isRunning = true

        thread(name = "AirPlayTimingServer", isDaemon = true) {
            runTimingServer()
        }

        thread(name = "AirPlayEventServer", isDaemon = true) {
            runEventServer()
        }

        thread(name = "AirPlayControlUdpSink", isDaemon = true) {
            runUdpSink(Constants.CONTROL_PORT) { controlSinkSocket = it }
        }
    }

    fun stop() {
        isRunning = false
        stopClientTimingSync()

        try { timingSocket?.close() } catch (_: Exception) {}
        timingSocket = null

        try { eventServerSocket?.close() } catch (_: Exception) {}
        eventServerSocket = null

        try { controlSinkSocket?.close() } catch (_: Exception) {}
        controlSinkSocket = null

        for ((_, sock) in eventSockets) {
            try { sock.close() } catch (_: Exception) {}
        }
        eventSockets.clear()
        Log.i(TAG, "Side channels stopped")
    }

    private fun runUdpSink(port: Int, assign: (DatagramSocket) -> Unit) {
        try {
            val sock = DatagramSocket(null).apply {
                reuseAddress = true
                bind(InetSocketAddress(port))
            }
            assign(sock)
            Log.i(TAG, "UDP sink listening on port $port")
            val buf = ByteArray(2048)
            val pkt = DatagramPacket(buf, buf.size)
            while (isRunning) {
                try {
                    sock.receive(pkt)
                } catch (e: SocketException) {
                    break
                }
            }
        } catch (e: Exception) {
            if (isRunning) Log.w(TAG, "UDP sink $port error: ${e.message}")
        }
    }

    // ── UDP Timing Server (port 7011) ─────────────────────────────────────────

    private fun runTimingServer() {
        try {
            val sock = DatagramSocket(null).apply {
                reuseAddress = true
                bind(InetSocketAddress(timingPort))
            }
            timingSocket = sock
            Log.d(TAG, "UDP Timing server listening on port $timingPort")

            val buf = ByteArray(128)
            val pkt = DatagramPacket(buf, buf.size)

            while (isRunning) {
                try {
                    sock.receive(pkt)
                    val recvTs = currentNtpTimestamp()
                    val len = pkt.length
                    val req = pkt.data

                    val resp: ByteArray? = when {
                        len == 32 -> buildAirPlayTimingResponse(req, recvTs)
                        len >= 48 -> buildRfc5905TimingResponse(req, recvTs)
                        else -> null
                    }

                    if (resp != null) {
                        val reply = DatagramPacket(resp, resp.size, pkt.address, pkt.port)
                        sock.send(reply)
                    }
                } catch (e: SocketException) {
                    if (isRunning) Log.e(TAG, "Timing socket error: ${e.message}")
                    break
                }
            }
        } catch (e: Exception) {
            if (isRunning) Log.e(TAG, "Timing server error: ${e.message}")
        }
    }

    private fun buildAirPlayTimingResponse(req: ByteArray, recvTs: Long): ByteArray {
        val resp = ByteArray(32)
        // Bytes 0..7: 0x80, 0xd3, 0x00, 0x07, 0, 0, 0, 0
        resp[0] = 0x80.toByte()
        resp[1] = 0xd3.toByte()
        resp[2] = 0x00
        resp[3] = 0x07
        // Bytes 8..15: client's transmit timestamp (req[24..31])
        System.arraycopy(req, 24, resp, 8, 8)
        // Bytes 16..23: recvTs
        writeLongBE(resp, 16, recvTs)
        // Bytes 24..31: xmitTs
        writeLongBE(resp, 24, currentNtpTimestamp())
        return resp
    }

    private fun buildRfc5905TimingResponse(req: ByteArray, recvTs: Long): ByteArray {
        val resp = ByteArray(48)
        resp[0] = 0x1C.toByte() // LI=0, VN=3, Mode=4 (Server)
        resp[1] = 1             // Stratum 1
        resp[2] = 4             // Poll
        resp[3] = (-20).toByte() // Precision
        // Bytes 24..31: origin_ts copied from req[40..47]
        System.arraycopy(req, 40, resp, 24, 8)
        // Bytes 32..39: recvTs
        writeLongBE(resp, 32, recvTs)
        // Bytes 40..47: xmitTs
        writeLongBE(resp, 40, currentNtpTimestamp())
        return resp
    }

    // ── Client Timing Sync ────────────────────────────────────────────────────

    fun startClientTimingSync(clientIp: String, clientTimingPort: Int) {
        stopClientTimingSync()
        if (clientTimingPort <= 0 || clientIp.isBlank()) return

        clientTimingSyncActive = true
        thread(name = "AirPlayTimingSync", isDaemon = true) {
            var fallbackSocket: DatagramSocket? = null
            try {
                val targetAddr = InetAddress.getByName(clientIp)
                while (isRunning && clientTimingSyncActive) {
                    val req = ByteArray(32)
                    req[0] = 0x80.toByte()
                    req[1] = 0xd2.toByte()
                    req[2] = 0x00
                    req[3] = 0x07
                    // Bytes 4..23 are zero; bytes 24..31 are xmitTs
                    writeLongBE(req, 24, currentNtpTimestamp())

                    val pkt = DatagramPacket(req, req.size, targetAddr, clientTimingPort)
                    val sock = timingSocket ?: (fallbackSocket ?: DatagramSocket().also { fallbackSocket = it })
                    try {
                        sock.send(pkt)
                    } catch (e: Exception) {
                        if (isRunning && clientTimingSyncActive) {
                            Log.w(TAG, "Timing sync send error: ${e.message}")
                        }
                    }

                    Thread.sleep(200L)
                }
            } catch (_: InterruptedException) {
                // Normal stop
            } catch (e: Exception) {
                if (isRunning && clientTimingSyncActive) {
                    Log.w(TAG, "Client timing sync error: ${e.message}")
                }
            } finally {
                try { fallbackSocket?.close() } catch (_: Exception) {}
            }
        }
        Log.d(TAG, "Started client timing sync to $clientIp:$clientTimingPort")
    }

    fun stopClientTimingSync() {
        clientTimingSyncActive = false
    }

    // ── TCP Event Server (port 7010) ──────────────────────────────────────────

    private fun runEventServer() {
        try {
            val server = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(eventPort))
            }
            eventServerSocket = server
            Log.d(TAG, "TCP Event server listening on port $eventPort")

            while (isRunning) {
                try {
                    val client = server.accept()
                    val clientIp = client.inetAddress?.hostAddress ?: ""
                    if (clientIp.isNotEmpty()) {
                        eventSockets.put(clientIp, client)?.let { old ->
                            try { old.close() } catch (_: Exception) {}
                        }
                    }
                    Log.i(TAG, "Event client connected: $clientIp")
                    AirPlayDebugLog.log(TAG, "TCP Event 7010 connected: $clientIp")

                    thread(name = "AirPlayEventDrain-$clientIp", isDaemon = true) {
                        drainEventSocket(clientIp, client)
                    }
                } catch (e: SocketException) {
                    if (isRunning) Log.e(TAG, "Event accept error: ${e.message}")
                    break
                }
            }
        } catch (e: Exception) {
            if (isRunning) Log.e(TAG, "Event server error: ${e.message}")
        }
    }

    private fun drainEventSocket(clientIp: String, socket: Socket) {
        try {
            val input = socket.getInputStream()
            val buf = ByteArray(1024)
            while (isRunning && !socket.isClosed) {
                val read = input.read(buf)
                if (read < 0) break
            }
        } catch (_: Exception) {
            // Connection closed
        } finally {
            if (clientIp.isNotEmpty()) {
                eventSockets.remove(clientIp, socket)
            }
            try { socket.close() } catch (_: Exception) {}
        }
    }

    fun sendMirroringStartedEvent(clientIp: String) {
        val socket = eventSockets[clientIp] ?: return
        if (socket.isClosed) return

        try {
            val body = buildStringDictBplist(
                mapOf(
                    "type" to "updateMirroringState",
                    "value" to "started"
                )
            )
            val header = buildString {
                append("POST /event HTTP/1.1\r\n")
                append("Content-Type: application/x-apple-binary-plist\r\n")
                append("Content-Length: ").append(body.size).append("\r\n")
                append("\r\n")
            }.toByteArray(Charsets.US_ASCII)

            synchronized(socket) {
                val out = socket.getOutputStream()
                out.write(header)
                out.write(body)
                out.flush()
            }
            Log.d(TAG, "Sent mirroring started event to $clientIp")
        } catch (e: Exception) {
            Log.w(TAG, "Failed to send mirroring started event to $clientIp: ${e.message}")
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private fun currentNtpTimestamp(): Long {
        val nowMs = System.currentTimeMillis()
        val sec = nowMs / 1000L + 2_208_988_800L
        val frac = ((nowMs % 1000L) * 4_294_967_296L / 1000L) and 0xFFFFFFFFL
        return (sec shl 32) or frac
    }

    private fun writeLongBE(dst: ByteArray, offset: Int, value: Long) {
        dst[offset]     = (value ushr 56).toByte()
        dst[offset + 1] = (value ushr 48).toByte()
        dst[offset + 2] = (value ushr 40).toByte()
        dst[offset + 3] = (value ushr 32).toByte()
        dst[offset + 4] = (value ushr 24).toByte()
        dst[offset + 5] = (value ushr 16).toByte()
        dst[offset + 6] = (value ushr 8).toByte()
        dst[offset + 7] = value.toByte()
    }

    private fun buildStringDictBplist(entries: Map<String, String>): ByteArray {
        val objects = mutableListOf<ByteArray>()
        val keys = entries.keys.toList()
        val values = entries.values.toList()

        // Object 0: root dict (placeholder, filled after string refs are known)
        objects.add(ByteArray(0))

        val keyRefs = keys.map { s ->
            val ref = objects.size
            objects.add(encodeAsciiString(s))
            ref
        }
        val valRefs = values.map { s ->
            val ref = objects.size
            objects.add(encodeAsciiString(s))
            ref
        }

        // Encode root dict with 1-byte object refs
        val dictOut = ByteArrayOutputStream()
        val count = keys.size
        if (count < 0x0F) {
            dictOut.write(0xD0 or count)
        } else {
            dictOut.write(0xDF)
            dictOut.write(encodeLengthInt(count))
        }
        for (ref in keyRefs) dictOut.write(ref and 0xFF)
        for (ref in valRefs) dictOut.write(ref and 0xFF)
        objects[0] = dictOut.toByteArray()

        val body = ByteArrayOutputStream()
        body.write("bplist00".toByteArray(Charsets.US_ASCII))
        val offsets = IntArray(objects.size)
        for (i in objects.indices) {
            offsets[i] = body.size()
            body.write(objects[i])
        }

        val offsetTableOffset = body.size().toLong()
        for (off in offsets) {
            body.write(off and 0xFF)
        }

        val trailer = ByteBuffer.allocate(32).order(ByteOrder.BIG_ENDIAN)
        trailer.put(ByteArray(6))
        trailer.put(1.toByte()) // offsetIntSize
        trailer.put(1.toByte()) // objectRefSize
        trailer.putLong(objects.size.toLong())
        trailer.putLong(0L)     // topObject
        trailer.putLong(offsetTableOffset)
        body.write(trailer.array())

        return body.toByteArray()
    }

    private fun encodeAsciiString(s: String): ByteArray {
        val ascii = s.toByteArray(Charsets.US_ASCII)
        return if (ascii.size < 0x0F) {
            byteArrayOf((0x50 or ascii.size).toByte()) + ascii
        } else {
            byteArrayOf(0x5F.toByte()) + encodeLengthInt(ascii.size) + ascii
        }
    }

    private fun encodeLengthInt(len: Int): ByteArray = when {
        len <= 0xFF   -> byteArrayOf(0x10.toByte(), len.toByte())
        len <= 0xFFFF -> byteArrayOf(0x11.toByte(), (len shr 8).toByte(), len.toByte())
        else          -> ByteBuffer.allocate(5).order(ByteOrder.BIG_ENDIAN)
            .put(0x12.toByte()).putInt(len).array()
    }
}
