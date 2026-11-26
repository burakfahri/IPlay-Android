package com.example.firetvaudio

import android.util.Log
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.SocketException
import kotlin.concurrent.thread

/**
 * Receives AirPlay video RTP packets over UDP, decrypts them (if AES keys
 * were negotiated in the ANNOUNCE SDP), reassembles H.264 NAL units, and
 * feeds them to [VideoDecoder].
 *
 * One [RtpReceiver] instance is created per streaming session and lives only
 * for the duration of that session (RECORD → TEARDOWN).
 *
 * Pipeline:
 *   UDP datagram → RtpPacket.parse()
 *                → AesDecryptor.decryptIfNeeded() (if AES keys present)
 *                → NaluAssembler.extract()
 *                → VideoDecoder.decode()
 */
class RtpReceiver {

    private val TAG = "RtpReceiver"

    @Volatile private var socket: DatagramSocket? = null

    @Volatile
    var isRunning: Boolean = false
        private set

    private val naluAssembler = NaluAssembler()

    // ── Lifecycle ──────────────────────────────────────────────────────────────

    /**
     * Opens a UDP socket on [session].serverVideoPort and starts a daemon
     * thread that receives RTP packets and feeds the [decoder].
     *
     * Calling [start] when already running first calls [stop].
     */
    fun start(session: RtspSessionState, decoder: VideoDecoder) {
        stop()
        isRunning = true
        naluAssembler.reset()

        thread(name = "RtpReceiver", isDaemon = true) {
            receiveLoop(session, decoder)
        }
        Log.d(TAG, "RTP receiver started on UDP port ${session.serverVideoPort}")
    }

    /**
     * Closes the UDP socket, which causes the receive loop to exit cleanly.
     */
    fun stop() {
        isRunning = false
        try { socket?.close() } catch (_: Exception) {}
        socket = null
        naluAssembler.reset()
        Log.d(TAG, "RTP receiver stopped")
    }

    // ── Receive loop ───────────────────────────────────────────────────────────

    private fun receiveLoop(session: RtspSessionState, decoder: VideoDecoder) {
        try {
            socket = DatagramSocket(session.serverVideoPort)
            val buffer = ByteArray(MAX_PACKET_BYTES)
            val dgram  = DatagramPacket(buffer, buffer.size)

            while (isRunning) {
                try {
                    socket?.receive(dgram) ?: break
                    processPacket(dgram.data, dgram.length, session, decoder)
                } catch (e: SocketException) {
                    if (isRunning) Log.e(TAG, "Socket error: ${e.message}")
                    break
                }
            }
        } catch (e: Exception) {
            if (isRunning) Log.e(TAG, "Receive loop error: ${e.message}")
        } finally {
            isRunning = false
            Log.d(TAG, "Receive loop exited")
        }
    }

    // ── Packet processing ─────────────────────────────────────────────────────

    private fun processPacket(
        data: ByteArray,
        length: Int,
        session: RtspSessionState,
        decoder: VideoDecoder
    ) {
        // Parse the RTP header
        val packet = RtpPacket.parse(data.copyOf(length)) ?: return
        if (!packet.isValid) return

        // Decrypt payload if AES session keys were negotiated
        val sdp = session.sdpInfo
        val payload = if (sdp?.hasEncryption == true) {
            AesDecryptor.decryptIfNeeded(packet.payload, sdp.aesKey, sdp.aesIv)
        } else {
            packet.payload
        }

        // Reassemble FU-A / STAP-A fragments into complete NAL units
        for (nal in naluAssembler.extract(payload)) {
            decoder.decode(nal, packet.timestamp)
        }
    }

    companion object {
        /** Max UDP payload (theoretical max is 65507; cap at 64 KB). */
        private const val MAX_PACKET_BYTES = 65536
    }
}
