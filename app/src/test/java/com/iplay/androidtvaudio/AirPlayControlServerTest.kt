package com.iplay.androidtvaudio

import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.Socket

/**
 * Integration tests for [AirPlayControlServer].
 *
 * Spins up a real TCP server on a high ephemeral port and sends actual
 * HTTP/RTSP requests to verify end-to-end behaviour.
 */
class AirPlayControlServerTest {

    private val TEST_PORT    = 18780
    private val statusEvents = mutableListOf<Pair<String, String?>>()
    private val readySessions  = mutableListOf<RtspSessionState>()

    private lateinit var server: AirPlayControlServer

    @Before
    fun startServer() {
        statusEvents.clear()
        readySessions.clear()
        server = AirPlayControlServer(
            port           = TEST_PORT,
            hapPairing     = HapPairing(),
            onStatusChange = { msg, ip -> statusEvents += msg to ip },
            onSessionReady = { s -> readySessions += s }
        )
        server.start()
        Thread.sleep(100)   // give the accept thread time to bind
    }

    @After
    fun stopServer() {
        server.stop()
        Thread.sleep(50)
    }

    // ── Server lifecycle ──────────────────────────────────────────────────────

    @Test
    fun `server is running after start`() {
        assertTrue("Server must report isRunning=true", server.isRunning)
    }

    @Test
    fun `server stops cleanly`() {
        server.stop()
        assertFalse("Server must report isRunning=false after stop", server.isRunning)
    }

    // ── HTTP — GET /info ──────────────────────────────────────────────────────

    @Test
    fun `GET info returns 200`() {
        val resp = send("GET /info HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        assertTrue("Status line must be 200", resp.statusLine.contains("200"))
    }

    @Test
    fun `GET info Content-Type is plist`() {
        val resp = send("GET /info HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        val ct   = resp.header("content-type")
        assertTrue("Content-Type must be plist/xml, got: $ct",
            ct.contains("plist") || ct.contains("xml"))
    }

    @Test
    fun `GET info body is well-formed plist`() {
        val resp = send("GET /info HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        assertTrue("Body must be valid plist", AirPlayUtils.isWellFormedPlist(resp.body))
    }

    @Test
    fun `GET info plist contains deviceID`() {
        val resp = send("GET /info HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        val id   = AirPlayUtils.extractPlistValue(resp.body, "deviceID")
        assertNotNull("deviceID must be present", id)
        assertTrue("deviceID must be valid MAC", AirPlayUtils.isValidMacAddress(id!!))
    }

    @Test
    fun `GET unknown path returns 404`() {
        val resp = send("GET /does-not-exist HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        assertTrue("Unknown path must be 404", resp.statusLine.contains("404"))
    }

    // ── HTTP — OPTIONS ────────────────────────────────────────────────────────

    @Test
    fun `OPTIONS returns 200 with Public header`() {
        val resp = send("OPTIONS / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        assertTrue("OPTIONS must be 200", resp.statusLine.contains("200"))
        val pub = resp.header("public")
        assertTrue("Public header must list ANNOUNCE", pub.contains("ANNOUNCE"))
        assertTrue("Public header must list SETUP",    pub.contains("SETUP"))
    }

    // ── HTTP — POST ───────────────────────────────────────────────────────────

    @Test
    fun `POST returns 200`() {
        val resp = send("POST /pair-setup HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        assertTrue("POST must return 200", resp.statusLine.contains("200"))
    }

    // ── RTSP — ANNOUNCE / SETUP / RECORD / TEARDOWN ───────────────────────────

    @Test
    fun `RTSP ANNOUNCE returns 200`() {
        val body = minimalSdp()
        val req  = rtspRequest("ANNOUNCE", body = body, cseq = 1)
        val resp = sendRaw(req + "\r\n\r\n")
        assertTrue("ANNOUNCE must return 200", resp.statusLine.contains("200"))
    }

    @Test
    fun `RTSP SETUP returns 200 with Transport and Session headers`() {
        val conn = openSocket()
        try {
            val writer = conn.first
            val reader = conn.second

            sendOn(writer, rtspRequest("ANNOUNCE", body = minimalSdp(), cseq = 1))
            readResponse(reader)  // consume ANNOUNCE response

            sendOn(writer, rtspRequest(
                "SETUP",
                headers = "Transport: RTP/AVP/UDP;unicast;client_port=5000-5001",
                cseq = 2
            ))
            val setupResp = readResponse(reader)

            assertTrue("SETUP must return 200", setupResp.statusLine.contains("200"))
            assertFalse("SETUP must return Session header", setupResp.header("session").isBlank())
            assertFalse("SETUP must return Transport header", setupResp.header("transport").isBlank())
        } finally {
            conn.third.close()
        }
    }

    @Test
    fun `full RTSP handshake ANNOUNCE SETUP RECORD fires onSessionReady`() {
        val conn = openSocket()
        try {
            val (writer, reader, _) = conn

            sendOn(writer, rtspRequest("ANNOUNCE", body = minimalSdp(), cseq = 1))
            readResponse(reader)

            sendOn(writer, rtspRequest(
                "SETUP",
                headers = "Transport: RTP/AVP/UDP;unicast;client_port=5000-5001",
                cseq = 2
            ))
            readResponse(reader)

            sendOn(writer, rtspRequest("RECORD", cseq = 3))
            readResponse(reader)

            Thread.sleep(100)  // let the callback propagate
            assertEquals("onSessionReady must fire exactly once", 1, readySessions.size)
            assertEquals(RtspSessionState.Phase.RECORDING, readySessions[0].phase)
        } finally {
            conn.third.close()
        }
    }

    @Test
    fun `RTSP TEARDOWN returns 200`() {
        val conn = openSocket()
        try {
            val (writer, reader, _) = conn
            doHandshake(writer, reader)

            sendOn(writer, rtspRequest("TEARDOWN", cseq = 4))
            val resp = readResponse(reader)

            assertTrue("TEARDOWN must return 200", resp.statusLine.contains("200"))
        } finally {
            conn.third.close()
        }
    }

    // ── Persistent connection ─────────────────────────────────────────────────

    @Test
    fun `multiple requests on same connection all succeed`() {
        val conn = openSocket()
        try {
            val (writer, reader, _) = conn

            // Three HTTP requests on the same TCP connection
            for (i in 1..3) {
                sendOn(writer, "GET /info HTTP/1.1\r\nHost: localhost\r\n\r\n")
                val resp = readResponse(reader)
                assertTrue("Request $i must return 200", resp.statusLine.contains("200"))
            }
        } finally {
            conn.third.close()
        }
    }

    // ── readRequest helper is tested via the server ───────────────────────────

    @Test
    fun `server fires statusCallback for GET info`() {
        send("GET /info HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        Thread.sleep(50)
        assertTrue("Status callback must fire for GET /info", statusEvents.isNotEmpty())
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private fun minimalSdp() =
        "v=0\nm=video 0 RTP/AVP 96\na=frameSize:96 1920 1080\n"

    /** Sends a raw string request and returns the parsed response (closes connection after). */
    private fun send(rawRequest: String): ParsedResponse {
        val sock   = Socket("127.0.0.1", TEST_PORT)
        val writer = OutputStreamWriter(sock.outputStream, Charsets.UTF_8)
        val reader = BufferedReader(InputStreamReader(sock.inputStream, Charsets.UTF_8))
        writer.write(rawRequest)
        writer.flush()
        val resp = readResponse(reader)
        sock.close()
        return resp
    }

    private fun sendRaw(rawRequest: String): ParsedResponse = send(rawRequest)

    private fun rtspRequest(
        method:  String,
        uri:     String  = "rtsp://127.0.0.1/stream",
        headers: String  = "",
        body:    String  = "",
        cseq:    Int     = 1
    ): String = buildString {
        append("$method $uri RTSP/1.0\r\n")
        append("CSeq: $cseq\r\n")
        if (headers.isNotBlank()) append("$headers\r\n")
        if (body.isNotEmpty()) {
            append("Content-Type: application/sdp\r\n")
            append("Content-Length: ${body.toByteArray().size}\r\n")
        }
        append("\r\n")
        append(body)
    }

    private fun openSocket(): Triple<OutputStreamWriter, BufferedReader, Socket> {
        val sock   = Socket("127.0.0.1", TEST_PORT)
        val writer = OutputStreamWriter(sock.outputStream, Charsets.UTF_8)
        val reader = BufferedReader(InputStreamReader(sock.inputStream, Charsets.UTF_8))
        return Triple(writer, reader, sock)
    }

    private fun sendOn(writer: OutputStreamWriter, text: String) {
        writer.write(text)
        writer.flush()
    }

    private fun doHandshake(writer: OutputStreamWriter, reader: BufferedReader) {
        sendOn(writer, rtspRequest("ANNOUNCE", body = minimalSdp(), cseq = 1))
        readResponse(reader)
        sendOn(writer, rtspRequest(
            "SETUP", headers = "Transport: RTP/AVP/UDP;unicast;client_port=5000-5001", cseq = 2
        ))
        readResponse(reader)
        sendOn(writer, rtspRequest("RECORD", cseq = 3))
        readResponse(reader)
        Thread.sleep(50)
    }

    // ── Response parser ───────────────────────────────────────────────────────

    private fun readResponse(reader: BufferedReader): ParsedResponse {
        val statusLine = reader.readLine() ?: ""
        val headers    = mutableMapOf<String, String>()
        while (true) {
            val line = reader.readLine() ?: break
            if (line.isBlank()) break
            val colon = line.indexOf(':')
            if (colon > 0) {
                headers[line.substring(0, colon).trim().lowercase()] =
                    line.substring(colon + 1).trim()
            }
        }
        val bodyLen = headers["content-length"]?.toIntOrNull() ?: 0
        val body = if (bodyLen > 0) {
            val chars = CharArray(bodyLen)
            reader.read(chars, 0, bodyLen)
            String(chars)
        } else ""
        return ParsedResponse(statusLine, headers, body)
    }

    private data class ParsedResponse(
        val statusLine: String,
        val headers: Map<String, String>,
        val body: String
    ) {
        fun header(name: String): String = headers[name.lowercase()] ?: ""
    }
}
