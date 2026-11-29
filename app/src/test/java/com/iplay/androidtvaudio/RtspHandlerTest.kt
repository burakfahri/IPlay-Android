package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.mockito.Mockito.mock
import java.util.Base64

/**
 * Unit tests for [RtspHandler].
 *
 * Verifies that every HTTP and RTSP method is dispatched correctly, that the
 * RTSP session state machine advances through the right phases, and that
 * callbacks fire at the expected moments.
 */
class RtspHandlerTest {

    private val statusEvents  = mutableListOf<Pair<String, String?>>()
    private val readySessions = mutableListOf<RtspSessionState>()
    private val endedSessions = mutableListOf<RtspSessionState>()

    private lateinit var handler: RtspHandler

    @Before
    fun setUp() {
        statusEvents.clear()
        readySessions.clear()
        endedSessions.clear()
        handler = RtspHandler(
            hapPairing     = HapPairing(),   // real instance — BouncyCastle is pure JVM
            onStatusChange = { msg, ip -> statusEvents += msg to ip },
            onSessionReady = { s -> readySessions += s },
            onSessionEnded = { s -> endedSessions += s }
        )
    }

    // ── GET /info ─────────────────────────────────────────────────────────────

    @Test
    fun `GET info returns 200`() {
        val resp = handler.handle(req("GET", "/info"))
        assertEquals("GET /info must return 200", 200, resp.statusCode)
    }

    @Test
    fun `GET info returns plist content type`() {
        val resp = handler.handle(req("GET", "/info"))
        val ct   = resp.headers["Content-Type"] ?: ""
        assertTrue("Content-Type must be plist", ct.contains("plist") || ct.contains("xml"))
    }

    @Test
    fun `GET info body is well-formed plist`() {
        val resp = handler.handle(req("GET", "/info"))
        assertTrue("Response must be a valid plist", AirPlayUtils.isWellFormedPlist(resp.body))
    }

    @Test
    fun `GET server-info also returns 200 with plist`() {
        val resp = handler.handle(req("GET", "/server-info"))
        assertEquals(200, resp.statusCode)
        assertTrue(AirPlayUtils.isWellFormedPlist(resp.body))
    }

    @Test
    fun `GET unknown path returns 404`() {
        val resp = handler.handle(req("GET", "/nonexistent"))
        assertEquals("Unknown path must be 404", 404, resp.statusCode)
    }

    @Test
    fun `GET info fires status callback`() {
        handler.handle(req("GET", "/info", clientIp = "192.168.1.10"))
        assertTrue("Status callback must fire on GET /info", statusEvents.isNotEmpty())
    }

    // ── OPTIONS ───────────────────────────────────────────────────────────────

    @Test
    fun `OPTIONS returns 200`() {
        assertEquals(200, handler.handle(req("OPTIONS", "/")).statusCode)
    }

    @Test
    fun `OPTIONS Public header lists ANNOUNCE`() {
        val pub = handler.handle(req("OPTIONS", "/")).headers["Public"] ?: ""
        assertTrue("OPTIONS must advertise ANNOUNCE", pub.contains("ANNOUNCE"))
    }

    @Test
    fun `OPTIONS Public header lists SETUP`() {
        val pub = handler.handle(req("OPTIONS", "/")).headers["Public"] ?: ""
        assertTrue("OPTIONS must advertise SETUP", pub.contains("SETUP"))
    }

    @Test
    fun `OPTIONS Public header lists RECORD`() {
        val pub = handler.handle(req("OPTIONS", "/")).headers["Public"] ?: ""
        assertTrue("OPTIONS must advertise RECORD", pub.contains("RECORD"))
    }

    // ── POST ──────────────────────────────────────────────────────────────────

    @Test
    fun `POST to any URI returns 200`() {
        assertEquals(200, handler.handle(req("POST", "/pair-setup")).statusCode)
        assertEquals(200, handler.handle(req("POST", "/fp-setup")).statusCode)
    }

    // ── ANNOUNCE ──────────────────────────────────────────────────────────────

    @Test
    fun `ANNOUNCE with SDP returns 200`() {
        val resp = handler.handle(req("ANNOUNCE", body = minimalSdp()))
        assertEquals("ANNOUNCE must return 200", 200, resp.statusCode)
    }

    @Test
    fun `ANNOUNCE creates session in ANNOUNCED phase`() {
        handler.handle(req("ANNOUNCE", body = minimalSdp()))
        val session = handler.currentSession()
        assertNotNull("Session must be created after ANNOUNCE", session)
        assertEquals(RtspSessionState.Phase.ANNOUNCED, session!!.phase)
    }

    @Test
    fun `ANNOUNCE fires status callback`() {
        handler.handle(req("ANNOUNCE", body = minimalSdp()))
        assertTrue("Status callback must fire on ANNOUNCE", statusEvents.isNotEmpty())
    }

    @Test
    fun `ANNOUNCE with encrypted SDP notes encryption in status`() {
        val key = Base64.getEncoder().encodeToString(ByteArray(16) { 1 })
        val iv  = Base64.getEncoder().encodeToString(ByteArray(16) { 2 })
        val sdp = "m=video 0 RTP/AVP 96\na=frameSize:96 1280 720\n" +
                  "a=aeskey:$key\na=aesiv:$iv\n"

        handler.handle(req("ANNOUNCE", body = sdp))
        val status = statusEvents.last().first
        assertTrue("Status must mention AES/encryption", status.contains("AES") || status.contains("encrypt"))
    }

    @Test
    fun `ANNOUNCE stores SDP info in session`() {
        val sdp = "m=video 0 RTP/AVP 96\na=frameSize:96 1280 720\n"
        handler.handle(req("ANNOUNCE", body = sdp))
        val session = handler.currentSession()!!
        assertNotNull("sdpInfo must be populated", session.sdpInfo)
        assertEquals("videoWidth must match SDP", 1280, session.sdpInfo!!.videoWidth)
        assertEquals("videoHeight must match SDP", 720, session.sdpInfo!!.videoHeight)
    }

    // ── SETUP ─────────────────────────────────────────────────────────────────

    @Test
    fun `SETUP returns 200`() {
        doAnnounce()
        val resp = handler.handle(setupReq())
        assertEquals("SETUP must return 200", 200, resp.statusCode)
    }

    @Test
    fun `SETUP response includes Session header`() {
        doAnnounce()
        val resp = handler.handle(setupReq())
        assertNotNull("SETUP response must include Session", resp.headers["Session"])
    }

    @Test
    fun `SETUP response includes Transport header`() {
        doAnnounce()
        val resp = handler.handle(setupReq())
        assertNotNull("SETUP response must include Transport", resp.headers["Transport"])
    }

    @Test
    fun `SETUP Transport header echoes client ports`() {
        doAnnounce()
        val resp = handler.handle(setupReq(clientPort = 5000))
        val transport = resp.headers["Transport"] ?: ""
        assertTrue("Transport must reference client port 5000", transport.contains("5000"))
    }

    @Test
    fun `SETUP advances session to SETUP_DONE phase`() {
        doAnnounce()
        handler.handle(setupReq())
        assertEquals(RtspSessionState.Phase.SETUP_DONE, handler.currentSession()!!.phase)
    }

    @Test
    fun `SETUP records client video port`() {
        doAnnounce()
        handler.handle(setupReq(clientPort = 6000))
        assertEquals("Client video port must be stored", 6000, handler.currentSession()!!.clientVideoPort)
    }

    // ── RECORD ────────────────────────────────────────────────────────────────

    @Test
    fun `RECORD returns 200`() {
        doAnnounce(); doSetup()
        assertEquals(200, handler.handle(req("RECORD")).statusCode)
    }

    @Test
    fun `RECORD fires onSessionReady callback`() {
        doAnnounce(); doSetup()
        handler.handle(req("RECORD"))
        assertEquals("onSessionReady must fire on RECORD", 1, readySessions.size)
    }

    @Test
    fun `RECORD advances session to RECORDING phase`() {
        doAnnounce(); doSetup()
        handler.handle(req("RECORD"))
        assertEquals(RtspSessionState.Phase.RECORDING, handler.currentSession()!!.phase)
    }

    @Test
    fun `RECORD fires status callback with streaming message`() {
        doAnnounce(); doSetup()
        handler.handle(req("RECORD"))
        val last = statusEvents.last().first
        assertTrue("Status must mention streaming", last.contains("▶") || last.contains("Stream"))
    }

    // ── TEARDOWN ──────────────────────────────────────────────────────────────

    @Test
    fun `TEARDOWN returns 200`() {
        doFullHandshake()
        assertEquals(200, handler.handle(req("TEARDOWN")).statusCode)
    }

    @Test
    fun `TEARDOWN fires onSessionEnded callback`() {
        doFullHandshake()
        handler.handle(req("TEARDOWN"))
        assertEquals("onSessionEnded must fire on TEARDOWN", 1, endedSessions.size)
    }

    @Test
    fun `TEARDOWN clears current session`() {
        doFullHandshake()
        handler.handle(req("TEARDOWN"))
        assertNull("Session must be null after TEARDOWN", handler.currentSession())
    }

    @Test
    fun `stream TEARDOWN ends the stream but keeps session keys for re-SETUP`() {
        doFullHandshake()
        val before = handler.currentSession()!!
        val body = BinaryPlist.buildPhase2SetupResponse(streams = listOf(mapOf("type" to 110)))
        val r = RtspRequest("TEARDOWN", "rtsp://x/1", "RTSP/1.0",
            mapOf("content-type" to "application/x-apple-binary-plist"),
            String(body, Charsets.ISO_8859_1), "127.0.0.1", body)
        assertEquals(200, handler.handle(r).statusCode)
        assertEquals("onSessionEnded must fire", 1, endedSessions.size)
        val after = handler.currentSession()
        assertNotNull("Keys must survive a stream TEARDOWN", after)
        assertNotEquals(before.sessionId, after!!.sessionId)
        assertEquals(RtspSessionState.Phase.IDLE, after.phase)
        assertEquals(before.clientIp, after.clientIp)
        assertEquals(0L, after.streamConnectionID)
    }

    @Test
    fun `TEARDOWN on non-existent session still returns 200`() {
        assertEquals(200, handler.handle(req("TEARDOWN")).statusCode)
    }

    // ── FLUSH / PAUSE ─────────────────────────────────────────────────────────

    @Test
    fun `FLUSH returns 200`() {
        assertEquals(200, handler.handle(req("FLUSH")).statusCode)
    }

    @Test
    fun `PAUSE returns 200`() {
        assertEquals(200, handler.handle(req("PAUSE")).statusCode)
    }

    // ── GET_PARAMETER / SET_PARAMETER ─────────────────────────────────────────

    @Test
    fun `GET_PARAMETER returns 200`() {
        assertEquals(200, handler.handle(req("GET_PARAMETER")).statusCode)
    }

    @Test
    fun `SET_PARAMETER returns 200`() {
        assertEquals(200, handler.handle(req("SET_PARAMETER")).statusCode)
    }

    // ── Unknown method ────────────────────────────────────────────────────────

    @Test
    fun `unknown method returns 501`() {
        assertEquals(501, handler.handle(req("BLARGGH")).statusCode)
    }

    // ── Protocol echo ─────────────────────────────────────────────────────────

    @Test
    fun `RTSP-1-0 requests get RTSP-1-0 response`() {
        val resp = handler.handle(req("ANNOUNCE", protocol = "RTSP/1.0", body = minimalSdp()))
        assertEquals("RTSP/1.0", resp.protocol)
        assertTrue(resp.toWireFormat().startsWith("RTSP/1.0"))
    }

    @Test
    fun `HTTP-1-1 requests get HTTP-1-1 response`() {
        val resp = handler.handle(req("GET", "/info", protocol = "HTTP/1.1"))
        assertEquals("HTTP/1.1", resp.protocol)
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private fun req(
        method:   String              = "GET",
        uri:      String              = "/",
        protocol: String              = "HTTP/1.1",
        headers:  Map<String, String> = emptyMap(),
        body:     String              = "",
        clientIp: String              = "127.0.0.1"
    ) = RtspRequest(method, uri, protocol, headers, body, clientIp)

    private fun setupReq(clientPort: Int = 5000) = req(
        method  = "SETUP",
        headers = mapOf(
            "transport" to "RTP/AVP/UDP;unicast;client_port=$clientPort-${clientPort + 1}"
        )
    )

    private fun minimalSdp() = "v=0\nm=video 0 RTP/AVP 96\na=frameSize:96 1920 1080\n"

    private fun doAnnounce() = handler.handle(req("ANNOUNCE", body = minimalSdp()))
    private fun doSetup()    = handler.handle(setupReq())
    private fun doRecord()   = handler.handle(req("RECORD"))

    private fun doFullHandshake() { doAnnounce(); doSetup(); doRecord() }
}
