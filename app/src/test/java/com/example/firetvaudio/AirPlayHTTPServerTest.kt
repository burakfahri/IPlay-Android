package com.example.firetvaudio

import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.net.HttpURLConnection
import java.net.URL

/**
 * Integration tests for AirPlayHTTPServer.
 *
 * Actually starts the NanoHTTPD server on a high ephemeral port, fires real
 * HTTP requests at it, and asserts the responses.
 *
 * No mocking — this tests the real server code end-to-end.
 * Run with: ./gradlew :app:test
 */
class AirPlayHTTPServerTest {

    // Use a high port to avoid conflicts with other services
    private val TEST_PORT = 18765

    private lateinit var server: AirPlayHTTPServer
    private val statusLog = mutableListOf<Pair<String, String?>>()

    @Before
    fun startServer() {
        server = AirPlayHTTPServer(TEST_PORT) { status, ip ->
            statusLog.add(Pair(status, ip))
        }
        server.start(3000, false)   // 3s timeout, non-daemon
        // Give NanoHTTPD a moment to bind
        Thread.sleep(100)
    }

    @After
    fun stopServer() {
        server.stop()
        statusLog.clear()
    }

    // ── GET /info ─────────────────────────────────────────────────────────────

    @Test
    fun `GET info returns 200 OK`() {
        val conn = get("/info")
        assertEquals("GET /info must return 200", 200, conn.responseCode)
        conn.disconnect()
    }

    @Test
    fun `GET info returns plist content-type`() {
        val conn = get("/info")
        val ct = conn.contentType ?: ""
        assertTrue(
            "Content-Type must be plist, got: $ct",
            ct.contains("plist") || ct.contains("xml")
        )
        conn.disconnect()
    }

    @Test
    fun `GET info body is well-formed plist`() {
        val conn = get("/info")
        val body = conn.inputStream.bufferedReader().readText()
        assertTrue("Response must be well-formed plist", AirPlayUtils.isWellFormedPlist(body))
        conn.disconnect()
    }

    @Test
    fun `GET info plist contains deviceID`() {
        val body = getBody("/info")
        val deviceId = AirPlayUtils.extractPlistValue(body, "deviceID")
        assertNotNull("deviceID must be present in /info response", deviceId)
        assertTrue(
            "deviceID must be valid MAC, got: $deviceId",
            AirPlayUtils.isValidMacAddress(deviceId!!)
        )
    }

    @Test
    fun `GET info plist contains features`() {
        val body = getBody("/info")
        val features = AirPlayUtils.extractPlistValue(body, "features")
        assertNotNull("features must be present", features)
        assertNotNull("features must be an integer", features!!.toIntOrNull())
    }

    @Test
    fun `GET info plist contains model`() {
        val body = getBody("/info")
        val model = AirPlayUtils.extractPlistValue(body, "model")
        assertEquals(Constants.AIRPLAY_MODEL, model)
    }

    @Test
    fun `GET server-info also returns plist`() {
        val conn = get("/server-info")
        assertEquals("GET /server-info must return 200", 200, conn.responseCode)
        conn.disconnect()
    }

    // ── OPTIONS ───────────────────────────────────────────────────────────────

    @Test
    fun `OPTIONS returns 200 with Public header`() {
        val conn = options("/")
        assertEquals("OPTIONS must return 200", 200, conn.responseCode)
        val public = conn.getHeaderField("Public")
        assertNotNull("OPTIONS must return Public header", public)
        assertTrue("Public header must list ANNOUNCE", public.contains("ANNOUNCE"))
        assertTrue("Public header must list SETUP",    public.contains("SETUP"))
        conn.disconnect()
    }

    // ── POST endpoints (Phase 2 stubs) ────────────────────────────────────────

    @Test
    fun `POST to any URI returns 200`() {
        val conn = post("/pair-setup")
        assertEquals("POST /pair-setup must return 200 (stub)", 200, conn.responseCode)
        conn.disconnect()
    }

    // ── Unknown routes ────────────────────────────────────────────────────────

    @Test
    fun `GET unknown path returns 404`() {
        val conn = get("/completely-unknown-path")
        assertEquals("Unknown path must return 404", 404, conn.responseCode)
        conn.disconnect()
    }

    // ── Status callbacks ──────────────────────────────────────────────────────

    @Test
    fun `GET info triggers status callback`() {
        // Must read responseCode to force HttpURLConnection to actually send the
        // HTTP request — connect() alone only opens the TCP socket.
        val conn = get("/info")
        conn.responseCode
        conn.disconnect()
        Thread.sleep(50)
        val statuses = statusLog.map { it.first }
        assertTrue(
            "Status callback must fire on /info hit. Got: $statuses",
            statuses.any { it.contains("Mac") || it.contains("device") }
        )
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private fun get(path: String): HttpURLConnection {
        val url = URL("http://127.0.0.1:$TEST_PORT$path")
        val conn = url.openConnection() as HttpURLConnection
        conn.requestMethod = "GET"
        conn.connectTimeout = 2000
        conn.readTimeout    = 2000
        conn.connect()
        return conn
    }

    private fun post(path: String): HttpURLConnection {
        val url = URL("http://127.0.0.1:$TEST_PORT$path")
        val conn = url.openConnection() as HttpURLConnection
        conn.requestMethod = "POST"
        conn.connectTimeout = 2000
        conn.readTimeout    = 2000
        conn.doOutput = true
        conn.connect()
        return conn
    }

    private fun options(path: String): HttpURLConnection {
        val url = URL("http://127.0.0.1:$TEST_PORT$path")
        val conn = url.openConnection() as HttpURLConnection
        conn.requestMethod = "OPTIONS"
        conn.connectTimeout = 2000
        conn.readTimeout    = 2000
        conn.connect()
        return conn
    }

    private fun getBody(path: String): String {
        val conn = get(path)
        val body = conn.inputStream.bufferedReader().readText()
        conn.disconnect()
        return body
    }
}
