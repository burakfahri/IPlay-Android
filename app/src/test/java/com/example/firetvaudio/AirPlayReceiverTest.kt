package com.example.firetvaudio

import org.junit.Assert.*
import org.junit.After
import org.junit.Before
import org.junit.Test
import java.net.HttpURLConnection
import java.net.URL

/**
 * Tests for AirPlayReceiver — the orchestrator that wires mDNS + HTTP together.
 *
 * We test the HTTP server side directly (same approach as AirPlayHTTPServerTest)
 * because that is the part we can exercise on the JVM. mDNS registration is
 * covered by AirPlayServiceInstrumentedTest (requires a device).
 *
 * Run with: ./gradlew :app:test
 */
class AirPlayReceiverTest {

    private val TEST_PORT = 18770
    private val statusEvents = mutableListOf<Pair<String, String?>>()
    private lateinit var server: AirPlayHTTPServer

    @Before
    fun setUp() {
        statusEvents.clear()
        server = AirPlayHTTPServer(TEST_PORT) { status, ip ->
            statusEvents.add(status to ip)
        }
        server.start(3000, false)
        Thread.sleep(100)
    }

    @After
    fun tearDown() {
        server.stop()
    }

    // ── Server lifecycle ──────────────────────────────────────────────────────

    @Test
    fun `server accepts connections after start`() {
        val conn = openGet("/info")
        assertNotEquals("Server must respond (not connection refused)", 0, conn.responseCode)
        conn.disconnect()
    }

    @Test
    fun `server stops cleanly and rejects connections after stop`() {
        server.stop()
        var refused = false
        try {
            val conn = URL("http://127.0.0.1:$TEST_PORT/info").openConnection() as HttpURLConnection
            conn.connectTimeout = 500
            conn.connect()
            conn.disconnect()
        } catch (e: Exception) {
            refused = true
        }
        assertTrue("Server must reject connections after stop()", refused)
        // Restart for tearDown
        server = AirPlayHTTPServer(TEST_PORT) { _, _ -> }
        server.start(3000, false)
    }

    // ── Status callback sequence ──────────────────────────────────────────────

    @Test
    fun `each request fires exactly one status callback`() {
        val before = statusEvents.size
        // responseCode forces HttpURLConnection to actually send the request;
        // connect() alone only opens the TCP socket without sending HTTP headers.
        openGet("/info").also { it.responseCode }.disconnect()
        Thread.sleep(50)
        assertEquals("One request must fire exactly one callback", before + 1, statusEvents.size)
    }

    @Test
    fun `multiple requests each fire their own callback`() {
        val before = statusEvents.size
        repeat(3) { openGet("/info").also { it.responseCode }.disconnect() }
        Thread.sleep(100)
        assertEquals("3 requests must fire 3 callbacks", before + 3, statusEvents.size)
    }

    @Test
    fun `status callback receives non-null client IP`() {
        openGet("/info").also { it.responseCode }.disconnect()
        Thread.sleep(50)
        val latestIP = statusEvents.lastOrNull()?.second
        assertNotNull("Client IP in status callback must not be null", latestIP)
        assertTrue("Client IP must be a non-empty string", latestIP!!.isNotBlank())
    }

    @Test
    fun `POST request fires a status callback`() {
        val before = statusEvents.size
        openPost("/pair-setup").also { it.responseCode }.disconnect()
        Thread.sleep(50)
        assertTrue("POST must trigger a status callback", statusEvents.size > before)
    }

    // ── Response correctness ──────────────────────────────────────────────────

    @Test
    fun `info endpoint response body is valid plist`() {
        val body = readBody("/info")
        assertTrue("Response must be a valid plist", AirPlayUtils.isWellFormedPlist(body))
    }

    @Test
    fun `info endpoint deviceID is always a valid MAC address`() {
        // Call twice to ensure the ID is consistent
        val body1 = readBody("/info")
        val body2 = readBody("/info")
        val id1 = AirPlayUtils.extractPlistValue(body1, "deviceID")
        val id2 = AirPlayUtils.extractPlistValue(body2, "deviceID")
        assertNotNull(id1)
        assertNotNull(id2)
        assertTrue("deviceID must be valid MAC", AirPlayUtils.isValidMacAddress(id1!!))
        assertEquals("deviceID must be stable across requests", id1, id2)
    }

    @Test
    fun `server returns 404 for arbitrary unknown paths`() {
        listOf("/nonexistent", "/apple/airplay/v2", "/admin", "/favicon.ico").forEach { path ->
            val conn = openGet(path)
            assertEquals("$path must return 404", 404, conn.responseCode)
            conn.disconnect()
        }
    }

    // ── Concurrent requests ───────────────────────────────────────────────────

    @Test
    fun `server handles concurrent requests without errors`() {
        val results = java.util.concurrent.CopyOnWriteArrayList<Int>()
        val threads = (0 until 5).map {
            Thread {
                try {
                    val conn = openGet("/info")
                    results.add(conn.responseCode)
                    conn.disconnect()
                } catch (e: Exception) {
                    results.add(-1)
                }
            }
        }
        threads.forEach { it.start() }
        threads.forEach { it.join(3000) }

        assertEquals("All 5 concurrent requests must complete", 5, results.size)
        assertTrue("All concurrent requests must succeed (200)", results.all { it == 200 })
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private fun openGet(path: String): HttpURLConnection {
        val conn = URL("http://127.0.0.1:$TEST_PORT$path").openConnection() as HttpURLConnection
        conn.requestMethod = "GET"
        conn.connectTimeout = 2000
        conn.readTimeout = 2000
        conn.connect()
        return conn
    }

    private fun openPost(path: String): HttpURLConnection {
        val conn = URL("http://127.0.0.1:$TEST_PORT$path").openConnection() as HttpURLConnection
        conn.requestMethod = "POST"
        conn.doOutput = true
        conn.connectTimeout = 2000
        conn.readTimeout = 2000
        conn.connect()
        return conn
    }

    private fun readBody(path: String): String {
        val conn = openGet(path)
        return conn.inputStream.bufferedReader().readText().also { conn.disconnect() }
    }
}
