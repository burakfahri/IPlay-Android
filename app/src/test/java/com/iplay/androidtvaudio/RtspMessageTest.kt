package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Test

/**
 * Unit tests for [RtspRequest] and [RtspResponse].
 *
 * Verifies header parsing helpers, the toWireFormat serialiser, and the
 * RtspResponse.ok / RtspResponse.error factory methods.
 */
class RtspMessageTest {

    // ── RtspRequest helpers ───────────────────────────────────────────────────

    @Test
    fun `cseq parses integer from header`() {
        val req = request(headers = mapOf("cseq" to "42"))
        assertEquals("CSeq must be 42", 42, req.cseq)
    }

    @Test
    fun `cseq returns 0 when header absent`() {
        val req = request()
        assertEquals("CSeq defaults to 0", 0, req.cseq)
    }

    @Test
    fun `contentLength parses integer`() {
        val req = request(headers = mapOf("content-length" to "512"))
        assertEquals("Content-Length must be 512", 512, req.contentLength)
    }

    @Test
    fun `contentLength returns 0 when absent`() {
        assertEquals(0, request().contentLength)
    }

    @Test
    fun `contentType returns header value`() {
        val req = request(headers = mapOf("content-type" to "application/sdp"))
        assertEquals("application/sdp", req.contentType)
    }

    @Test
    fun `contentType returns empty string when absent`() {
        assertEquals("", request().contentType)
    }

    @Test
    fun `sessionId strips timeout suffix`() {
        val req = request(headers = mapOf("session" to "ba5cb8df;timeout=60"))
        assertEquals("ba5cb8df", req.sessionId)
    }

    @Test
    fun `sessionId returns null when absent`() {
        assertNull(request().sessionId)
    }

    @Test
    fun `isRtsp true for ANNOUNCE`() {
        assertTrue(request(method = "ANNOUNCE").isRtsp)
    }

    @Test
    fun `isRtsp true for SETUP`() {
        assertTrue(request(method = "SETUP").isRtsp)
    }

    @Test
    fun `isRtsp true for RECORD`() {
        assertTrue(request(method = "RECORD").isRtsp)
    }

    @Test
    fun `isRtsp true for TEARDOWN`() {
        assertTrue(request(method = "TEARDOWN").isRtsp)
    }

    @Test
    fun `isRtsp true for RTSP-1-0 protocol version`() {
        assertTrue(request(protocol = "RTSP/1.0").isRtsp)
    }

    @Test
    fun `isRtsp false for plain GET`() {
        assertFalse(request(method = "GET", protocol = "HTTP/1.1").isRtsp)
    }

    @Test
    fun `isRtsp false for POST`() {
        assertFalse(request(method = "POST", protocol = "HTTP/1.1").isRtsp)
    }

    // ── RtspResponse toWireFormat ─────────────────────────────────────────────

    @Test
    fun `toWireFormat starts with status line`() {
        val resp = RtspResponse("HTTP/1.1", 200, "OK", emptyMap())
        assertTrue(resp.toWireFormat().startsWith("HTTP/1.1 200 OK\r\n"))
    }

    @Test
    fun `toWireFormat includes all headers`() {
        val resp = RtspResponse(
            "RTSP/1.0", 200, "OK",
            mapOf("CSeq" to "3", "Session" to "abc123")
        )
        val wire = resp.toWireFormat()
        assertTrue("CSeq header missing", wire.contains("CSeq: 3\r\n"))
        assertTrue("Session header missing", wire.contains("Session: abc123\r\n"))
    }

    @Test
    fun `toWireFormat adds Content-Length when body is non-empty`() {
        val body = "Hello World"
        val resp = RtspResponse("HTTP/1.1", 200, "OK", emptyMap(), body)
        val wire = resp.toWireFormat()
        assertTrue(
            "Content-Length must be present",
            wire.contains("Content-Length: ${body.toByteArray().size}\r\n")
        )
        assertTrue("Body must be in wire format", wire.endsWith(body))
    }

    @Test
    fun `toWireFormat emits Content-Length 0 for empty body`() {
        // Always emitting Content-Length (even when 0) prevents macOS AirPlay
        // client from blocking while waiting for a body that never arrives.
        val resp = RtspResponse("HTTP/1.1", 200, "OK", emptyMap(), "")
        assertTrue(
            "Content-Length: 0 must be present for empty body",
            resp.toWireFormat().contains("Content-Length: 0\r\n")
        )
    }

    @Test
    fun `toWireFormat blank line before body`() {
        val resp = RtspResponse("HTTP/1.1", 200, "OK", emptyMap(), "body")
        val wire = resp.toWireFormat()
        // The blank separator line must appear between headers and body
        assertTrue("Must have \\r\\n\\r\\n separator", wire.contains("\r\n\r\n"))
    }

    // ── Factory methods ────────────────────────────────────────────────────────

    @Test
    fun `ok includes CSeq from argument`() {
        val resp = RtspResponse.ok("HTTP/1.1", cseq = 7)
        assertEquals("200 status code", 200, resp.statusCode)
        assertEquals("OK status message", "OK", resp.statusMessage)
        assertEquals("CSeq must match", "7", resp.headers["CSeq"])
    }

    @Test
    fun `ok merges extra headers`() {
        val resp = RtspResponse.ok(
            "RTSP/1.0", cseq = 2,
            extraHeaders = mapOf("Session" to "xyz")
        )
        assertEquals("xyz", resp.headers["Session"])
        assertEquals("2",   resp.headers["CSeq"])
    }

    @Test
    fun `ok with body sets body`() {
        val resp = RtspResponse.ok("HTTP/1.1", 1, body = "<plist>…</plist>")
        assertEquals("<plist>…</plist>", resp.body)
    }

    @Test
    fun `error sets code and message`() {
        val resp = RtspResponse.error("HTTP/1.1", cseq = 1, code = 404, message = "Not Found")
        assertEquals(404,         resp.statusCode)
        assertEquals("Not Found", resp.statusMessage)
        assertEquals("1",         resp.headers["CSeq"])
    }

    @Test
    fun `RTSP 501 response has correct protocol prefix`() {
        val resp = RtspResponse.error("RTSP/1.0", 1, 501, "Not Implemented")
        assertTrue(resp.toWireFormat().startsWith("RTSP/1.0 501"))
    }

    // ── Helper ────────────────────────────────────────────────────────────────

    private fun request(
        method:   String              = "GET",
        uri:      String              = "/info",
        protocol: String              = "HTTP/1.1",
        headers:  Map<String, String> = emptyMap(),
        body:     String              = "",
        clientIp: String              = "127.0.0.1"
    ) = RtspRequest(method, uri, protocol, headers, body, clientIp)
}
