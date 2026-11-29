package com.iplay.androidtvaudio

/**
 * Immutable data classes for RTSP/HTTP control-channel messages.
 *
 * AirPlay uses RTSP method names (ANNOUNCE, SETUP, RECORD…) but the same
 * TCP connection also carries plain HTTP (GET /info, POST /pair-setup, …).
 *
 * Binary-body support
 * ───────────────────
 * pair-setup and pair-verify carry binary TLV8 payloads.  Using a UTF-8
 * text decoder for those would corrupt them.  [RtspRequest] therefore stores
 * the body as both:
 *   • bodyBytes – raw bytes (always populated from the socket)
 *   • body      – ISO-8859-1 string view (lossless 1:1 mapping, kept for
 *                 text bodies such as SDP in ANNOUNCE)
 *
 * [RtspResponse] mirrors this: set [bodyBytes] for binary replies, leave it
 * null and use [body] (UTF-8 string) for text replies.
 */

// ── Request ────────────────────────────────────────────────────────────────

data class RtspRequest(
    val method:    String,
    val uri:       String,
    val protocol:  String,              // "HTTP/1.1" or "RTSP/1.0"
    val headers:   Map<String, String>, // keys are lower-cased
    val body:      String,              // ISO-8859-1 view of bodyBytes
    val clientIp:  String    = "",
    val bodyBytes: ByteArray = ByteArray(0)
) {
    val cseq: Int
        get() = headers["cseq"]?.trim()?.toIntOrNull() ?: 0
    val contentLength: Int
        get() = headers["content-length"]?.trim()?.toIntOrNull() ?: 0
    val contentType: String
        get() = headers["content-type"]?.trim() ?: ""
    val sessionId: String?
        get() = headers["session"]?.trim()?.split(";")?.firstOrNull()?.trim()
    val isRtsp: Boolean
        get() = protocol.startsWith("RTSP") || method in RTSP_METHODS

    companion object {
        val RTSP_METHODS = setOf(
            "ANNOUNCE", "SETUP", "RECORD", "TEARDOWN",
            "PAUSE", "FLUSH", "GET_PARAMETER", "SET_PARAMETER"
        )
    }
}

// ── Response ───────────────────────────────────────────────────────────────

data class RtspResponse(
    val protocol:      String,
    val statusCode:    Int,
    val statusMessage: String,
    val headers:       Map<String, String>,
    val body:          String    = "",
    val bodyBytes:     ByteArray? = null  // if non-null, sent instead of body
) {
    /**
     * Serialise to raw bytes.  Binary [bodyBytes] take priority over text [body].
     * Headers are written as ASCII; the body is appended verbatim.
     *
     * Content-Length is always emitted so the receiver never blocks waiting
     * for a body that will never arrive (critical for the macOS AirPlay client).
     */
    fun toWireBytes(): ByteArray {
        val payload: ByteArray = bodyBytes ?: body.toByteArray(Charsets.UTF_8)
        val header = buildString {
            append("$protocol $statusCode $statusMessage\r\n")
            headers.forEach { (k, v) -> append("$k: $v\r\n") }
            if (bodyBytes != null && headers.keys.none { it.equals("Content-Type", ignoreCase = true) }) {
                append("Content-Type: application/pairing+tlv8\r\n")
            }
            append("Content-Length: ${payload.size}\r\n")
            append("\r\n")
        }.toByteArray(Charsets.US_ASCII)

        return if (payload.isEmpty()) header else header + payload
    }

    /**
     * Backward-compat string view — used by unit tests that do string
     * assertions on the wire format. ISO-8859-1 is a lossless 1:1 encoding.
     */
    fun toWireFormat(): String = String(toWireBytes(), Charsets.ISO_8859_1)

    companion object {
        fun ok(
            protocol:     String,
            cseq:         Int,
            extraHeaders: Map<String, String> = emptyMap(),
            body:         String = ""
        ): RtspResponse {
            val headers = buildMap {
                put("CSeq", cseq.toString())
                putAll(extraHeaders)
            }
            return RtspResponse(protocol, 200, "OK", headers, body)
        }

        fun okBinary(
            protocol:     String,
            cseq:         Int,
            bodyBytes:    ByteArray,
            extraHeaders: Map<String, String> = emptyMap()
        ): RtspResponse {
            val headers = buildMap {
                put("CSeq", cseq.toString())
                putAll(extraHeaders)
            }
            return RtspResponse(protocol, 200, "OK", headers, bodyBytes = bodyBytes)
        }

        fun error(
            protocol: String,
            cseq:     Int,
            code:     Int,
            message:  String
        ): RtspResponse = RtspResponse(
            protocol, code, message,
            mapOf("CSeq" to cseq.toString())
        )
    }
}
