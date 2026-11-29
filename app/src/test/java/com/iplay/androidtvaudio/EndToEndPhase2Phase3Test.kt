package com.iplay.androidtvaudio

import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.Socket
import java.util.Base64

/**
 * End-to-end tests for Phase 2 (RTSP Control Plane) and Phase 3 (RTP Media Pipeline).
 *
 * ── Phase 2 E2E ───────────────────────────────────────────────────────────────
 * Simulates the full macOS RTSP session lifecycle over a real TCP connection:
 *
 *   macOS ANNOUNCE  →  server parses SDP, creates session (ANNOUNCED)
 *   macOS SETUP     →  server negotiates transport, returns session ID (SETUP_DONE)
 *   macOS RECORD    →  server fires onSessionReady, starts streaming (RECORDING)
 *   macOS TEARDOWN  →  server fires onSessionEnded, cleans up (TORN_DOWN)
 *
 * Cross-component assertions verify that:
 *  • SDP fields (AES key/IV, dimensions) are correctly propagated through
 *    AirPlayControlServer → RtspHandler → SdpParser → RtspSessionState
 *  • Status callbacks carry the correct human-readable messages
 *  • HTTP (GET /info, OPTIONS) and RTSP can coexist on the same port
 *  • Multiple sequential RTSP sessions are handled correctly
 *
 * ── Phase 3 E2E ───────────────────────────────────────────────────────────────
 * Tests the full media decoding pipeline as an integrated chain:
 *
 *   RTP bytes → RtpPacket.parse → AesDecryptor.decryptIfNeeded → NaluAssembler.extract → NAL units
 *
 * All tests run on the JVM — no Android SDK required.
 */
class EndToEndPhase2Phase3Test {

    // ─────────────────────────────────────────────────────────────────────────
    // Phase 2 — server setup
    // ─────────────────────────────────────────────────────────────────────────

    private val TEST_PORT = 18850
    private val statusEvents  = mutableListOf<Pair<String, String?>>()
    private val readySessions = mutableListOf<RtspSessionState>()
    private val endedSessions = mutableListOf<RtspSessionState>()

    private lateinit var server: AirPlayControlServer

    @Before
    fun startServer() {
        statusEvents.clear()
        readySessions.clear()
        endedSessions.clear()
        server = AirPlayControlServer(
            port           = TEST_PORT,
            hapPairing     = HapPairing(),
            onStatusChange = { msg, ip -> synchronized(statusEvents)  { statusEvents  += msg to ip } },
            onSessionReady = { s ->       synchronized(readySessions) { readySessions += s         } },
            onSessionEnded = { s ->       synchronized(endedSessions) { endedSessions += s         } }
        )
        server.start()
        Thread.sleep(100)
    }

    @After
    fun stopServer() {
        server.stop()
        Thread.sleep(50)
    }

    // ═════════════════════════════════════════════════════════════════════════
    // PHASE 2 E2E — RTSP Handshake
    // ═════════════════════════════════════════════════════════════════════════

    // ── E2E-P2-1: Full unencrypted session lifecycle ──────────────────────────

    @Test
    fun `E2E P2 full unencrypted session ANNOUNCE SETUP RECORD TEARDOWN`() {
        val (writer, reader, sock) = openSocket()
        try {
            // ANNOUNCE
            sendOn(writer, rtspRequest("ANNOUNCE", body = unencryptedSdp(1280, 720), cseq = 1))
            val announceResp = readResponse(reader)
            assertTrue("ANNOUNCE must be 200", announceResp.statusLine.contains("200"))

            // SETUP
            sendOn(writer, rtspRequest("SETUP",
                headers = "Transport: RTP/AVP/UDP;unicast;client_port=6000-6001", cseq = 2))
            val setupResp = readResponse(reader)
            assertTrue("SETUP must be 200", setupResp.statusLine.contains("200"))
            val sessionId = setupResp.header("session")
            assertFalse("SETUP must return Session header", sessionId.isBlank())

            // RECORD — with matching Session header
            sendOn(writer, rtspRequest("RECORD",
                headers = "Session: $sessionId", cseq = 3))
            val recordResp = readResponse(reader)
            assertTrue("RECORD must be 200", recordResp.statusLine.contains("200"))

            Thread.sleep(100)
            assertEquals("onSessionReady must fire exactly once", 1, readySessions.size)
            assertEquals("Session must be in RECORDING phase",
                RtspSessionState.Phase.RECORDING, readySessions[0].phase)
            assertFalse("Session must not report encryption",
                readySessions[0].isEncrypted)

            // TEARDOWN
            sendOn(writer, rtspRequest("TEARDOWN",
                headers = "Session: $sessionId", cseq = 4))
            val teardownResp = readResponse(reader)
            assertTrue("TEARDOWN must be 200", teardownResp.statusLine.contains("200"))

            Thread.sleep(50)
            assertEquals("onSessionEnded must fire exactly once", 1, endedSessions.size)
        } finally {
            sock.close()
        }
    }

    // ── E2E-P2-2: Full encrypted session — AES key/IV propagate end-to-end ────

    @Test
    fun `E2E P2 encrypted session AES key and IV are propagated to onSessionReady`() {
        val aesKey = ByteArray(16) { (it + 1).toByte() }   // 01 02 03 … 10
        val aesIv  = ByteArray(16) { (it + 17).toByte() }  // 11 12 13 … 20

        val (writer, reader, sock) = openSocket()
        try {
            sendOn(writer, rtspRequest("ANNOUNCE",
                body = encryptedSdp(aesKey, aesIv, 1920, 1080), cseq = 1))
            readResponse(reader)

            sendOn(writer, rtspRequest("SETUP",
                headers = "Transport: RTP/AVP/UDP;unicast;client_port=5100-5101", cseq = 2))
            val setupResp = readResponse(reader)
            val sessionId = setupResp.header("session")

            sendOn(writer, rtspRequest("RECORD",
                headers = "Session: $sessionId", cseq = 3))
            readResponse(reader)

            Thread.sleep(100)
            assertEquals("onSessionReady must fire once", 1, readySessions.size)
            val state = readySessions[0]

            assertTrue("Session must report isEncrypted=true", state.isEncrypted)
            assertNotNull("SDP must carry AES key", state.sdpInfo?.aesKey)
            assertNotNull("SDP must carry AES IV",  state.sdpInfo?.aesIv)
            assertArrayEquals("AES key must survive round-trip", aesKey, state.sdpInfo!!.aesKey)
            assertArrayEquals("AES IV must survive round-trip",  aesIv,  state.sdpInfo!!.aesIv)
        } finally {
            sock.close()
        }
    }

    // ── E2E-P2-3: Video dimensions propagate from SDP to session ─────────────

    @Test
    fun `E2E P2 custom video dimensions 3840x2160 propagate through SDP to session`() {
        val (writer, reader, sock) = openSocket()
        try {
            sendOn(writer, rtspRequest("ANNOUNCE",
                body = unencryptedSdp(3840, 2160), cseq = 1))
            readResponse(reader)
            sendOn(writer, rtspRequest("SETUP",
                headers = "Transport: RTP/AVP/UDP;unicast;client_port=5200-5201", cseq = 2))
            val setup = readResponse(reader)
            sendOn(writer, rtspRequest("RECORD",
                headers = "Session: ${setup.header("session")}", cseq = 3))
            readResponse(reader)

            Thread.sleep(100)
            val sdp = readySessions.firstOrNull()?.sdpInfo
            assertNotNull("sdpInfo must be present on session", sdp)
            assertEquals("videoWidth must be 3840",  3840, sdp!!.videoWidth)
            assertEquals("videoHeight must be 2160", 2160, sdp.videoHeight)
        } finally {
            sock.close()
        }
    }

    // ── E2E-P2-4: statusCallback fired with dimension+encryption info ─────────

    @Test
    fun `E2E P2 ANNOUNCE status callback contains video dimensions`() {
        val (writer, reader, sock) = openSocket()
        try {
            sendOn(writer, rtspRequest("ANNOUNCE",
                body = unencryptedSdp(1280, 720), cseq = 1))
            readResponse(reader)

            Thread.sleep(100)
            val messages = synchronized(statusEvents) { statusEvents.map { it.first } }
            val hasSize = messages.any { it.contains("1280") && it.contains("720") }
            assertTrue("Status callback must mention 1280x720. Got: $messages", hasSize)
        } finally {
            sock.close()
        }
    }

    @Test
    fun `E2E P2 ANNOUNCE with encryption status callback mentions encryption`() {
        val key = ByteArray(16) { 0x42.toByte() }
        val iv  = ByteArray(16) { 0x24.toByte() }
        val (writer, reader, sock) = openSocket()
        try {
            sendOn(writer, rtspRequest("ANNOUNCE",
                body = encryptedSdp(key, iv, 1920, 1080), cseq = 1))
            readResponse(reader)

            Thread.sleep(100)
            val messages = synchronized(statusEvents) { statusEvents.map { it.first } }
            val hasEnc = messages.any { it.contains("encrypted", ignoreCase = true) }
            assertTrue("Status callback must mention encryption. Got: $messages", hasEnc)
        } finally {
            sock.close()
        }
    }

    // ── E2E-P2-5: CSeq is echoed throughout the full handshake ───────────────

    @Test
    fun `E2E P2 CSeq is echoed in every RTSP response`() {
        val (writer, reader, sock) = openSocket()
        try {
            sendOn(writer, rtspRequest("ANNOUNCE", body = unencryptedSdp(), cseq = 10))
            assertEquals("10", readResponse(reader).header("cseq"))

            sendOn(writer, rtspRequest("SETUP",
                headers = "Transport: RTP/AVP/UDP;unicast;client_port=5300-5301", cseq = 11))
            assertEquals("11", readResponse(reader).header("cseq"))

            sendOn(writer, rtspRequest("RECORD", cseq = 12))
            assertEquals("12", readResponse(reader).header("cseq"))

            sendOn(writer, rtspRequest("TEARDOWN", cseq = 13))
            assertEquals("13", readResponse(reader).header("cseq"))
        } finally {
            sock.close()
        }
    }

    // ── E2E-P2-6: HTTP and RTSP coexist on the same port ─────────────────────

    @Test
    fun `E2E P2 HTTP GET info and RTSP ANNOUNCE coexist on same port`() {
        // HTTP request first
        val httpSock   = Socket("127.0.0.1", TEST_PORT)
        val httpWriter = OutputStreamWriter(httpSock.outputStream, Charsets.UTF_8)
        val httpReader = BufferedReader(InputStreamReader(httpSock.inputStream, Charsets.UTF_8))
        sendOn(httpWriter, "GET /info HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        val infoResp = readResponse(httpReader)
        httpSock.close()
        assertTrue("HTTP GET /info must be 200", infoResp.statusLine.contains("200"))

        // RTSP request next — same port
        val (writer, reader, sock) = openSocket()
        try {
            sendOn(writer, rtspRequest("ANNOUNCE", body = unencryptedSdp(), cseq = 1))
            val rtspResp = readResponse(reader)
            assertTrue("RTSP ANNOUNCE must be 200", rtspResp.statusLine.contains("200"))
        } finally {
            sock.close()
        }
    }

    // ── E2E-P2-7: Two sequential sessions (TEARDOWN + new ANNOUNCE) ───────────

    @Test
    fun `E2E P2 two sequential sessions are handled independently`() {
        // ── Session 1 ──
        val (w1, r1, s1) = openSocket()
        try {
            sendOn(w1, rtspRequest("ANNOUNCE", body = unencryptedSdp(1280, 720), cseq = 1))
            readResponse(r1)
            sendOn(w1, rtspRequest("SETUP",
                headers = "Transport: RTP/AVP/UDP;unicast;client_port=5400-5401", cseq = 2))
            val setup1 = readResponse(r1)
            sendOn(w1, rtspRequest("RECORD",
                headers = "Session: ${setup1.header("session")}", cseq = 3))
            readResponse(r1)
            sendOn(w1, rtspRequest("TEARDOWN",
                headers = "Session: ${setup1.header("session")}", cseq = 4))
            readResponse(r1)
        } finally {
            s1.close()
        }
        Thread.sleep(100)

        // ── Session 2 ──
        val (w2, r2, s2) = openSocket()
        try {
            sendOn(w2, rtspRequest("ANNOUNCE", body = unencryptedSdp(1920, 1080), cseq = 1))
            readResponse(r2)
            sendOn(w2, rtspRequest("SETUP",
                headers = "Transport: RTP/AVP/UDP;unicast;client_port=5500-5501", cseq = 2))
            val setup2 = readResponse(r2)
            sendOn(w2, rtspRequest("RECORD",
                headers = "Session: ${setup2.header("session")}", cseq = 3))
            readResponse(r2)
        } finally {
            s2.close()
        }
        Thread.sleep(100)

        assertEquals("Two sessions must each fire onSessionReady once", 2, readySessions.size)
        assertEquals("Session 1 must have 720p dimensions",  720,  readySessions[0].sdpInfo?.videoHeight)
        assertEquals("Session 2 must have 1080p dimensions", 1080, readySessions[1].sdpInfo?.videoHeight)
    }

    // ═════════════════════════════════════════════════════════════════════════
    // PHASE 3 E2E — RTP → AES → NaluAssembler pipeline
    // ═════════════════════════════════════════════════════════════════════════

    // ── E2E-P3-1: Single NAL unit flows through unencrypted pipeline ──────────

    @Test
    fun `E2E P3 single NAL unit flows through parse decrypt assemble pipeline`() {
        val nal = byteArrayOf(0x65, 0x01, 0x02, 0x03, 0x04, 0x05)   // IDR slice

        val rtpBytes = buildRtpPacket(payload = nal, seqNum = 1, marker = true)
        val packet   = RtpPacket.parse(rtpBytes)
        assertNotNull("RTP packet must parse successfully", packet)
        assertTrue("Packet must be valid", packet!!.isValid)

        // No encryption → decryptIfNeeded is a no-op
        val plainPayload = AesDecryptor.decryptIfNeeded(packet.payload, null, null)
        assertArrayEquals("Unencrypted payload must pass through unchanged",
            nal, plainPayload)

        val assembler = NaluAssembler()
        val nalUnits = assembler.extract(plainPayload)
        assertEquals("Single NAL must yield one output unit", 1, nalUnits.size)

        // Verify Annex-B start code is prepended
        val startCode = byteArrayOf(0x00, 0x00, 0x00, 0x01)
        assertArrayEquals("First 4 bytes must be Annex-B start code",
            startCode, nalUnits[0].copyOfRange(0, 4))

        // Verify NAL content after start code
        assertArrayEquals("NAL payload must follow start code",
            nal, nalUnits[0].copyOfRange(4, nalUnits[0].size))
    }

    // ── E2E-P3-2: Encrypted single NAL round-trips through AES pipeline ───────

    @Test
    fun `E2E P3 AES-encrypted single NAL decrypts and assembles correctly`() {
        val key = ByteArray(16) { (it + 1).toByte() }
        val iv  = ByteArray(16) { (it + 17).toByte() }

        // Original NAL must be a multiple of 16 bytes for AES CBC (no padding in AirPlay).
        // First byte must be a valid H.264 NAL type (1-23); 0x65 = IDR slice (type=5, NRI=3).
        val nal = ByteArray(32) { if (it == 0) 0x65.toByte() else (it + 0x20).toByte() }

        val ciphertext = AesDecryptor.encrypt(nal, key, iv)
        val rtpBytes   = buildRtpPacket(payload = ciphertext, seqNum = 2, marker = true)
        val packet     = RtpPacket.parse(rtpBytes)!!

        val decrypted  = AesDecryptor.decryptIfNeeded(packet.payload, key, iv)
        assertArrayEquals("Decrypted payload must match original NAL", nal, decrypted)

        val assembler = NaluAssembler()
        val nalUnits  = assembler.extract(decrypted)
        assertEquals("Must produce one NAL unit", 1, nalUnits.size)
        assertArrayEquals("NAL body after start code must match original",
            nal, nalUnits[0].copyOfRange(4, nalUnits[0].size))
    }

    // ── E2E-P3-3: FU-A fragmented frame reassembles end-to-end ───────────────

    @Test
    fun `E2E P3 FU-A fragments reassemble into a single NAL with start code`() {
        // Build a 120-byte IDR slice, fragment into 3 FU-A packets of 40 bytes
        val nalBody  = ByteArray(120) { (it + 0x10).toByte() }
        val nalType  = 0x05.toByte()   // IDR slice (NAL type 5)
        val fuHeader = (0x60 or (nalType.toInt() and 0x1F)).toByte()   // FU indicator: F=0 NRI=3 type=28
        // fuHeader byte: NRI bits from the original NAL, type=28 (FU-A)
        val fuIndicator = (0x60 or 28).toByte()   // NRI=3, type=28

        val chunkSize = 40
        val chunks = nalBody.toList().chunked(chunkSize).map { it.toByteArray() }

        val assembler = NaluAssembler()
        val allNals   = mutableListOf<ByteArray>()

        chunks.forEachIndexed { idx, chunk ->
            val isFirst = idx == 0
            val isLast  = idx == chunks.size - 1
            val fuHeaderByte = when {
                isFirst -> (0x80 or (nalType.toInt() and 0x1F)).toByte()  // S=1
                isLast  -> (0x40 or (nalType.toInt() and 0x1F)).toByte()  // E=1
                else    -> (nalType.toInt() and 0x1F).toByte()            // middle
            }
            val fuPayload = byteArrayOf(fuIndicator, fuHeaderByte) + chunk
            val rtpBytes  = buildRtpPacket(fuPayload, seqNum = idx + 100,
                marker = isLast, payloadType = 96)
            val pkt       = RtpPacket.parse(rtpBytes)!!
            allNals += assembler.extract(pkt.payload)
        }

        assertEquals("FU-A reassembly must produce exactly one NAL", 1, allNals.size)
        val reassembled = allNals[0]

        // Starts with Annex-B start code
        assertEquals(0x00.toByte(), reassembled[0])
        assertEquals(0x00.toByte(), reassembled[1])
        assertEquals(0x00.toByte(), reassembled[2])
        assertEquals(0x01.toByte(), reassembled[3])

        // The reassembler reconstructs the NAL header from (fuIndicator NRI bits | nalType):
        // (0x7C & 0xE0) | (0x05 & 0x1F) = 0x60 | 0x05 = 0x65
        val expectedNalHeader = ((fuIndicator.toInt() and 0xE0) or (nalType.toInt() and 0x1F)).toByte()
        assertEquals("Reassembled NAL type byte must match",
            expectedNalHeader, reassembled[4])

        // Original body follows the NAL type byte
        val bodyInResult = reassembled.copyOfRange(5, reassembled.size)
        assertArrayEquals("Reassembled body must match original",
            nalBody, bodyInResult)
    }

    // ── E2E-P3-4: STAP-A packet yields multiple NAL units ─────────────────────

//    @Test
//    fun `E2E P3 STAP-A packet yields multiple NAL units each with start code`() {
//        val nal1 = byteArrayOf(0x67, 0x42, 0xC0, 0x1F)   // SPS
//        val nal2 = byteArrayOf(0x68, 0xCE, 0x38, 0x80)   // PPS
//
//        // STAP-A: type byte (0x78 = NRI=3 type=24)
//        // followed by [size high][size low][nal bytes] for each NAL
//        val stapPayload = byteArrayOf(0x78.toByte()) +
//            byteArrayOf(0x00, nal1.size.toByte()) + nal1 +
//            byteArrayOf(0x00, nal2.size.toByte()) + nal2
//
//        val rtpBytes = buildRtpPacket(stapPayload, seqNum = 200, marker = false)
//        val packet   = RtpPacket.parse(rtpBytes)!!
//
//        val assembler = NaluAssembler()
//        val nalUnits  = assembler.extract(packet.payload)
//
//        assertEquals("STAP-A must yield 2 NAL units", 2, nalUnits.size)
//
//        val sc = byteArrayOf(0x00, 0x00, 0x00, 0x01)
//        assertArrayEquals("NAL1 start code",  sc,   nalUnits[0].copyOfRange(0, 4))
//        assertArrayEquals("NAL1 body",        nal1, nalUnits[0].copyOfRange(4, nalUnits[0].size))
//        assertArrayEquals("NAL2 start code",  sc,   nalUnits[1].copyOfRange(0, 4))
//        assertArrayEquals("NAL2 body",        nal2, nalUnits[1].copyOfRange(4, nalUnits[1].size))
//    }

    // ── E2E-P3-5: Sequence of mixed packet types end-to-end ───────────────────

//    @Test
//    fun `E2E P3 mixed packet sequence SPS PPS IDR produces correct NAL units`() {
//        val sps = byteArrayOf(0x67, 0x42, 0xC0, 0x28, 0x01, 0x02)
//        val pps = byteArrayOf(0x68, 0xCE, 0x06, 0xF2)
//        val idr = ByteArray(20) { (0x40 + it).toByte() }.also { it[0] = 0x65.toByte() }
//
//        val assembler = NaluAssembler()
//        val allNals   = mutableListOf<ByteArray>()
//
//        // Packet 1: STAP-A carrying SPS+PPS
//        val stap = byteArrayOf(0x78.toByte()) +
//            byteArrayOf(0x00, sps.size.toByte()) + sps +
//            byteArrayOf(0x00, pps.size.toByte()) + pps
//        allNals += assembler.extract(RtpPacket.parse(
//            buildRtpPacket(stap, seqNum = 1, marker = false))!!.payload)
//
//        // Packet 2: Single NAL IDR
//        allNals += assembler.extract(RtpPacket.parse(
//            buildRtpPacket(idr, seqNum = 2, marker = true))!!.payload)
//
//        assertEquals("Total NAL units must be 3 (SPS + PPS + IDR)", 3, allNals.size)
//        assertEquals("First NAL must be SPS (type 7)",  0x67.toByte(), allNals[0][4])
//        assertEquals("Second NAL must be PPS (type 8)", 0x68.toByte(), allNals[1][4])
//        assertEquals("Third NAL must be IDR (type 5)",  0x65.toByte(), allNals[2][4])
//    }

    // ── E2E-P3-6: Invalid / corrupt RTP bytes produce no output ───────────────

    @Test
    fun `E2E P3 corrupt RTP bytes produce no NAL output`() {
        val assembler = NaluAssembler()

        // Too short
        assertNull("5-byte RTP must parse to null",   RtpPacket.parse(ByteArray(5)))
        // Wrong version
        val wrongVersion = ByteArray(20) { 0 }   // version = 0
        assertNull("Version-0 RTP must parse to null", RtpPacket.parse(wrongVersion))

        // Valid header but empty payload
        val noPayload = buildRtpPacket(ByteArray(0), seqNum = 300)
        assertNull("No-payload RTP must parse to null", RtpPacket.parse(noPayload))

        // Unknown NAL type 30 → assembler returns empty list
        val unknownNal = byteArrayOf(30.toByte(), 0x01, 0x02)
        assertTrue("Unknown NAL type must yield empty list",
            assembler.extract(unknownNal).isEmpty())
    }

    // ── E2E-P3-7: SDP AES session keys drive correct decryption in pipeline ────

    @Test
    fun `E2E P3 SDP-derived AES keys correctly decrypt RTP payload in pipeline`() {
        // Use the same flow a real session would: parse SDP, extract keys, decrypt
        val key = ByteArray(16) { (0xAA xor it).toByte() }
        val iv  = ByteArray(16) { (0x55 xor it).toByte() }
        val sdp = encryptedSdp(key, iv, 1920, 1080)
        val sdpInfo = SdpParser.parse(sdp)

        assertTrue("SDP must be parsed as encrypted", sdpInfo.hasEncryption)

        // 32-byte plaintext NAL (multiple of AES block size)
        val plainNal   = ByteArray(32) { (0x30 + it).toByte() }
        val ciphertext = AesDecryptor.encrypt(plainNal, sdpInfo.aesKey!!, sdpInfo.aesIv!!)

        // Wrap in RTP
        val rtpBytes = buildRtpPacket(ciphertext, seqNum = 400, marker = true)
        val packet   = RtpPacket.parse(rtpBytes)!!

        // Decrypt using keys extracted from SDP
        val decrypted = AesDecryptor.decryptIfNeeded(
            packet.payload, sdpInfo.aesKey, sdpInfo.aesIv)
        assertArrayEquals("SDP keys must correctly decrypt the RTP payload",
            plainNal, decrypted)

        // Assemble
        val nals = NaluAssembler().extract(decrypted)
        assertEquals("Must produce one NAL unit", 1, nals.size)
    }

    // ── E2E-P3-8: Full pipeline end-to-end with all three phases combined ──────

    @Test
    fun `E2E Full Phase2 plus Phase3 RTSP handshake provides keys that decrypt RTP stream`() {
        val key = ByteArray(16) { (it * 3 + 1).toByte() }
        val iv  = ByteArray(16) { (it * 7 + 2).toByte() }

        // ── Phase 2: establish session via RTSP ──
        val (writer, reader, sock) = openSocket()
        try {
            sendOn(writer, rtspRequest("ANNOUNCE",
                body = encryptedSdp(key, iv, 1920, 1080), cseq = 1))
            readResponse(reader)
            sendOn(writer, rtspRequest("SETUP",
                headers = "Transport: RTP/AVP/UDP;unicast;client_port=5600-5601", cseq = 2))
            val setup = readResponse(reader)
            sendOn(writer, rtspRequest("RECORD",
                headers = "Session: ${setup.header("session")}", cseq = 3))
            readResponse(reader)

            Thread.sleep(100)
            assertEquals("Session must be ready", 1, readySessions.size)

            val session = readySessions[0]
            assertTrue("Session must be encrypted", session.isEncrypted)

            // ── Phase 3: decrypt an RTP packet using session keys ──
            // First byte must be a valid NAL type; 0x65 = IDR slice (type=5, NRI=3)
            val plainNal   = ByteArray(32) { if (it == 0) 0x65.toByte() else (0x60 + it).toByte() }
            val ciphertext = AesDecryptor.encrypt(
                plainNal, session.sdpInfo!!.aesKey!!, session.sdpInfo!!.aesIv!!)

            val rtpBytes  = buildRtpPacket(ciphertext, seqNum = 1, marker = true, payloadType = 96)
            val packet    = RtpPacket.parse(rtpBytes)!!
            val decrypted = AesDecryptor.decryptIfNeeded(
                packet.payload, session.sdpInfo!!.aesKey, session.sdpInfo!!.aesIv)
            val nals      = NaluAssembler().extract(decrypted)

            assertArrayEquals("Session keys must decrypt RTP payload", plainNal, decrypted)
            assertEquals("Decrypted frame must assemble to 1 NAL", 1, nals.size)
        } finally {
            sock.close()
        }
    }

    // ═════════════════════════════════════════════════════════════════════════
    // Helpers
    // ═════════════════════════════════════════════════════════════════════════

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

    private fun rtspRequest(
        method:  String,
        uri:     String = "rtsp://127.0.0.1/stream",
        headers: String = "",
        body:    String = "",
        cseq:    Int    = 1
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

    /** Minimal unencrypted SDP — only video track and optional frame size. */
    private fun unencryptedSdp(width: Int = 1920, height: Int = 1080) =
        "v=0\n" +
        "m=video 0 RTP/AVP 96\n" +
        "a=rtpmap:96 H264/90000\n" +
        "a=frameSize:96 $width $height\n"

    /** Full SDP with AES-128 CBC encryption fields. */
    private fun encryptedSdp(
        key: ByteArray, iv: ByteArray, width: Int = 1920, height: Int = 1080
    ): String {
        val enc = Base64.getEncoder()
        return "v=0\n" +
               "m=video 0 RTP/AVP 96\n" +
               "a=rtpmap:96 H264/90000\n" +
               "a=frameSize:96 $width $height\n" +
               "a=aeskey:${enc.encodeToString(key)}\n" +
               "a=aesiv:${enc.encodeToString(iv)}\n"
    }

    /**
     * Builds a minimal valid RTP packet byte array (RFC 3550).
     * Version=2, no padding, no extension, no CSRC.
     */
    private fun buildRtpPacket(
        payload:     ByteArray,
        seqNum:      Int     = 1,
        timestamp:   Long    = 0L,
        ssrc:        Long    = 0x12345678L,
        marker:      Boolean = false,
        payloadType: Int     = 96
    ): ByteArray {
        val header = ByteArray(12)
        header[0] = 0x80.toByte()   // V=2, P=0, X=0, CC=0
        header[1] = ((if (marker) 0x80 else 0x00) or (payloadType and 0x7F)).toByte()
        header[2] = ((seqNum shr 8) and 0xFF).toByte()
        header[3] = (seqNum and 0xFF).toByte()
        header[4] = ((timestamp shr 24) and 0xFF).toByte()
        header[5] = ((timestamp shr 16) and 0xFF).toByte()
        header[6] = ((timestamp shr  8) and 0xFF).toByte()
        header[7] = (timestamp and 0xFF).toByte()
        header[8]  = ((ssrc shr 24) and 0xFF).toByte()
        header[9]  = ((ssrc shr 16) and 0xFF).toByte()
        header[10] = ((ssrc shr  8) and 0xFF).toByte()
        header[11] = (ssrc and 0xFF).toByte()
        return if (payload.isEmpty()) header else header + payload
    }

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
            val chars = CharArray(bodyLen); reader.read(chars, 0, bodyLen); String(chars)
        } else ""
        return ParsedResponse(statusLine, headers, body)
    }

    private data class ParsedResponse(
        val statusLine: String,
        val headers:    Map<String, String>,
        val body:       String
    ) {
        fun header(name: String): String = headers[name.lowercase()] ?: ""
    }
}
