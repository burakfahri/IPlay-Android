package com.iplay.androidtvaudio

import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream

class AirPlayVideoTest {

    private class FakePlayer : VideoPlayer {
        var played: Pair<String, Double>? = null
        var stopped = 0
        var rate: Double? = null
        var seek: Double? = null
        override fun play(url: String, startSeconds: Double) { played = url to startSeconds }
        override fun setRate(rate: Double) { this.rate = rate }
        override fun seek(seconds: Double) { seek = seconds }
        var volume: Float? = null
        override fun setVolume(gain: Float) { volume = gain }
        override fun stop() { stopped++ }
        override fun snapshot() = PlaybackSnapshot(100.0, 12.5, 30.0, 1.0, true, false, false, true, false)
    }

    private lateinit var player: FakePlayer
    private val owner = Any()

    @Before fun setUp() {
        player = FakePlayer()
        AirPlayVideo.player = player
        AirPlayVideo.localPort = 7000
    }

    @After fun tearDown() {
        AirPlayVideo.stop("test")
        AirPlayVideo.player = null
    }

    // ── Pure helpers ─────────────────────────────────────────────────────────

    private val master = """#EXTM3U
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="a",URI="mlhls://localhost/itag/140/index.m3u8"
#EXT-X-STREAM-INF:BANDWIDTH=1000,AUDIO="a"
mlhls://localhost/itag/137/index.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=2000,AUDIO="a"
mlhls://localhost/itag/137/index.m3u8
"""

    @Test fun `media uri table lists each playlist once`() {
        val uris = HlsPlaylists.createMediaUriTable("mlhls://localhost", master)
        assertEquals(listOf(
            "mlhls://localhost/itag/140/index.m3u8",
            "mlhls://localhost/itag/137/index.m3u8"
        ), uris)
    }

    @Test fun `master playlist prefix is rewritten to local server`() {
        val adj = HlsPlaylists.adjustMasterPlaylist(master, "mlhls://localhost", "http://127.0.0.1:7000")
        assertFalse(adj.contains("mlhls://"))
        assertTrue(adj.contains("URI=\"http://127.0.0.1:7000/itag/140/index.m3u8\""))
    }

    @Test fun `yt condensed playlist is expanded`() {
        val pl = "#EXTM3U\n" +
            "#YT-EXT-CONDENSED-URL:BASE-URI=\"https://r.googlevideo.com/videoplayback\",PARAMS=\"sq,dur\",PREFIX=\"s/\"\n" +
            "#EXTINF:5.0,\ns/1/5.000\n#EXTINF:5.0,\ns/2/5.000\n#EXT-X-ENDLIST\n"
        val out = HlsPlaylists.expandYtCondensed(pl)!!
        assertTrue(out, out.contains("\nhttps://r.googlevideo.com/videoplayback/sq/1/dur/5.000\n"))
        assertTrue(out, out.contains("\nhttps://r.googlevideo.com/videoplayback/sq/2/dur/5.000\n"))
        assertTrue(out.endsWith("#EXT-X-ENDLIST\n"))
    }

    @Test fun `plain media playlist is unchanged`() {
        val pl = "#EXTM3U\n#EXTINF:4.0,\nseg1.ts\n#EXT-X-ENDLIST\n"
        assertEquals(pl, HlsPlaylists.expandYtCondensed(pl))
    }

    @Test fun `invalid yt condensed tag is rejected`() {
        val pl = "#EXTM3U\n#YT-EXT-CONDENSED-URL:BASE-URI=\"x\"\n#EXTINF:5.0,\ns/1\n"
        assertNull(HlsPlaylists.expandYtCondensed(pl))
    }

    @Test fun `analyze counts chunks and duration`() {
        val (n, d) = HlsPlaylists.analyzeMediaPlaylist("#EXTM3U\n#EXTINF:4.5,\na\n#EXTINF:5.5,\nb\n")
        assertEquals(2, n)
        assertEquals(10.0, d, 1e-9)
    }

    @Test fun `fcup event request is a reverse POST with plist body`() {
        val wire = String(HlsPlaylists.buildFcupEventRequest("mlhls://localhost/master.m3u8", 1, "SID"), Charsets.UTF_8)
        assertTrue(wire.startsWith("POST /event HTTP/1.1\r\n"))
        assertTrue(wire.contains("X-Apple-Session-ID: SID\r\n"))
        assertTrue(wire.contains("<string>unhandledURLRequest</string>"))
        assertTrue(wire.contains("<integer>40030004</integer>"))
        val body = wire.substringAfter("\r\n\r\n")
        val len = Regex("Content-Length: (\\d+)").find(wire)!!.groupValues[1].toInt()
        assertEquals(len, body.toByteArray(Charsets.UTF_8).size)
    }

    // ── Session flow ─────────────────────────────────────────────────────────

    private fun bplist(vararg kv: Pair<String, Any>): ByteArray = TestBplist.dict(*kv)

    @Test fun `direct http location plays immediately`() {
        val ok = AirPlayVideo.handlePlay("SID", "application/x-apple-binary-plist",
            bplist("Content-Location" to "https://example.com/v.mp4", "Start-Position-Seconds" to 3.0, "uuid" to "U1"), owner)
        assertTrue(ok)
        assertEquals("https://example.com/v.mp4" to 3.0, player.played)
        assertTrue(AirPlayVideo.isActive())
    }

    @Test fun `youtube master goes through fcup then plays local master`() {
        val rev = ByteArrayOutputStream()
        AirPlayVideo.setReverseChannel(rev)
        try {
            assertTrue(AirPlayVideo.handlePlay("SID", "application/x-apple-binary-plist",
                bplist("Content-Location" to "mlhls://localhost/master.m3u8", "uuid" to "U2", "clientProcName" to "YouTube"), owner))
            assertNull(player.played)
            assertTrue(rev.toString("UTF-8").contains("mlhls://localhost/master.m3u8"))

            fun respond(url: String, data: String) = AirPlayVideo.handleAction("SID", bplist(
                "type" to "unhandledURLResponse",
                "params" to mapOf("FCUP_Response_URL" to url, "FCUP_Response_Data" to data.toByteArray())))

            assertTrue(respond("mlhls://localhost/master.m3u8", master))
            assertTrue(rev.toString("UTF-8").contains("mlhls://localhost/itag/140/index.m3u8"))
            assertTrue(respond("mlhls://localhost/itag/140/index.m3u8", "#EXTM3U\n#EXTINF:5,\na.ts\n"))
            assertNull(player.played)
            assertTrue(respond("mlhls://localhost/itag/137/index.m3u8", "#EXTM3U\n#EXTINF:5,\nv.ts\n"))
            assertEquals("http://127.0.0.1:7000/master.m3u8" to 0.0, player.played)

            assertTrue(AirPlayVideo.servePlaylist("/master.m3u8")!!.contains("http://127.0.0.1:7000/itag/137/index.m3u8"))
            assertTrue(AirPlayVideo.servePlaylist("/itag/137/index.m3u8")!!.contains("v.ts"))
            assertNull(AirPlayVideo.servePlaylist("/itag/999/index.m3u8"))
        } finally {
            AirPlayVideo.clearReverseChannel(rev)
        }
    }

    @Test fun `owner connection close stops video`() {
        AirPlayVideo.handlePlay("SID", "application/x-apple-binary-plist",
            bplist("Content-Location" to "https://example.com/v.mp4"), owner)
        AirPlayVideo.connectionClosed(Any())
        assertTrue(AirPlayVideo.isActive())
        AirPlayVideo.connectionClosed(owner)
        assertFalse(AirPlayVideo.isActive())
    }

    @Test fun `missing content location is rejected`() {
        assertFalse(AirPlayVideo.handlePlay("SID", "application/x-apple-binary-plist", bplist("uuid" to "x"), owner))
    }

    // ── RtspHandler routing ──────────────────────────────────────────────────

    private fun req(method: String, uri: String, body: ByteArray = ByteArray(0), headers: Map<String, String> = emptyMap()) =
        RtspRequest(method, uri, "HTTP/1.1", headers + ("cseq" to "1"), String(body, Charsets.ISO_8859_1), "1.2.3.4", body)

    @Test fun `fp-setup2 returns 421`() {
        val r = RtspHandler(HapPairing()).handle(req("POST", "/fp-setup2", ByteArray(120)))
        assertEquals(421, r.statusCode)
    }

    @Test fun `reverse upgrades to PTTH`() {
        val r = RtspHandler(HapPairing()).handle(req("POST", "/reverse"))
        assertEquals(101, r.statusCode)
        assertEquals("PTTH/1.0", r.headers["Upgrade"])
    }

    @Test fun `scrub and rate reach the player`() {
        AirPlayVideo.handlePlay("SID", "application/x-apple-binary-plist",
            bplist("Content-Location" to "https://example.com/v.mp4"), owner)
        val h = RtspHandler(HapPairing())
        assertEquals(200, h.handle(req("POST", "/scrub?position=42.5")).statusCode)
        assertEquals(200, h.handle(req("POST", "/rate?value=0.000000")).statusCode)
        assertEquals(42.5, player.seek!!, 1e-9)
        assertEquals(0.0, player.rate!!, 1e-9)
    }

    @Test fun `playback-info returns plist while playing`() {
        AirPlayVideo.handlePlay("SID", "application/x-apple-binary-plist",
            bplist("Content-Location" to "https://example.com/v.mp4"), owner)
        val r = RtspHandler(HapPairing()).handle(req("GET", "/playback-info"))
        assertEquals(200, r.statusCode)
        assertTrue(r.body.contains("<key>position</key>"))
        assertTrue(r.body.contains("<real>12.5</real>"))
    }

    @Test fun `setProperty known property returns errorCode 0`() {
        val r = RtspHandler(HapPairing()).handle(req("PUT", "/setProperty?actionAtItemEnd"))
        assertEquals(200, r.statusCode)
        assertTrue(r.body.contains("<key>errorCode</key>"))
    }

    @Test fun `stop ends video`() {
        AirPlayVideo.handlePlay("SID", "application/x-apple-binary-plist",
            bplist("Content-Location" to "https://example.com/v.mp4"), owner)
        RtspHandler(HapPairing()).handle(req("POST", "/stop"))
        assertFalse(AirPlayVideo.isActive())
        assertTrue(player.stopped > 0)
    }
}

/** Minimal bplist00 writer for tests: strings, doubles, byte arrays and nested dicts. */
object TestBplist {
    fun dict(vararg kv: Pair<String, Any>): ByteArray {
        val objs = mutableListOf<ByteArray>()
        fun add(b: ByteArray): Int { objs += b; return objs.size - 1 }
        fun len(marker: Int, n: Int): ByteArray =
            if (n < 15) byteArrayOf((marker or n).toByte())
            else byteArrayOf((marker or 0xF).toByte(), 0x11, (n shr 8).toByte(), n.toByte())
        lateinit var enc: (Any) -> Int
        enc = { v ->
            when (v) {
                is String -> add(len(0x50, v.length) + v.toByteArray(Charsets.US_ASCII))
                is Double -> add(byteArrayOf(0x23) + java.nio.ByteBuffer.allocate(8).putDouble(v).array())
                is ByteArray -> add(len(0x40, v.size) + v)
                is Map<*, *> -> {
                    val idx = add(ByteArray(0))
                    val keys = v.keys.map { enc(it as String) }
                    val vals = v.values.map { enc(it!!) }
                    val refs = (keys + vals).map { (it shr 8).toByte().let { hi -> byteArrayOf(hi, it.toByte()) } }
                        .fold(ByteArray(0)) { a, b -> a + b }
                    objs[idx] = len(0xD0, v.size) + refs
                    idx
                }
                else -> error("unsupported $v")
            }
        }
        val root = enc(mapOf(*kv))
        val out = java.io.ByteArrayOutputStream()
        out.write("bplist00".toByteArray())
        val offsets = objs.map { b -> out.size().also { out.write(b) } }
        val tableOff = out.size()
        offsets.forEach { o -> out.write(byteArrayOf((o shr 24).toByte(), (o shr 16).toByte(), (o shr 8).toByte(), o.toByte())) }
        val trailer = java.nio.ByteBuffer.allocate(32)
        trailer.position(6); trailer.put(4); trailer.put(2)
        trailer.putLong(objs.size.toLong()); trailer.putLong(root.toLong()); trailer.putLong(tableOff.toLong())
        out.write(trailer.array())
        return out.toByteArray()
    }
}
