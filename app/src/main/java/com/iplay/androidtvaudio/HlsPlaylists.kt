package com.iplay.androidtvaudio

/**
 * Pure helpers for the AirPlay video (HLS / FCUP) protocol.
 * No Android or I/O dependencies, so everything here is JVM unit-testable.
 *
 * Ported from UxPlay lib/airplay_video.c and lib/fcup_request.h.
 */
object HlsPlaylists {

    // FCUP request constants. These come from apsdk-public via UxPlay and must stay as they are.
    private const val FCUP_SESSION_ID = 1
    private const val FCUP_RESPONSE_CLIENT_INFO = 1
    private const val FCUP_RESPONSE_CLIENT_REF = 40030004
    private const val FCUP_USER_AGENT =
        "AppleCoreMedia/1.0.0.11B554a (Apple TV; U; CPU OS 7_0_4 like Mac OS X; en_us"

    private const val PLIST_HEADER =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
        "<plist version=\"1.0\">\n"

    fun xmlEscape(s: String): String = s
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")

    /** XML plist body for a reverse-channel `POST /event` FCUP request. */
    fun buildFcupRequestXml(url: String, requestId: Int, appleSessionId: String): String = buildString {
        append(PLIST_HEADER)
        append("<dict>\n")
        append("\t<key>request</key>\n\t<dict>\n")
        append("\t\t<key>FCUP_Response_ClientInfo</key>\n\t\t<integer>$FCUP_RESPONSE_CLIENT_INFO</integer>\n")
        append("\t\t<key>FCUP_Response_ClientRef</key>\n\t\t<integer>$FCUP_RESPONSE_CLIENT_REF</integer>\n")
        append("\t\t<key>FCUP_Response_Headers</key>\n\t\t<dict>\n")
        append("\t\t\t<key>User-Agent</key>\n\t\t\t<string>${xmlEscape(FCUP_USER_AGENT)}</string>\n")
        append("\t\t\t<key>X-Playback-Session-Id</key>\n\t\t\t<string>${xmlEscape(appleSessionId)}</string>\n")
        append("\t\t</dict>\n")
        append("\t\t<key>FCUP_Response_RequestID</key>\n\t\t<integer>$requestId</integer>\n")
        append("\t\t<key>FCUP_Response_URL</key>\n\t\t<string>${xmlEscape(url)}</string>\n")
        append("\t\t<key>sessionID</key>\n\t\t<integer>$FCUP_SESSION_ID</integer>\n")
        append("\t</dict>\n")
        append("\t<key>sessionID</key>\n\t<integer>$FCUP_SESSION_ID</integer>\n")
        append("\t<key>type</key>\n\t<string>unhandledURLRequest</string>\n")
        append("</dict>\n</plist>\n")
    }

    /** Full wire bytes of the reverse-channel `POST /event` request. */
    fun buildFcupEventRequest(url: String, requestId: Int, appleSessionId: String): ByteArray {
        val body = buildFcupRequestXml(url, requestId, appleSessionId).toByteArray(Charsets.UTF_8)
        val head = "POST /event HTTP/1.1\r\n" +
            "X-Apple-Session-ID: $appleSessionId\r\n" +
            "Content-Type: text/x-apple-plist+xml\r\n" +
            "Content-Length: ${body.size}\r\n\r\n"
        return head.toByteArray(Charsets.US_ASCII) + body
    }

    /**
     * `GET /server-info` on the video channel, as UxPlay sends it: features 0x27F
     * (video, photo, FairPlay video, volume, HLS, slideshow, bit 6, audio).
     */
    fun buildServerInfoXml(deviceId: String, model: String, srcvers: String): String =
        PLIST_HEADER + "<dict>\n" +
        "\t<key>features</key>\n\t<integer>${0x27F}</integer>\n" +
        "\t<key>macAddress</key>\n\t<string>${xmlEscape(deviceId)}</string>\n" +
        "\t<key>model</key>\n\t<string>${xmlEscape(model)}</string>\n" +
        "\t<key>osBuildVersion</key>\n\t<string>12B435</string>\n" +
        "\t<key>protovers</key>\n\t<string>1.0</string>\n" +
        "\t<key>srcvers</key>\n\t<string>${xmlEscape(srcvers)}</string>\n" +
        "\t<key>vv</key>\n\t<integer>2</integer>\n" +
        "\t<key>deviceid</key>\n\t<string>${xmlEscape(deviceId)}</string>\n" +
        "</dict>\n</plist>\n"

    fun buildErrorCodePlistXml(code: Int = 0): String =
        PLIST_HEADER + "<dict>\n\t<key>errorCode</key>\n\t<integer>$code</integer>\n</dict>\n</plist>\n"

    /** XML plist body for `GET /playback-info`. */
    fun buildPlaybackInfoXml(s: PlaybackSnapshot): String {
        fun real(v: Double) = "<real>$v</real>"
        fun range(start: Double, dur: Double) =
            "\t\t<dict>\n\t\t\t<key>duration</key>\n\t\t\t${real(dur)}\n" +
            "\t\t\t<key>start</key>\n\t\t\t${real(start)}\n\t\t</dict>\n"
        fun flag(b: Boolean) = "<integer>${if (b) 1 else 0}</integer>"
        return buildString {
            append(PLIST_HEADER)
            append("<dict>\n")
            append("\t<key>duration</key>\n\t${real(s.duration)}\n")
            append("\t<key>position</key>\n\t${real(s.position)}\n")
            append("\t<key>rate</key>\n\t${real(s.rate)}\n")
            append("\t<key>readyToPlay</key>\n\t${flag(s.readyToPlay)}\n")
            append("\t<key>playbackBufferEmpty</key>\n\t${flag(s.bufferEmpty)}\n")
            append("\t<key>playbackBufferFull</key>\n\t${flag(s.bufferFull)}\n")
            append("\t<key>playbackLikelyToKeepUp</key>\n\t${flag(s.likelyToKeepUp)}\n")
            append("\t<key>loadedTimeRanges</key>\n\t<array>\n")
            append(range(s.position, (s.bufferedPosition - s.position).coerceAtLeast(0.0)))
            append("\t</array>\n")
            append("\t<key>seekableTimeRanges</key>\n\t<array>\n")
            append(range(0.0, s.duration.coerceAtLeast(0.0)))
            append("\t</array>\n")
            append("</dict>\n</plist>\n")
        }
    }

    /**
     * Lists the media-playlist URIs in [master]: every substring that starts at [prefix]
     * and runs through the next "m3u8". Mirrors UxPlay `create_media_uri_table`;
     * duplicates are dropped, so each one is fetched over FCUP only once.
     */
    fun createMediaUriTable(prefix: String, master: String): List<String> {
        if (prefix.isEmpty()) return emptyList()
        val out = LinkedHashSet<String>()
        var idx = master.indexOf(prefix)
        while (idx >= 0) {
            val e = master.indexOf("m3u8", idx)
            if (e < 0) break
            val end = e + 4
            out += master.substring(idx, end)
            idx = master.indexOf(prefix, end)
        }
        return out.toList()
    }

    /** Replaces each [prefix] with [localPrefix], so the player fetches media playlists from us. */
    fun adjustMasterPlaylist(master: String, prefix: String, localPrefix: String): String =
        if (prefix.isEmpty()) master else master.replace(prefix, localPrefix)

    /**
     * Expands a YouTube `#YT-EXT-CONDENSED-URL` media playlist into standard HLS form.
     *
     * Each segment line `PREFIX v1/v2/.../vN` becomes `BASE-URI/p1/v1/p2/v2/.../pN/vN`,
     * where p1..pN come from PARAMS. A playlist without the tag comes back unchanged.
     * A tag that is missing BASE-URI, PARAMS or PREFIX returns null, as in UxPlay.
     */
    fun expandYtCondensed(playlist: String): String? {
        val firstChunk = playlist.indexOf("#EXTINF")
        val yt = playlist.indexOf("#YT-EXT-CONDENSED-URL")
        if (firstChunk < 0 || yt < 0 || yt > firstChunk) return playlist

        val tagLine = playlist.substring(yt, playlist.indexOf('\n', yt).let { if (it < 0) playlist.length else it })
        fun attr(name: String): String? {
            val k = tagLine.indexOf("$name=\"")
            if (k < 0) return null
            val s = k + name.length + 2
            val e = tagLine.indexOf('"', s)
            return if (e < 0) null else tagLine.substring(s, e)
        }
        val baseUri = attr("BASE-URI")
        val paramsStr = attr("PARAMS")
        val prefix = attr("PREFIX")
        if (baseUri.isNullOrEmpty() || paramsStr.isNullOrEmpty() || prefix.isNullOrEmpty()) return null
        val params = paramsStr.split(',')

        var afterExtinf = false
        val lines = playlist.substring(firstChunk).split('\n').map { line ->
            when {
                line.startsWith("#EXTINF") -> { afterExtinf = true; line }
                afterExtinf && line.startsWith(prefix) -> {
                    afterExtinf = false
                    val values = line.substring(prefix.length).split('/', limit = params.size)
                    buildString {
                        append(baseUri)
                        for (i in params.indices) {
                            append('/').append(params[i]).append('/').append(values.getOrElse(i) { "" })
                        }
                    }
                }
                else -> line
            }
        }
        return playlist.substring(0, firstChunk) + lines.joinToString("\n")
    }

    /** Number of `#EXTINF` segments and their total duration, in seconds. */
    fun analyzeMediaPlaylist(playlist: String): Pair<Int, Double> {
        var count = 0
        var total = 0.0
        var idx = playlist.indexOf("#EXTINF:")
        while (idx >= 0) {
            val s = idx + 8
            val e = playlist.indexOfAny(charArrayOf(',', '\n', '\r'), s).let { if (it < 0) playlist.length else it }
            total += playlist.substring(s, e).trim().toDoubleOrNull() ?: 0.0
            count++
            idx = playlist.indexOf("#EXTINF:", e)
        }
        return count to total
    }
}

/** What the player reports back for `GET /playback-info` and `GET /scrub`. All times in seconds. */
data class PlaybackSnapshot(
    val duration:         Double,
    val position:         Double,
    val bufferedPosition: Double,
    val rate:             Double,
    val readyToPlay:      Boolean,
    val bufferEmpty:      Boolean,
    val bufferFull:       Boolean,
    val likelyToKeepUp:   Boolean,
    val ended:            Boolean
)
