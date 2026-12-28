package com.iplay.androidtvaudio

import android.util.Log
import java.io.OutputStream

/** Plays a URL fullscreen. Implemented by the UI layer; every call may come from any thread. */
interface VideoPlayer {
    fun play(url: String, startSeconds: Double)
    fun setRate(rate: Double)
    fun seek(seconds: Double)
    /** 0 is silent, 1 full. */
    fun setVolume(gain: Float)
    fun stop()
    /** The latest state, or null while nothing is loaded. Must not block on the main thread. */
    fun snapshot(): PlaybackSnapshot?
}

/**
 * AirPlay video mode (features bits 0 and 4): the sender hands over a URL with `POST /play`
 * instead of mirroring the screen.
 *
 * Two kinds of Content-Location:
 *   • http(s)://…              (Safari, Chrome, most apps): played directly.
 *   • …/master.m3u8 (YouTube):  the playlists are fetched through the sender with FCUP
 *                               requests on the reverse (PTTH) channel, rewritten to point at
 *                               http://127.0.0.1:<port>, and served from the control port.
 *
 * One video session at a time for the whole receiver, so this is a process-wide object.
 * Ported from UxPlay lib/http_handlers.h and lib/airplay_video.c.
 */
object AirPlayVideo {
    private const val TAG = "AirPlayVideo"

    @Volatile var player: VideoPlayer? = null
    @Volatile var localPort: Int = Constants.HTTP_PORT

    /** Called on the play/stop transitions so the UI can switch between mirror and player. */
    @Volatile var onActiveChanged: ((Boolean) -> Unit)? = null

    private val lock = Any()

    // ── Reverse (PTTH) channel ────────────────────────────────────────────────
    private var reverseOut: OutputStream? = null

    // ── Current video ─────────────────────────────────────────────────────────
    private var appleSessionId: String = ""
    private var playbackUuid: String = ""
    private var ownerToken: Any? = null
    private var startPosition: Double = 0.0
    private var uriPrefix: String = ""
    private var masterPlaylist: String? = null
    private var mediaUris: List<String> = emptyList()
    private var mediaPlaylists: Array<String?> = emptyArray()
    private var nextMediaIdx = 0
    private var nextRequestId = 0
    private var active = false

    private val localPrefix get() = "http://127.0.0.1:$localPort"

    private fun log(msg: String) {
        Log.i(TAG, msg)
        AirPlayDebugLog.log(TAG, msg)
    }

    // ── Reverse channel ───────────────────────────────────────────────────────

    fun setReverseChannel(out: OutputStream) = synchronized(lock) {
        if (reverseOut != null && reverseOut !== out) log("Replacing existing reverse channel")
        reverseOut = out
    }

    fun clearReverseChannel(out: OutputStream) = synchronized(lock) {
        if (reverseOut === out) reverseOut = null
    }

    private fun sendFcup(url: String): Boolean {
        val out = reverseOut
        if (out == null) {
            log("FCUP request for $url failed: no reverse channel")
            return false
        }
        val id = ++nextRequestId
        return try {
            synchronized(out) {
                out.write(HlsPlaylists.buildFcupEventRequest(url, id, appleSessionId))
                out.flush()
            }
            log("FCUP #$id → $url")
            true
        } catch (e: Exception) {
            log("FCUP #$id send failed: ${e.message}")
            false
        }
    }

    // ── POST /play ────────────────────────────────────────────────────────────

    /**
     * Returns false when the request cannot be used (400 Bad Request).
     * [owner] identifies the control connection; when it closes, the video stops.
     */
    fun handlePlay(sessionId: String?, contentType: String, body: ByteArray, owner: Any): Boolean {
        val params: Map<String, Any?> = if (contentType.contains("binary-plist")) {
            BinaryPlist.parse(body)
        } else {
            // Legacy text/parameters form: "Content-Location: …\nStart-Position: 0.0"
            String(body, Charsets.UTF_8).lines().mapNotNull { l ->
                val c = l.indexOf(':')
                if (c > 0) l.substring(0, c).trim() to l.substring(c + 1).trim() else null
            }.toMap()
        }
        val location = params["Content-Location"] as? String
        if (location.isNullOrEmpty()) {
            log("/play without Content-Location (keys=${params.keys})")
            return false
        }
        val start = (params["Start-Position-Seconds"] as? Number)?.toDouble()
            ?: (params["Start-Position-Seconds"] as? String)?.toDoubleOrNull()
            ?: 0.0
        val uuid = params["uuid"] as? String ?: ""
        val proc = params["clientProcName"] as? String ?: ""
        log("/play location=$location start=$start uuid=$uuid proc=$proc session=$sessionId")

        val masterIdx = location.indexOf("/master.m3u8")
        synchronized(lock) {
            appleSessionId = sessionId ?: ""
            playbackUuid = uuid
            ownerToken = owner
            startPosition = start
            masterPlaylist = null
            mediaUris = emptyList()
            mediaPlaylists = emptyArray()
            nextMediaIdx = 0

            return when {
                location.startsWith("http://") || location.startsWith("https://") -> {
                    uriPrefix = ""
                    startPlayer(location, start)
                    true
                }
                masterIdx >= 0 -> {
                    uriPrefix = location.substring(0, masterIdx)
                    sendFcup(location)
                }
                else -> {
                    log("Unsupported Content-Location form: $location")
                    false
                }
            }
        }
    }

    // ── POST /action ──────────────────────────────────────────────────────────

    @Suppress("UNCHECKED_CAST")
    fun handleAction(sessionId: String?, body: ByteArray): Boolean {
        val root = BinaryPlist.parse(body)
        val type = root["type"] as? String
        val params = root["params"] as? Map<String, Any?>
        if (type == null || params == null) {
            log("/action: unexpected body (keys=${root.keys})")
            return false
        }
        if (sessionId != null && appleSessionId.isNotEmpty() && sessionId != appleSessionId) {
            log("/action: X-Apple-Session-ID changed ($appleSessionId → $sessionId)")
        }
        return when (type) {
            "unhandledURLResponse" -> handleFcupResponse(params)
            "playlistRemove" -> {
                val uuid = (params["item"] as? Map<String, Any?>)?.get("uuid") as? String
                log("/action playlistRemove uuid=$uuid (current=$playbackUuid)")
                if (uuid == null || uuid == playbackUuid) stop("playlistRemove")
                true
            }
            else -> {
                log("/action type=$type (ignored)")
                true
            }
        }
    }

    private fun handleFcupResponse(params: Map<String, Any?>): Boolean = synchronized(lock) {
        val url = params["FCUP_Response_URL"] as? String
        val data = params["FCUP_Response_Data"] as? ByteArray
        val status = params["FCUP_Response_StatusCode"]
        if (url == null || data == null) {
            log("FCUP response missing URL or data (status=$status)")
            return false
        }
        var playlist = String(data, Charsets.UTF_8)
        if (!playlist.endsWith("\n")) playlist += "\n"
        if (!playlist.startsWith("#EXTM3U")) {
            log("FCUP response for $url is not an M3U8 playlist (status=$status, ${data.size}B)")
            return false
        }

        if (url.contains("/master.m3u8")) {
            mediaUris = HlsPlaylists.createMediaUriTable(uriPrefix, playlist)
            mediaPlaylists = arrayOfNulls(mediaUris.size)
            masterPlaylist = HlsPlaylists.adjustMasterPlaylist(playlist, uriPrefix, localPrefix)
            nextMediaIdx = 0
            log("Master playlist: ${data.size}B, ${mediaUris.size} media playlists")
        } else {
            val idx = mediaUris.indexOf(url).takeIf { it >= 0 } ?: (nextMediaIdx - 1)
            if (idx in mediaPlaylists.indices) {
                mediaPlaylists[idx] = playlist
                val (count, dur) = HlsPlaylists.analyzeMediaPlaylist(playlist)
                log("Media playlist ${idx + 1}/${mediaUris.size}: $count chunks, ${"%.1f".format(dur)}s")
            } else {
                log("FCUP response for unknown media URL $url")
            }
        }

        if (nextMediaIdx < mediaUris.size) {
            sendFcup(mediaUris[nextMediaIdx++])
        } else if (masterPlaylist != null) {
            startPlayer("$localPrefix/master.m3u8", startPosition)
        }
        true
    }

    // ── Playlists served to the local player ──────────────────────────────────

    /** Body for a player GET of [path] (`/master.m3u8` or a media playlist), or null for 404. */
    fun servePlaylist(path: String): String? = synchronized(lock) {
        val p = path.substringBefore('?')
        if (p == "/master.m3u8") return masterPlaylist
        val idx = mediaUris.indexOfFirst { it.contains(p) }
        if (idx < 0) return null
        val pl = mediaPlaylists[idx] ?: return null
        HlsPlaylists.expandYtCondensed(pl)
    }

    // ── Transport controls ────────────────────────────────────────────────────

    fun scrub(seconds: Double) { log("scrub → $seconds"); player?.seek(seconds) }

    fun rate(value: Double) { log("rate → $value"); player?.setRate(value) }

    fun snapshot(): PlaybackSnapshot? = if (active) player?.snapshot() else null

    fun isActive(): Boolean = active

    fun stop(reason: String) {
        val wasActive: Boolean
        synchronized(lock) {
            wasActive = active
            active = false
            ownerToken = null
            masterPlaylist = null
            mediaUris = emptyList()
            mediaPlaylists = emptyArray()
        }
        log("stop ($reason), wasActive=$wasActive")
        player?.stop()
        if (wasActive) onActiveChanged?.invoke(false)
    }

    /** A control connection closed; stop the video if it was the one that started it. */
    fun connectionClosed(owner: Any) {
        val owned = synchronized(lock) { ownerToken === owner }
        if (owned) stop("control connection closed")
    }

    private fun startPlayer(url: String, start: Double) {
        val p = player
        if (p == null) {
            log("No player attached; cannot play $url")
            return
        }
        active = true
        log("Player ← $url @ ${start}s")
        onActiveChanged?.invoke(true)
        p.play(url, start)
    }
}
