package com.iplay.androidtvaudio

import android.os.Build
import android.util.Log
import java.util.concurrent.ThreadLocalRandom

/**
 * Handles all RTSP and HTTP requests for the AirPlay control channel.
 *
 * AirPlay 2 connection sequence (macOS / iOS 14+):
 *   1. GET    /info           → plist with device capabilities + pk
 *   2. OPTIONS /             → Public header listing methods
 *   3. POST   /pair-setup    → HAP SRP-6a exchange  (M1–M6, 3 round-trips)
 *   4. POST   /pair-verify   → HAP X25519+Ed25519    (M1–M4, 2 round-trips)
 *   5. ANNOUNCE rtsp://…     → SDP with AES key/IV, video dimensions
 *   6. SETUP   rtsp://…      → transport negotiation (RTP ports)
 *   7. RECORD  rtsp://…      → start streaming
 *   8. (video data via UDP RTP — handled by MirroringVideoReceiver)
 *   9. TEARDOWN              → end session
 *
 * One [RtspHandler] per client connection (session isolation).
 * All request/response logic lives here for easy unit testing.
 */
class RtspHandler(
    private val hapPairing:    HapPairing,
    private val onStatusChange: (status: String, clientIp: String?) -> Unit = { _, _ -> },
    private val onSessionReady: (RtspSessionState) -> Unit = {},
    private val onSessionEnded: (RtspSessionState) -> Unit = {},
    private val onSessionUpdated: (RtspSessionState) -> Unit = {},
    private val onVolumeChange: () -> Unit = {}
) {
    private val TAG = "RtspHandler"

    private var session: RtspSessionState? = null

    /**
     * X25519 shared secret from THIS connection's pair-verify. hapPairing is shared by all
     * connections, and AirPlay video mode opens extra connections that pair-verify again,
     * so hapPairing.lastSharedSecret can belong to another connection by the time a
     * mirroring SETUP (e.g. the stream re-SETUP after a video) arrives.
     */
    private var connSharedSecret: ByteArray? = null
    private val fairPlay = FairPlay()

    // ── Main dispatcher ────────────────────────────────────────────────────────

    fun handle(request: RtspRequest): RtspResponse = when (request.method.uppercase()) {
        "GET"           -> handleGet(request)
        "OPTIONS"       -> handleOptions(request)
        "POST"          -> handlePost(request)
        "PUT"           -> handlePut(request)
        "ANNOUNCE"      -> handleAnnounce(request)
        "SETUP"         -> handleSetup(request)
        "RECORD"        -> handleRecord(request)
        "TEARDOWN"      -> handleTeardown(request)
        "FLUSH",
        "PAUSE"         -> handleFlushPause(request)
        "GET_PARAMETER" -> handleGetParameter(request)
        "SET_PARAMETER" -> handleSetParameter(request)
        else            -> RtspResponse.error(request.protocol, request.cseq, 501, "Not Implemented")
    }

    // ── HTTP handlers ──────────────────────────────────────────────────────────

    private fun handleGet(req: RtspRequest): RtspResponse = when {
        // AirPlay video channel (HTTP/1.1): same reply as UxPlay http_handler_server_info —
        // an XML plist with the legacy 12-bit features 0x27F, not the full /info dict.
        req.uri == "/server-info" && !req.isRtsp -> {
            AirPlayDebugLog.log(TAG, "GET /server-info (video) ua=${req.headers["user-agent"] ?: ""}")
            RtspResponse.ok(
                req.protocol, req.cseq,
                mapOf("Content-Type" to "text/x-apple-plist+xml"),
                HlsPlaylists.buildServerInfoXml(hapPairing.deviceId, Constants.AIRPLAY_MODEL, Constants.AIRPLAY_SRCVERS)
            )
        }
        req.uri == "/info" || req.uri == "/server-info" -> {
            onStatusChange("Reading device info…", req.clientIp.ifBlank { null })
            // Use hapPairing.deviceId — must be identical to the mDNS TXT deviceid and
            // to the value signed in pair-verify.  Do NOT re-derive from Build.FINGERPRINT.
            val devName = AirPlayUtils.currentReceiverName()
            val xmlPlist = AirPlayUtils.buildInfoPlist(hapPairing.deviceId, devName, pkHex = hapPairing.publicKeyHex)
            val isBinaryClient = req.bodyBytes.isNotEmpty() ||
                req.contentType.contains("binary-plist") ||
                req.headers["user-agent"]?.contains("AirPlay", ignoreCase = true) == true
            AirPlayDebugLog.log(TAG, "GET ${req.uri} ua=${req.headers["user-agent"] ?: ""} binary=$isBinaryClient")
            if (isBinaryClient) {
                RtspResponse(
                    req.protocol, 200, "OK",
                    mapOf(
                        "CSeq" to req.cseq.toString(),
                        "Content-Type" to "application/x-apple-binary-plist"
                    ),
                    body = xmlPlist,
                    bodyBytes = BinaryPlist.buildInfoResponse(hapPairing.deviceId, devName, pkHex = hapPairing.publicKeyHex)
                )
            } else {
                RtspResponse.ok(
                    req.protocol, req.cseq,
                    mapOf("Content-Type" to "text/x-apple-plist+xml"),
                    xmlPlist
                )
            }
        }
        req.uri.startsWith("/playback-info") -> handlePlaybackInfo(req)
        req.uri.startsWith("/scrub") -> {
            // Legacy GET /scrub: plain-text position report
            val snap = AirPlayVideo.snapshot()
            RtspResponse.ok(
                req.protocol, req.cseq,
                mapOf("Content-Type" to "text/parameters"),
                "duration: ${snap?.duration ?: 0.0}\nposition: ${snap?.position ?: 0.0}\n"
            )
        }
        req.uri.startsWith("/getProperty") -> {
            AirPlayDebugLog.log(TAG, "GET ${req.uri} (unhandled)")
            RtspResponse.ok(req.protocol, req.cseq)
        }
        req.uri.substringBefore('?').endsWith(".m3u8") -> handleHlsPlaylist(req)
        req.uri == "/debug-log" -> {
            RtspResponse.ok(
                req.protocol, req.cseq,
                mapOf("Content-Type" to "text/plain; charset=utf-8"),
                AirPlayDebugLog.dump()
            )
        }
        req.uri == "/stream.xml" -> {
            val streamXml = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>height</key>
    <integer>1080</integer>
    <key>overscan</key>
    <false/>
    <key>refreshRate</key>
    <integer>60</integer>
    <key>width</key>
    <integer>1920</integer>
</dict>
</plist>"""
            RtspResponse.ok(
                req.protocol, req.cseq,
                mapOf("Content-Type" to "text/x-apple-plist+xml"),
                streamXml
            )
        }
        else -> RtspResponse.error(req.protocol, req.cseq, 404, "Not Found")
    }

    private fun handleOptions(req: RtspRequest): RtspResponse = RtspResponse.ok(
        req.protocol, req.cseq,
        mapOf("Public" to SUPPORTED_METHODS)
    )

    /**
     * POST dispatch:
     *   /pair-setup  → HAP pair-setup (SRP-6a)
     *   /pair-verify → HAP pair-verify (X25519 + Ed25519)
     *   /fp-setup    → legacy FairPlay stub (200 OK, empty)
     *   anything else→ 200 OK stub
     */
    private fun handlePost(req: RtspRequest): RtspResponse {
        return when {
            req.uri == "/web/open" && !req.isRtsp -> {
                val status = WebOpen.handle(req.headers["x-pair-code"], req.bodyBytes)
                AirPlayDebugLog.log(TAG, "web/open from ${req.clientIp} → $status (${req.bodyBytes.size}B)")
                if (status == 200) RtspResponse.ok(req.protocol, req.cseq)
                else RtspResponse.error(req.protocol, req.cseq, status,
                    when (status) { 403 -> "Forbidden"; 400 -> "Bad Request"; else -> "Service Unavailable" })
            }
            req.uri.startsWith("/pair-setup") -> {
                onStatusChange("Pairing (setup)…", req.clientIp.ifBlank { null })
                val responseBytes = hapPairing.handlePairSetup(req.bodyBytes)
                // Transient pairing (32-byte raw key) → application/octet-stream
                // Standard HAP SRP TLV8 → application/pairing+tlv8 (default in okBinary)
                val ct = if (req.bodyBytes.size == 32 && req.contentType == "application/octet-stream")
                    "application/octet-stream" else "application/pairing+tlv8"
                RtspResponse.okBinary(req.protocol, req.cseq, responseBytes,
                    extraHeaders = mapOf("Content-Type" to ct))
            }
            req.uri.startsWith("/pair-verify") -> {
                onStatusChange("Pairing (verify)…", req.clientIp.ifBlank { null })
                // Content-Type is the authoritative discriminator — never guess from body bytes,
                // because the random X25519 key can produce 0x06 at offset 4 which looks like TLV8 STATE.
                val isRaw = req.contentType == "application/octet-stream"
                // Keep the secret only if THIS call computed it (lastSharedSecret is replaced
                // with a new array on the step that runs X25519).
                val responseBytes = synchronized(hapPairing) {
                    val before = hapPairing.lastSharedSecret
                    hapPairing.handlePairVerify(req.bodyBytes, isRaw = isRaw).also {
                        val after = hapPairing.lastSharedSecret
                        if (after != null && after !== before) connSharedSecret = after.copyOf()
                    }
                }
                val ct = if (isRaw) "application/octet-stream" else "application/pairing+tlv8"
                AirPlayDebugLog.log(TAG, "pair-verify isRaw=$isRaw reqLen=${req.bodyBytes.size} respLen=${responseBytes.size}")
                RtspResponse.okBinary(req.protocol, req.cseq, responseBytes,
                    extraHeaders = mapOf("Content-Type" to ct))
            }
            // FairPlay v2 variant (sent in AirPlay video mode) is not implemented; 421 makes the
            // sender fall back, as in UxPlay http_handler_fpsetup2.
            req.uri.startsWith("/fp-setup2") -> {
                AirPlayDebugLog.log(TAG, "fp-setup2 (${req.bodyBytes.size}B) → 421 Misdirected Request")
                RtspResponse.error(req.protocol, req.cseq, 421, "Misdirected Request")
            }
            req.uri.startsWith("/reverse") -> {
                AirPlayDebugLog.log(TAG, "reverse: purpose=${req.headers["x-apple-purpose"]} upgrade=${req.headers["upgrade"]}")
                RtspResponse(
                    "HTTP/1.1", 101, "Switching Protocols",
                    mapOf("Connection" to "Upgrade", "Upgrade" to "PTTH/1.0")
                )
            }
            req.uri.startsWith("/play") -> {
                onStatusChange("Video handoff…", req.clientIp.ifBlank { null })
                val ok = AirPlayVideo.handlePlay(req.headers["x-apple-session-id"], req.contentType, req.bodyBytes, this)
                if (ok) RtspResponse.ok(req.protocol, req.cseq)
                else RtspResponse.error(req.protocol, req.cseq, 400, "Bad Request")
            }
            req.uri.startsWith("/action") -> {
                val ok = AirPlayVideo.handleAction(req.headers["x-apple-session-id"], req.bodyBytes)
                if (ok) RtspResponse.ok(req.protocol, req.cseq)
                else RtspResponse.error(req.protocol, req.cseq, 400, "Bad Request")
            }
            req.uri.startsWith("/scrub") -> {
                queryDouble(req.uri, "position")?.let { AirPlayVideo.scrub(it) }
                RtspResponse.ok(req.protocol, req.cseq)
            }
            req.uri.startsWith("/rate") -> {
                queryDouble(req.uri, "value")?.let { AirPlayVideo.rate(it) }
                RtspResponse.ok(req.protocol, req.cseq)
            }
            req.uri.startsWith("/stop") -> {
                AirPlayVideo.stop("POST /stop")
                RtspResponse.ok(req.protocol, req.cseq)
            }
            // FairPlay over the AirPlay video channel (HTTP/1.1) is not served: UxPlay leaves it
            // unhandled (empty 200). Answering it with a real handshake makes the sender go on
            // to /fp-setup2, fail with 421 and show "Something went wrong".
            req.uri.startsWith("/fp-setup") && !req.isRtsp -> {
                AirPlayDebugLog.log(TAG, "fp-setup over HTTP (${req.bodyBytes.size}B) → empty 200 (video channel)")
                RtspResponse.ok(req.protocol, req.cseq)
            }
            req.uri.startsWith("/fp-setup") -> {
                val fpResp = when (req.bodyBytes.size) {
                    16  -> fairPlay.setup(req.bodyBytes)
                    164 -> fairPlay.handshake(req.bodyBytes)
                    else -> null
                }
                if (fpResp != null) {
                    Log.i(TAG, "fp-setup round ${req.bodyBytes.size}B → ${fpResp.size}B")
                    AirPlayDebugLog.log(TAG, "fp-setup round ${req.bodyBytes.size}B → ${fpResp.size}B")
                    RtspResponse.okBinary(req.protocol, req.cseq, fpResp,
                        extraHeaders = mapOf("Content-Type" to "application/octet-stream"))
                } else {
                    Log.w(TAG, "fp-setup unknown body size ${req.bodyBytes.size}")
                    RtspResponse.ok(req.protocol, req.cseq)
                }
            }
            else -> {
                Log.d(TAG, "POST ${req.uri} — 200 stub")
                RtspResponse.ok(req.protocol, req.cseq)
            }
        }
    }

    // ── AirPlay video (URL handoff) ────────────────────────────────────────────

    private fun queryDouble(uri: String, key: String): Double? =
        uri.substringAfter('?', "").split('&')
            .firstOrNull { it.substringBefore('=') == key }
            ?.substringAfter('=')?.toDoubleOrNull()

    /** PUT /setProperty?<name>: acknowledge the known properties with errorCode 0 (UxPlay does the same). */
    private fun handlePut(req: RtspRequest): RtspResponse {
        if (!req.uri.startsWith("/setProperty")) {
            return RtspResponse.error(req.protocol, req.cseq, 404, "Not Found")
        }
        val prop = req.uri.substringAfter('?', "")
        AirPlayDebugLog.log(TAG, "setProperty $prop")
        return if (prop in KNOWN_VIDEO_PROPERTIES) {
            RtspResponse.ok(
                req.protocol, req.cseq,
                mapOf("Content-Type" to "text/x-apple-plist+xml"),
                HlsPlaylists.buildErrorCodePlistXml(0)
            )
        } else RtspResponse.ok(req.protocol, req.cseq)
    }

    private fun handlePlaybackInfo(req: RtspRequest): RtspResponse {
        val snap = AirPlayVideo.snapshot() ?: return RtspResponse.ok(req.protocol, req.cseq)
        if (snap.ended) {
            AirPlayVideo.stop("playback ended")
            return RtspResponse.ok(req.protocol, req.cseq)
        }
        return RtspResponse.ok(
            req.protocol, req.cseq,
            mapOf("Content-Type" to "text/x-apple-plist+xml"),
            HlsPlaylists.buildPlaybackInfoXml(snap)
        )
    }

    /** GET from the local player for a rewritten HLS playlist. */
    private fun handleHlsPlaylist(req: RtspRequest): RtspResponse {
        val body = AirPlayVideo.servePlaylist(req.uri)
        AirPlayDebugLog.log(TAG, "HLS GET ${req.uri} → ${body?.length ?: "404"}")
        if (body == null) return RtspResponse.error(req.protocol, req.cseq, 404, "Not Found")
        return RtspResponse(
            req.protocol, 200, "OK",
            mapOf(
                "Content-Type" to "application/x-mpegURL; charset=utf-8",
                "Access-Control-Allow-Origin" to "*",
                "Access-Control-Allow-Headers" to "Content-type"
            ),
            body
        )
    }

    // ── RTSP handlers ──────────────────────────────────────────────────────────

    private fun handleAnnounce(req: RtspRequest): RtspResponse {
        val sdp     = SdpParser.parse(req.body)
        val encNote = if (sdp.hasEncryption) " (AES-128 encrypted)" else " (unencrypted)"

        session = RtspSessionState(
            phase    = RtspSessionState.Phase.ANNOUNCED,
            sdpInfo  = sdp,
            clientIp = req.clientIp
        )
        onStatusChange(
            "Session announced — ${sdp.videoWidth}×${sdp.videoHeight}$encNote",
            req.clientIp.ifBlank { null }
        )
        return RtspResponse.ok(req.protocol, req.cseq)
    }

    private fun handleSetup(req: RtspRequest): RtspResponse {
        // AirPlay 2 SETUP: binary plist body, respond with binary plist
        if (req.contentType.contains("apple-binary-plist") || req.bodyBytes.isNotEmpty()) {
            val current = session ?: RtspSessionState(clientIp = req.clientIp)
            val plist = BinaryPlist.parse(req.bodyBytes)
            val ekey = plist["ekey"] as? ByteArray
            val eiv = plist["eiv"] as? ByteArray
            val timingPort = (plist["timingPort"] as? Number)?.toInt() ?: 0
            val streams = plist["streams"] as? List<*>
            val clientName = (plist["name"] as? String)?.takeIf { it.isNotBlank() } ?: current.clientName
            val decKey = ekey?.let { fairPlay.decrypt(it) }
            val setupLog = "SETUP keys=${plist.keys} ekey=${ekey?.size ?: 0}B eiv=${eiv?.size ?: 0}B decKey=${decKey != null} timingPort=$timingPort streams=$streams"
            Log.i(TAG, setupLog)
            AirPlayDebugLog.log(TAG, setupLog)

            var scid = if (current.streamConnectionID != 0L) {
                current.streamConnectionID
            } else {
                (ThreadLocalRandom.current().nextLong() and Long.MAX_VALUE).let { if (it == 0L) 1L else it }
            }
            if (streams == null) {
                session = current.copy(
                    phase              = RtspSessionState.Phase.SETUP_DONE,
                    streamConnectionID = scid,
                    ekey               = ekey ?: current.ekey,
                    eiv                = eiv ?: current.eiv,
                    decryptedAesKey    = decKey ?: current.decryptedAesKey,
                    sharedSecret       = connSharedSecret ?: hapPairing.lastSharedSecret ?: current.sharedSecret,
                    clientTimingPort   = if (timingPort > 0) timingPort else current.clientTimingPort,
                    clientName         = clientName
                )
                onSessionUpdated(session!!)
                onStatusChange("AirPlay 2 SETUP — sending stream config", clientName.ifBlank { req.clientIp.ifBlank { null } })
                val plistBody = BinaryPlist.buildPhase1SetupResponse(
                    eventPort  = Constants.EVENT_PORT,
                    timingPort = Constants.TIMING_PORT
                )
                Log.i(TAG, "SETUP phase-1 (event=${Constants.EVENT_PORT}, timing=${Constants.TIMING_PORT}) → ${plistBody.size}B")
                AirPlayDebugLog.log(TAG, "SETUP phase-1 → ${plistBody.size}B")
                return RtspResponse.okBinary(
                    req.protocol, req.cseq, plistBody,
                    extraHeaders = mapOf(
                        "Content-Type" to "application/x-apple-binary-plist",
                        "Session"      to "${session!!.sessionId};timeout=60"
                    )
                )
            } else {
                val responseStreams = mutableListOf<Map<String, Number>>()
                var audioCt = current.audioCompressionType
                var hasAudioStream = current.audioActive
                for (item in streams) {
                    val s = item as? Map<*, *> ?: continue
                    val type = (s["type"] as? Number)?.toInt() ?: 110
                    when (type) {
                        110 -> {
                            val clientScid = (s["streamConnectionID"] as? Number)?.toLong() ?: 0L
                            if (clientScid != 0L) {
                                scid = clientScid
                            }
                            responseStreams.add(mapOf(
                                "type"               to 110,
                                "dataPort"           to Constants.VIDEO_PORT,
                                "streamConnectionID" to scid
                            ))
                        }
                        96 -> {
                            audioCt = (s["ct"] as? Number)?.toInt() ?: 8
                            hasAudioStream = true
                            responseStreams.add(mapOf(
                                "type"        to 96,
                                "dataPort"    to Constants.AUDIO_PORT,
                                "controlPort" to Constants.CONTROL_PORT
                            ))
                        }
                        else -> {
                            responseStreams.add(mapOf(
                                "type"     to type,
                                "dataPort" to Constants.AUDIO_PORT
                            ))
                        }
                    }
                }
                if (responseStreams.isEmpty()) {
                    responseStreams.add(mapOf(
                        "type"     to 110,
                        "dataPort" to Constants.VIDEO_PORT
                    ))
                }

                val alreadyRecording = current.phase == RtspSessionState.Phase.RECORDING
                session = current.copy(
                    phase                = if (alreadyRecording) RtspSessionState.Phase.RECORDING else RtspSessionState.Phase.SETUP_DONE,
                    streamConnectionID   = scid,
                    ekey                 = ekey ?: current.ekey,
                    eiv                  = eiv ?: current.eiv,
                    decryptedAesKey      = decKey ?: current.decryptedAesKey,
                    sharedSecret         = connSharedSecret ?: hapPairing.lastSharedSecret ?: current.sharedSecret,
                    clientTimingPort     = if (timingPort > 0) timingPort else current.clientTimingPort,
                    audioCompressionType = audioCt,
                    audioActive          = hasAudioStream,
                    clientName           = clientName
                )
                onSessionUpdated(session!!)
                if (!alreadyRecording) {
                    onStatusChange("Transport negotiated — AirPlay 2 SETUP phase-2", clientName.ifBlank { req.clientIp.ifBlank { null } })
                }
                val plistBody = BinaryPlist.buildPhase2SetupResponse(streams = responseStreams)
                Log.i(TAG, "SETUP phase-2 (scid=$scid, streams=$responseStreams) → ${plistBody.size}B")
                return RtspResponse.okBinary(
                    req.protocol, req.cseq, plistBody,
                    extraHeaders = mapOf(
                        "Content-Type" to "application/x-apple-binary-plist",
                        "Session"      to "${session!!.sessionId};timeout=60"
                    )
                )
            }
        }

        // Legacy RTSP SETUP (Transport header)
        val transport          = req.headers["transport"] ?: ""
        val (vPort, aPort)     = parseClientPorts(transport)
        val current            = session ?: RtspSessionState(clientIp = req.clientIp)
        session = current.copy(
            phase           = RtspSessionState.Phase.SETUP_DONE,
            clientVideoPort = vPort,
            clientAudioPort = aPort
        )
        onStatusChange("Transport negotiated — client video port $vPort", req.clientIp.ifBlank { null })
        val responseTransport =
            "RTP/AVP/UDP;unicast;" +
            "client_port=$vPort-${vPort + 1};" +
            "server_port=${Constants.VIDEO_PORT}-${Constants.VIDEO_PORT + 1}"

        return RtspResponse.ok(
            req.protocol, req.cseq,
            mapOf(
                "Session"   to "${session!!.sessionId};timeout=60",
                "Transport" to responseTransport
            )
        )
    }

    private fun handleRecord(req: RtspRequest): RtspResponse {
        val current = session ?: RtspSessionState(clientIp = req.clientIp)
        session     = current.copy(phase = RtspSessionState.Phase.RECORDING)
        onStatusChange("▶ Streaming started", current.clientName.ifBlank { req.clientIp.ifBlank { null } })
        onSessionReady(session!!)
        return RtspResponse.ok(
            req.protocol, req.cseq,
            mapOf(
                "Session" to session!!.sessionId,
                "Range"   to "npt=0.000-"
            )
        )
    }

    private fun handleTeardown(req: RtspRequest): RtspResponse {
        var parsed: Any? = null
        if (req.bodyBytes.isNotEmpty()) {
            parsed = BinaryPlist.parse(req.bodyBytes)
            AirPlayDebugLog.log(TAG, "TEARDOWN body=$parsed")
        }
        val tornStreams = (parsed as? Map<*, *>)?.get("streams") as? List<*>
        val isAudioOnlyTeardown = tornStreams != null &&
            tornStreams.isNotEmpty() &&
            tornStreams.all { item ->
                val type = ((item as? Map<*, *>)?.get("type") as? Number)?.toInt()
                type == 96
            }
        if (isAudioOnlyTeardown && session != null) {
            session = session!!.copy(audioActive = false)
            onSessionUpdated(session!!)
            AirPlayDebugLog.log(TAG, "Audio-only TEARDOWN (type=96); keeping video session active")
            return RtspResponse.ok(
                req.protocol, req.cseq,
                mapOf("Session" to session!!.sessionId)
            )
        }
        val ended = session
        ended?.let { s ->
            onStatusChange("Session ended", req.clientIp.ifBlank { null })
            onSessionEnded(s.copy(phase = RtspSessionState.Phase.TORN_DOWN))
        }
        // A stream-specific TEARDOWN (e.g. {streams=[{type=110}]} when iOS hands off to
        // AirPlay video) ends the stream but not the RTSP session: the later re-SETUP
        // carries no ekey/eiv, so the keys and timing must survive or the new mirror
        // stream cannot be decrypted. Only a bare TEARDOWN drops everything.
        session = if (ended != null && !tornStreams.isNullOrEmpty()) {
            AirPlayDebugLog.log(TAG, "Stream TEARDOWN; keeping session keys for re-SETUP")
            RtspSessionState(
                clientIp         = ended.clientIp,
                ekey             = ended.ekey,
                eiv              = ended.eiv,
                decryptedAesKey  = ended.decryptedAesKey,
                sharedSecret     = ended.sharedSecret,
                clientTimingPort = ended.clientTimingPort,
                clientName       = ended.clientName,
                sdpInfo          = ended.sdpInfo
            )
        } else null
        return RtspResponse.ok(req.protocol, req.cseq)
    }

    /**
     * Called by the control server when this connection's socket closes.
     * iOS often ends mirroring by dropping the control connection without a
     * full TEARDOWN; without this the last video frame stays frozen on screen.
     */
    fun connectionClosed(clientIp: String) {
        AirPlayVideo.connectionClosed(this)
        session?.let { s ->
            AirPlayDebugLog.log(TAG, "Control connection closed with live session ${s.sessionId}; ending it")
            onStatusChange("Session ended", clientIp.ifBlank { null })
            onSessionEnded(s.copy(phase = RtspSessionState.Phase.TORN_DOWN))
        }
        session = null
    }

    private fun handleFlushPause(req: RtspRequest): RtspResponse = RtspResponse.ok(
        req.protocol, req.cseq,
        session?.let { mapOf("Session" to it.sessionId) } ?: emptyMap()
    )

    private fun handleGetParameter(req: RtspRequest): RtspResponse {
        val sessionHeaders = session?.let { mapOf("Session" to it.sessionId) } ?: emptyMap()
        val param = req.body.trim()
        return when (param) {
            "volume" -> RtspResponse.ok(
                req.protocol, req.cseq,
                sessionHeaders + mapOf("Content-Type" to "text/parameters"),
                String.format(java.util.Locale.US, "volume: %.6f\r\n", SenderVolume.db)
            )
            else -> RtspResponse.ok(req.protocol, req.cseq, sessionHeaders)
        }
    }

    private fun handleSetParameter(req: RtspRequest): RtspResponse {
        val body = req.body
        val volMatch = Regex("volume:\\s*(-?\\d+(?:\\.\\d+)?)").find(body)
        if (volMatch != null) {
            volMatch.groupValues[1].toFloatOrNull()?.let { setVolume(it) }
        }
        return RtspResponse.ok(
            req.protocol, req.cseq,
            session?.let { mapOf("Session" to it.sessionId) } ?: emptyMap()
        )
    }

    /** One level for everything we play: mirrored sound and AirPlay video. */
    private fun setVolume(db: Float) {
        AirPlayDebugLog.log(TAG, "Sender volume $db dB")
        SenderVolume.db = db
        onVolumeChange()
        AirPlayVideo.player?.setVolume(SenderVolume.gain)
    }

    // ── Helpers ────────────────────────────────────────────────────────────────

    /** Returns true if a binary plist body contains the given short ASCII key (< 15 chars). */
    private fun bplistHasKey(data: ByteArray, key: String): Boolean {
        val keyBytes = key.toByteArray(Charsets.US_ASCII)
        if (keyBytes.size >= 0x0F || data.isEmpty()) return false
        val marker = (0x50 or keyBytes.size).toByte()
        val needle = byteArrayOf(marker) + keyBytes
        outer@ for (i in 0..data.size - needle.size) {
            for (j in needle.indices) { if (data[i + j] != needle[j]) continue@outer }
            return true
        }
        return false
    }

    private fun parseClientPorts(transport: String): Pair<Int, Int> {
        val match = Regex("client_port=(\\d+)(?:-(\\d+))?").find(transport)
        val videoPort = match?.groupValues?.get(1)?.toIntOrNull() ?: Constants.VIDEO_PORT
        val audioPort = match?.groupValues?.get(2)?.toIntOrNull() ?: (videoPort + 2)
        return videoPort to audioPort
    }

    fun currentSession(): RtspSessionState? = session

    companion object {
        val KNOWN_VIDEO_PROPERTIES = setOf(
            "actionAtItemEnd", "selectedMediaArray", "reverseEndTime", "forwardEndTime",
            "interstitialEvents", "textMarkupArray", "isInterestedInDateRange"
        )

        const val SUPPORTED_METHODS =
            "ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, TEARDOWN, " +
            "OPTIONS, GET_PARAMETER, SET_PARAMETER, POST, GET"
    }
}
