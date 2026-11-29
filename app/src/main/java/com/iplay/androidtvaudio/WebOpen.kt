package com.iplay.androidtvaudio

import java.security.MessageDigest
import java.security.SecureRandom

/**
 * "Send tab to TV": the browser extension POSTs `/web/open` with a JSON payload
 * (url, userAgent, cookies, localStorage) and the 6-digit pair code shown on the TV
 * in the `X-Pair-Code` header. A matching request opens [WebPlayerActivity].
 *
 * The payload carries live session cookies, so the code is required on every request
 * and is compared in constant time. No Android dependencies, so this is unit-testable.
 */
object WebOpen {
    /** Set by AirPlayService: starts WebPlayerActivity for a payload. */
    @Volatile var launcher: ((String) -> Unit)? = null

    /** 6-digit code shown on the idle screen; set by AirPlayService from prefs. */
    @Volatile var pairCode: String = ""

    @Volatile private var pending: String? = null

    fun newPairCode(rnd: SecureRandom = SecureRandom()): String =
        (rnd.nextInt(900_000) + 100_000).toString()

    fun codeMatches(given: String?): Boolean {
        val expected = pairCode
        if (expected.isEmpty() || given == null) return false
        return MessageDigest.isEqual(expected.toByteArray(), given.trim().toByteArray())
    }

    /** Handles the request body; returns the HTTP status to send. */
    fun handle(code: String?, body: ByteArray): Int {
        if (!codeMatches(code)) return 403
        if (body.isEmpty()) return 400
        val json = String(body, Charsets.UTF_8)
        val launch = launcher ?: return 503
        pending = json
        launch(json)
        return 200
    }

    /** The activity takes the payload once; cookies are not kept around in memory. */
    fun take(): String? = pending.also { pending = null }
}
