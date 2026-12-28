package com.iplay.androidtvaudio

import android.content.SharedPreferences
import kotlin.math.pow

/**
 * The volume the sender last chose. Shared by mirrored sound and AirPlay video, and reported back
 * when a sender connects: its slider starts at whatever level we answer with.
 *
 * AirPlay volume is an attenuation in dB: 0 is full, -30 the lowest step, -144 mute.
 */
object SenderVolume {
    private const val MUTE_DB = -144f
    private const val PREF = "sender_volume_db"
    @Volatile private var prefs: SharedPreferences? = null

    @Volatile var db = 0f
        set(value) {
            field = value
            prefs?.edit()?.putFloat(PREF, value)?.apply()
        }

    /** Starts at the level stored in [prefs], so a restart doesn't bring it back to full, and stores each change. */
    fun keepIn(prefs: SharedPreferences) {
        this.prefs = null
        db = prefs.getFloat(PREF, 0f)
        this.prefs = prefs
    }

    val gain: Float get() = gainOf(db)

    fun gainOf(db: Float): Float =
        if (db <= MUTE_DB) 0f else 10.0.pow(db / 20.0).toFloat().coerceIn(0f, 1f)
}
