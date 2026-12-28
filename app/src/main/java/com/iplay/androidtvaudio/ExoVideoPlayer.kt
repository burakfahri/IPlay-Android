package com.iplay.androidtvaudio

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.util.Log
import androidx.media3.common.C
import androidx.media3.common.MediaItem
import androidx.media3.common.PlaybackException
import androidx.media3.common.Player
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.ui.PlayerView

/**
 * [VideoPlayer] backed by Media3 ExoPlayer: adaptive HLS, hardware MediaCodec (HEVC/H.264, 4K).
 *
 * ExoPlayer must be used from one thread, so every call is posted to the main looper.
 * [snapshot] reads a copy refreshed every 500 ms on that thread, so the control-channel
 * threads never touch the player.
 */
class ExoVideoPlayer(private val context: Context) : VideoPlayer {
    private val TAG = "ExoVideoPlayer"
    private val main = Handler(Looper.getMainLooper())
    private var exo: ExoPlayer? = null
    private var view: PlayerView? = null
    @Volatile private var latest: PlaybackSnapshot? = null
    @Volatile private var ended = false

    private val poll = object : Runnable {
        override fun run() {
            val p = exo ?: return
            latest = snapshotOf(p)
            main.postDelayed(this, 500)
        }
    }

    private fun player(): ExoPlayer = exo ?: ExoPlayer.Builder(context).build().also { p ->
        exo = p
        p.volume = SenderVolume.gain
        p.addListener(object : Player.Listener {
            override fun onPlaybackStateChanged(state: Int) {
                log("state → ${stateName(state)}")
                if (state == Player.STATE_ENDED) ended = true
                latest = snapshotOf(p)
            }
            override fun onPlayerError(error: PlaybackException) {
                log("error ${error.errorCodeName}: ${error.message} / ${error.cause?.message}")
                ended = true
                latest = snapshotOf(p)
            }
        })
        view?.player = p
    }

    /** Called by MainActivity with its PlayerView, or null when the view goes away. */
    fun attachView(v: PlayerView?) = main.post {
        view?.player = null
        view = v
        v?.player = exo
    }

    override fun play(url: String, startSeconds: Double) {
        main.post {
            ended = false
            val p = player()
            p.setMediaItem(MediaItem.fromUri(url), (startSeconds * 1000).toLong().coerceAtLeast(0))
            p.prepare()
            p.playWhenReady = true
            main.removeCallbacks(poll)
            main.post(poll)
            log("play $url @ ${startSeconds}s")
        }
    }

    override fun setRate(rate: Double) {
        main.post { exo?.playWhenReady = rate > 0.0 }
    }

    override fun seek(seconds: Double) {
        main.post { exo?.seekTo((seconds * 1000).toLong().coerceAtLeast(0)) }
    }

    override fun setVolume(gain: Float) {
        main.post { exo?.volume = gain }
    }

    override fun stop() {
        main.post {
            main.removeCallbacks(poll)
            exo?.let { it.stop(); it.clearMediaItems() }
            latest = null
            ended = false
        }
    }

    override fun snapshot(): PlaybackSnapshot? = latest

    private fun snapshotOf(p: ExoPlayer): PlaybackSnapshot {
        val dur = p.duration.let { if (it == C.TIME_UNSET) 0.0 else it / 1000.0 }
        val state = p.playbackState
        return PlaybackSnapshot(
            duration         = dur,
            position         = p.currentPosition / 1000.0,
            bufferedPosition = p.bufferedPosition / 1000.0,
            rate             = if (p.isPlaying) p.playbackParameters.speed.toDouble() else 0.0,
            readyToPlay      = state == Player.STATE_READY,
            bufferEmpty      = state == Player.STATE_BUFFERING,
            bufferFull       = false,
            likelyToKeepUp   = state == Player.STATE_READY,
            ended            = ended
        )
    }

    private fun stateName(s: Int) = when (s) {
        Player.STATE_IDLE -> "IDLE"
        Player.STATE_BUFFERING -> "BUFFERING"
        Player.STATE_READY -> "READY"
        Player.STATE_ENDED -> "ENDED"
        else -> s.toString()
    }

    private fun log(msg: String) {
        Log.i(TAG, msg)
        AirPlayDebugLog.log(TAG, msg)
    }
}
