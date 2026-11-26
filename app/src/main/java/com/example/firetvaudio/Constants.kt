package com.example.firetvaudio

object Constants {
    // mDNS / AirPlay service identity
    const val SERVICE_TYPE = "_airplay._tcp"
    const val HTTP_PORT    = 7000   // AirPlay standard port
    const val VIDEO_PORT   = 7100   // AirPlay 2 mirror TCP stream (type-110)
    const val CONTROL_PORT = 5001   // RTCP control for video stream
    const val AUDIO_PORT   = 5002   // RTP audio (Phase 3)
    const val TIMING_PORT  = 7011   // NTP timing port returned in SETUP response
    const val EVENT_PORT   = 7010   // Event port returned in SETUP response

    // AirPlay TXT record values macOS requires to show the device in Screen Mirroring
    // features bitmask: video mirroring + audio + basic AirPlay 1 capabilities.
    // Bits 0 (Video) and 4 (VideoHTTPLiveStreams) are deliberately CLEARED: with them set,
    // iOS hands video playback (YouTube, Chrome…) off to the AirPlay video protocol
    // (/fp-setup2, /play), which this receiver does not implement — playback hangs at 0:00
    // and the sender eventually tears the mirroring session down. Same choice as UxPlay.
    const val AIRPLAY_FEATURES = "0x5A7FFFE6,0x41E"
    const val AIRPLAY_MODEL    = "AppleTV6,2"
    const val AIRPLAY_SRCVERS  = "366.0"
    const val AIRPLAY_FLAGS    = "0x4"   // 0x4 = device is paired / visible

    // Notification
    const val NOTIFICATION_ID         = 1
    const val NOTIFICATION_CHANNEL_ID = "airplay_receiver"
}
