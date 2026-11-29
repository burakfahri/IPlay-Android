package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Test

/**
 * Sanity checks for Constants.kt values.
 * Catches accidental edits to critical AirPlay config.
 */
class ConstantsTest {

    @Test
    fun `SERVICE_TYPE is correct AirPlay mDNS type`() {
        assertEquals("_airplay._tcp", Constants.SERVICE_TYPE)
    }

    @Test
    fun `HTTP_PORT is standard AirPlay port 7000`() {
        assertEquals(7000, Constants.HTTP_PORT)
    }

    @Test
    fun `VIDEO_PORT and AUDIO_PORT are different`() {
        assertNotEquals(
            "Video and audio RTP ports must be different",
            Constants.VIDEO_PORT,
            Constants.AUDIO_PORT
        )
    }

    @Test
    fun `AIRPLAY_MODEL is a known Apple TV model string`() {
        // macOS only recognises specific model strings
        val knownModels = setOf("AppleTV3,2", "AppleTV6,2", "AppleTV5,3", "AppleTV2,1")
        assertTrue(
            "AIRPLAY_MODEL '${Constants.AIRPLAY_MODEL}' must be a known AppleTV model",
            knownModels.contains(Constants.AIRPLAY_MODEL)
        )
    }

    @Test
    fun `AIRPLAY_SRCVERS is a valid version string`() {
        assertTrue(AirPlayUtils.isValidSrcvers(Constants.AIRPLAY_SRCVERS))
    }

    @Test
    fun `AIRPLAY_FEATURES has correct hex format`() {
        assertTrue(AirPlayUtils.isValidFeatureFlags(Constants.AIRPLAY_FEATURES))
    }

    @Test
    fun `AIRPLAY_FLAGS is not empty`() {
        assertTrue(Constants.AIRPLAY_FLAGS.isNotBlank())
    }

    @Test
    fun `NOTIFICATION_ID is positive`() {
        assertTrue(Constants.NOTIFICATION_ID > 0)
    }

    @Test
    fun `NOTIFICATION_CHANNEL_ID is not blank`() {
        assertTrue(Constants.NOTIFICATION_CHANNEL_ID.isNotBlank())
    }

    @Test
    fun `all ports are valid`() {
        listOf(Constants.HTTP_PORT, Constants.VIDEO_PORT, Constants.AUDIO_PORT).forEach { port ->
            assertTrue("Port $port must be valid", AirPlayUtils.isValidPort(port))
        }
    }
}
