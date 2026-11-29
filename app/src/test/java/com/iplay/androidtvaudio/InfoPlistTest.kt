package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

/**
 * Deep validation of the AirPlay /info plist response.
 *
 * macOS is strict about what it expects — these tests document every field
 * and assert the exact values that make Screen Mirroring discovery work.
 */
class InfoPlistTest {

    private val testDeviceId = "AA:BB:CC:DD:EE:FF"
    private val testDeviceName = "FireTV-TestDevice"
    private lateinit var plist: String

    @Before
    fun setUp() {
        plist = AirPlayUtils.buildInfoPlist(testDeviceId, testDeviceName)
    }

    // ── XML structure ─────────────────────────────────────────────────────────

    @Test
    fun `plist starts with XML declaration`() {
        assertTrue("Must start with XML declaration", plist.trimStart().startsWith("<?xml"))
    }

    @Test
    fun `plist contains DOCTYPE declaration`() {
        assertTrue("Must have Apple plist DOCTYPE", plist.contains("Apple//DTD PLIST"))
    }

    @Test
    fun `plist has version 1_0`() {
        assertTrue(plist.contains("version=\"1.0\""))
    }

    @Test
    fun `plist is properly closed`() {
        val trimmed = plist.trimEnd()
        assertTrue("Plist must end with </plist>", trimmed.endsWith("</plist>"))
    }

    // ── Required AirPlay fields ───────────────────────────────────────────────

    @Test
    fun `plist deviceID matches input`() {
        assertEquals(testDeviceId, AirPlayUtils.extractPlistValue(plist, "deviceID"))
    }

    @Test
    fun `plist features is present and numeric`() {
        val features = AirPlayUtils.extractPlistValue(plist, "features")?.toIntOrNull()
        assertNotNull("features must be an integer", features)
        assertTrue("features must be positive", features!! > 0)
    }

    @Test
    fun `plist model matches Constants`() {
        assertEquals(Constants.AIRPLAY_MODEL, AirPlayUtils.extractPlistValue(plist, "model"))
    }

    @Test
    fun `plist srcvers matches Constants`() {
        assertEquals(Constants.AIRPLAY_SRCVERS, AirPlayUtils.extractPlistValue(plist, "srcvers"))
    }

    @Test
    fun `plist vv is 2`() {
        // vv=2 hints that we support AirPlay 2 discovery
        assertEquals("2", AirPlayUtils.extractPlistValue(plist, "vv"))
    }

    @Test
    fun `plist statusFlags is present and positive`() {
        val flags = AirPlayUtils.extractPlistValue(plist, "statusFlags")?.toIntOrNull()
        assertNotNull("statusFlags must be present", flags)
        assertTrue("statusFlags must be positive", flags!! > 0)
    }

    @Test
    fun `plist deviceName matches input`() {
        assertEquals(testDeviceName, AirPlayUtils.extractPlistValue(plist, "deviceName"))
    }

    @Test
    fun `plist includes pi field for AirPlay 2 pairing`() {
        // pi (persistent identifier / pairing identifier) is required for AirPlay 2
        // screen mirroring — iOS uses it to identify the accessory during pair-verify.
        val pi = AirPlayUtils.extractPlistValue(plist, "pi")
        assertNotNull("pi must be present for AirPlay 2 screen mirroring", pi)
    }

    // ── Content-type suitability ──────────────────────────────────────────────

    @Test
    fun `plist is UTF-8 declared`() {
        assertTrue(plist.contains("encoding=\"UTF-8\""))
    }

    @Test
    fun `plist contains no Android-specific strings`() {
        // Ensure we're not accidentally leaking Android build info into the plist
        assertFalse(plist.contains("android", ignoreCase = false))
        assertFalse(plist.contains("Build.MODEL"))
        assertFalse(plist.contains("Build.FINGERPRINT"))
    }

    // ── Size sanity ───────────────────────────────────────────────────────────

    @Test
    fun `plist is reasonably sized`() {
        // Should be enough for all fields but not bloated
        assertTrue("Plist too small (< 200 bytes)", plist.length > 200)
        assertTrue("Plist too large (> 4KB)", plist.length < 4096)
    }
}
