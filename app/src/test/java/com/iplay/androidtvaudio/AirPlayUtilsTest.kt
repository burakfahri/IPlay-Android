package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Test

/**
 * Unit tests for AirPlayUtils — pure JVM, no Android SDK, no emulator.
 * Run with: ./gradlew :app:test
 *
 * These cover every public function in AirPlayUtils.kt.
 */
class AirPlayUtilsTest {

    // ── generateDeviceId ──────────────────────────────────────────────────────

    @Test
    fun `generateDeviceId returns valid MAC address format`() {
        val mac = AirPlayUtils.generateDeviceId("test-seed")
        assertTrue(
            "Expected XX:XX:XX:XX:XX:XX format, got: $mac",
            AirPlayUtils.isValidMacAddress(mac)
        )
    }

    @Test
    fun `generateDeviceId is deterministic for the same seed`() {
        val seed = "android-fingerprint-abc123"
        val mac1 = AirPlayUtils.generateDeviceId(seed)
        val mac2 = AirPlayUtils.generateDeviceId(seed)
        assertEquals("Same seed must produce same device ID", mac1, mac2)
    }

    @Test
    fun `generateDeviceId produces different IDs for different seeds`() {
        val mac1 = AirPlayUtils.generateDeviceId("device-A")
        val mac2 = AirPlayUtils.generateDeviceId("device-B")
        assertNotEquals("Different seeds must produce different IDs", mac1, mac2)
    }

    @Test
    fun `generateDeviceId handles empty string seed`() {
        val mac = AirPlayUtils.generateDeviceId("")
        assertTrue("Empty seed must still produce valid MAC", AirPlayUtils.isValidMacAddress(mac))
    }

    @Test
    fun `generateDeviceId handles long seed`() {
        val seed = "a".repeat(1000)
        val mac = AirPlayUtils.generateDeviceId(seed)
        assertTrue("Long seed must produce valid MAC", AirPlayUtils.isValidMacAddress(mac))
    }

    @Test
    fun `generateDeviceId MAC has exactly 17 characters`() {
        val mac = AirPlayUtils.generateDeviceId("test")
        assertEquals("MAC address must be 17 chars (XX:XX:XX:XX:XX:XX)", 17, mac.length)
    }

    @Test
    fun `generateDeviceId MAC uses uppercase hex`() {
        val mac = AirPlayUtils.generateDeviceId("test")
        assertTrue("MAC hex digits must be uppercase", mac == mac.uppercase())
    }

    // ── isValidMacAddress ─────────────────────────────────────────────────────

    @Test
    fun `isValidMacAddress accepts valid MAC`() {
        assertTrue(AirPlayUtils.isValidMacAddress("AA:BB:CC:DD:EE:FF"))
        assertTrue(AirPlayUtils.isValidMacAddress("00:00:00:00:00:00"))
        assertTrue(AirPlayUtils.isValidMacAddress("12:34:56:78:9A:BC"))
    }

    @Test
    fun `isValidMacAddress rejects lowercase hex`() {
        assertFalse(AirPlayUtils.isValidMacAddress("aa:bb:cc:dd:ee:ff"))
    }

    @Test
    fun `isValidMacAddress rejects wrong separators`() {
        assertFalse(AirPlayUtils.isValidMacAddress("AA-BB-CC-DD-EE-FF"))
        assertFalse(AirPlayUtils.isValidMacAddress("AABBCCDDEEFF"))
    }

    @Test
    fun `isValidMacAddress rejects too short or too long`() {
        assertFalse(AirPlayUtils.isValidMacAddress("AA:BB:CC:DD:EE"))
        assertFalse(AirPlayUtils.isValidMacAddress("AA:BB:CC:DD:EE:FF:00"))
        assertFalse(AirPlayUtils.isValidMacAddress(""))
    }

    // ── isValidPort ───────────────────────────────────────────────────────────

    @Test
    fun `isValidPort accepts standard ports`() {
        assertTrue(AirPlayUtils.isValidPort(7000))   // AirPlay
        assertTrue(AirPlayUtils.isValidPort(1024))   // min
        assertTrue(AirPlayUtils.isValidPort(65535))  // max
        assertTrue(AirPlayUtils.isValidPort(5000))   // video RTP
    }

    @Test
    fun `isValidPort rejects privileged and out of range ports`() {
        assertFalse(AirPlayUtils.isValidPort(80))    // privileged
        assertFalse(AirPlayUtils.isValidPort(0))
        assertFalse(AirPlayUtils.isValidPort(1023))
        assertFalse(AirPlayUtils.isValidPort(65536))
        assertFalse(AirPlayUtils.isValidPort(-1))
    }

    @Test
    fun `Constants HTTP_PORT is a valid port`() {
        assertTrue(
            "Constants.HTTP_PORT (${Constants.HTTP_PORT}) must be valid",
            AirPlayUtils.isValidPort(Constants.HTTP_PORT)
        )
    }

    @Test
    fun `Constants VIDEO_PORT and AUDIO_PORT are valid`() {
        assertTrue(AirPlayUtils.isValidPort(Constants.VIDEO_PORT))
        assertTrue(AirPlayUtils.isValidPort(Constants.AUDIO_PORT))
    }

    // ── isValidFeatureFlags ───────────────────────────────────────────────────

    @Test
    fun `isValidFeatureFlags accepts Constants value`() {
        assertTrue(
            "AIRPLAY_FEATURES must be valid: ${Constants.AIRPLAY_FEATURES}",
            AirPlayUtils.isValidFeatureFlags(Constants.AIRPLAY_FEATURES)
        )
    }

    @Test
    fun `isValidFeatureFlags accepts single hex value`() {
        assertTrue(AirPlayUtils.isValidFeatureFlags("0x5A7FFFF7"))
        assertTrue(AirPlayUtils.isValidFeatureFlags("0x0"))
    }

    @Test
    fun `isValidFeatureFlags accepts comma-separated hex values`() {
        assertTrue(AirPlayUtils.isValidFeatureFlags("0x5A7FFFF7,0x1E"))
    }

    @Test
    fun `isValidFeatureFlags rejects plain decimal`() {
        assertFalse(AirPlayUtils.isValidFeatureFlags("12345"))
        assertFalse(AirPlayUtils.isValidFeatureFlags(""))
    }

    // ── isValidSrcvers ────────────────────────────────────────────────────────

    @Test
    fun `isValidSrcvers accepts Constants value`() {
        assertTrue(AirPlayUtils.isValidSrcvers(Constants.AIRPLAY_SRCVERS))
    }

    @Test
    fun `isValidSrcvers accepts standard version strings`() {
        assertTrue(AirPlayUtils.isValidSrcvers("1.0"))
        assertTrue(AirPlayUtils.isValidSrcvers("220.68"))
        assertTrue(AirPlayUtils.isValidSrcvers("1.2.3"))
    }

    @Test
    fun `isValidSrcvers rejects non-version strings`() {
        assertFalse(AirPlayUtils.isValidSrcvers("v1.0"))
        assertFalse(AirPlayUtils.isValidSrcvers(""))
        assertFalse(AirPlayUtils.isValidSrcvers("abc"))
    }

    // ── buildInfoPlist ────────────────────────────────────────────────────────

    @Test
    fun `buildInfoPlist returns well-formed plist`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "FireTV-Test")
        assertTrue("Plist must be well-formed", AirPlayUtils.isWellFormedPlist(plist))
    }

    @Test
    fun `buildInfoPlist contains deviceID field`() {
        val deviceId = "AA:BB:CC:DD:EE:FF"
        val plist = AirPlayUtils.buildInfoPlist(deviceId, "FireTV-Test")
        val extracted = AirPlayUtils.extractPlistValue(plist, "deviceID")
        assertEquals("deviceID field must match input", deviceId, extracted)
    }

    @Test
    fun `buildInfoPlist contains correct model`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "FireTV-Test")
        val model = AirPlayUtils.extractPlistValue(plist, "model")
        assertEquals("model must match Constants.AIRPLAY_MODEL", Constants.AIRPLAY_MODEL, model)
    }

    @Test
    fun `buildInfoPlist contains correct srcvers`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "FireTV-Test")
        val srcvers = AirPlayUtils.extractPlistValue(plist, "srcvers")
        assertEquals("srcvers must match Constants", Constants.AIRPLAY_SRCVERS, srcvers)
    }

    @Test
    fun `buildInfoPlist contains statusFlags`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "FireTV-Test")
        val flags = AirPlayUtils.extractPlistValue(plist, "statusFlags")?.toIntOrNull()
        assertNotNull("statusFlags must be present and numeric", flags)
        assertTrue("statusFlags must be positive", flags!! > 0)
    }

    @Test
    fun `buildInfoPlist contains features integer`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "FireTV-Test")
        val features = AirPlayUtils.extractPlistValue(plist, "features")
        assertNotNull("features key must exist", features)
        val featuresInt = features!!.toIntOrNull()
        assertNotNull("features must be a valid integer", featuresInt)
        assertTrue("features must be positive", featuresInt!! > 0)
    }

    @Test
    fun `buildInfoPlist contains deviceName`() {
        val name = "FireTV-TestModel"
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", name)
        val extracted = AirPlayUtils.extractPlistValue(plist, "deviceName")
        assertEquals("deviceName must match input", name, extracted)
    }

    @Test
    fun `buildInfoPlist uses custom model and srcvers when provided`() {
        val plist = AirPlayUtils.buildInfoPlist(
            deviceId   = "AA:BB:CC:DD:EE:FF",
            deviceName = "Test",
            model      = "CustomModel",
            srcvers    = "1.0.0"
        )
        assertEquals("CustomModel", AirPlayUtils.extractPlistValue(plist, "model"))
        assertEquals("1.0.0",       AirPlayUtils.extractPlistValue(plist, "srcvers"))
    }

    @Test
    fun `buildInfoPlist escapes special chars in deviceName`() {
        // Names with hyphens and dots are common; must not break XML structure
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "FireTV-KFTV8HI-v2.0")
        assertTrue(AirPlayUtils.isWellFormedPlist(plist))
    }

    // ── extractPlistValue ─────────────────────────────────────────────────────

    @Test
    fun `extractPlistValue returns null for missing key`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "FireTV-Test")
        assertNull(AirPlayUtils.extractPlistValue(plist, "nonExistentKey"))
    }

    // ── isWellFormedPlist ─────────────────────────────────────────────────────

    @Test
    fun `isWellFormedPlist rejects empty string`() {
        assertFalse(AirPlayUtils.isWellFormedPlist(""))
    }

    @Test
    fun `isWellFormedPlist rejects incomplete XML`() {
        assertFalse(AirPlayUtils.isWellFormedPlist("<plist>"))
        assertFalse(AirPlayUtils.isWellFormedPlist("<?xml version=\"1.0\"?>"))
    }

    // ── buildServiceName ──────────────────────────────────────────────────────

    @Test
    fun `buildServiceName replaces spaces with hyphens`() {
        assertEquals("FireTV-Fire-Stick-4K", AirPlayUtils.buildServiceName("Fire Stick 4K"))
    }

    @Test
    fun `buildServiceName preserves already-hyphenated names`() {
        assertEquals("FireTV-FireTV-Stick", AirPlayUtils.buildServiceName("FireTV-Stick"))
    }

    @Test
    fun `buildServiceName has FireTV prefix`() {
        val name = AirPlayUtils.buildServiceName("TestModel")
        assertTrue("Service name must start with FireTV-", name.startsWith("FireTV-"))
    }
}
