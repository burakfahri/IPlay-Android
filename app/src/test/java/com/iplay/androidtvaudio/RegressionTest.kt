package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Test

/**
 * Regression tests that guard against known AirPlay protocol pitfalls.
 *
 * Every test here documents a specific failure mode that was either observed
 * during development or is required by the macOS AirPlay discovery spec.
 *
 * If any of these fail on a real device, macOS will NOT show the Fire Stick in
 * Control Center → Screen Mirroring, or will show it but refuse to connect.
 */
class RegressionTest {

    // ── REGRESSION 1: deviceID consistency ───────────────────────────────────
    // macOS cross-checks the `deviceid` TXT record it received from mDNS against
    // the `deviceID` key in the /info plist. They must be byte-for-byte identical.

    @Test
    fun `deviceID in plist matches mDNS TXT deviceid from same seed`() {
        val seed = "FireTV-Test-Device"
        val deviceId = AirPlayUtils.generateDeviceId(seed)
        val plist = AirPlayUtils.buildInfoPlist(deviceId, "Test TV")

        val plistDeviceId = AirPlayUtils.extractPlistValue(plist, "deviceID")
        assertEquals(
            "mDNS deviceid and plist deviceID must be identical",
            deviceId,
            plistDeviceId
        )
    }

    @Test
    fun `deviceID is consistent across multiple calls with same seed`() {
        val seed = "stable-seed-12345"
        val first  = AirPlayUtils.generateDeviceId(seed)
        val second = AirPlayUtils.generateDeviceId(seed)
        val third  = AirPlayUtils.generateDeviceId(seed)
        assertEquals("Device ID must be deterministic", first, second)
        assertEquals("Device ID must be deterministic", first, third)
    }

    @Test
    fun `different seeds produce different deviceIDs`() {
        val id1 = AirPlayUtils.generateDeviceId("FireTV-ModelA")
        val id2 = AirPlayUtils.generateDeviceId("FireTV-ModelB")
        assertNotEquals("Different seeds must produce different IDs", id1, id2)
    }

    // ── REGRESSION 2: plist features bitmask ─────────────────────────────────
    // macOS validates the `features` integer. The value 119480319 (0x71FFFF) is
    // the minimum bitmask macOS expects for a screen-mirroring-capable receiver.
    // Any lower value causes macOS to silently ignore the device.

    @Test
    fun `plist features value is a positive integer`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "Test")
        val features = AirPlayUtils.extractPlistValue(plist, "features")?.toIntOrNull()
        assertNotNull("features must be present and numeric", features)
        assertTrue("features must be positive", features!! > 0)
    }

    @Test
    fun `plist features is an integer not a string`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "Test")
        val features = AirPlayUtils.extractPlistValue(plist, "features")
        assertNotNull("features key must exist", features)
        // Verify stored as <integer> by checking it parses as a number
        assertNotNull("features must be stored as <integer>", features!!.toLongOrNull())
        assertTrue("plist must use <integer> tag for features",
            plist.contains("<key>features</key>") &&
            plist.contains("<integer>${features}</integer>")
        )
    }

    // ── REGRESSION 3: model string ────────────────────────────────────────────
    // macOS uses the model string to select the device icon and verify
    // AirPlay capability. Must be a known Apple TV model identifier.

    @Test
    fun `model matches Constants AIRPLAY_MODEL by default`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "Test")
        val model = AirPlayUtils.extractPlistValue(plist, "model")
        assertEquals("Model must match Constants.AIRPLAY_MODEL", Constants.AIRPLAY_MODEL, model)
    }

    @Test
    fun `Constants AIRPLAY_MODEL is in the set of recognised Apple TV models`() {
        val knownModels = setOf(
            "AppleTV2,1", "AppleTV3,1", "AppleTV3,2",
            "AppleTV5,3", "AppleTV6,2", "AppleTV11,1", "AppleTV14,1"
        )
        assertTrue(
            "AIRPLAY_MODEL '${Constants.AIRPLAY_MODEL}' must be a known Apple TV model",
            Constants.AIRPLAY_MODEL in knownModels
        )
    }

    @Test
    fun `model in plist matches Constants AIRPLAY_MODEL`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "Test")
        val model = AirPlayUtils.extractPlistValue(plist, "model")
        assertEquals(Constants.AIRPLAY_MODEL, model)
    }

    // ── REGRESSION 4: srcvers format ─────────────────────────────────────────
    // macOS parses srcvers as a dotted version number. A non-parseable string
    // causes the AirPlay session negotiation to fail silently.

    @Test
    fun `srcvers in Constants is parseable as dotted version`() {
        assertTrue(
            "AIRPLAY_SRCVERS must be a valid version string",
            AirPlayUtils.isValidSrcvers(Constants.AIRPLAY_SRCVERS)
        )
    }

    @Test
    fun `srcvers in plist matches Constants AIRPLAY_SRCVERS`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "Test")
        val srcvers = AirPlayUtils.extractPlistValue(plist, "srcvers")
        assertEquals(Constants.AIRPLAY_SRCVERS, srcvers)
    }

    @Test
    fun `srcvers 220_68 is valid`() {
        assertTrue(AirPlayUtils.isValidSrcvers("220.68"))
    }

    @Test
    fun `srcvers with letters is invalid`() {
        assertFalse(AirPlayUtils.isValidSrcvers("220.68a"))
        assertFalse(AirPlayUtils.isValidSrcvers("v220.68"))
    }

    // ── REGRESSION 5: HTTP port ───────────────────────────────────────────────
    // macOS connects to port 7000 for the AirPlay HTTP handshake.
    // Any other port will cause the connection attempt to fail.

    @Test
    fun `HTTP_PORT is exactly 7000`() {
        assertEquals(
            "AirPlay HTTP port must be 7000 — macOS always connects to this port",
            7000,
            Constants.HTTP_PORT
        )
    }

    @Test
    fun `HTTP_PORT passes isValidPort check`() {
        assertTrue(AirPlayUtils.isValidPort(Constants.HTTP_PORT))
    }

    @Test
    fun `port 7000 is in valid range`() {
        assertTrue(AirPlayUtils.isValidPort(7000))
    }

    @Test
    fun `port 80 would fail — below 1024`() {
        // Documents why we don't use a standard HTTP port
        assertFalse("Port 80 is reserved and must not be used", AirPlayUtils.isValidPort(80))
    }

    // ── REGRESSION 6: service type ────────────────────────────────────────────
    // macOS browses for `_airplay._tcp` (TCP, not UDP). Using the wrong service
    // type means the device is never discovered.

    @Test
    fun `SERVICE_TYPE is _airplay_tcp`() {
        assertEquals(
            "Service type must be _airplay._tcp for mDNS discovery",
            "_airplay._tcp",
            Constants.SERVICE_TYPE
        )
    }

    @Test
    fun `SERVICE_TYPE is TCP not UDP`() {
        assertTrue(
            "Must use TCP transport — macOS does not browse _airplay._udp",
            Constants.SERVICE_TYPE.endsWith("._tcp")
        )
        assertFalse(
            "UDP must not be used",
            Constants.SERVICE_TYPE.contains("._udp")
        )
    }

    @Test
    fun `SERVICE_TYPE starts with _airplay`() {
        assertTrue(
            "Service type must start with _airplay",
            Constants.SERVICE_TYPE.startsWith("_airplay")
        )
    }

    // ── REGRESSION 7: vv (AirPlay version hint) ───────────────────────────────
    // `vv=2` tells macOS this is an AirPlay 2 receiver. Without it, macOS falls
    // back to AirPlay 1 mode which has a different (incompatible) negotiation.

    @Test
    fun `plist vv is 2`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "Test")
        val vv = AirPlayUtils.extractPlistValue(plist, "vv")
        assertEquals("vv must be 2 for AirPlay 2 mode", "2", vv)
    }

    @Test
    fun `plist vv is stored as integer`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "Test")
        assertTrue(
            "vv must be <integer>2</integer> not <string>2</string>",
            plist.contains("<integer>2</integer>")
        )
    }

    // ── REGRESSION 8: statusFlags ─────────────────────────────────────────────
    // statusFlags=68 tells macOS the device is on and ready. A value of 0 means
    // "device is off / not available" and macOS will not attempt to connect.

    @Test
    fun `plist statusFlags is present and positive`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "Test")
        val flags = AirPlayUtils.extractPlistValue(plist, "statusFlags")?.toIntOrNull()
        assertNotNull("statusFlags must be present", flags)
        assertTrue("statusFlags must be positive (device ready)", flags!! > 0)
    }

    // ── REGRESSION 9: feature flags TXT record format ─────────────────────────
    // The mDNS TXT `features` value uses a specific comma-separated hex format.
    // An incorrect format causes macOS to silently exclude the device.

    @Test
    fun `AIRPLAY_FEATURES passes feature flag validation`() {
        assertTrue(
            "AIRPLAY_FEATURES '${Constants.AIRPLAY_FEATURES}' must pass format validation",
            AirPlayUtils.isValidFeatureFlags(Constants.AIRPLAY_FEATURES)
        )
    }

    @Test
    fun `AIRPLAY_FEATURES contains two hex segments`() {
        val parts = Constants.AIRPLAY_FEATURES.split(",")
        assertEquals("Features must have exactly 2 comma-separated values", 2, parts.size)
        parts.forEach { part ->
            assertTrue("Each segment must start with 0x", part.startsWith("0x"))
        }
    }

    @Test
    fun `AIRPLAY_FLAGS passes feature flag validation`() {
        assertTrue(
            "AIRPLAY_FLAGS '${Constants.AIRPLAY_FLAGS}' must pass format validation",
            AirPlayUtils.isValidFeatureFlags(Constants.AIRPLAY_FLAGS)
        )
    }

    // ── REGRESSION 10: plist structural integrity ─────────────────────────────
    // A malformed plist causes macOS to reject the /info response entirely.

    @Test
    fun `buildInfoPlist always produces well-formed plist`() {
        val testCases = listOf(
            Pair("AA:BB:CC:DD:EE:FF", "My FireTV"),
            Pair("00:11:22:33:44:55", "FireTV Stick 4K"),
            Pair("FF:FF:FF:FF:FF:FF", "Test-Device-123"),
        )
        testCases.forEach { (id, name) ->
            val plist = AirPlayUtils.buildInfoPlist(id, name)
            assertTrue(
                "Plist must be well-formed for deviceId=$id, name=$name",
                AirPlayUtils.isWellFormedPlist(plist)
            )
        }
    }

    @Test
    fun `buildInfoPlist contains all required keys`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "Test")
        val requiredKeys = listOf("deviceID", "features", "model", "srcvers", "vv", "statusFlags", "deviceName")
        requiredKeys.forEach { key ->
            assertNotNull(
                "Required plist key '$key' must be present",
                AirPlayUtils.extractPlistValue(plist, key)
            )
        }
    }
}
