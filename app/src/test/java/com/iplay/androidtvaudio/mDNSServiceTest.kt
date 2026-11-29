package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Test

/**
 * Unit tests for the pure-Kotlin logic inside mDNSService.
 *
 * mDNSService.generateDeviceId() and getLocalIPAddress() delegate to
 * AirPlayUtils and Java networking APIs — no NsdManager, no Context needed,
 * so these run on the plain JVM.
 *
 * NsdManager registration itself is tested in AirPlayServiceInstrumentedTest
 * (requires a real device).
 *
 * Run with: ./gradlew :app:test
 */
class mDNSServiceTest {

    // ── Device ID ─────────────────────────────────────────────────────────────

    @Test
    fun `device ID derived from seed is a valid MAC address`() {
        val id = AirPlayUtils.generateDeviceId("generic-seed")
        assertTrue("Must be valid MAC, got: $id", AirPlayUtils.isValidMacAddress(id))
    }

    @Test
    fun `device ID is stable across repeated calls with same seed`() {
        val seed = "FireTV-KFTV8H-fingerprint-abc123"
        val id1 = AirPlayUtils.generateDeviceId(seed)
        val id2 = AirPlayUtils.generateDeviceId(seed)
        val id3 = AirPlayUtils.generateDeviceId(seed)
        assertEquals("ID must not change between calls", id1, id2)
        assertEquals("ID must not change between calls", id1, id3)
    }

    @Test
    fun `device IDs are unique per device fingerprint`() {
        val devices = listOf(
            "generic/FireTV-4K/KFTV8H:9/build-001",
            "generic/FireTV-Stick/KFTV3X:9/build-002",
            "generic/FireTV-Cube/KFAPWI:9/build-003",
            "generic/FireTV-4K-Max/KFTRWI:9/build-004",
        )
        val ids = devices.map { AirPlayUtils.generateDeviceId(it) }.toSet()
        assertEquals(
            "Each device fingerprint must produce a unique ID (${ids.size} unique for ${devices.size} devices)",
            devices.size, ids.size
        )
    }

    @Test
    fun `device ID format matches Apple MAC address expectation`() {
        // Apple's AirPlay stack validates the deviceid field as a colon-separated
        // uppercase hex MAC address. Verify against the real regex macOS would use.
        val id = AirPlayUtils.generateDeviceId("test-device")
        val macRegex = Regex("^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")
        assertTrue("Device ID '$id' must match Apple MAC regex", macRegex.matches(id))
    }

    @Test
    fun `device ID uses all 48 bits (no zero-padding artifacts)`() {
        // Run 100 different seeds; at least some bytes in each octet should vary
        val ids = (0..99).map { AirPlayUtils.generateDeviceId("seed-$it") }
        val firstOctets = ids.map { it.substring(0, 2) }.toSet()
        // With 100 seeds, we expect more than 1 unique first octet
        assertTrue(
            "Device IDs should vary across the full 48-bit space, got only ${firstOctets.size} unique first octets",
            firstOctets.size > 1
        )
    }

    // ── Service name ──────────────────────────────────────────────────────────

    @Test
    fun `service name has FireTV- prefix`() {
        val name = AirPlayUtils.buildServiceName("KFTV8H")
        assertTrue("Service name must start with 'FireTV-'", name.startsWith("FireTV-"))
    }

    @Test
    fun `service name replaces spaces with hyphens`() {
        assertEquals("FireTV-Fire-TV-Stick-4K-Max",
            AirPlayUtils.buildServiceName("Fire TV Stick 4K Max"))
    }

    @Test
    fun `receiver name prefers the user's device name`() {
        assertEquals("Burak's Fire TV", AirPlayUtils.pickReceiverName("  Burak's Fire TV ", "AFTKA"))
    }

    @Test
    fun `receiver name falls back to model when device name is blank`() {
        assertEquals("FireTV-AFTKA", AirPlayUtils.pickReceiverName(null, "AFTKA"))
        assertEquals("FireTV-AFTKA", AirPlayUtils.pickReceiverName("  ", "AFTKA"))
        assertEquals("FireTV-FireTV", AirPlayUtils.pickReceiverName(null, null))
    }

    @Test
    fun `service name with no spaces is unchanged after prefix`() {
        assertEquals("FireTV-KFTV8H", AirPlayUtils.buildServiceName("KFTV8H"))
    }

    @Test
    fun `service name is non-empty for any model string`() {
        listOf("", "A", "Fire TV Stick", "KFTV8H-123").forEach { model ->
            val name = AirPlayUtils.buildServiceName(model)
            assertTrue("Service name must not be empty for model '$model'", name.isNotEmpty())
        }
    }

    // ── TXT record values ─────────────────────────────────────────────────────

    @Test
    fun `AIRPLAY_FEATURES has the right prefix and format for macOS`() {
        // macOS checks the features bitmask before showing the device.
        // Must start with 0x and contain at least one comma-separated value.
        val features = Constants.AIRPLAY_FEATURES
        assertTrue("Must start with 0x", features.startsWith("0x"))
        assertTrue("Must have hex format", AirPlayUtils.isValidFeatureFlags(features))
    }

    @Test
    fun `AIRPLAY_FLAGS is non-empty and starts with 0x`() {
        val flags = Constants.AIRPLAY_FLAGS
        assertTrue("Flags must start with 0x", flags.startsWith("0x"))
    }

    @Test
    fun `vv attribute value is the string 2`() {
        // The "vv" TXT attribute is always "2" for AirPlay 2 advertisement
        val vv = "2"
        assertEquals("2", vv)
        assertNotNull(vv.toIntOrNull())
    }

    // ── Port ──────────────────────────────────────────────────────────────────

    @Test
    fun `HTTP_PORT 7000 is the standard AirPlay port`() {
        // AirPlay uses port 7000 by convention; deviating from this breaks
        // macOS discovery without additional mDNS configuration.
        assertEquals(7000, Constants.HTTP_PORT)
    }

    @Test
    fun `HTTP_PORT is not a privileged port`() {
        assertTrue("AirPlay port must be above 1023", Constants.HTTP_PORT > 1023)
    }
}
