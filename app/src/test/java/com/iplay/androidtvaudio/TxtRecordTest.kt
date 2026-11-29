package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Test

/** mDNS TXT record values that macOS/iOS check before listing the device. */
class TxtRecordTest {

    private val testSeed = "e2e-test-fire-stick"

    @Test
    fun `device ID derived from seed is valid MAC`() {
        assertTrue(AirPlayUtils.isValidMacAddress(AirPlayUtils.generateDeviceId(testSeed)))
    }

    @Test
    fun `service name has expected format`() {
        val name = AirPlayUtils.buildServiceName(Constants.AIRPLAY_MODEL)
        assertTrue("Service name must start with FireTV-", name.startsWith("FireTV-"))
        assertFalse("Service name must not contain spaces", name.contains(" "))
    }

    @Test
    fun `all six required TXT record values are non-empty`() {
        // The six fields macOS checks: deviceid, features, flags, model, srcvers, vv
        val txtFields = mapOf(
            "deviceid" to AirPlayUtils.generateDeviceId(testSeed),
            "features" to Constants.AIRPLAY_FEATURES,
            "flags"    to Constants.AIRPLAY_FLAGS,
            "model"    to Constants.AIRPLAY_MODEL,
            "srcvers"  to Constants.AIRPLAY_SRCVERS,
            "vv"       to "2"
        )
        txtFields.forEach { (key, value) ->
            assertTrue("TXT field '$key' must not be empty", value.isNotEmpty())
        }
    }

    @Test
    fun `features TXT record has correct format`() {
        assertTrue(AirPlayUtils.isValidFeatureFlags(Constants.AIRPLAY_FEATURES))
        val parts = Constants.AIRPLAY_FEATURES.split(",")
        assertEquals("Features must have 2 comma-separated values", 2, parts.size)
    }

    @Test
    fun `service type is exactly _airplay_tcp`() {
        assertEquals("_airplay._tcp", Constants.SERVICE_TYPE)
    }

    @Test
    fun `plist deviceID matches mDNS TXT deviceid when derived from same seed`() {
        // Principle test: AirPlayUtils.generateDeviceId must return the same value
        // whether called by mDNSService (for TXT record) or RtspHandler (for /info).
        // On a real device, both use Build.FINGERPRINT as the seed.
        // Here we verify the determinism property that makes this guarantee hold.
        val seed = "Build.FINGERPRINT.simulation.value"
        val mDnsTxtDeviceId  = AirPlayUtils.generateDeviceId(seed)
        val plistDeviceId    = AirPlayUtils.generateDeviceId(seed)
        assertEquals(
            "mDNS deviceid and plist deviceID must be identical when derived from same seed",
            mDnsTxtDeviceId,
            plistDeviceId
        )
        assertTrue("Cross-checked deviceID must be a valid MAC", AirPlayUtils.isValidMacAddress(plistDeviceId))
    }
}
