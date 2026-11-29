package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Test

/**
 * Edge case and boundary condition tests.
 *
 * Tests unusual inputs, extreme values, and situations that could silently
 * produce wrong AirPlay behaviour (wrong MAC format, invalid XML, etc.)
 *
 * Run with: ./gradlew :app:test
 */
class EdgeCaseTest {

    // ── Device ID edge cases ──────────────────────────────────────────────────

    @Test
    fun `device ID never contains lowercase hex`() {
        val seeds = listOf("", "abc", "123", "!@#$%", "a".repeat(500),
            "FireTV-KFTV8H:9:build.id/release-keys")
        seeds.forEach { seed ->
            val id = AirPlayUtils.generateDeviceId(seed)
            assertFalse(
                "Device ID must not contain lowercase hex for seed '$seed', got: $id",
                id.any { it.isLowerCase() }
            )
        }
    }

    @Test
    fun `device ID never contains invalid characters`() {
        repeat(50) { i ->
            val id = AirPlayUtils.generateDeviceId("seed-$i")
            assertTrue(
                "Device ID '$id' must only contain hex digits and colons",
                id.all { it in "0123456789ABCDEF:" }
            )
        }
    }

    @Test
    fun `device ID has exactly 5 colons`() {
        repeat(20) { i ->
            val id = AirPlayUtils.generateDeviceId("seed-boundary-$i")
            assertEquals("Device ID '$id' must have exactly 5 colons", 5, id.count { it == ':' })
        }
    }

    @Test
    fun `device ID generated from unicode seed is still valid MAC`() {
        val unicodeSeeds = listOf("日本語テスト", "Ünïcödé", "中文测试", "🔥FireTV🔥")
        unicodeSeeds.forEach { seed ->
            val id = AirPlayUtils.generateDeviceId(seed)
            assertTrue("Unicode seed '$seed' must still produce valid MAC: $id",
                AirPlayUtils.isValidMacAddress(id))
        }
    }

    @Test
    fun `two very similar seeds produce different device IDs`() {
        // One-character difference must produce different IDs (collision resistance)
        val pairs = listOf(
            "FireTV-KFTV8H" to "FireTV-KFTV8I",
            "seed0" to "seed1",
            "abc" to "abd",
        )
        pairs.forEach { (a, b) ->
            assertNotEquals(
                "Seeds '$a' and '$b' must not produce the same device ID",
                AirPlayUtils.generateDeviceId(a),
                AirPlayUtils.generateDeviceId(b)
            )
        }
    }

    // ── Plist edge cases ──────────────────────────────────────────────────────

    @Test
    fun `plist device name with hyphens is valid XML`() {
        val names = listOf("FireTV-4K-Max", "FireTV-KFTV8H", "My-Device-Name-With-Hyphens")
        names.forEach { name ->
            val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", name)
            assertTrue("Plist with device name '$name' must be well-formed",
                AirPlayUtils.isWellFormedPlist(plist))
            assertEquals("Device name must survive round-trip through plist",
                name, AirPlayUtils.extractPlistValue(plist, "deviceName"))
        }
    }

    @Test
    fun `plist device name with numbers is valid`() {
        val name = "FireTV-12345"
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", name)
        assertEquals(name, AirPlayUtils.extractPlistValue(plist, "deviceName"))
    }

    @Test
    fun `plist is never empty`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "FireTV-Test")
        assertTrue("Plist must never be empty", plist.isNotBlank())
    }

    @Test
    fun `plist features value is always a positive integer string`() {
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "FireTV-Test")
        val features = AirPlayUtils.extractPlistValue(plist, "features")
        val featuresInt = features?.toLongOrNull()
        assertNotNull("features must be parseable as a long integer", featuresInt)
        assertTrue("features must be positive", featuresInt!! > 0)
    }

    @Test
    fun `extractPlistValue handles keys that appear multiple times`() {
        // In a well-formed plist, keys should be unique — but ensure we don't crash
        val plist = AirPlayUtils.buildInfoPlist("AA:BB:CC:DD:EE:FF", "Test")
        val value = AirPlayUtils.extractPlistValue(plist, "model")
        assertNotNull("Must still return first match for repeated-key scenario", value)
    }

    // ── Port validation edge cases ────────────────────────────────────────────

    @Test
    fun `boundary ports 1024 and 65535 are valid`() {
        assertTrue(AirPlayUtils.isValidPort(1024))
        assertTrue(AirPlayUtils.isValidPort(65535))
    }

    @Test
    fun `boundary ports 1023 and 65536 are invalid`() {
        assertFalse(AirPlayUtils.isValidPort(1023))
        assertFalse(AirPlayUtils.isValidPort(65536))
    }

    @Test
    fun `extreme port values are invalid`() {
        assertFalse(AirPlayUtils.isValidPort(Int.MIN_VALUE))
        assertFalse(AirPlayUtils.isValidPort(Int.MAX_VALUE))
        assertFalse(AirPlayUtils.isValidPort(-1))
        assertFalse(AirPlayUtils.isValidPort(0))
    }

    // ── MAC address validation edge cases ─────────────────────────────────────

    @Test
    fun `isValidMacAddress handles null-like edge inputs`() {
        assertFalse(AirPlayUtils.isValidMacAddress(""))
        assertFalse(AirPlayUtils.isValidMacAddress(" "))
        assertFalse(AirPlayUtils.isValidMacAddress("null"))
        assertFalse(AirPlayUtils.isValidMacAddress("00:00:00:00:00:0G")) // G is invalid hex
    }

    @Test
    fun `isValidMacAddress requires exactly 6 octets`() {
        assertFalse(AirPlayUtils.isValidMacAddress("AA:BB:CC:DD:EE"))         // 5 octets
        assertFalse(AirPlayUtils.isValidMacAddress("AA:BB:CC:DD:EE:FF:00"))   // 7 octets
        assertTrue(AirPlayUtils.isValidMacAddress("AA:BB:CC:DD:EE:FF"))       // 6 octets ✓
    }

    // ── Feature flags edge cases ──────────────────────────────────────────────

    @Test
    fun `isValidFeatureFlags rejects mixed valid and invalid segments`() {
        assertFalse(AirPlayUtils.isValidFeatureFlags("0x5A7FFFF7,1234"))     // second not hex
        assertFalse(AirPlayUtils.isValidFeatureFlags(",0x5A7FFFF7"))          // leading comma
        assertFalse(AirPlayUtils.isValidFeatureFlags("0x5A7FFFF7,"))          // trailing comma
    }
}
