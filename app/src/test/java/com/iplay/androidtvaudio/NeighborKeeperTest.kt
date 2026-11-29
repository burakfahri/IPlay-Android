package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Test

class NeighborKeeperTest {
    @Test fun `only private IPv4 addresses are kept`() {
        assertTrue(NeighborKeeper.isLanIpv4("192.168.50.59"))
        assertTrue(NeighborKeeper.isLanIpv4("10.0.0.2"))
        assertTrue(NeighborKeeper.isLanIpv4("172.20.1.1"))
        assertFalse(NeighborKeeper.isLanIpv4("8.8.8.8"))
        assertFalse(NeighborKeeper.isLanIpv4("127.0.0.1"))
        assertFalse(NeighborKeeper.isLanIpv4("fe80::1"))
        assertFalse(NeighborKeeper.isLanIpv4("192.168.1.300"))
    }

    @Test fun `remember keeps most recent last, bounded, and reports changes`() {
        var reported: List<String>? = null
        NeighborKeeper.onChanged = { reported = it }
        for (i in 1..10) NeighborKeeper.remember("192.168.9.$i")
        NeighborKeeper.remember("192.168.9.5")
        val s = NeighborKeeper.snapshot()
        assertEquals(8, s.size)
        assertEquals("192.168.9.5", s.last())
        assertFalse("192.168.9.1" in s)
        reported = null
        NeighborKeeper.remember("192.168.9.5")   // already most recent: no write
        assertNull(reported)
        NeighborKeeper.onChanged = null
    }
}
