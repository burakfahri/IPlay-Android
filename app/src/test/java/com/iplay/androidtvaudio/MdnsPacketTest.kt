package com.iplay.androidtvaudio

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream

class MdnsPacketTest {
    private val recs = MdnsPacket.Records(
        instance = "Burak's Fire TV", serviceType = "_airplay._tcp", host = "FireTV-ABC",
        port = 7000, txt = listOf("deviceid" to "AA:BB", "vv" to "2"), ipv4 = "192.168.50.209"
    )

    private fun query(id: Int, vararg qs: Triple<String, Int, Boolean>): ByteArray {
        val o = ByteArrayOutputStream()
        fun u16(v: Int) { o.write(v shr 8); o.write(v and 0xFF) }
        u16(id); u16(0); u16(qs.size); u16(0); u16(0); u16(0)
        for ((n, t, qu) in qs) { o.write(MdnsPacket.encodeName(n)); u16(t); u16(1 or if (qu) 0x8000 else 0) }
        return o.toByteArray()
    }

    @Test fun `parses PTR query with QU bit`() {
        val q = MdnsPacket.parseQuery(query(7, Triple("_airplay._tcp.local", 12, true)))!!
        assertEquals(7, q.id)
        assertEquals(listOf(MdnsPacket.Question("_airplay._tcp.local", 12, true)), q.questions)
    }

    @Test fun `responses are not parsed as queries`() {
        assertNull(MdnsPacket.parseQuery(MdnsPacket.buildResponse(recs, 0)))
    }

    @Test fun `parses compressed names`() {
        // Two questions; the second points back into the first name for "_tcp.local".
        val o = ByteArrayOutputStream()
        o.write(byteArrayOf(0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0))
        val first = MdnsPacket.encodeName("_airplay._tcp.local")   // offset 12; "_tcp" label at 12+9=21
        o.write(first); o.write(byteArrayOf(0, 12, 0, 1))
        o.write(byteArrayOf(5) + "_raop".toByteArray() + byteArrayOf(0xC0.toByte(), 21)); o.write(byteArrayOf(0, 12, 0, 1))
        val q = MdnsPacket.parseQuery(o.toByteArray())!!
        assertEquals(listOf("_airplay._tcp.local", "_raop._tcp.local"), q.questions.map { it.name })
    }

    @Test fun `answers only our names, case-insensitively`() {
        fun a(n: String, t: Int) = recs.answers(MdnsPacket.Question(n, t, false))
        assertTrue(a("_AirPlay._tcp.local", 12))
        assertTrue(a("_services._dns-sd._udp.local", 12))
        assertTrue(a("Burak's Fire TV._airplay._tcp.local", 33))
        assertTrue(a("Burak's Fire TV._airplay._tcp.local", 16))
        assertTrue(a("FireTV-ABC.local", 1))
        assertFalse(a("_raop._tcp.local", 12))
        assertFalse(a("FireTV-ABC.local", 16))
        assertTrue(a("FireTV-ABC.local", 28))
        assertFalse(a("Other._airplay._tcp.local", 33))
    }

    @Test fun `response carries PTR SRV TXT A with cache-flush on unique records`() {
        val b = MdnsPacket.buildResponse(recs, id = 0)
        fun u16(i: Int) = (b[i].toInt() and 0xFF shl 8) or (b[i + 1].toInt() and 0xFF)
        assertEquals(0x8400, u16(2)); assertEquals(0, u16(4)); assertEquals(4, u16(6)); assertEquals(1, u16(10))
        var pos = 12
        val seen = ArrayList<Triple<String, Int, Boolean>>()
        repeat(5) {
            val (name, next) = MdnsPacket.readName(b, pos)!!
            val type = u16(next); val cls = u16(next + 2); val len = u16(next + 8)
            seen += Triple(name, type, cls and 0x8000 != 0)
            if (type == MdnsPacket.TYPE_SRV) {
                assertEquals(7000, u16(next + 10 + 4))
                assertEquals("FireTV-ABC.local", MdnsPacket.readName(b, next + 10 + 6)!!.first)
            }
            if (type == MdnsPacket.TYPE_A) assertEquals(listOf(192, 168, 50, 209),
                (0 until 4).map { b[next + 10 + it].toInt() and 0xFF })
            pos = next + 10 + len
        }
        assertEquals(b.size, pos)
        assertEquals(listOf(
            Triple("_airplay._tcp.local", 12, false),
            Triple("_services._dns-sd._udp.local", 12, false),
            Triple("Burak's Fire TV._airplay._tcp.local", 33, true),
            Triple("Burak's Fire TV._airplay._tcp.local", 16, true),
            Triple("FireTV-ABC.local", 1, true)), seen)
    }

    @Test fun `AAAA records follow A as additionals`() {
        val b = MdnsPacket.buildResponse(recs.copy(ipv6 = listOf("fe80::4ab4:23ff:fe84:40d3")), id = 0)
        assertEquals(2, (b[10].toInt() shl 8) or b[11].toInt())
        val tail = b.copyOfRange(b.size - 16, b.size)
        assertArrayEquals(java.net.InetAddress.getByName("fe80::4ab4:23ff:fe84:40d3").address, tail)
    }

    @Test fun `goodbye has zero TTLs`() {
        val b = MdnsPacket.buildResponse(recs.copy(ttlScale = 0), id = 0)
        val (_, next) = MdnsPacket.readName(b, 12)!!
        assertEquals(0, (next + 4 until next + 8).sumOf { b[it].toInt() and 0xFF })
    }

    @Test fun `legacy query gets id and question echoed`() {
        val qs = listOf(MdnsPacket.Question("_airplay._tcp.local", 12, false))
        val b = MdnsPacket.buildResponse(recs, id = 0x1234, echo = qs)
        assertEquals(0x12, b[0].toInt()); assertEquals(0x34, b[1].toInt()); assertEquals(1, b[5].toInt())
    }

    @Test fun `txt encodes length-prefixed key=value strings`() {
        assertArrayEquals(byteArrayOf(4) + "a=bc".toByteArray() + byteArrayOf(3) + "d=e".toByteArray(),
            MdnsPacket.encodeTxt(listOf("a" to "bc", "d" to "e")))
    }

    @Test fun `truncated packets are rejected`() {
        val full = query(1, Triple("_airplay._tcp.local", 12, false))
        assertNull(MdnsPacket.parseQuery(full.copyOf(full.size - 3)))
        assertNull(MdnsPacket.parseQuery(ByteArray(5)))
    }
}
