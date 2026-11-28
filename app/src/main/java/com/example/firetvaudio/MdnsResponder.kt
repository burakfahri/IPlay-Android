package com.example.firetvaudio

import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.StandardProtocolFamily
import java.net.StandardSocketOptions
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import kotlin.concurrent.thread

/**
 * Our own mDNS responder for the `_airplay._tcp` service, replacing Android's NsdManager.
 *
 * Why: on this Fire TV almost no inbound multicast arrives (an IPv4 socket on 5353 saw
 * 1–3 packets/min while the LAN carries constant mDNS), so senders' queries mostly never
 * reach us; outbound multicast does arrive. NsdManager only announces at registration,
 * so a sender that missed those packets never saw the TV. Here we re-announce every
 * [announceEveryMs] (PTR+SRV+TXT+A, no goodbye in between) so senders learn and keep
 * the record from announcements alone, and still answer whatever queries do get through.
 *
 * Packet building and query parsing are pure functions in [MdnsPacket] for unit tests.
 */
class MdnsResponder(
    private val instance: String,          // e.g. "Burak's Fire TV"
    private val hostLabel: String,         // e.g. "FireTV-4AB423844D3" (no ".local")
    private val port: Int,
    private val txt: List<Pair<String, String>>,
    private val ipv4: () -> String,
    private val announceEveryMs: Long = 15_000
) {
    private val TAG = "MdnsResponder"
    @Volatile private var running = false
    // IPv4 channel on purpose: a default Java socket is IPv6 ([::]:5353) and on Fire OS
    // that never sees IPv4 multicast (2–3 packets/min vs the LAN's constant mDNS chatter).
    private var socket: DatagramChannel? = null
    private val group = InetAddress.getByName(MdnsPacket.GROUP)
    @Volatile private var lastMulticastAt = 0L
    // Counters since the last stats line: packets seen, queries, queries for us, answers sent.
    @Volatile private var nPackets = 0; @Volatile private var nQueries = 0
    @Volatile private var nOurs = 0; @Volatile private var nAnswered = 0
    @Volatile private var lastQuestions = ""
    @Volatile private var paused = false
    @Volatile private var restartBurst = false
    private var announcer: Thread? = null

    private fun records(ttlScale: Int = 1): MdnsPacket.Records = MdnsPacket.Records(
        instance = instance, serviceType = Constants.SERVICE_TYPE, host = hostLabel,
        port = port, txt = txt, ipv4 = ipv4(), ipv6 = ipv6Addresses(), ttlScale = ttlScale
    )

    /** IPv6 addresses of the Wi-Fi interface. iPhones have connected over fe80:: before. */
    private fun ipv6Addresses(): List<String> = try {
        wifiInterface()?.inetAddresses?.asSequence()
            ?.filterIsInstance<java.net.Inet6Address>()
            ?.map { it.hostAddress!!.substringBefore('%') }?.toList() ?: emptyList()
    } catch (_: Exception) { emptyList() }

    fun start() {
        if (running) return
        running = true
        // Socket setup is network I/O, which Android forbids on the main thread.
        thread(name = "mDNS-recv", isDaemon = true) {
            try { open() } catch (e: Exception) {
                log("start failed: ${e.javaClass.simpleName}: ${e.message}"); running = false
            }
        }
    }

    private fun open() {
        val ifc = wifiInterface()
        val s = DatagramChannel.open(StandardProtocolFamily.INET).apply {
            setOption(StandardSocketOptions.SO_REUSEADDR, true)
            setOption(StandardSocketOptions.IP_MULTICAST_TTL, 255)
            if (ifc != null) setOption(StandardSocketOptions.IP_MULTICAST_IF, ifc)
            bind(InetSocketAddress(InetAddress.getByName("0.0.0.0"), MdnsPacket.PORT))  // IPv4 wildcard; the default is ::
        }
        try {
            if (ifc != null) s.join(group, ifc) else log("no Wi-Fi interface found; not joined")
        } catch (e: Exception) { log("join failed: ${e.message}") }
        socket = s
        log("started: \"$instance\" host=$hostLabel.local ip=${ipv4()} port=$port if=${ifc?.name}")

        announcer = thread(name = "mDNS-announce", isDaemon = true) {
            // RFC 6762 §8.3: announce at least twice, one second apart; then keep it fresh.
            var n = 0
            while (running) {
                if (restartBurst) { restartBurst = false; n = 0 }
                if (!paused) {
                    send(MdnsPacket.buildResponse(records(), id = 0), multicast = true)
                    n++
                }
                if (n % 20 == 3) {   // every ~5 min
                    log("stats: packets=$nPackets queries=$nQueries forUs=$nOurs answered=$nAnswered last=[$lastQuestions]")
                    nPackets = 0; nQueries = 0; nOurs = 0; nAnswered = 0
                }
                // Interrupted by setPaused(false) to start a fresh burst right away.
                try { Thread.sleep(if (n < 3 && !paused) 1000 else announceEveryMs) } catch (_: InterruptedException) {}
            }
        }
        receiveLoop(s)
    }

    /**
     * While the Fire TV sleeps (e.g. the TV sent HDMI-CEC <Standby>) its Wi-Fi is suspended,
     * so a sender that still has our record cached lists the TV but can't connect. On pause
     * we send a goodbye so senders drop it; on resume we announce again straight away.
     */
    fun setPaused(p: Boolean) {
        if (paused == p) return
        paused = p
        log(if (p) "paused (device asleep): goodbye sent" else "resumed (device awake): announcing")
        if (p) {
            val s = socket ?: return
            thread(name = "mDNS-goodbye", isDaemon = true) {
                try {
                    s.send(ByteBuffer.wrap(MdnsPacket.buildResponse(records(ttlScale = 0), id = 0)),
                        InetSocketAddress(group, MdnsPacket.PORT))
                } catch (_: Exception) {}
            }
        } else {
            restartBurst = true
            announcer?.interrupt()
        }
    }

    fun stop() {
        if (!running) return
        running = false
        // Goodbye (TTL 0) so senders drop the entry promptly when the app really stops.
        val s = socket
        socket = null
        // Off the caller's thread: stop() may run on the main thread (no network there).
        thread(name = "mDNS-goodbye", isDaemon = true) {
            try {
                val bytes = MdnsPacket.buildResponse(records(ttlScale = 0), id = 0)
                s?.send(ByteBuffer.wrap(bytes), InetSocketAddress(group, MdnsPacket.PORT))
            } catch (_: Exception) {}
            try { s?.close() } catch (_: Exception) {}
        }
    }

    private fun receiveLoop(s: DatagramChannel) {
        val buf = ByteBuffer.allocate(9000)
        while (running) {
            buf.clear()
            val from = try { s.receive(buf) as? InetSocketAddress } catch (e: Exception) {
                if (running) log("receive: ${e.message}"); break
            } ?: continue
            nPackets++
            buf.flip()
            val q = MdnsPacket.parseQuery(ByteArray(buf.remaining()).also { buf.get(it) }) ?: continue
            nQueries++
            if (paused) continue
            val recs = records()
            if (!q.questions.any { recs.answers(it) }) continue
            nOurs++
            // Someone browsing for AirPlay: a likely sender, keep its ARP entry for us fresh.
            if (q.questions.any { it.type == MdnsPacket.TYPE_PTR && it.name.equals(Constants.SERVICE_TYPE + ".local", true) })
                NeighborKeeper.remember(from.address.hostAddress ?: "")
            lastQuestions = "${from.address.hostAddress}: " + q.questions.joinToString { "${it.name}/${it.type}" }
            val legacy = from.port != MdnsPacket.PORT          // one-shot resolver: unicast, echo id + questions
            val wantsUnicast = legacy || q.questions.any { it.unicastResponse }
            val resp = MdnsPacket.buildResponse(recs, id = if (legacy) q.id else 0,
                echo = if (legacy) q.questions.filter { recs.answers(it) } else emptyList())
            nAnswered++
            if (wantsUnicast) send(resp, multicast = false, to = from)
            if (!legacy) {
                val now = System.currentTimeMillis()
                // RFC 6762 §6: at most one multicast answer per record per second.
                if (now - lastMulticastAt >= 1000) send(resp, multicast = true)
            }
        }
    }

    private fun send(bytes: ByteArray, multicast: Boolean, to: InetSocketAddress? = null) {
        val s = socket ?: return
        val dest = if (multicast) InetSocketAddress(group, MdnsPacket.PORT) else to ?: return
        try {
            s.send(ByteBuffer.wrap(bytes), dest)
            if (multicast) lastMulticastAt = System.currentTimeMillis()
        } catch (e: Exception) { log("send: ${e.message}") }
    }

    private fun wifiInterface(): NetworkInterface? = try {
        NetworkInterface.getNetworkInterfaces()?.asSequence()?.firstOrNull { ni ->
            ni.isUp && !ni.isLoopback && ni.supportsMulticast() &&
                ni.inetAddresses.asSequence().any { it is Inet4Address && it.hostAddress == ipv4() }
        }
    } catch (_: Exception) { null }

    private fun log(msg: String) {
        android.util.Log.i(TAG, msg)
        AirPlayDebugLog.log(TAG, msg)
    }
}

/** DNS/mDNS wire format, just what the responder needs. No Android dependencies. */
object MdnsPacket {
    const val GROUP = "224.0.0.251"
    const val PORT = 5353
    const val TYPE_A = 1; const val TYPE_PTR = 12; const val TYPE_TXT = 16
    const val TYPE_AAAA = 28; const val TYPE_SRV = 33; const val TYPE_ANY = 255
    private const val CLASS_IN = 1
    private const val CACHE_FLUSH = 0x8000

    data class Question(val name: String, val type: Int, val unicastResponse: Boolean)
    data class Query(val id: Int, val questions: List<Question>)

    data class Records(
        val instance: String, val serviceType: String, val host: String, val port: Int,
        val txt: List<Pair<String, String>>, val ipv4: String,
        val ipv6: List<String> = emptyList(), val ttlScale: Int = 1
    ) {
        val typeName get() = "$serviceType.local"
        val instanceName get() = "$instance.$typeName"
        val hostName get() = "$host.local"
        val metaName get() = "_services._dns-sd._udp.local"

        fun answers(q: Question): Boolean {
            val n = q.name.lowercase()
            val any = q.type == TYPE_ANY
            return (n == typeName.lowercase() && (q.type == TYPE_PTR || any)) ||
                (n == metaName && (q.type == TYPE_PTR || any)) ||
                (n == instanceName.lowercase() && (q.type == TYPE_SRV || q.type == TYPE_TXT || any)) ||
                (n == hostName.lowercase() && (q.type == TYPE_A || q.type == TYPE_AAAA || any))
        }
    }

    /** Response with every record we own: PTR+SRV+TXT as answers, A as additional. */
    fun buildResponse(r: Records, id: Int, echo: List<Question> = emptyList()): ByteArray {
        val out = ByteArrayOutputStream()
        fun u16(v: Int) { out.write(v shr 8 and 0xFF); out.write(v and 0xFF) }
        fun u32(v: Long) { u16((v shr 16).toInt() and 0xFFFF); u16(v.toInt() and 0xFFFF) }
        fun rr(name: String, type: Int, flush: Boolean, ttl: Long, rdata: ByteArray) {
            out.write(encodeName(name)); u16(type); u16(CLASS_IN or if (flush) CACHE_FLUSH else 0)
            u32(ttl * r.ttlScale); u16(rdata.size); out.write(rdata)
        }
        u16(id); u16(0x8400)                    // response, authoritative
        u16(echo.size); u16(4); u16(0); u16(1 + r.ipv6.size)  // qd, an, ns, ar
        for (q in echo) { out.write(encodeName(q.name)); u16(q.type); u16(CLASS_IN) }
        rr(r.typeName, TYPE_PTR, false, 4500, encodeName(r.instanceName))
        rr(r.metaName, TYPE_PTR, false, 4500, encodeName(r.typeName))
        val srv = ByteArrayOutputStream().apply {
            write(0); write(0); write(0); write(0)                      // priority, weight
            write(r.port shr 8 and 0xFF); write(r.port and 0xFF); write(encodeName(r.hostName))
        }.toByteArray()
        rr(r.instanceName, TYPE_SRV, true, 120, srv)
        rr(r.instanceName, TYPE_TXT, true, 4500, encodeTxt(r.txt))
        rr(r.hostName, TYPE_A, true, 120, InetAddress.getByName(r.ipv4).address)
        for (a in r.ipv6) rr(r.hostName, TYPE_AAAA, true, 120, InetAddress.getByName(a).address)
        return out.toByteArray()
    }

    fun encodeTxt(txt: List<Pair<String, String>>): ByteArray {
        val out = ByteArrayOutputStream()
        for ((k, v) in txt) {
            val b = "$k=$v".toByteArray(Charsets.UTF_8)
            require(b.size <= 255) { "TXT entry too long: $k" }
            out.write(b.size); out.write(b)
        }
        if (txt.isEmpty()) out.write(0)
        return out.toByteArray()
    }

    /** Labels as UTF-8, no compression. Dots inside the instance label are not supported. */
    fun encodeName(name: String): ByteArray {
        val out = ByteArrayOutputStream()
        // The instance label may contain spaces and apostrophes; split on the known suffixes.
        for (label in splitLabels(name)) {
            val b = label.toByteArray(Charsets.UTF_8)
            require(b.size in 1..63) { "bad label '$label'" }
            out.write(b.size); out.write(b)
        }
        out.write(0)
        return out.toByteArray()
    }

    private fun splitLabels(name: String): List<String> = name.trimEnd('.').split('.')

    /** Parses a query packet; null for responses or malformed data. */
    fun parseQuery(b: ByteArray): Query? {
        if (b.size < 12) return null
        fun u16(i: Int) = (b[i].toInt() and 0xFF shl 8) or (b[i + 1].toInt() and 0xFF)
        val flags = u16(2)
        if (flags and 0x8000 != 0) return null            // a response, not a query
        val qd = u16(4)
        var pos = 12
        val qs = ArrayList<Question>()
        repeat(qd) {
            val (name, next) = readName(b, pos) ?: return null
            if (next + 4 > b.size) return null
            val type = u16(next); val cls = u16(next + 2)
            qs += Question(name, type, cls and 0x8000 != 0)
            pos = next + 4
        }
        return Query(u16(0), qs)
    }

    /** Reads a possibly compressed name; returns it and the offset after it. */
    fun readName(b: ByteArray, start: Int): Pair<String, Int>? {
        val labels = ArrayList<String>()
        var pos = start
        var end = -1
        var jumps = 0
        while (true) {
            if (pos >= b.size) return null
            val len = b[pos].toInt() and 0xFF
            when {
                len == 0 -> { if (end < 0) end = pos + 1; break }
                len and 0xC0 == 0xC0 -> {
                    if (pos + 1 >= b.size || ++jumps > 32) return null
                    if (end < 0) end = pos + 2
                    pos = ((len and 0x3F) shl 8) or (b[pos + 1].toInt() and 0xFF)
                }
                else -> {
                    if (pos + 1 + len > b.size) return null
                    labels += String(b, pos + 1, len, Charsets.UTF_8)
                    pos += 1 + len
                }
            }
        }
        return labels.joinToString(".") to end
    }
}
