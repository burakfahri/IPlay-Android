package com.iplay.androidtvaudio

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import kotlin.concurrent.thread

/**
 * Keeps known senders (iPhone, Mac) able to reach us although our Wi-Fi drops broadcasts.
 *
 * Why: when idle, this Fire TV's Wi-Fi stops receiving broadcast/multicast (power save),
 * while unicast still arrives. A sender whose ARP entry for us expired broadcasts an ARP
 * request we never see, so it lists the TV (our announcements do go out) but its
 * connection never arrives — macOS reports "Host is down". Sending a tiny unicast datagram
 * to each known sender makes *our* kernel ARP for them, and an ARP request refreshes the
 * target's cache with our address (RFC 826), so the sender never needs to broadcast.
 */
object NeighborKeeper {
    private const val MAX = 8
    private const val EVERY_MS = 30_000L
    private const val DISCARD_PORT = 9

    private val known = LinkedHashSet<String>()      // most recent last
    @Volatile var onChanged: ((List<String>) -> Unit)? = null
    @Volatile private var running = false

    /** Adds a sender we should keep in touch with. IPv4 LAN addresses only. */
    fun remember(ip: String) {
        if (!isLanIpv4(ip)) return
        val changed = synchronized(known) {
            val wasLast = known.lastOrNull() == ip
            known.remove(ip); known.add(ip)
            while (known.size > MAX) known.remove(known.first())
            !wasLast
        }
        if (changed) onChanged?.invoke(snapshot())
    }

    fun snapshot(): List<String> = synchronized(known) { known.toList() }

    fun load(ips: List<String>) = synchronized(known) { ips.filter(::isLanIpv4).takeLast(MAX).forEach { known.add(it) } }

    fun isLanIpv4(ip: String): Boolean {
        val p = ip.split('.').mapNotNull { it.toIntOrNull() }
        if (p.size != 4 || p.any { it !in 0..255 }) return false
        return p[0] == 10 || (p[0] == 192 && p[1] == 168) || (p[0] == 172 && p[1] in 16..31)
    }

    fun start() {
        if (running) return
        running = true
        thread(name = "NeighborKeeper", isDaemon = true) {
            val sock = try { DatagramSocket() } catch (e: Exception) { running = false; return@thread }
            sock.use {
                while (running) {
                    for (ip in snapshot()) try {
                        sock.send(DatagramPacket(ByteArray(1), 1, InetAddress.getByName(ip), DISCARD_PORT))
                    } catch (_: Exception) {}
                    try { Thread.sleep(EVERY_MS) } catch (_: InterruptedException) {}
                }
            }
        }
    }

    fun stop() { running = false }
}
