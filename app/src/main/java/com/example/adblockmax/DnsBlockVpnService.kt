package com.example.adblockmax

import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

class DnsBlockVpnService : VpnService() {
    private var vpn: ParcelFileDescriptor? = null
    private val running = AtomicBoolean(false)
    private val blocked = setOf(
        "doubleclick.net", "googlesyndication.com", "googleadservices.com",
        "adnxs.com", " 광고.com", "adservice.google.com", "adserver.com",
        "adsystem.com", "adform.net", "taboola.com", "outbrain.com",
        "scorecardresearch.com", "pubmatic.com", "rubiconproject.com"
    )

    override fun onStartCommand(intent: android.content.Intent?, flags: Int, startId: Int): Int {
        if (running.compareAndSet(false, true)) startTunnel()
        return START_STICKY
    }

    private fun startTunnel() {
        vpn = Builder()
            .setSession("AdBlock Max")
            .addAddress("10.10.10.2", 32)
            .addRoute("10.10.10.1", 32)
            .addDnsServer("10.10.10.1")
            .setMtu(1500)
            .establish()
        val fd = vpn ?: run { running.set(false); stopSelf(); return }
        thread(name = "AdBlock-DNS") {
            val input = FileInputStream(fd.fileDescriptor)
            val output = FileOutputStream(fd.fileDescriptor)
            val buf = ByteArray(32767)
            while (running.get()) {
                try {
                    val n = input.read(buf)
                    if (n <= 0) continue
                    val packet = buf.copyOf(n)
                    if (n < 28 || (packet[0].toInt() and 0x0f) * 4 < 20) continue
                    val ihl = (packet[0].toInt() and 0x0f) * 4
                    if ((packet[9].toInt() and 0xff) != 17) continue
                    val udpLen = u16(packet, ihl + 4)
                    if (u16(packet, ihl + 2) != 53 || udpLen < 8 || ihl + udpLen > n) continue
                    val dns = packet.copyOfRange(ihl + 8, ihl + udpLen)
                    val domain = readDomain(dns)?.trimEnd('.')?.lowercase() ?: continue
                    val isBlocked = blocked.any { domain == it || domain.endsWith(".$it") }
                    val answer = if (isBlocked) blockedReply(dns) else forwardDns(dns)
                    val response = buildUdpReply(packet, ihl, answer) ?: continue
                    output.write(response)
                } catch (_: Exception) { }
            }
        }
    }

    private fun forwardDns(query: ByteArray): ByteArray {
        val socket = DatagramSocket()
        return try {
            protect(socket)
            socket.soTimeout = 2500
            val data = DatagramPacket(query, query.size, InetAddress.getByName("1.1.1.1"), 53)
            socket.send(data)
            val buf = ByteArray(4096)
            val reply = DatagramPacket(buf, buf.size)
            socket.receive(reply)
            buf.copyOf(reply.length)
        } finally { socket.close() }
    }

    private fun readDomain(d: ByteArray): String? {
        if (d.size < 17) return null
        var p = 12
        val labels = mutableListOf<String>()
        while (p < d.size) {
            val len = d[p++].toInt() and 255
            if (len == 0) break
            if (len > 63 || p + len > d.size) return null
            labels.add(String(d, p, len, Charsets.US_ASCII)); p += len
        }
        return labels.joinToString(".")
    }

    private fun blockedReply(q: ByteArray): ByteArray {
        val r = q.copyOf()
        if (r.size >= 12) {
            r[2] = ((r[2].toInt() or 0x80) and 255).toByte()
            r[3] = ((r[3].toInt() or 0x83) and 255).toByte()
            r[6] = 0; r[7] = 0; r[8] = 0; r[9] = 0; r[10] = 0; r[11] = 0
        }
        return r
    }

    private fun buildUdpReply(req: ByteArray, ihl: Int, dns: ByteArray): ByteArray? {
        if (dns.isEmpty()) return null
        val srcIp = req.copyOfRange(12, 16); val dstIp = req.copyOfRange(16, 20)
        val srcPort = req.copyOfRange(ihl, ihl + 2)
        val total = 20 + 8 + dns.size
        val out = ByteArray(total)
        out[0] = 0x45; put16(out, 2, total); out[8] = 64; out[9] = 17
        System.arraycopy(dstIp, 0, out, 12, 4); System.arraycopy(srcIp, 0, out, 16, 4)
        put16(out, 10, checksum(out, 0, 20))
        put16(out, 20, 53); System.arraycopy(srcPort, 0, out, 22, 2)
        put16(out, 24, 8 + dns.size); System.arraycopy(dns, 0, out, 28, dns.size)
        return out
    }

    private fun u16(b: ByteArray, p: Int) = ((b[p].toInt() and 255) shl 8) or (b[p + 1].toInt() and 255)
    private fun put16(b: ByteArray, p: Int, v: Int) { b[p] = (v shr 8).toByte(); b[p + 1] = v.toByte() }
    private fun checksum(b: ByteArray, off: Int, len: Int): Int {
        var sum = 0L; var i = off
        while (i < off + len) {
            val hi = b[i].toInt() and 255
            val lo = if (i + 1 < off + len) b[i + 1].toInt() and 255 else 0
            sum += (hi shl 8) or lo; i += 2
        }
        while ((sum shr 16) != 0L) sum = (sum and 0xffff) + (sum shr 16)
        return sum.inv().toInt() and 0xffff
    }

    override fun onDestroy() {
        running.set(false)
        try { vpn?.close() } catch (_: Exception) {}
        vpn = null
        super.onDestroy()
    }
}
