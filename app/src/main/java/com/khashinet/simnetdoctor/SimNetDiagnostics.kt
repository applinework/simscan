package com.khashinet.simnetdoctor

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.telephony.TelephonyManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.math.abs
import kotlin.math.roundToInt

data class SimNetworkInfo(
    val transportType: String,
    val operatorName: String,
    val hasIpv4: Boolean,
    val hasIpv6: Boolean,
    val localIpv4: String,
    val localIpv6: String,
    val dnsServers: List<String>,
    val isVpnActive: Boolean
)

data class LatencyResult(
    val label: String,
    val avgMs: Int,
    val jitterMs: Int,
    val lossPercent: Int,
    val reachable: Boolean
)

data class PortProbeResult(
    val port: Int,
    val protocol: String,
    val open: Boolean,
    val rttMs: Int
)

data class SpeedComparisonResult(
    val singleStreamMbps: Double,
    val multiStreamMbps: Double,
    val throttlingRatio: Double,
    val isPerFlowThrottled: Boolean
)

data class DiagnosticReport(
    val simInfo: SimNetworkInfo,
    val domesticPing: LatencyResult,
    val intlPing: LatencyResult,
    val ipv6Ping: LatencyResult?,
    val dnsResolveMs: Int,
    val dnsHijackSuspected: Boolean,
    val tlsIntlOk: Boolean,
    val tlsIntlMs: Int,
    val portProbes: List<PortProbeResult>,
    val udpQuicOpen: Boolean,
    val speedTest: SpeedComparisonResult,
    val problemsFound: List<String>,
    val recommendations: List<String>
)

class SimNetDiagnostics(private val context: Context) {

    fun collectSimInfo(): SimNetworkInfo {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val activeNet = cm.activeNetwork
        val caps = cm.getNetworkCapabilities(activeNet)
        val linkProps = cm.getLinkProperties(activeNet)

        val transport = when {
            caps == null -> "بدون اتصال"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "دیتای سیم‌کارت (4G/5G)"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "وای‌فای (Wi-Fi)"
            else -> "سایر شبکه‌ها"
        }
        val isVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true

        val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
        val operator = tm?.networkOperatorName?.takeIf { it.isNotBlank() }
            ?: tm?.simOperatorName?.takeIf { it.isNotBlank() }
            ?: "نامشخص"

        var ip4 = ""
        var ip6 = ""
        linkProps?.linkAddresses?.forEach { la ->
            val addr = la.address
            if (addr is Inet4Address && !addr.isLoopbackAddress) {
                ip4 = addr.hostAddress ?: ""
            } else if (addr is Inet6Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                ip6 = addr.hostAddress?.substringBefore("%") ?: ""
            }
        }

        val dnsList = linkProps?.dnsServers?.mapNotNull { it.hostAddress } ?: emptyList()

        return SimNetworkInfo(
            transportType = transport,
            operatorName = operator,
            hasIpv4 = ip4.isNotEmpty(),
            hasIpv6 = ip6.isNotEmpty(),
            localIpv4 = ip4.ifEmpty { "ندارد" },
            localIpv6 = ip6.ifEmpty { "ندارد" },
            dnsServers = dnsList,
            isVpnActive = isVpn
        )
    }

    suspend fun runFullAnalysis(onProgress: (Int, String) -> Unit): DiagnosticReport =
        withContext(Dispatchers.IO) {
            onProgress(8, "در حال خواندن اطلاعات سیم‌کارت و IPv4/IPv6...")
            val simInfo = collectSimInfo()

            onProgress(20, "در حال تست پینگ و Jitter داخلی (ایران)...")
            val domesticPing = measureTcpLatency("داخلی (ابرآروان/دیجی‌کالا)", "www.digikala.com", 443, 5)

            onProgress(34, "در حال تست پینگ و Loss بین‌الملل (1.1.1.1)...")
            val intlPing = measureTcpLatency("بین‌الملل (Cloudflare)", "1.1.1.1", 443, 5)

            val ipv6Ping = if (simInfo.hasIpv6) {
                onProgress(42, "در حال تست مسیر IPv6 سیم‌کارت...")
                measureTcpLatency("بین‌الملل IPv6", "2606:4700:4700::1111", 443, 4)
            } else {
                null
            }

            onProgress(52, "در حال بررسی DNS سیم‌کارت و تشخیص DNS Hijack...")
            val (dnsMs, dnsHijack) = checkDnsHealth()

            onProgress(62, "در حال تست TLS 1.3 Handshake و اختلال SNI...")
            val (tlsOk, tlsMs) = checkTlsHandshake("1.1.1.1", "cloudflare.com", 443)

            onProgress(72, "در حال تست پورت‌های 443، 80، 8443، 2083 و UDP/QUIC...")
            val portProbes = listOf(
                probeTcpPort("1.1.1.1", 443),
                probeTcpPort("1.1.1.1", 80),
                probeTcpPort("1.1.1.1", 8443),
                probeTcpPort("1.1.1.1", 2083)
            )
            val udpQuicOpen = probeUdpDnsOrQuic("1.1.1.1", 53) || probeUdpDnsOrQuic("8.8.8.8", 53)

            onProgress(84, "در حال تست سرعت تک‌کانکشن در برابر ۴ کانکشن همزمان (تشخیص Throttling)...")
            val speedTest = measureSingleVsMultiStream()

            onProgress(96, "در حال تحلیل نتایج و تولید نسخه پیشنهادی...")
            val (problems, recs) = buildRecommendations(
                simInfo = simInfo,
                domesticPing = domesticPing,
                intlPing = intlPing,
                ipv6Ping = ipv6Ping,
                dnsMs = dnsMs,
                dnsHijack = dnsHijack,
                tlsOk = tlsOk,
                portProbes = portProbes,
                udpOpen = udpQuicOpen,
                speed = speedTest
            )

            onProgress(100, "آنالیز کامل شد!")
            DiagnosticReport(
                simInfo = simInfo,
                domesticPing = domesticPing,
                intlPing = intlPing,
                ipv6Ping = ipv6Ping,
                dnsResolveMs = dnsMs,
                dnsHijackSuspected = dnsHijack,
                tlsIntlOk = tlsOk,
                tlsIntlMs = tlsMs,
                portProbes = portProbes,
                udpQuicOpen = udpQuicOpen,
                speedTest = speedTest,
                problemsFound = problems,
                recommendations = recs
            )
        }

    private fun measureTcpLatency(label: String, host: String, port: Int, count: Int): LatencyResult {
        val samples = mutableListOf<Int>()
        for (i in 0 until count) {
            val t0 = System.nanoTime()
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(host, port), 2200)
                    val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt()
                    samples.add(ms)
                }
            } catch (_: Exception) {
                // dropped / timeout
            }
        }
        val loss = (((count - samples.size).toDouble() / count) * 100.0).roundToInt()
        if (samples.isEmpty()) {
            return LatencyResult(label, -1, -1, 100, false)
        }
        val avg = samples.average().roundToInt()
        var jitterSum = 0
        for (i in 1 until samples.size) {
            jitterSum += abs(samples[i] - samples[i - 1])
        }
        val jitter = if (samples.size > 1) jitterSum / (samples.size - 1) else 0
        return LatencyResult(label, avg, jitter, loss, true)
    }

    private fun checkDnsHealth(): Pair<Int, Boolean> {
        val t0 = System.nanoTime()
        return try {
            val addrs = InetAddress.getAllByName("www.google.com")
            val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt()
            // In Iran, DNS poisoning often returns 10.10.34.x
            val hijacked = addrs.any { addr ->
                val h = addr.hostAddress ?: ""
                h.startsWith("10.10.34.") || h == "0.0.0.0" || h == "127.0.0.1"
            }
            ms to hijacked
        } catch (_: Exception) {
            -1 to true
        }
    }

    private fun checkTlsHandshake(ip: String, sni: String, port: Int): Pair<Boolean, Int> {
        val t0 = System.nanoTime()
        return try {
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            Socket().use { raw ->
                raw.connect(InetSocketAddress(ip, port), 2500)
                val ssl = factory.createSocket(raw, sni, port, true) as SSLSocket
                ssl.soTimeout = 3000
                ssl.startHandshake()
                val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt()
                ssl.close()
                true to ms
            }
        } catch (_: Exception) {
            false to -1
        }
    }

    private fun probeTcpPort(host: String, port: Int): PortProbeResult {
        val t0 = System.nanoTime()
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(host, port), 2000)
                val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt()
                PortProbeResult(port, "TCP", true, ms)
            }
        } catch (_: Exception) {
            PortProbeResult(port, "TCP", false, -1)
        }
    }

    private fun probeUdpDnsOrQuic(host: String, port: Int): Boolean {
        return try {
            DatagramSocket().use { ds ->
                ds.soTimeout = 1800
                // Standard minimal DNS query packet for "." (17 bytes) to test UDP path
                val query = byteArrayOf(
                    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01
                )
                val pkt = DatagramPacket(query, query.size, InetAddress.getByName(host), port)
                ds.send(pkt)
                val resp = ByteArray(512)
                val rPkt = DatagramPacket(resp, resp.size)
                ds.receive(rPkt)
                rPkt.length > 0
            }
        } catch (_: Exception) {
            false
        }
    }

    private suspend fun measureSingleVsMultiStream(): SpeedComparisonResult {
        // Test URL: Cloudflare speed download endpoint (clean global CDN, 5MB chunk)
        val testUrl = "https://speed.cloudflare.com/__down?bytes=4000000"
        val fallbackUrl = "https://fsn1-speed.hetzner.com/100MB.bin"

        val singleMbps = downloadBurstMbps(testUrl, 4500L).let {
            if (it <= 0.05) downloadBurstMbps(fallbackUrl, 4500L) else it
        }

        val multiMbps = coroutineScope {
            val activeUrl = if (singleMbps > 0.05) testUrl else fallbackUrl
            val jobs = List(4) {
                async(Dispatchers.IO) { downloadBurstMbps(activeUrl, 4500L) }
            }
            jobs.awaitAll().sum()
        }

        val ratio = if (singleMbps > 0.05) multiMbps / singleMbps else 1.0
        val throttled = singleMbps > 0.05 && multiMbps > singleMbps * 1.85 && singleMbps < 15.0

        return SpeedComparisonResult(
            singleStreamMbps = (singleMbps * 10.0).roundToInt() / 10.0,
            multiStreamMbps = (multiMbps * 10.0).roundToInt() / 10.0,
            throttlingRatio = (ratio * 10.0).roundToInt() / 10.0,
            isPerFlowThrottled = throttled
        )
    }

    private fun downloadBurstMbps(urlStr: String, maxDurationMs: Long): Double {
        return try {
            val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                connectTimeout = 3000
                readTimeout = 3500
                setRequestProperty("User-Agent", "Mozilla/5.0")
                setRequestProperty("Accept-Encoding", "identity")
            }
            conn.connect()
            val stream: InputStream = conn.inputStream
            val buf = ByteArray(32 * 1024)
            var totalBytes = 0L
            val t0 = System.nanoTime()
            val deadline = t0 + maxDurationMs * 1_000_000L
            while (System.nanoTime() < deadline) {
                val n = stream.read(buf)
                if (n <= 0) break
                totalBytes += n
            }
            val elapsedSec = (System.nanoTime() - t0) / 1_000_000_000.0
            stream.close()
            conn.disconnect()
            if (elapsedSec <= 0.05 || totalBytes == 0L) 0.0
            else (totalBytes * 8.0) / (elapsedSec * 1_000_000.0)
        } catch (_: Exception) {
            0.0
        }
    }

    private fun buildRecommendations(
        simInfo: SimNetworkInfo,
        domesticPing: LatencyResult,
        intlPing: LatencyResult,
        ipv6Ping: LatencyResult?,
        dnsMs: Int,
        dnsHijack: Boolean,
        tlsOk: Boolean,
        portProbes: List<PortProbeResult>,
        udpOpen: Boolean,
        speed: SpeedComparisonResult
    ): Pair<List<String>, List<String>> {
        val problems = mutableListOf<String>()
        val recs = mutableListOf<String>()

        if (simInfo.isVpnActive) {
            problems.add("⚠️ الان VPN روی گوشی روشن است! برای سنجش دقیق خود سیم‌کارت، VPN را خاموش کرده و دوباره تست بزنید.")
        }

        if (!domesticPing.reachable || domesticPing.avgMs > 120 || domesticPing.lossPercent >= 20) {
            problems.add("📶 ضعف آنتن یا شلوغی دکل مخابراتی: حتی پینگ داخلی بالا (${domesticPing.avgMs}ms) یا دارای Loss (${domesticPing.lossPercent}%) است.")
            recs.add("تغییر حالت شبکه گوشی بین 4G Only و 5G/3G یا جابه‌جایی مکان — مشکل در لایه رادیویی دکل است.")
        }

        if (dnsHijack) {
            problems.add("🛡️ DNS اپراتور دستکاری شده (DNS Hijacking / 10.10.34.x) یا پاسخ نمی‌دهد.")
            recs.add("در تنظیمات گوشی Private DNS (DoT) یا در کلاینت VPN از DoH (مثل https://1.1.1.1/dns-query) استفاده کنید.")
        } else if (dnsMs > 150) {
            problems.add("🐢 کندی DNS پیش‌فرض سیم‌کارت (${dnsMs}ms) که باعث تاخیر باز شدن سایت‌ها می‌شود.")
            recs.add("DNS کلاینت را روی 1.1.1.1 یا 8.8.8.8 قرار دهید.")
        }

        val p443Open = portProbes.find { it.port == 443 }?.open == true
        val non443Blocked = portProbes.filter { it.port != 443 }.any { !it.open }
        if (p443Open && non443Blocked) {
            problems.add("🔒 محدودیت روی پورت‌های غیراستاندارد (8443/2083/80) توسط اپراتور.")
            recs.add("کانفیگ‌ها را حتماً روی پورت 443 (مثلاً REALITY Vision یا SNI Router پورت 443) تنظیم کنید.")
        }

        if (speed.isPerFlowThrottled) {
            problems.add("🚦 محدودیت سرعت تک‌کانکشن (Per-Flow Throttling): تک‌کانکشن ${speed.singleStreamMbps} Mbps ولی ۴ کانکشن همزمان ${speed.multiStreamMbps} Mbps (${speed.throttlingRatio}x)!")
            recs.add("اپراتور روی هر کانکشن TCP سقف سرعت گذاشته! به جای WebSocket ساده، از VLESS REALITY + Vision یا XHTTP/gRPC یا Hysteria2 استفاده کنید و در سرور ایران TCP MSS Clamp = 1360 بگذارید.")
        } else if (speed.singleStreamMbps in 0.1..4.0 && domesticPing.avgMs in 1..90) {
            problems.add("📉 افت سرعت شدید روی مسیر بین‌الملل (${speed.singleStreamMbps} Mbps) با وجود پینگ داخلی سالم.")
            recs.add("اپراتور ترافیک بین‌الملل مستقیم را محدود کرده؛ اتصال از طریق سرور ایران تمیز + تانل IPv6 (مثل TurboTCP Zero-Copy) و پروتکل VLESS REALITY Vision بهترین راه‌حل است.")
        }

        if (simInfo.hasIpv6 && ipv6Ping?.reachable == true) {
            recs.add("🚀 سیم‌کارت شما IPv6 فعال دارد (پینگ ${ipv6Ping.avgMs}ms) — تست اتصال روی IPv6 می‌تواند سرعت بسیار بالاتری بدهد.")
        }

        if (udpOpen) {
            recs.add("⚡ مسیر UDP روی این سیم‌کارت باز است — پروتکل‌های Hysteria2 / TUIC / AmneziaWG روی این سیم‌کارت شانس سرعت بسیار بالایی دارند.")
        } else {
            problems.add("🚫 مسیر UDP روی این سیم‌کارت محدود یا بسته است.")
            recs.add("روی این سیم‌کارت سراغ WireGuard/Hysteria2 نروید؛ از TCP خالص (VLESS REALITY + Vision روی پورت 443 با MSS=1360) استفاده کنید.")
        }

        if (!tlsOk) {
            problems.add("🧱 اختلال روی TLS 1.3 مستقیم بین‌الملل (DPI روی SNI/ClientHello).")
            recs.add("از Fragment در کلاینت یا تانل ایران با REALITY / uTLS Chrome/iOS استفاده کنید.")
        }

        if (problems.isEmpty()) {
            problems.add("✅ اختلال حادی روی لایه پایه این سیم‌کارت دیده نشد.")
        }
        if (recs.isEmpty()) {
            recs.add("✅ سیم‌کارت وضعیت سالمی دارد؛ برای حداکثر سرعت از VLESS REALITY Vision روی پورت 443 استفاده کنید.")
        }

        return problems to recs
    }
}
