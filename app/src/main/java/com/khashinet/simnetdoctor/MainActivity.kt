package com.khashinet.simnetdoctor

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.view.View
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.khashinet.simnetdoctor.databinding.ActivityMainBinding
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var diagnostics: SimNetDiagnostics
    private var lastReportText: String = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        diagnostics = SimNetDiagnostics(applicationContext)

        binding.btnRunTest.setOnClickListener {
            startDiagnostic()
        }

        binding.btnCopyReport.setOnClickListener {
            if (lastReportText.isNotBlank()) {
                val cb = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cb.setPrimaryClip(ClipData.newPlainText("SimNetDoctor Report", lastReportText))
                Toast.makeText(this, "گزارش در کلیپ‌بورد کپی شد!", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun startDiagnostic() {
        binding.btnRunTest.isEnabled = false
        binding.btnRunTest.text = "در حال آنالیز سیم‌کارت..."
        binding.progressBar.visibility = View.VISIBLE
        binding.progressBar.progress = 0
        binding.cardSummary.visibility = View.GONE
        binding.cardDiagnosis.visibility = View.GONE
        binding.btnCopyReport.visibility = View.GONE

        lifecycleScope.launch {
            try {
                val report = diagnostics.runFullAnalysis { pct, msg ->
                    runOnUiThread {
                        binding.progressBar.progress = pct
                        binding.tvStatus.text = msg
                    }
                }
                renderReport(report)
            } catch (e: Exception) {
                binding.tvStatus.text = "خطا در اجرای تست: ${e.message}"
            } finally {
                binding.btnRunTest.isEnabled = true
                binding.btnRunTest.text = "اجرای مجدد آنالیز سیم‌کارت"
            }
        }
    }

    private fun renderReport(r: DiagnosticReport) {
        val portsSummary = r.portProbes.joinToString(" | ") { p ->
            if (p.open) "${p.port}:✅(${p.rttMs}ms)" else "${p.port}:❌"
        }

        val metricsText = buildString {
            appendLine("• شبکه: ${r.simInfo.transportType} (${r.simInfo.operatorName})")
            appendLine("• وضعیت VPN: ${if (r.simInfo.isVpnActive) "روشن ⚠️" else "خاموش (تست دقیق) ✅"}")
            appendLine("• IPv4: ${r.simInfo.localIpv4}")
            appendLine("• IPv6: ${if (r.simInfo.hasIpv6) "فعال ✅ (${r.simInfo.localIpv6})" else "ندارد ❌"}")
            appendLine("• DNS سیم‌کارت: ${r.simInfo.dnsServers.joinToString(", ").ifEmpty { "نامشخص" }} (${r.dnsResolveMs}ms)")
            appendLine("• پینگ داخلی: ${if (r.domesticPing.reachable) "${r.domesticPing.avgMs}ms | Jitter: ${r.domesticPing.jitterMs}ms | Loss: ${r.domesticPing.lossPercent}%" else "قطع ❌"}")
            appendLine("• پینگ بین‌الملل: ${if (r.intlPing.reachable) "${r.intlPing.avgMs}ms | Jitter: ${r.intlPing.jitterMs}ms | Loss: ${r.intlPing.lossPercent}%" else "قطع ❌"}")
            r.ipv6Ping?.let {
                appendLine("• پینگ IPv6 بین‌الملل: ${if (it.reachable) "${it.avgMs}ms | Loss: ${it.lossPercent}%" else "قطع ❌"}")
            }
            appendLine("• TLS 1.3 بین‌الملل: ${if (r.tlsIntlOk) "سالم ✅ (${r.tlsIntlMs}ms)" else "مختل/بسته ❌"}")
            appendLine("• پورت‌ها: $portsSummary")
            appendLine("• مسیر UDP: ${if (r.udpQuicOpen) "باز ✅" else "بسته/محدود ❌"}")
            appendLine("• سرعت تک‌کانکشن: ${r.speedTest.singleStreamMbps} Mbps")
            append("• سرعت ۴ کانکشن همزمان: ${r.speedTest.multiStreamMbps} Mbps (نسبت: ${r.speedTest.throttlingRatio}x)")
        }

        val problemsText = r.problemsFound.joinToString("\n\n")
        val recsText = r.recommendations.mapIndexed { idx, s -> "${idx + 1}) $s" }.joinToString("\n\n")

        binding.tvMetrics.text = metricsText
        binding.tvProblems.text = problemsText
        binding.tvRecommendations.text = recsText

        binding.cardSummary.visibility = View.VISIBLE
        binding.cardDiagnosis.visibility = View.VISIBLE
        binding.btnCopyReport.visibility = View.VISIBLE

        lastReportText = "=== SimNet Doctor Report ===\n$metricsText\n\n--- Problems ---\n$problemsText\n\n--- Recommendations ---\n$recsText"
    }
}
