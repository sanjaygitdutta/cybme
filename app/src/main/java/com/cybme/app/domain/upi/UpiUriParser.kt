package com.cybme.app.domain.upi

import com.cybme.app.domain.model.QrPayloadKind
import com.cybme.app.domain.model.QrScanResult
import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.domain.model.ThreatCategory
import com.cybme.app.domain.model.ThreatFinding
import com.cybme.app.domain.url.UrlThreatAnalyzer
import java.net.URLDecoder
import java.util.Locale

class UpiUriParser(
    private val urlThreatAnalyzer: UrlThreatAnalyzer = UrlThreatAnalyzer()
) {
    private val callForwardPatterns = listOf(
        Regex("""^\*?(\*|#)?(21|61|62|67|401|402|405|406|409|413)\*""", RegexOption.IGNORE_CASE),
        Regex("""tel:\s*\*?(21|61|62|67|401|402|405|406|409|413)\*""", RegexOption.IGNORE_CASE)
    )

    private val apkOrExecutableRegex = Regex(
        """\.(apk|xapk|apks|exe|msi|bat|scr|mobileconfig)(\?|#|$)""",
        RegexOption.IGNORE_CASE
    )

    private val refundOrLureKeywords = listOf(
        "refund", "cashback", "prize", "winner", "lottery", "reward", "bonus",
        "claim", "kyc", "verify", "verification", "customercare", "customer care",
        "helpline", "support", "cbi", "police", "customs", "rbi", "govt", "tax",
        "olx", "army", "receive", "credit"
    )

    private val impersonatedBrandKeywords = listOf(
        "sbi", "hdfc", "icici", "axis", "kotak", "rbi", "npci", "paytm", "phonepe",
        "gpay", "googlepay", "cbi", "police", "trai", "uidai", "aadhaar", "incometax"
    )

    private val personalPspHandles = setOf(
        "ybl", "ibl", "axl", "okaxis", "okhdfcbank", "okicici", "oksbi", "paytm",
        "ptyes", "ptaxis", "pthdfc", "ptsbi", "apl", "upi", "fbl", "waicici", "wahdfcbank"
    )

    fun parseAndAnalyze(
        rawPayload: String,
        blockedDomains: Set<String> = emptySet()
    ): QrScanResult {
        val trimmed = rawPayload.trim()
        val lower = trimmed.lowercase(Locale.ROOT)

        // 1. USSD Call-Forwarding QR trap (*401*, *21*, *67*, etc.)
        if (callForwardPatterns.any { it.containsMatchIn(trimmed) }) {
            return QrScanResult(
                rawPayload = trimmed,
                kind = QrPayloadKind.USSD_CALL_FORWARD,
                riskLevel = RiskLevel.CRITICAL,
                riskScore = 100,
                headline = "BLOCKED: Call-Forwarding Scam Code!",
                findings = listOf(
                    ThreatFinding(
                        title = "Unauthorized Call / OTP Forwarding Code",
                        detail = "This QR tries to dial a carrier forwarding shortcode ($trimmed). Scammers use *401* and *21* codes to divert your bank OTPs and calls to their phone.",
                        severity = RiskLevel.CRITICAL,
                        category = ThreatCategory.QUISHING_QR
                    )
                ),
                actionAdvice = listOf(
                    "DO NOT dial this code under any circumstance.",
                    "If you already dialed a forwarding code, dial ##002# immediately to cancel all call forwarding.",
                    "Report the scammer on Sanchar Saathi / Chakshu or call 1930."
                )
            )
        }

        // 2. Dangerous non-standard browser/app exploit schemes
        if (lower.startsWith("javascript:") || lower.startsWith("file://") || lower.startsWith("intent://")) {
            return QrScanResult(
                rawPayload = trimmed,
                kind = QrPayloadKind.PSP_DEEP_LINK,
                riskLevel = RiskLevel.CRITICAL,
                riskScore = 95,
                headline = "BLOCKED: Malicious Deep Link Detected",
                findings = listOf(
                    ThreatFinding(
                        title = "Unsafe App / Script Deep Link",
                        detail = "QR code uses a dangerous URI scheme that can trigger hidden app actions or exploit redirects.",
                        severity = RiskLevel.CRITICAL,
                        category = ThreatCategory.QUISHING_QR
                    )
                ),
                actionAdvice = listOf(
                    "Do not open this QR payload.",
                    "Legitimate merchants use standard upi://pay or verified HTTPS websites."
                )
            )
        }

        // 3. Direct APK / executable download QR
        if ((lower.startsWith("http://") || lower.startsWith("https://")) && apkOrExecutableRegex.containsMatchIn(lower)) {
            return QrScanResult(
                rawPayload = trimmed,
                kind = QrPayloadKind.APK_DOWNLOAD,
                riskLevel = RiskLevel.CRITICAL,
                riskScore = 100,
                headline = "BLOCKED: Direct Malicious APK Download!",
                extractedUrl = trimmed,
                findings = listOf(
                    ThreatFinding(
                        title = "Sideloaded APK Download Trigger",
                        detail = "Scanning this QR tries to download an installable app file directly from outside Google Play. Banking trojans and RAT spyware commonly use QR codes to bypass app stores.",
                        severity = RiskLevel.CRITICAL,
                        category = ThreatCategory.MALWARE_APK
                    )
                ),
                actionAdvice = listOf(
                    "NEVER install apps downloaded via QR codes, WhatsApp, or SMS links.",
                    "Only install banking, utility, and courier apps from the official Google Play Store."
                )
            )
        }

        // 4. UPI / PSP Payment & Mandate QRs
        if (lower.startsWith("upi://") ||
            lower.startsWith("bhim://") ||
            lower.startsWith("tez://") ||
            lower.startsWith("phonepe://") ||
            lower.startsWith("paytmmp://")
        ) {
            return analyzeUpiPayload(trimmed)
        }

        // 5. Wi-Fi Auto-Connect QR
        if (lower.startsWith("wifi:")) {
            return analyzeWifiQr(trimmed)
        }

        // 6. Standard Web URL QR (Quishing protection)
        if (lower.startsWith("http://") || lower.startsWith("https://") || lower.startsWith("www.")) {
            val urlResult = urlThreatAnalyzer.analyze(
                rawUrl = trimmed,
                blockedDomains = blockedDomains
            )
            return QrScanResult(
                rawPayload = trimmed,
                kind = QrPayloadKind.WEB_URL,
                riskLevel = urlResult.riskLevel,
                riskScore = urlResult.riskScore,
                headline = "Web Link QR: ${urlResult.headline}",
                findings = urlResult.findings,
                actionAdvice = urlResult.actionAdvice,
                extractedUrl = urlResult.resolvedUrl
            )
        }

        // 7. Phone / SMS QR
        if (lower.startsWith("tel:") || lower.startsWith("smsto:") || lower.startsWith("sms:")) {
            return QrScanResult(
                rawPayload = trimmed,
                kind = QrPayloadKind.PHONE_OR_SMS,
                riskLevel = RiskLevel.CAUTION,
                riskScore = 35,
                headline = "Phone / SMS Action QR",
                findings = listOf(
                    ThreatFinding(
                        title = "Triggers Call or SMS Composer",
                        detail = "Verify the destination phone number before calling or sending any SMS, especially if claiming to be bank customer support.",
                        severity = RiskLevel.CAUTION,
                        category = ThreatCategory.QUISHING_QR
                    )
                ),
                actionAdvice = listOf(
                    "Cross-check customer support numbers using Cybme's Verified Indian Helpline Directory."
                )
            )
        }

        // 8. Plain text QR
        return QrScanResult(
            rawPayload = trimmed,
            kind = QrPayloadKind.PLAIN_TEXT,
            riskLevel = RiskLevel.SAFE,
            riskScore = 0,
            headline = "Plain Text QR (No Executable Link)",
            findings = emptyList(),
            actionAdvice = listOf("This QR contains plain text only and does not trigger a payment or download.")
        )
    }

    private fun analyzeUpiPayload(rawUri: String): QrScanResult {
        val lower = rawUri.lowercase(Locale.ROOT)
        val kind = when {
            lower.startsWith("upi://mandate") -> QrPayloadKind.UPI_MANDATE
            lower.startsWith("upi://collect") -> QrPayloadKind.UPI_COLLECT
            lower.startsWith("upi://pay") -> QrPayloadKind.UPI_PAY
            else -> QrPayloadKind.PSP_DEEP_LINK
        }

        val params = parseQueryParams(rawUri)
        val vpa = params["pa"]
        val payeeName = params["pn"]
        val amountStr = params["am"]
        val currency = params["cu"] ?: "INR"
        val note = params["tn"]
        val merchantCode = params["mc"]
        val isSigned = !params["sign"].isNullOrBlank()
        val recur = params["recur"]
        val validityEnd = params["validityend"]

        val findings = mutableListOf<ThreatFinding>()
        var score = 0

        if (vpa.isNullOrBlank() || !vpa.contains("@")) {
            score += 55
            findings += ThreatFinding(
                title = "Missing or Malformed UPI VPA",
                detail = "A valid UPI payment QR must specify a Payee VPA (pa=name@bank).",
                severity = RiskLevel.HIGH_RISK,
                category = ThreatCategory.QUISHING_QR
            )
        }

        if (kind == QrPayloadKind.UPI_MANDATE) {
            score += 70
            findings += ThreatFinding(
                title = "Recurring UPI AutoPay Mandate Trap Risk",
                detail = "This is NOT a single payment! Authorizing a UPI Mandate lets the payee automatically debit money repeatedly up to ₹${amountStr ?: "specified limit"}.",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.QUISHING_QR
            )
        }

        if (kind == QrPayloadKind.UPI_COLLECT) {
            score += 80
            findings += ThreatFinding(
                title = "UPI Collect (Pull Money) Request",
                detail = "Collect requests pull money OUT of your bank account. Scammers disguise collect requests as refunds or OLX/marketplace payments.",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.QUISHING_QR
            )
        }

        val parsedAmount = amountStr?.toDoubleOrNull()
        val combinedText = listOfNotNull(vpa, payeeName, note).joinToString(" ").lowercase(Locale.ROOT)
        val matchedLures = refundOrLureKeywords.filter { combinedText.contains(it) }

        if (matchedLures.isNotEmpty()) {
            score += 75
            findings += ThreatFinding(
                title = "Classic 'Receive Money / Refund' Scam Keywords",
                detail = "Detected scam-prone words (${matchedLures.joinToString(", ")}) inside the payment metadata. You NEVER scan a QR or enter your UPI PIN to receive refunds, cashback, or prizes.",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.QUISHING_QR
            )
        }

        val vpaHandle = vpa?.substringAfter("@", "")?.lowercase(Locale.ROOT).orEmpty()
        val vpaUser = vpa?.substringBefore("@", "")?.lowercase(Locale.ROOT).orEmpty()
        val isMerchant = !merchantCode.isNullOrBlank() && merchantCode != "0000"

        val impersonatedBrand = impersonatedBrandKeywords.firstOrNull {
            vpaUser.contains(it) || (payeeName?.lowercase(Locale.ROOT)?.contains(it) == true)
        }
        if (impersonatedBrand != null && !isSigned && !isMerchant && vpaHandle in personalPspHandles) {
            score += 75
            findings += ThreatFinding(
                title = "Suspected Brand / Authority Impersonation VPA",
                detail = "The VPA or payee name references '$impersonatedBrand' on an unsigned personal handle (@$vpaHandle) with no verified merchant code.",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.SOCIAL_ENGINEERING
            )
        }

        if (parsedAmount != null && parsedAmount > 0.0) {
            score += if (parsedAmount >= 5000.0) 35 else 20
            findings += ThreatFinding(
                title = "Pre-Filled Debit Amount: ₹$amountStr",
                detail = "This QR locks in a payment of ₹$amountStr OUT of your account. If someone told you this QR will send money TO you, it is 100% a scam.",
                severity = if (parsedAmount >= 5000.0) RiskLevel.HIGH_RISK else RiskLevel.CAUTION,
                category = ThreatCategory.QUISHING_QR
            )
        }

        if (!isMerchant && !isSigned) {
            score += 15
            findings += ThreatFinding(
                title = "Unverified / Unsigned Personal QR (Tampered Sticker Check)",
                detail = "This QR has no merchant category code (mc) or digital signature. At physical shops, verify that '${payeeName ?: vpa ?: "Payee"}' matches the shopkeeper's real name or soundbox.",
                severity = RiskLevel.CAUTION,
                category = ThreatCategory.QUISHING_QR
            )
        }

        val cappedScore = score.coerceIn(0, 100)
        val riskLevel = scoreToRiskLevel(cappedScore)
        val headline = when {
            kind == QrPayloadKind.UPI_MANDATE -> "CAUTION: UPI AutoPay Recurring Mandate"
            kind == QrPayloadKind.UPI_COLLECT -> "DANGER: UPI Collect (Money Pull) QR"
            riskLevel == RiskLevel.CRITICAL -> "HIGH SCAM RISK: Suspicious UPI QR Detected"
            riskLevel == RiskLevel.HIGH_RISK -> "Verify Carefully Before Paying"
            parsedAmount != null -> "YOU ARE SENDING ₹$amountStr TO ${payeeName ?: vpa ?: "Unknown"}"
            else -> "UPI Payment QR — Verify Payee Name"
        }

        val advice = buildList {
            add("GOLDEN RULE: Entering your UPI PIN ONLY sends money — NEVER to receive money, cashback, or refunds.")
            if (!payeeName.isNullOrBlank()) {
                add("Confirm payee name '$payeeName' (${vpa ?: "unknown VPA"}) directly with the recipient before paying.")
            }
            if (kind == QrPayloadKind.UPI_MANDATE) {
                add("Reject this mandate unless you intentionally want recurring auto-debits.")
            }
            if (!isMerchant) {
                add("At a shop counter, watch for fake QR stickers pasted over the real standee.")
            }
        }

        return QrScanResult(
            rawPayload = rawUri,
            kind = kind,
            riskLevel = riskLevel,
            riskScore = cappedScore,
            headline = headline,
            findings = findings,
            actionAdvice = advice,
            payeeVpa = vpa,
            payeeName = payeeName,
            amount = amountStr,
            currency = currency,
            transactionNote = note,
            merchantCode = merchantCode,
            isSignedQr = isSigned,
            mandateFrequency = recur,
            mandateValidity = validityEnd
        )
    }

    private fun analyzeWifiQr(raw: String): QrScanResult {
        val body = raw.substringAfter(":", "")
        val ssid = Regex("""S:([^;]*)""").find(body)?.groupValues?.getOrNull(1).orEmpty().ifBlank { "Hidden Network" }
        val enc = Regex("""T:([^;]*)""").find(body)?.groupValues?.getOrNull(1).orEmpty().ifBlank { "nopass" }
        val isWeak = enc.equals("nopass", ignoreCase = true) || enc.equals("WEP", ignoreCase = true)

        val findings = if (isWeak) {
            listOf(
                ThreatFinding(
                    title = "Unencrypted / Weak Wi-Fi QR ($enc)",
                    detail = "Connecting to '$ssid' with '$enc' exposes traffic to Man-in-the-Middle (MitM) eavesdropping on public hotspots.",
                    severity = RiskLevel.HIGH_RISK,
                    category = ThreatCategory.NETWORK_WIFI
                )
            )
        } else {
            listOf(
                ThreatFinding(
                    title = "Wi-Fi Network QR ($enc)",
                    detail = "Requests joining Wi-Fi '$ssid' using $enc encryption.",
                    severity = RiskLevel.SAFE,
                    category = ThreatCategory.NETWORK_WIFI
                )
            )
        }

        return QrScanResult(
            rawPayload = raw,
            kind = QrPayloadKind.WIFI_CONFIG,
            riskLevel = if (isWeak) RiskLevel.HIGH_RISK else RiskLevel.SAFE,
            riskScore = if (isWeak) 65 else 10,
            headline = if (isWeak) "Unsecured Wi-Fi QR: $ssid" else "Wi-Fi QR: $ssid ($enc)",
            findings = findings,
            actionAdvice = if (isWeak) {
                listOf(
                    "Avoid banking or UPI transactions on open public Wi-Fi.",
                    "Enable Private DNS (dns.quad9.net) or mobile data instead."
                )
            } else {
                listOf("Verify this Wi-Fi belongs to the trusted venue before joining.")
            },
            wifiSsid = ssid,
            wifiEncryption = enc
        )
    }

    private fun parseQueryParams(uri: String): Map<String, String> {
        val query = uri.substringAfter("?", "")
        if (query.isBlank()) return emptyMap()
        val result = LinkedHashMap<String, String>()
        query.split("&").forEach { pair ->
            val idx = pair.indexOf('=')
            if (idx > 0) {
                val key = pair.substring(0, idx).lowercase(Locale.ROOT)
                val rawVal = pair.substring(idx + 1)
                val decoded = try {
                    URLDecoder.decode(rawVal, "UTF-8")
                } catch (_: Exception) {
                    rawVal
                }
                result[key] = decoded
            }
        }
        return result
    }

    private fun scoreToRiskLevel(score: Int): RiskLevel = when {
        score >= 70 -> RiskLevel.CRITICAL
        score >= 40 -> RiskLevel.HIGH_RISK
        score >= 15 -> RiskLevel.CAUTION
        else -> RiskLevel.SAFE
    }
}
