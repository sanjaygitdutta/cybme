package com.cybme.app.domain.url

import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.domain.model.ThreatCategory
import com.cybme.app.domain.model.ThreatFinding
import com.cybme.app.domain.model.UrlScanResult
import java.net.URI
import java.util.Locale

class UrlThreatAnalyzer {

    private val officialDomains = setOf(
        "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com", "axisbank.com",
        "kotak.com", "pnbindia.in", "bankofbaroda.in", "canarabank.com", "unionbankofindia.co.in",
        "indusind.com", "npci.org.in", "rbi.org.in", "sebi.gov.in", "uidai.gov.in",
        "incometax.gov.in", "parivahan.gov.in", "echallan.parivahan.gov.in", "epfindia.gov.in",
        "indiapost.gov.in", "cybercrime.gov.in", "sancharsaathi.gov.in", "trai.gov.in",
        "digilocker.gov.in", "phonepe.com", "paytm.com", "pay.google.com", "google.com",
        "amazon.in", "flipkart.com", "bluedart.com", "delhivery.com", "dtdc.in",
        "fedex.com", "dhl.com", "jio.com", "airtel.in", "myvi.in", "bsnl.co.in",
        "bescom.co.in", "mahadiscom.in", "tatapower.com", "bsesdelhi.com"
    )

    private val protectedBrands = mapOf(
        "sbi" to setOf("sbi.co.in", "onlinesbi.sbi", "sbicard.com"),
        "hdfc" to setOf("hdfcbank.com", "hdfc.com", "hdfcsec.com"),
        "icici" to setOf("icicibank.com", "icicidirect.com"),
        "axis" to setOf("axisbank.com"),
        "kotak" to setOf("kotak.com"),
        "pnb" to setOf("pnbindia.in"),
        "paytm" to setOf("paytm.com"),
        "phonepe" to setOf("phonepe.com"),
        "gpay" to setOf("google.com", "pay.google.com"),
        "npci" to setOf("npci.org.in"),
        "rbi" to setOf("rbi.org.in"),
        "sebi" to setOf("sebi.gov.in"),
        "uidai" to setOf("uidai.gov.in"),
        "aadhaar" to setOf("uidai.gov.in"),
        "incometax" to setOf("incometax.gov.in"),
        "parivahan" to setOf("parivahan.gov.in"),
        "echallan" to setOf("parivahan.gov.in"),
        "epfo" to setOf("epfindia.gov.in"),
        "indiapost" to setOf("indiapost.gov.in"),
        "bluedart" to setOf("bluedart.com"),
        "delhivery" to setOf("delhivery.com"),
        "fedex" to setOf("fedex.com"),
        "trai" to setOf("trai.gov.in"),
        "cbi" to setOf("cbi.gov.in"),
        "bescom" to setOf("bescom.co.in"),
        "msedcl" to setOf("mahadiscom.in"),
        "amazon" to setOf("amazon.in", "amazon.com"),
        "flipkart" to setOf("flipkart.com")
    )

    private val shortenerDomains = setOf(
        "bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "is.gd",
        "shorturl.at", "rebrand.ly", "ow.ly", "tiny.cc", "soo.gd", "v.gd"
    )

    private val highAbuseTlds = setOf(
        "xyz", "top", "click", "icu", "vip", "buzz", "site", "online",
        "shop", "club", "cfd", "sbs", "tk", "ml", "ga", "cf", "gq", "work", "loan"
    )

    private val phishingPathKeywords = listOf(
        "kyc", "verify", "update", "pan", "aadhaar", "refund", "challan",
        "reward", "claim", "cashback", "electricity", "bill", "disconnect",
        "login", "signin", "secure", "account", "unlock", "parcel", "customs", "otp"
    )

    private val apkRegex = Regex("""\.(apk|xapk|apks|exe|msi|bat|scr)(\?|#|$)""", RegexOption.IGNORE_CASE)
    private val ipv4Regex = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

    fun isShortener(rawUrl: String): Boolean {
        val host = extractHost(normalizeUrl(rawUrl))
        return host in shortenerDomains
    }

    fun analyze(
        rawUrl: String,
        resolvedUrl: String? = null,
        redirectChain: List<String> = emptyList(),
        domainAgeDays: Int? = null,
        blockedDomains: Set<String> = emptySet()
    ): UrlScanResult {
        val normalizedOriginal = normalizeUrl(rawUrl)
        val effectiveUrl = normalizeUrl(resolvedUrl ?: normalizedOriginal)
        val host = extractHost(effectiveUrl)
        val lowerUrl = effectiveUrl.lowercase(Locale.ROOT)
        val isHttps = lowerUrl.startsWith("https://")
        val findings = mutableListOf<ThreatFinding>()
        var score = 0

        if (host.isBlank()) {
            return UrlScanResult(
                originalUrl = rawUrl,
                resolvedUrl = effectiveUrl,
                redirectChain = redirectChain,
                domain = "",
                isHttps = false,
                riskLevel = RiskLevel.HIGH_RISK,
                riskScore = 60,
                headline = "Invalid or Malformed URL",
                findings = listOf(
                    ThreatFinding(
                        title = "Malformed Link Structure",
                        detail = "Could not extract a valid website domain from this link.",
                        severity = RiskLevel.HIGH_RISK,
                        category = ThreatCategory.PHISHING_SMISHING
                    )
                ),
                actionAdvice = listOf("Do not open unrecognized or malformed links.")
            )
        }

        // Check official Indian/trusted domain whitelist first
        val isOfficialDomain = officialDomains.any { host == it || host.endsWith(".$it") } ||
            host.endsWith(".gov.in") || host.endsWith(".nic.in")

        // 1. Direct blocklist match (URLhaus / OpenPhish / Seed Indian scam domains)
        val matchedBlocklist = blockedDomains.any { blocked ->
            val clean = blocked.lowercase(Locale.ROOT).trim()
            clean.isNotEmpty() && (host == clean || host.endsWith(".$clean"))
        }
        if (matchedBlocklist) {
            score += 95
            findings += ThreatFinding(
                title = "Confirmed Phishing / Malware Domain",
                detail = "'$host' is listed in active open-source phishing/malware threat feeds (URLhaus / OpenPhish / Cybme India Feed).",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.PHISHING_SMISHING
            )
        }

        // 2. Direct APK download link
        if (apkRegex.containsMatchIn(lowerUrl)) {
            score += 95
            findings += ThreatFinding(
                title = "Direct APK / Executable Download Trap",
                detail = "This link downloads an app file directly outside Google Play. Fake RTO e-Challan, Bank KYC, and Courier APKs steal SMS OTPs.",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.MALWARE_APK
            )
        }

        // 3. Credential obfuscation '@' in URL authority (https://sbi.co.in@evil.xyz)
        val authority = extractRawAuthority(effectiveUrl)
        if (authority.contains("@")) {
            score += 80
            findings += ThreatFinding(
                title = "URL Deception ('@' Redirect Trick)",
                detail = "The link uses '@' to disguise the true destination server ('$host').",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.PHISHING_SMISHING
            )
        }

        // 4. Punycode / Homograph attack
        if (host.contains("xn--") || host.any { it.code > 127 }) {
            score += 80
            findings += ThreatFinding(
                title = "Look-Alike Homograph Domain (Punycode)",
                detail = "Domain '$host' uses international/hidden characters often abused to visually imitate trusted banks.",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.PHISHING_SMISHING
            )
        }

        // 5. Raw IP literal URL
        if (ipv4Regex.matches(host)) {
            score += 65
            findings += ThreatFinding(
                title = "Raw IP Address Link (No Registered Domain)",
                detail = "Legitimate banks, couriers, and government portals never ask you to log in via a raw IP address ($host).",
                severity = RiskLevel.HIGH_RISK,
                category = ThreatCategory.PHISHING_SMISHING
            )
        }

        // 6. Brand Impersonation check (only if NOT an official domain)
        if (!isOfficialDomain) {
            for ((brand, allowedRoots) in protectedBrands) {
                val hostContainsBrand = host.contains(brand)
                val pathContainsBrand = lowerUrl.substringAfter(host, "").contains(brand)
                val matchesAllowed = allowedRoots.any { host == it || host.endsWith(".$it") }
                if (!matchesAllowed && (hostContainsBrand || (pathContainsBrand && phishingPathKeywords.any { lowerUrl.contains(it) }))) {
                    score += 75
                    findings += ThreatFinding(
                        title = "Brand Impersonation Detected ('${brand.uppercase(Locale.ROOT)}')",
                        detail = "This link mentions '${brand.uppercase(Locale.ROOT)}' but is hosted on unofficial domain '$host' instead of ${allowedRoots.joinToString(" / ")}.",
                        severity = RiskLevel.CRITICAL,
                        category = ThreatCategory.PHISHING_SMISHING
                    )
                    break
                }
            }
        }

        // 7. High-abuse TLD + phishing keywords
        val tld = host.substringAfterLast(".", "")
        val matchedKeywords = phishingPathKeywords.filter { lowerUrl.contains(it) }
        if (!isOfficialDomain && tld in highAbuseTlds) {
            val weight = if (matchedKeywords.isNotEmpty()) 55 else 25
            score += weight
            findings += ThreatFinding(
                title = "High-Risk Domain Extension (.$tld)",
                detail = if (matchedKeywords.isNotEmpty()) {
                    "Domain uses '.$tld' combined with urgent bait keywords (${matchedKeywords.take(3).joinToString(", ")})."
                } else {
                    "The '.$tld' extension is disproportionately used in disposable phishing sites."
                },
                severity = if (matchedKeywords.isNotEmpty()) RiskLevel.HIGH_RISK else RiskLevel.CAUTION,
                category = ThreatCategory.PHISHING_SMISHING
            )
        } else if (!isOfficialDomain && matchedKeywords.size >= 2) {
            score += 30
            findings += ThreatFinding(
                title = "Credential-Harvesting Keywords in URL",
                detail = "Link contains multiple sensitive action terms (${matchedKeywords.take(3).joinToString(", ")}).",
                severity = RiskLevel.CAUTION,
                category = ThreatCategory.PHISHING_SMISHING
            )
        }

        // 8. URL Shortener warning (especially if unresolved)
        val originalHost = extractHost(normalizedOriginal)
        if (originalHost in shortenerDomains) {
            if (resolvedUrl == null || host in shortenerDomains) {
                score += 25
                findings += ThreatFinding(
                    title = "Shortened Link Hides Destination",
                    detail = "Shortener '$originalHost' masks the final website. Avoid entering passwords or UPI PINs after clicking shortened links.",
                    severity = RiskLevel.CAUTION,
                    category = ThreatCategory.PHISHING_SMISHING
                )
            } else if (redirectChain.size >= 3) {
                score += 20
                findings += ThreatFinding(
                    title = "Multi-Hop Redirect Chain (${redirectChain.size} hops)",
                    detail = "Link bounced through ${redirectChain.size} redirects before landing on '$host'.",
                    severity = RiskLevel.CAUTION,
                    category = ThreatCategory.PHISHING_SMISHING
                )
            }
        }

        // 9. Newly registered domain via RDAP
        if (!isOfficialDomain && domainAgeDays != null) {
            if (domainAgeDays <= 30) {
                score += 45
                findings += ThreatFinding(
                    title = "Newly Registered Domain ($domainAgeDays days old)",
                    detail = "Domains created in the last 30 days are heavily associated with disposable phishing and fake investment scams.",
                    severity = RiskLevel.HIGH_RISK,
                    category = ThreatCategory.PHISHING_SMISHING
                )
            } else if (domainAgeDays <= 90) {
                score += 20
                findings += ThreatFinding(
                    title = "Young Domain ($domainAgeDays days old)",
                    detail = "Domain was registered less than 3 months ago. Verify carefully before trusting it with money or logins.",
                    severity = RiskLevel.CAUTION,
                    category = ThreatCategory.PHISHING_SMISHING
                )
            }
        }

        // 10. Excessive subdomains
        if (!isOfficialDomain && host.count { it == '.' } >= 4) {
            score += 25
            findings += ThreatFinding(
                title = "Deep Subdomain Nesting",
                detail = "Excessive subdomains in '$host' are commonly used to push the real attacker domain out of view on mobile screens.",
                severity = RiskLevel.CAUTION,
                category = ThreatCategory.PHISHING_SMISHING
            )
        }

        // 11. Insecure HTTP
        if (!isHttps) {
            score += 20
            findings += ThreatFinding(
                title = "Unencrypted HTTP Connection",
                detail = "Data sent over plain HTTP can be read or modified by attackers on public Wi-Fi.",
                severity = RiskLevel.CAUTION,
                category = ThreatCategory.NETWORK_WIFI
            )
        }

        val cappedScore = score.coerceIn(0, 100)
        val riskLevel = when {
            cappedScore >= 70 -> RiskLevel.CRITICAL
            cappedScore >= 40 -> RiskLevel.HIGH_RISK
            cappedScore >= 15 -> RiskLevel.CAUTION
            else -> RiskLevel.SAFE
        }

        val headline = when {
            isOfficialDomain && riskLevel == RiskLevel.SAFE -> "Verified Official Indian Domain ($host)"
            riskLevel == RiskLevel.CRITICAL -> "DANGEROUS PHISHING / MALWARE LINK"
            riskLevel == RiskLevel.HIGH_RISK -> "High-Risk Suspicious Website"
            riskLevel == RiskLevel.CAUTION -> "Proceed With Caution"
            else -> "No Immediate Phishing Red Flags ($host)"
        }

        val advice = when (riskLevel) {
            RiskLevel.CRITICAL, RiskLevel.HIGH_RISK -> listOf(
                "DO NOT open this link or enter any OTP, card details, PAN, or net-banking password.",
                "Instead, open your bank/courier/government official app directly.",
                "Report the phishing link on Sanchar Saathi (Chakshu) or cybercrime.gov.in."
            )
            RiskLevel.CAUTION -> listOf(
                "Double-check the website spelling before entering personal details.",
                "Never download an APK file from a browser link."
            )
            RiskLevel.SAFE -> listOf(
                "No phishing signatures matched, though you should always verify before sharing OTPs or payments."
            )
        }

        return UrlScanResult(
            originalUrl = rawUrl,
            resolvedUrl = effectiveUrl,
            redirectChain = redirectChain,
            domain = host,
            isHttps = isHttps,
            domainAgeDays = domainAgeDays,
            matchedBlocklist = matchedBlocklist,
            riskLevel = riskLevel,
            riskScore = cappedScore,
            headline = headline,
            findings = findings,
            actionAdvice = advice
        )
    }

    fun normalizeUrl(raw: String): String {
        val t = raw.trim()
        return if (t.startsWith("http://", ignoreCase = true) || t.startsWith("https://", ignoreCase = true)) {
            t
        } else {
            "https://$t"
        }
    }

    fun extractHost(url: String): String {
        return try {
            val uri = URI(url.trim().replace(" ", "%20"))
            (uri.host ?: "").lowercase(Locale.ROOT).removePrefix("www.")
        } catch (_: Exception) {
            val cleaned = url.substringAfter("://", url)
                .substringBefore("/")
                .substringBefore("?")
                .substringAfterLast("@")
                .substringBefore(":")
            cleaned.lowercase(Locale.ROOT).removePrefix("www.")
        }
    }

    private fun extractRawAuthority(url: String): String {
        return url.substringAfter("://", url).substringBefore("/").substringBefore("?")
    }

    companion object {
        private val urlExtractionRegex = Regex(
            """((https?://|www\.)[^\s<>"{}|\\^`\[\]]+|[a-zA-Z0-9-]+\.(xyz|top|click|icu|vip|site|online|in|com|org|net|co\.in|gov\.in)(/[^\s<>"{}|\\^`\[\]]*)?)""",
            RegexOption.IGNORE_CASE
        )

        fun extractUrlsFromText(text: String): List<String> {
            return urlExtractionRegex.findAll(text)
                .map { it.value.trimEnd('.', ',', ';', ')', ']', '"', '\'') }
                .distinct()
                .toList()
        }
    }
}
