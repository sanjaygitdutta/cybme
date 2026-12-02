package com.cybme.app.domain.scam

import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.domain.model.ScamMessageResult
import com.cybme.app.domain.model.ThreatCategory
import com.cybme.app.domain.model.ThreatFinding
import com.cybme.app.domain.model.TraiHeaderType
import com.cybme.app.domain.url.UrlThreatAnalyzer
import java.util.Locale

/**
 * Multilingual India-Native Scam Message & TRAI DLT Header Engine.
 * Supports English, Hinglish, Hindi (हिन्दी), Marathi (मराठी), Tamil (தமிழ்),
 * Telugu (తెలుగు), Bengali (বাংলা), and Kannada (ಕನ್ನಡ).
 */
class ScamMessageAnalyzer(
    private val urlThreatAnalyzer: UrlThreatAnalyzer = UrlThreatAnalyzer()
) {
    private val traiDltRegex = Regex("""^[A-Z]{2}-[A-Z0-9]{3,9}-([TSGP])$""", RegexOption.IGNORE_CASE)
    private val tenDigitRegex = Regex("""^(\+?91[\s-]?)?[6-9]\d{9}$""")
    private val callForwardRegex = Regex("""(\*|#)?(21|61|62|67|401|402|405|409)\*""")

    // Threat #1: Digital Arrest & Authority Impersonation (English + Hinglish + 6 Indian scripts)
    private val digitalArrestKeywords = listOf(
        // English & Hinglish
        "digital arrest", "cbi", "enforcement directorate", "narcotics", "ncb",
        "mumbai police", "delhi police", "cyber cell", "supreme court", "arrest warrant",
        "money laundering", "fedex parcel", "illegal parcel", "customs seized", "drugs found",
        "skype video", "stay on video", "aadhaar misused", "sim will be blocked",
        "trai notice", "trai disconnection", "press 1", "press 9", "police thana", "giraftar",
        // Hindi & Marathi (Devanagari)
        "गिरफ्तार", "डिजिटल अरेस्ट", "पुलिस", "पोलिस", "वारंट", "सीबीआई", "पार्सल", "अटक", "अटक वॉरंट",
        // Tamil
        "டிஜிட்டல் கைது", "போலீஸ்", "கைது வாரண்ட்", "சிபிஐ",
        // Telugu
        "డిజిటల్ అరెస్ట్", "పోలీస్", "అరెస్ట్ వారెంట్", "సిబిఐ",
        // Bengali
        "ডিজিটাল অ্যারেস্ট", "পুলিশ", "গ্রেফতার", "ওয়ারেন্ট",
        // Kannada
        "ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್", "ಪೊಲೀಸ್", "ಬಂಧನ ವಾರಂಟ್"
    )

    // Threat #2: Bank KYC, Electricity, e-Challan, Delivery, Tax Refund (Multilingual)
    private val bankingKycUtilityKeywords = listOf(
        // English & Hinglish
        "kyc expired", "kyc pending", "update kyc", "pan update", "pan suspended",
        "account blocked", "account suspended", "account freeze", "netbanking blocked",
        "electricity disconnected", "power disconnected", "bijli", "bill unpaid",
        "e-challan", "echallan", "rto challan", "traffic challan", "parivahan",
        "income tax refund", "tax refund approved", "india post", "delivery failed",
        "address incomplete", "package held", "customs fee", "reward points expiring",
        "khata band", "bijli kat", "turant update", "kyc purna",
        // Hindi & Marathi
        "खाता बंद", "खाते बंद", "केवाईसी", "केवायसी", "बिजली कट", "वीज पुरवठा बंद", "चालान", "रिफंड",
        // Tamil
        "கணக்கு முடக்கப்படும்", "மின்சாரம் துண்டிக்கப்படும்", "கேஒய்சி", "ரீபண்ட்",
        // Telugu
        "ఖాతా బ్లాక్", "విద్యుత్ నిలిపివేత", "కేవైసీ", "రీఫండ్",
        // Bengali
        "অ্যাকাউন্ট ব্লক", "বিদ্যুৎ বিচ্ছিন্ন", "কেওয়াইসি", "রিফান্ড",
        // Kannada
        "ಖಾತೆ ಬ್ಲಾಕ್", "ವಿದ್ಯುತ್ ಕಡಿತ", "ಕೆವೈಸಿ", "ಮರುಪಾವತಿ"
    )

    private val remoteAccessKeywords = listOf(
        "anydesk", "teamviewer", "quicksupport", "rustdesk", "airdroid",
        "zoho assist", "share screen", "screen share", "install apk", "download apk",
        "apk file", "unknown sources", ".apk", "स्क्रीन शेयर", "एपीके डाउनलोड"
    )

    private val urgencyAndSecrecyKeywords = listOf(
        "within 2 hours", "within 24 hours", "tonight 9:30", "immediately",
        "urgent action", "last warning", "final notice", "do not tell anyone",
        "keep confidential", "secret investigation", "legal action",
        "तुरंत", "आखिरी चेतावनी", "लगेच", "உடனடியாக", "వెంటనే", "অবিলম্বে", "ತಕ್ಷಣ"
    )

    private val upiScamKeywords = listOf(
        "enter upi pin to receive", "scan qr to receive", "receive cashback",
        "accept request to get money", "paytm cashback", "phonepe reward",
        "upi pin डालें", "पैसे पाने के लिए", "पैसे मिळवण्यासाठी पिन",
        "பணம் பெற பின்", "డబ్బు పొందడానికి పిన్", "টাকা পেতে পিন", "ಹಣ ಪಡೆಯಲು ಪಿನ್"
    )

    private val bankOrGovtClaimKeywords = listOf(
        "sbi", "hdfc", "icici", "axis", "kotak", "pnb", "bank", "rbi",
        "cbi", "police", "trai", "income tax", "electricity", "bescom", "msedcl", "india post", "rto",
        "बैंक", "बँक", "வங்கி", "బ్యాంక్", "ব্যাংক", "ಬ್ಯಾಂಕ್"
    )

    fun classifyTraiHeader(senderHeader: String?): TraiHeaderType {
        val clean = senderHeader?.trim().orEmpty()
        if (clean.isBlank()) return TraiHeaderType.UNKNOWN

        val dltMatch = traiDltRegex.matchEntire(clean)
        if (dltMatch != null) {
            return when (dltMatch.groupValues[1].uppercase(Locale.ROOT)) {
                "T" -> TraiHeaderType.TRANSACTIONAL
                "S" -> TraiHeaderType.SERVICE
                "G" -> TraiHeaderType.GOVERNMENT
                "P" -> TraiHeaderType.PROMOTIONAL
                else -> TraiHeaderType.UNKNOWN
            }
        }
        if (tenDigitRegex.matches(clean.replace(" ", ""))) {
            return TraiHeaderType.PERSONAL_10_DIGIT
        }
        return TraiHeaderType.UNKNOWN
    }

    fun analyze(
        messageText: String,
        senderHeader: String? = null,
        blockedDomains: Set<String> = emptySet(),
        preferHindiAdvice: Boolean = false
    ): ScamMessageResult {
        val text = messageText.trim()
        val lower = text.lowercase(Locale.ROOT)
        val headerType = classifyTraiHeader(senderHeader)
        val extractedUrls = UrlThreatAnalyzer.extractUrlsFromText(text)
        val findings = mutableListOf<ThreatFinding>()
        val categories = linkedSetOf<ThreatCategory>()
        var score = 0

        // 1. Check TRAI Sender Header mismatch
        val claimsOfficialEntity = bankOrGovtClaimKeywords.any { lower.contains(it) }
        if (headerType == TraiHeaderType.PERSONAL_10_DIGIT && claimsOfficialEntity) {
            score += 55
            categories += ThreatCategory.PHISHING_SMISHING
            findings += ThreatFinding(
                title = "Fake Bank / Govt SMS From 10-Digit Mobile Number",
                detail = "Sender '$senderHeader' is a personal 10-digit number. Under TRAI rules, verified banks and government alerts come from registered headers ending in -T, -S, or -G.",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.PHISHING_SMISHING
            )
        } else if (headerType == TraiHeaderType.PROMOTIONAL && bankingKycUtilityKeywords.any { lower.contains(it) }) {
            score += 35
            categories += ThreatCategory.PHISHING_SMISHING
            findings += ThreatFinding(
                title = "Urgent Alert Sent Via Promotional (-P) Header",
                detail = "Official bank KYC or government notices never use Promotional (-P) SMS channels.",
                severity = RiskLevel.HIGH_RISK,
                category = ThreatCategory.PHISHING_SMISHING
            )
        }

        // 2. Digital Arrest / Authority Impersonation (Multilingual)
        val digitalArrestHits = digitalArrestKeywords.filter { lower.contains(it) }
        if (digitalArrestHits.size >= 2 ||
            lower.contains("digital arrest") ||
            lower.contains("डिजिटल अरेस्ट") ||
            lower.contains("டிஜிட்டல் கைது") ||
            lower.contains("డిజిటల్ అరెస్ట్") ||
            lower.contains("ডিজিটাল অ্যারেস্ট") ||
            lower.contains("ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್")
        ) {
            score += 80
            categories += ThreatCategory.SOCIAL_ENGINEERING
            findings += ThreatFinding(
                title = "Digital Arrest / Authority Impersonation Scam",
                detail = "Matched impersonation cues (${digitalArrestHits.take(4).joinToString(", ")}). Indian Police, CBI, ED, TRAI, and Customs NEVER conduct video-call arrests or demand transfers.",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.SOCIAL_ENGINEERING
            )
        } else if (digitalArrestHits.size == 1 && urgencyAndSecrecyKeywords.any { lower.contains(it) }) {
            score += 50
            categories += ThreatCategory.SOCIAL_ENGINEERING
            findings += ThreatFinding(
                title = "Authority Pressure / Panic Script",
                detail = "Combines authority claim (${digitalArrestHits.first()}) with high-pressure urgency.",
                severity = RiskLevel.HIGH_RISK,
                category = ThreatCategory.SOCIAL_ENGINEERING
            )
        }

        // 3. Call-Forwarding USSD trap
        if (callForwardRegex.containsMatchIn(text)) {
            score += 90
            categories += ThreatCategory.SOCIAL_ENGINEERING
            findings += ThreatFinding(
                title = "OTP Theft Call-Forwarding Code Detected",
                detail = "Message contains a carrier call-forwarding sequence (*401*, *21*, *67*). Dialing this diverts your calls and OTPs to the scammer.",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.SOCIAL_ENGINEERING
            )
        }

        // 4. Remote Access / Sideloaded APK Lure
        val ratHits = remoteAccessKeywords.filter { lower.contains(it) }
        if (ratHits.isNotEmpty()) {
            score += 70
            categories += ThreatCategory.MALWARE_APK
            findings += ThreatFinding(
                title = "Screen-Sharing / Malicious APK Trap",
                detail = "Mentions ${ratHits.joinToString(", ")}. Scammers use AnyDesk/TeamViewer or WhatsApp APKs to watch your screen and steal OTPs.",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.MALWARE_APK
            )
        }

        // 5. UPI Receive-Money Scam
        val upiHits = upiScamKeywords.filter { lower.contains(it) }
        if (upiHits.isNotEmpty()) {
            score += 75
            categories += ThreatCategory.QUISHING_QR
            findings += ThreatFinding(
                title = "UPI Receive-Money / PIN Lure",
                detail = "You NEVER enter a UPI PIN or scan a QR code to receive money or cashback.",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.QUISHING_QR
            )
        }

        // 6. Bank KYC / Electricity / e-Challan / Delivery / Tax Refund Smishing
        val kycHits = bankingKycUtilityKeywords.filter { lower.contains(it) }
        val urgencyHits = urgencyAndSecrecyKeywords.filter { lower.contains(it) }
        if (kycHits.isNotEmpty()) {
            val isVerifiedHeader = headerType == TraiHeaderType.TRANSACTIONAL ||
                headerType == TraiHeaderType.SERVICE ||
                headerType == TraiHeaderType.GOVERNMENT
            val baseWeight = when {
                extractedUrls.isNotEmpty() -> 55
                urgencyHits.isNotEmpty() -> 45
                isVerifiedHeader -> 10
                else -> 30
            }
            score += baseWeight
            if (baseWeight >= 30) {
                categories += ThreatCategory.PHISHING_SMISHING
                findings += ThreatFinding(
                    title = "KYC / Utility / Delivery / Tax Phishing Pattern",
                    detail = "Contains classic smishing triggers (${kycHits.take(3).joinToString(", ")}).",
                    severity = if (baseWeight >= 45) RiskLevel.HIGH_RISK else RiskLevel.CAUTION,
                    category = ThreatCategory.PHISHING_SMISHING
                )
            }
        }

        if (urgencyHits.isNotEmpty() && score > 0) {
            score += 15
            findings += ThreatFinding(
                title = "Artificial Panic & Urgency Pressure",
                detail = "Uses panic language (${urgencyHits.take(2).joinToString(", ")}) to stop you from thinking calmly.",
                severity = RiskLevel.CAUTION,
                category = ThreatCategory.SOCIAL_ENGINEERING
            )
        }

        // 7. Embedded URL scanning
        extractedUrls.forEach { url ->
            val urlRes = urlThreatAnalyzer.analyze(rawUrl = url, blockedDomains = blockedDomains)
            if (urlRes.riskLevel.priority >= RiskLevel.HIGH_RISK.priority) {
                score = maxOf(score, urlRes.riskScore)
                categories += ThreatCategory.PHISHING_SMISHING
                findings += ThreatFinding(
                    title = "Dangerous Link Inside Message (${urlRes.domain})",
                    detail = urlRes.findings.firstOrNull()?.detail ?: urlRes.headline,
                    severity = urlRes.riskLevel,
                    category = ThreatCategory.PHISHING_SMISHING
                )
            } else if (urlRes.riskLevel == RiskLevel.CAUTION) {
                score += 15
                findings += ThreatFinding(
                    title = "Unverified Link (${urlRes.domain})",
                    detail = urlRes.findings.firstOrNull()?.detail ?: "Check link carefully before opening.",
                    severity = RiskLevel.CAUTION,
                    category = ThreatCategory.PHISHING_SMISHING
                )
            }
        }

        val looksLikeCleanOtp = headerType == TraiHeaderType.TRANSACTIONAL &&
            extractedUrls.isEmpty() &&
            ratHits.isEmpty() &&
            digitalArrestHits.isEmpty() &&
            upiHits.isEmpty() &&
            (lower.contains("otp") || lower.contains("one time password") || lower.contains("debited") || lower.contains("credited"))
        if (looksLikeCleanOtp && score < 40) {
            score = 0
            findings.clear()
            categories.clear()
        }

        val cappedScore = score.coerceIn(0, 100)
        val riskLevel = when {
            cappedScore >= 70 -> RiskLevel.CRITICAL
            cappedScore >= 40 -> RiskLevel.HIGH_RISK
            cappedScore >= 15 -> RiskLevel.CAUTION
            else -> RiskLevel.SAFE
        }

        val headline = if (preferHindiAdvice) {
            when (riskLevel) {
                RiskLevel.CRITICAL -> "सावधान: यह लगभग निश्चित रूप से फ्रॉड / स्कैम है!"
                RiskLevel.HIGH_RISK -> "उच्च जोखिम: संदिग्ध फिशिंग या धोखाधड़ी संदेश"
                RiskLevel.CAUTION -> "सावधानी रखें — आधिकारिक ऐप में जांच करें"
                RiskLevel.SAFE -> if (looksLikeCleanOtp) "सत्यापित ट्रांज़ैक्शनल (-T) अलर्ट" else "कोई स्पष्ट स्कैम संकेत नहीं मिला"
            }
        } else {
            when (riskLevel) {
                RiskLevel.CRITICAL -> "HIGH-CONFIDENCE SCAM DETECTED"
                RiskLevel.HIGH_RISK -> "Likely Phishing or Fraud Message"
                RiskLevel.CAUTION -> "Suspicious Signals — Verify Independently"
                RiskLevel.SAFE -> if (looksLikeCleanOtp) {
                    "Verified Transactional (-T) Alert"
                } else {
                    "No Obvious Scam Patterns Found"
                }
            }
        }

        val advice = if (preferHindiAdvice) {
            when (riskLevel) {
                RiskLevel.CRITICAL, RiskLevel.HIGH_RISK -> listOf(
                    "किसी भी लिंक पर क्लिक न करें, OTP/UPI PIN साझा न करें और कोई APK या AnyDesk ऐप इंस्टॉल न करें।",
                    "यदि कोई पुलिस/CBI/बैंक बनकर वीडियो कॉल पर धमकाए तो तुरंत कॉल काट दें — भारत में 'डिजिटल अरेस्ट' जैसा कोई कानून नहीं है।",
                    "धोखाधड़ी की स्थिति में तुरंत 1930 पर कॉल करें और Sanchar Saathi / cybercrime.gov.in पर रिपोर्ट करें।"
                )
                RiskLevel.CAUTION -> listOf(
                    "संदेश के लिंक के बजाय सीधे अपने बैंक या सरकारी ऐप में जाकर जानकारी जांचें।"
                )
                RiskLevel.SAFE -> listOf(
                    "संदेश सुरक्षित दिखता है, फिर भी कभी किसी को कॉल पर OTP या UPI PIN न बताएं।"
                )
            }
        } else {
            when (riskLevel) {
                RiskLevel.CRITICAL, RiskLevel.HIGH_RISK -> listOf(
                    "DO NOT click links, reply, share OTPs, or install any APK/screen-sharing app.",
                    "If threatened by fake police/CBI/bank callers, hang up immediately and verify with family.",
                    "Report the message on Sanchar Saathi (Chakshu) or call 1930 if money was lost."
                )
                RiskLevel.CAUTION -> listOf(
                    "Verify directly inside your official bank, courier, or government app instead of trusting this message."
                )
                RiskLevel.SAFE -> listOf(
                    "Looks clean, though you should never share OTPs or UPI PINs with anyone on a call."
                )
            }
        }

        return ScamMessageResult(
            originalText = text,
            senderHeader = senderHeader?.takeIf { it.isNotBlank() },
            traiHeaderType = headerType,
            detectedCategories = categories.toList(),
            extractedUrls = extractedUrls,
            riskLevel = riskLevel,
            riskScore = cappedScore,
            headline = headline,
            findings = findings,
            actionAdvice = advice
        )
    }
}
