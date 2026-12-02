package com.cybme.app.domain.telecom

import com.cybme.app.domain.model.CallerType
import com.cybme.app.domain.model.CallerVerificationResult
import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.domain.model.VerifiedHelpline

/**
 * Classifies phone numbers using India TRAI numbering mandates (1600/1601 BFSI, 140 Telemarketer),
 * high-risk scam VoIP prefixes, USSD forwarding traps, and verified official helplines.
 */
class TraiNumberClassifier {

    private val callForwardRegex = Regex("""^\*?(\*|#)?(21|61|62|67|401|402|405|406|409|413)\*""")

    // Prefixes heavily associated with cross-border Digital Arrest / task / WhatsApp VoIP scam syndicates in India
    private val highRiskInternationalPrefixes = mapOf(
        "+92" to "Pakistan (+92) — Frequently abused in WhatsApp police/CBI impersonation & KBC scams",
        "+855" to "Cambodia (+855) — Known hub for Digital Arrest & part-time task scam compounds",
        "+95" to "Myanmar (+95) — Known origin of transnational cyber-fraud syndicates",
        "+856" to "Laos (+856) — Known origin of fake trading & task scam centers",
        "+234" to "Nigeria (+234) — High-risk advance-fee & impersonation prefix",
        "+254" to "Kenya (+254) — High-risk WhatsApp unsolicited task scam prefix",
        "+62" to "Indonesia (+62) — Frequently abused in fake part-time job WhatsApp messages",
        "+84" to "Vietnam (+84) — Frequently abused in unsolicited task & investment scam messages"
    )

    fun normalize(raw: String): String {
        val cleaned = raw.trim().replace(Regex("""[\s\-()]"""), "")
        return cleaned
    }

    fun classify(
        rawNumber: String,
        verifiedHelplines: List<VerifiedHelpline> = emptyList(),
        userBlockedNumbers: Set<String> = emptySet()
    ): CallerVerificationResult {
        val normalized = normalize(rawNumber)
        val digitsOnly = normalized.filter { it.isDigit() }

        // 0. USSD Call-Forwarding Shortcode check
        if (callForwardRegex.containsMatchIn(normalized)) {
            return CallerVerificationResult(
                rawNumber = rawNumber,
                normalizedNumber = normalized,
                callerType = CallerType.USSD_CALL_FORWARD,
                riskLevel = RiskLevel.CRITICAL,
                headline = "CRITICAL: Call / OTP Forwarding Scam Code!",
                explanation = "Dialing '$normalized' forwards your incoming calls and SMS OTPs directly to a scammer's phone.",
                advice = listOf(
                    "NEVER dial this code.",
                    "If already dialed, dial ##002# immediately to disable all call forwarding."
                )
            )
        }

        // 1. User's personal blocked list (canonicalized so +919876543210, 09876543210, and 9876543210 always match!)
        val incomingCanonical10 = canonicalIndiaTenDigits(normalized)
        val isBlockedByUser = userBlockedNumbers.any { saved ->
            val savedNorm = normalize(saved)
            val savedDigits = savedNorm.filter { it.isDigit() }
            val savedCanonical10 = canonicalIndiaTenDigits(savedNorm)
            normalized == savedNorm ||
                (digitsOnly.isNotEmpty() && digitsOnly == savedDigits) ||
                (incomingCanonical10 != null && incomingCanonical10 == savedCanonical10)
        }
        if (isBlockedByUser) {
            return CallerVerificationResult(
                rawNumber = rawNumber,
                normalizedNumber = normalized,
                callerType = CallerType.USER_BLOCKED,
                riskLevel = RiskLevel.CRITICAL,
                headline = "Blocked Scam / Spam Number",
                explanation = "You previously marked this number as blocked in Cybme.",
                advice = listOf("Call will be silently rejected when Cybme Call Screening is active.")
            )
        }

        // 2. Verified Official Indian Helpline lookup
        val matchedHelpline = verifiedHelplines.firstOrNull { helpline ->
            val hDigits = helpline.phone.filter { it.isDigit() }
            hDigits.isNotEmpty() && (digitsOnly == hDigits || digitsOnly.endsWith(hDigits) && hDigits.length >= 8)
        }
        if (matchedHelpline != null) {
            return CallerVerificationResult(
                rawNumber = rawNumber,
                normalizedNumber = normalized,
                callerType = CallerType.VERIFIED_HELPLINE,
                riskLevel = RiskLevel.SAFE,
                headline = "Verified Official Helpline: ${matchedHelpline.name}",
                explanation = matchedHelpline.note,
                advice = listOf("Official website: ${matchedHelpline.officialWebsite}"),
                matchedHelpline = matchedHelpline
            )
        }

        // 3. TRAI 1600 / 1601 Regulated BFSI & Govt Service Call Series
        val indiaStripped = stripIndiaCountryCode(normalized)
        if (indiaStripped.startsWith("1600") || indiaStripped.startsWith("1601")) {
            return CallerVerificationResult(
                rawNumber = rawNumber,
                normalizedNumber = normalized,
                callerType = CallerType.TRAI_1600_BFSI,
                riskLevel = RiskLevel.SAFE,
                headline = "TRAI 1600/1601 Verified Regulated Banking / Govt Series",
                explanation = "Under TRAI rules, the 1600/1601 numbering series is reserved exclusively for RBI/SEBI/IRDAI-regulated banks, financial institutions, and government service calls.",
                advice = listOf(
                    "This numbering range is reserved for legitimate service calls, though you should STILL never share OTPs, UPI PINs, or CVV."
                )
            )
        }

        // 4. TRAI 140 Registered Telemarketer Series
        if (indiaStripped.startsWith("140") && indiaStripped.length >= 10) {
            return CallerVerificationResult(
                rawNumber = rawNumber,
                normalizedNumber = normalized,
                callerType = CallerType.TRAI_140_TELEMARKETER,
                riskLevel = RiskLevel.CAUTION,
                headline = "TRAI 140 Promotional Telemarketer",
                explanation = "The 140 prefix is assigned to registered promotional/sales telemarketers (credit cards, loans, insurance pitches).",
                advice = listOf(
                    "Safe to ignore if you do not want promotional offers.",
                    "Activate DND by sending 'START 0' to 1909."
                )
            )
        }

        // 5. High-risk foreign / VoIP prefixes
        val internationalPrefix = highRiskInternationalPrefixes.entries.firstOrNull { (prefix, _) ->
            normalized.startsWith(prefix) || normalized.startsWith("00${prefix.removePrefix("+")}")
        }
        if (internationalPrefix != null) {
            return CallerVerificationResult(
                rawNumber = rawNumber,
                normalizedNumber = normalized,
                callerType = CallerType.HIGH_RISK_FOREIGN_VOIP,
                riskLevel = RiskLevel.HIGH_RISK,
                headline = "High-Risk Foreign / Scam-Syndicate Prefix (${internationalPrefix.key})",
                explanation = internationalPrefix.value,
                advice = listOf(
                    "DO NOT answer unknown video/voice calls from this prefix.",
                    "Indian Police, CBI, TRAI, and banks NEVER call from international numbers.",
                    "Block and report on Sanchar Saathi (Chakshu)."
                )
            )
        }

        // 6. Other non-Indian international numbers
        if (normalized.startsWith("+") && !normalized.startsWith("+91")) {
            return CallerVerificationResult(
                rawNumber = rawNumber,
                normalizedNumber = normalized,
                callerType = CallerType.HIGH_RISK_FOREIGN_VOIP,
                riskLevel = RiskLevel.CAUTION,
                headline = "Unrecognized International Caller",
                explanation = "Call originates outside India (+91). Scammers often use foreign VoIP numbers for Digital Arrest, customs parcel, or part-time job traps.",
                advice = listOf(
                    "Ignore unless you are expecting an international call from a known contact.",
                    "Never share OTPs or transfer funds on an international call."
                )
            )
        }

        // 7. Standard 10-digit Indian mobile number
        if (indiaStripped.length == 10 && indiaStripped.first() in '6'..'9') {
            return CallerVerificationResult(
                rawNumber = rawNumber,
                normalizedNumber = normalized,
                callerType = CallerType.INDIAN_PERSONAL_MOBILE,
                riskLevel = RiskLevel.CAUTION,
                headline = "10-Digit Personal Mobile Number (Not a Verified Bank/Govt Line)",
                explanation = "This is an ordinary 10-digit mobile number. If the caller claims to be from your Bank, RBI, CBI, Police, Customs, or TRAI — treat it as a SCAM! Genuine bank service calls use the TRAI 1600 series.",
                advice = listOf(
                    "If they claim to be bank support or police, hang up and verify via Cybme's Verified Helpline Directory.",
                    "Never install AnyDesk/TeamViewer or dial *401* codes at a caller's request."
                )
            )
        }

        return CallerVerificationResult(
            rawNumber = rawNumber,
            normalizedNumber = normalized,
            callerType = CallerType.UNKNOWN,
            riskLevel = RiskLevel.CAUTION,
            headline = "Unverified Caller Number",
            explanation = "Could not match a verified TRAI institutional prefix or official helpline.",
            advice = listOf("Be cautious with unknown callers asking for urgent payments or personal data.")
        )
    }

    private fun stripIndiaCountryCode(normalized: String): String {
        val digits = normalized.filter { it.isDigit() }
        return when {
            digits.startsWith("91") && digits.length >= 12 -> digits.removePrefix("91")
            digits.startsWith("0") && digits.length >= 11 -> digits.removePrefix("0")
            else -> digits
        }
    }

    private fun canonicalIndiaTenDigits(normalized: String): String? {
        val stripped = stripIndiaCountryCode(normalized)
        return if (stripped.length == 10 && stripped.first() in '6'..'9') stripped else null
    }
}
