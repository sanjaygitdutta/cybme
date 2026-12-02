package com.cybme.app.domain.privacy

/**
 * DPDP-compliant on-device PII Redactor.
 * Masks sensitive Indian & personal identifiers (Aadhaar, PAN, phone numbers, card/account numbers,
 * emails, OTPs, and UPI VPAs) BEFORE any message text is ever sent to an optional external AI classifier.
 */
object PiiRedactor {

    private val emailRegex = Regex("""[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}""")
    private val upiVpaRegex = Regex("""\b[a-zA-Z0-9._-]{2,}@(ybl|ibl|axl|okaxis|okhdfcbank|okicici|oksbi|paytm|ptyes|ptaxis|pthdfc|ptsbi|apl|upi|icici|sbi|hdfcbank)\b""", RegexOption.IGNORE_CASE)
    private val panRegex = Regex("""\b[A-Z]{5}\d{4}[A-Z]\b""")
    private val cardOrAccountRegex = Regex("""(?<!\d)(?:\d[\s-]?){13,19}(?!\d)""")
    private val prefixedIndiaPhoneRegex = Regex("""(?<!\d)\+91[\s-]?[6-9]\d{9}(?!\d)""")
    private val aadhaarRegex = Regex("""(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)""")
    private val plainIndiaPhoneRegex = Regex("""(?<!\d)[6-9]\d{9}(?!\d)""")
    private val otpRegex = Regex("""(?i)\b(otp|code|pin)\s*(?:is|:|-)?\s*(\d{4,8})\b""")

    fun redact(rawText: String): String {
        var sanitized = rawText
        sanitized = emailRegex.replace(sanitized, "[EMAIL_REDACTED]")
        sanitized = upiVpaRegex.replace(sanitized, "[UPI_VPA_REDACTED]")
        sanitized = panRegex.replace(sanitized, "[PAN_REDACTED]")
        sanitized = cardOrAccountRegex.replace(sanitized, "[ACCOUNT_OR_CARD_REDACTED]")
        // Redact explicit +91 Indian numbers BEFORE 12-digit Aadhaar regex so +919876543210 is never misclassified
        sanitized = prefixedIndiaPhoneRegex.replace(sanitized, "[PHONE_REDACTED]")
        sanitized = aadhaarRegex.replace(sanitized, "[AADHAAR_REDACTED]")
        sanitized = plainIndiaPhoneRegex.replace(sanitized, "[PHONE_REDACTED]")
        sanitized = otpRegex.replace(sanitized) { match ->
            "${match.groupValues[1]} [OTP_REDACTED]"
        }
        return sanitized
    }
}
