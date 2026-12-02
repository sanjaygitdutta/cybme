package com.cybme.app.domain.breach

import com.cybme.app.domain.model.PasswordCheckResult
import com.cybme.app.domain.model.RiskLevel
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale

/**
 * Zero-Knowledge k-Anonymity engine for HIBP Pwned Passwords API + Password Strength & Generator.
 * Only the first 5 characters of SHA-1(password) ever leave the phone; full password stays local.
 */
class HibpKAnonymityEngine {

    fun sha1UpperHex(password: String): String {
        val digest = MessageDigest.getInstance("SHA-1").digest(password.toByteArray(Charsets.UTF_8))
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            sb.append(String.format(Locale.ROOT, "%02X", b))
        }
        return sb.toString()
    }

    fun splitForKAnonymity(password: String): Pair<String, String> {
        val full = sha1UpperHex(password)
        return full.substring(0, 5) to full.substring(5)
    }

    fun parseRangeResponse(suffixUpper: String, rangeResponseBody: String): Int {
        val target = suffixUpper.uppercase(Locale.ROOT)
        rangeResponseBody.lineSequence().forEach { line ->
            val trimmed = line.trim()
            val idx = trimmed.indexOf(':')
            if (idx > 0) {
                val hashSuffix = trimmed.substring(0, idx).uppercase(Locale.ROOT)
                if (hashSuffix == target) {
                    return trimmed.substring(idx + 1).trim().toIntOrNull() ?: 0
                }
            }
        }
        return 0
    }

    fun evaluatePassword(
        password: String,
        breachCount: Int,
        lookupError: String? = null
    ): PasswordCheckResult {
        val suggestions = mutableListOf<String>()
        var strength = 0

        if (password.length >= 12) {
            strength += 35
        } else if (password.length >= 8) {
            strength += 20
            suggestions += "Use at least 12–16 characters (a 4-word passphrase is easy to remember and hard to crack)."
        } else {
            suggestions += "Password is too short — increase to at least 12 characters."
        }

        if (password.any { it.isLowerCase() }) strength += 15 else suggestions += "Add lowercase letters."
        if (password.any { it.isUpperCase() }) strength += 15 else suggestions += "Add uppercase letters."
        if (password.any { it.isDigit() }) strength += 15 else suggestions += "Add numbers."
        if (password.any { !it.isLetterOrDigit() }) strength += 20 else suggestions += "Add special symbols (!@#\$%)."

        val commonWeak = setOf("123456", "password", "qwerty", "12345678", "india123", "admin123", "welcome123")
        if (password.lowercase(Locale.ROOT) in commonWeak) {
            strength = 5
            suggestions.add(0, "This is one of the most guessed passwords worldwide — replace immediately.")
        }

        val cappedStrength = strength.coerceIn(0, 100)
        val strengthLabel = when {
            cappedStrength >= 80 -> "Strong"
            cappedStrength >= 55 -> "Moderate"
            cappedStrength >= 30 -> "Weak"
            else -> "Very Weak"
        }

        val isPwned = breachCount > 0
        if (isPwned) {
            suggestions.add(
                0,
                "COMPROMISED: This password appeared in $breachCount known data breaches! Change it everywhere you used it and enable 2FA/Passkeys."
            )
        } else if (lookupError == null) {
            suggestions.add(
                0,
                "Good news: Not found in HIBP's leaked password database. Never reuse the same password across banking, email, and shopping sites."
            )
        }

        val riskLevel = when {
            breachCount >= 10 || (isPwned && cappedStrength < 60) -> RiskLevel.CRITICAL
            isPwned || cappedStrength < 35 -> RiskLevel.HIGH_RISK
            cappedStrength < 70 -> RiskLevel.CAUTION
            else -> RiskLevel.SAFE
        }

        return PasswordCheckResult(
            breachCount = breachCount,
            isPwned = isPwned,
            strengthScore = cappedStrength,
            strengthLabel = strengthLabel,
            riskLevel = riskLevel,
            suggestions = suggestions,
            lookupError = lookupError
        )
    }

    fun generateStrongPassword(length: Int = 16): String {
        val lower = "abcdefghijkmnopqrstuvwxyz"
        val upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
        val digits = "23456789"
        val symbols = "@#\$%&*!?"
        val all = lower + upper + digits + symbols
        val rng = SecureRandom()

        val chars = mutableListOf(
            lower[rng.nextInt(lower.length)],
            upper[rng.nextInt(upper.length)],
            digits[rng.nextInt(digits.length)],
            symbols[rng.nextInt(symbols.length)]
        )
        repeat((length - chars.size).coerceAtLeast(8)) {
            chars += all[rng.nextInt(all.length)]
        }
        chars.shuffle(rng)
        return chars.joinToString("")
    }

    fun buildBreachRemediationSteps(exposedDataClasses: Set<String>): List<String> {
        val lowerClasses = exposedDataClasses.map { it.lowercase(Locale.ROOT) }
        return buildList {
            add("Change your email password immediately and ensure every banking/UPI/shopping account uses a UNIQUE password.")
            add("Turn on App-Based 2FA (Google Authenticator / Passkey) instead of SMS OTP wherever supported.")
            if (lowerClasses.any { it.contains("phone") || it.contains("mobile") || it.contains("sms") }) {
                add("Phone number leaked: Expect targeted vishing/Digital Arrest calls. Enable Cybme Call Screening and ask your carrier about SIM-swap lock.")
            }
            if (lowerClasses.any { it.contains("pan") || it.contains("aadhaar") || it.contains("credit") || it.contains("financial") }) {
                add("Financial/ID data leaked: Lock Aadhaar biometrics via mAadhaar and check your CIBIL/Experian credit report for unauthorized loans.")
            }
            add("Open WhatsApp → Linked Devices and log out any unfamiliar sessions immediately.")
        }
    }
}
