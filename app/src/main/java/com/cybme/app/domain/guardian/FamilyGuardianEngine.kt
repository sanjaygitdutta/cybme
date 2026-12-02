package com.cybme.app.domain.guardian

import java.net.URLEncoder

data class FamilyGuardianProfile(
    val guardianName: String = "",
    val guardianPhone: String = "",
    val verbalSafeWord: String = ""
) {
    val isConfigured: Boolean
        get() = guardianName.isNotBlank() && guardianPhone.filter { it.isDigit() }.length >= 10
}

/**
 * Store-safe Family Shield / Guardian Mode & AI Voice-Cloning Verbal Safe-Word Engine.
 * Generates instant pre-filled WhatsApp / SMS alert messages when an elderly parent or family member
 * encounters a CRITICAL scam, UPI mandate trap, malicious APK, or live screen-sharing trap.
 */
object FamilyGuardianEngine {

    fun normalizeIndiaWhatsAppDigits(rawPhone: String): String {
        val digits = rawPhone.filter { it.isDigit() }
        return when {
            digits.length == 10 -> "91$digits"
            digits.startsWith("0") && digits.length == 11 -> "91${digits.removePrefix("0")}"
            else -> digits
        }
    }

    fun buildAlertMessage(
        guardianName: String,
        threatType: String,
        threatSummary: String
    ): String {
        val greeting = if (guardianName.isNotBlank()) "Hi $guardianName, " else ""
        return "${greeting}URGENT CYBME GUARDIAN ALERT: I just ran into a high-risk [$threatType] threat ($threatSummary). Please call me immediately to verify before I transfer money, share an OTP, or install anything!"
    }

    fun buildWhatsAppUrl(phone: String, message: String): String {
        val digits = normalizeIndiaWhatsAppDigits(phone)
        val encoded = URLEncoder.encode(message, "UTF-8")
        return "https://wa.me/$digits?text=$encoded"
    }

    fun voiceCloningDefenseTips(safeWord: String): List<String> = buildList {
        if (safeWord.isNotBlank()) {
            add("Your Family Safe-Word is set. If someone calls sounding like a relative in an accident/arrest asking for urgent money, hang up or ask for your secret word first!")
        } else {
            add("Set a secret verbal Safe-Word with your family today. AI voice cloning needs only 3 seconds of audio from Instagram/WhatsApp status to mimic a loved one's voice.")
        }
        add("Never send money via UPI on an emotional panic call without calling the family member back on their saved number.")
    }
}
