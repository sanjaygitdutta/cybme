package com.cybme.app.domain.privacy

import com.cybme.app.domain.device.KillChainGuardEvaluator
import com.cybme.app.domain.guardian.FamilyGuardianEngine
import com.cybme.app.domain.guardian.FamilyGuardianProfile
import com.cybme.app.domain.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PiiRedactorGuardianAndKillChainTest {

    @Test
    fun redactsAllSensitiveIndianIdentifiersBeforeOptionalAiCall() {
        val raw = "Hi test.user@gmail.com, your PAN ABCDE1234F, Aadhaar 2345 6789 0123, phone +919876543210, VPA rohan@oksbi, card 4111 2222 3333 4444, OTP is 482910"
        val redacted = PiiRedactor.redact(raw)

        assertFalse(redacted.contains("test.user@gmail.com"))
        assertFalse(redacted.contains("ABCDE1234F"))
        assertFalse(redacted.contains("2345 6789 0123"))
        assertFalse(redacted.contains("9876543210"))
        assertFalse(redacted.contains("rohan@oksbi"))
        assertFalse(redacted.contains("4111 2222 3333 4444"))
        assertFalse(redacted.contains("482910"))

        assertTrue(redacted.contains("[EMAIL_REDACTED]"))
        assertTrue(redacted.contains("[PAN_REDACTED]"))
        assertTrue(redacted.contains("[AADHAAR_REDACTED]"))
        assertTrue(redacted.contains("[PHONE_REDACTED]"))
        assertTrue(redacted.contains("[UPI_VPA_REDACTED]"))
        assertTrue(redacted.contains("[ACCOUNT_OR_CARD_REDACTED]"))
        assertTrue(redacted.contains("[OTP_REDACTED]"))
    }

    @Test
    fun formatsFamilyGuardianWhatsAppAlertForIndiaNumber() {
        val profile = FamilyGuardianProfile("Aarav", "9876543210", "BlueMango")
        assertTrue(profile.isConfigured)
        assertEquals("919876543210", FamilyGuardianEngine.normalizeIndiaWhatsAppDigits(profile.guardianPhone))

        val msg = FamilyGuardianEngine.buildAlertMessage("Aarav", "Digital Arrest", "CBI Scam")
        val url = FamilyGuardianEngine.buildWhatsAppUrl(profile.guardianPhone, msg)
        assertTrue(url.startsWith("https://wa.me/919876543210?text="))
        assertTrue(msg.contains("Aarav"))
        assertTrue(msg.contains("Digital Arrest"))
    }

    @Test
    fun triggersCriticalKillChainWhenCallAndScreenShareActiveTogether() {
        val evaluator = KillChainGuardEvaluator()

        val critical = evaluator.evaluate(
            isCallActive = true,
            activeExternalOrVirtualDisplays = 1,
            installedRemoteAccessAppsCount = 1
        )
        assertEquals(RiskLevel.CRITICAL, critical.riskLevel)

        val highRisk = evaluator.evaluate(
            isCallActive = true,
            activeExternalOrVirtualDisplays = 0,
            installedRemoteAccessAppsCount = 1
        )
        assertEquals(RiskLevel.HIGH_RISK, highRisk.riskLevel)

        val safe = evaluator.evaluate(
            isCallActive = false,
            activeExternalOrVirtualDisplays = 0,
            installedRemoteAccessAppsCount = 0
        )
        assertEquals(RiskLevel.SAFE, safe.riskLevel)
    }
}
