package com.cybme.app.domain.telecom

import com.cybme.app.domain.model.CallerType
import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.domain.model.VerifiedHelpline
import org.junit.Assert.assertEquals
import org.junit.Test

class TraiNumberClassifierTest {

    private val classifier = TraiNumberClassifier()

    @Test
    fun identifiesTrai1600RegulatedBfsiSeriesAsSafe() {
        val res = classifier.classify("1600112233")
        assertEquals(CallerType.TRAI_1600_BFSI, res.callerType)
        assertEquals(RiskLevel.SAFE, res.riskLevel)
    }

    @Test
    fun identifiesTrai140Telemarketer() {
        val res = classifier.classify("+91 1409876543")
        assertEquals(CallerType.TRAI_140_TELEMARKETER, res.callerType)
        assertEquals(RiskLevel.CAUTION, res.riskLevel)
    }

    @Test
    fun flagsHighRiskForeignVoipScamPrefix() {
        val res = classifier.classify("+85598765432")
        assertEquals(CallerType.HIGH_RISK_FOREIGN_VOIP, res.callerType)
        assertEquals(RiskLevel.HIGH_RISK, res.riskLevel)
    }

    @Test
    fun blocksUssdCallForwardingCode() {
        val res = classifier.classify("*401*9876543210")
        assertEquals(CallerType.USSD_CALL_FORWARD, res.callerType)
        assertEquals(RiskLevel.CRITICAL, res.riskLevel)
    }

    @Test
    fun matchesVerifiedOfficialHelpline() {
        val sbi = VerifiedHelpline("sbi", "State Bank of India", "Banks", "18001234", "https://sbi.co.in", "Official")
        val res = classifier.classify("1800-1234", verifiedHelplines = listOf(sbi))
        assertEquals(CallerType.VERIFIED_HELPLINE, res.callerType)
        assertEquals(RiskLevel.SAFE, res.riskLevel)
    }

    @Test
    fun blocksIncomingPlus91CallWhenUserBlockedTenDigitNumber() {
        val blocked = setOf("9876543210")
        val res1 = classifier.classify("+919876543210", userBlockedNumbers = blocked)
        val res2 = classifier.classify("09876543210", userBlockedNumbers = blocked)
        val res3 = classifier.classify("+91 98765-43210", userBlockedNumbers = blocked)

        assertEquals(CallerType.USER_BLOCKED, res1.callerType)
        assertEquals(CallerType.USER_BLOCKED, res2.callerType)
        assertEquals(CallerType.USER_BLOCKED, res3.callerType)
    }
}
