package com.cybme.app.domain.scam

import com.cybme.app.domain.model.DigitalArrestTriageInput
import com.cybme.app.domain.model.FinancialFraudType
import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.domain.model.TraiHeaderType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ScamMessageAndFinancialTest {

    private val scamAnalyzer = ScamMessageAnalyzer()
    private val financialAnalyzer = FinancialFraudAnalyzer()
    private val triageEngine = DigitalArrestTriageEngine()

    @Test
    fun detectsDigitalArrestImpersonationMessage() {
        val res = scamAnalyzer.analyze(
            messageText = "URGENT CBI Cyber Cell digital arrest warrant issued for illegal FedEx parcel. Stay on Skype video call and do not tell anyone.",
            senderHeader = "+85598765432"
        )
        assertEquals(RiskLevel.CRITICAL, res.riskLevel)
    }

    @Test
    fun detectsTenDigitBankKycSmishing() {
        val res = scamAnalyzer.analyze(
            messageText = "Dear SBI user your KYC expired today. Account will be blocked in 2 hours. Update PAN: https://sbi-kyc-update.xyz",
            senderHeader = "+919811223344"
        )
        assertEquals(TraiHeaderType.PERSONAL_10_DIGIT, res.traiHeaderType)
        assertEquals(RiskLevel.CRITICAL, res.riskLevel)
    }

    @Test
    fun recognizesGenuineTraiTransactionalOtpWithoutFalsePositive() {
        val res = scamAnalyzer.analyze(
            messageText = "Your OTP for HDFC NetBanking login is 482910. Valid for 5 mins. Do not share with anyone.",
            senderHeader = "VM-HDFCBN-T"
        )
        assertEquals(TraiHeaderType.TRANSACTIONAL, res.traiHeaderType)
        assertEquals(RiskLevel.SAFE, res.riskLevel)
    }

    @Test
    fun detectsCallForwardingOtpTheftMessage() {
        val res = scamAnalyzer.analyze("To confirm delivery please dial *401*9876543210 immediately.")
        assertEquals(RiskLevel.CRITICAL, res.riskLevel)
    }

    @Test
    fun detectsTelegramPartTimeTaskScam() {
        val res = financialAnalyzer.analyze(
            "Part-time job work from home: Like YouTube videos & earn ₹5000 daily. Join Telegram mentor for prepaid merchant task and deposit."
        )
        assertEquals(FinancialFraudType.PART_TIME_TASK, res.primaryFraudType)
        assertEquals(RiskLevel.CRITICAL, res.riskLevel)
    }

    @Test
    fun detectsFakeTradingGroupScam() {
        val res = financialAnalyzer.analyze(
            "Join our VIP trading group on Telegram for guaranteed profit 200% profit in upper circuit IPO allotment quota. Deposit into institutional account."
        )
        assertEquals(FinancialFraudType.FAKE_TRADING_CRYPTO, res.primaryFraudType)
        assertEquals(RiskLevel.CRITICAL, res.riskLevel)
    }

    @Test
    fun detectsPredatoryExtortionLoanScam() {
        val res = financialAnalyzer.analyze(
            "7 day loan instant loan no cibil! Pay 30% processing fee or morphed photo will be sent to your contacts."
        )
        assertEquals(FinancialFraudType.PREDATORY_LOAN, res.primaryFraudType)
        assertEquals(RiskLevel.CRITICAL, res.riskLevel)
    }

    @Test
    fun confirmsDigitalArrestInInteractiveTriage() {
        val result = triageEngine.evaluate(
            DigitalArrestTriageInput(
                claimsPoliceCbiCustomsTrai = true,
                keptOnVideoOrVoiceCall = true,
                demandsMoneyTransferOrVerificationAccount = true,
                asksForOtpOrScreenShareApp = false,
                calledFromTenDigitOrForeignNumber = true,
                threatensImmediateArrestOrSecrecy = true
            )
        )
        assertTrue(result.isConfirmedScam)
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
    }

    @Test
    fun detectsRegionalIndianLanguageScamsAndReturnsHindiAdviceWhenEnabled() {
        val hindiKyc = scamAnalyzer.analyze(
            messageText = "चेतावनी: आपका बैंक खाता बंद हो जाएगा। केवाईसी तुरंत अपडेट करें।",
            senderHeader = "+919822110099",
            preferHindiAdvice = true
        )
        assertEquals(RiskLevel.CRITICAL, hindiKyc.riskLevel)
        assertTrue(hindiKyc.headline.contains("सावधान"))

        val tamilDigitalArrest = scamAnalyzer.analyze("உடனடியாக சிபிஐ டிஜிட்டல் கைது வாரண்ட்")
        assertEquals(RiskLevel.CRITICAL, tamilDigitalArrest.riskLevel)

        val teluguKyc = scamAnalyzer.analyze("మీ బ్యాంక్ ఖాతా బ్లాక్ అవుతుంది వెంటనే కేవైసీ అప్డేట్ చేయండి", senderHeader = "9876543210")
        assertEquals(RiskLevel.CRITICAL, teluguKyc.riskLevel)

        val bengaliArrest = scamAnalyzer.analyze("পুলিশ ডিজিটাল অ্যারেস্ট ওয়ারেন্ট অবিলম্বে কল করুন")
        assertEquals(RiskLevel.CRITICAL, bengaliArrest.riskLevel)

        val kannadaArrest = scamAnalyzer.analyze("ಪೊಲೀಸ್ ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್ ಬಂಧನ ವಾರಂಟ್ ತಕ್ಷಣ")
        assertEquals(RiskLevel.CRITICAL, kannadaArrest.riskLevel)
    }
}
