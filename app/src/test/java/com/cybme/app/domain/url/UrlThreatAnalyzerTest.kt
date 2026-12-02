package com.cybme.app.domain.url

import com.cybme.app.domain.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlThreatAnalyzerTest {

    private val analyzer = UrlThreatAnalyzer()

    @Test
    fun catchesIndianBankBrandImpersonationAndAbuseTld() {
        val result = analyzer.analyze("https://sbi-kyc-update.xyz/login/pan-verify")
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
        assertTrue(result.riskScore >= 70)
    }

    @Test
    fun catchesPunycodeHomographAttack() {
        val result = analyzer.analyze("https://xn--hdfcbnk-9za.com/netbanking")
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
    }

    @Test
    fun catchesAtSignAuthorityDeception() {
        val result = analyzer.analyze("https://sbi.co.in@evil-phish.top/update")
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
    }

    @Test
    fun catchesBlocklistedAndNewlyRegisteredDomain() {
        val result = analyzer.analyze(
            rawUrl = "https://indiapost-delivery-fee.top/track",
            domainAgeDays = 4,
            blockedDomains = setOf("indiapost-delivery-fee.top")
        )
        assertTrue(result.matchedBlocklist)
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
    }

    @Test
    fun trustsOfficialVerifiedIndianBankWebsite() {
        val result = analyzer.analyze("https://www.sbi.co.in")
        assertEquals(RiskLevel.SAFE, result.riskLevel)
        assertEquals("sbi.co.in", result.domain)
    }
}
