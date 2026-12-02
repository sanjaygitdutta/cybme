package com.cybme.app.domain.breach

import com.cybme.app.domain.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class HibpKAnonymityEngineTest {

    private val engine = HibpKAnonymityEngine()

    @Test
    fun splitsSha1CorrectlyForKAnonymity() {
        // Known SHA-1 of "password" = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        val (prefix5, suffix) = engine.splitForKAnonymity("password")
        assertEquals("5BAA6", prefix5)
        assertEquals("1E4C9B93F3F0682250B6CF8331B7EE68FD8", suffix)
    }

    @Test
    fun parsesHibpRangeBodyForExactBreachCount() {
        val (_, suffix) = engine.splitForKAnonymity("password")
        val mockResponse = """
            0018A45C4D1DEF81644B54AB7F969B88D65:1
            1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824
            FFFFFF223344556677889900AABBCCDDEEF:0
        """.trimIndent()

        val count = engine.parseRangeResponse(suffix, mockResponse)
        assertEquals(9545824, count)

        val evaluated = engine.evaluatePassword("password", count)
        assertTrue(evaluated.isPwned)
        assertEquals(RiskLevel.CRITICAL, evaluated.riskLevel)
    }

    @Test
    fun generatesStrongPasswordPassingAllCriteria() {
        val generated = engine.generateStrongPassword(16)
        assertEquals(16, generated.length)
        val evaluated = engine.evaluatePassword(generated, breachCount = 0)
        assertEquals(RiskLevel.SAFE, evaluated.riskLevel)
        assertTrue(evaluated.strengthScore >= 80)
    }
}
