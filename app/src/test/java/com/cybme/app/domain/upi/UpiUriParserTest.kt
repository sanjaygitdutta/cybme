package com.cybme.app.domain.upi

import com.cybme.app.domain.model.QrPayloadKind
import com.cybme.app.domain.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UpiUriParserTest {

    private val parser = UpiUriParser()

    @Test
    fun detectsRefundReceiveMoneyScamQrAsCritical() {
        val result = parser.parseAndAnalyze(
            "upi://pay?pa=cashback.refund@ybl&pn=PhonePe%20Cashback&am=4999&tn=Receive%20Refund"
        )
        assertEquals(QrPayloadKind.UPI_PAY, result.kind)
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
        assertEquals("cashback.refund@ybl", result.payeeVpa)
        assertEquals("4999", result.amount)
    }

    @Test
    fun detectsUpiAutoPayMandateTrap() {
        val result = parser.parseAndAnalyze(
            "upi://mandate?pa=quickloan@okaxis&pn=FastCash&am=15000&recur=MONTHLY&validityend=31122027"
        )
        assertEquals(QrPayloadKind.UPI_MANDATE, result.kind)
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
        assertEquals("MONTHLY", result.mandateFrequency)
    }

    @Test
    fun blocksDirectApkDownloadQrCode() {
        val result = parser.parseAndAnalyze("https://rto-challan-apk.online/download/eChallan.apk")
        assertEquals(QrPayloadKind.APK_DOWNLOAD, result.kind)
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
    }

    @Test
    fun blocksUssdCallForwardingQrTrap() {
        val result = parser.parseAndAnalyze("tel:*401*9876543210")
        assertEquals(QrPayloadKind.USSD_CALL_FORWARD, result.kind)
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
    }

    @Test
    fun flagsOpenPublicWifiQrAsHighRisk() {
        val result = parser.parseAndAnalyze("WIFI:T:nopass;S:FreeAirportWiFi;;")
        assertEquals(QrPayloadKind.WIFI_CONFIG, result.kind)
        assertEquals(RiskLevel.HIGH_RISK, result.riskLevel)
        assertEquals("FreeAirportWiFi", result.wifiSsid)
    }

    @Test
    fun allowsSignedVerifiedMerchantUpiQrAsSafe() {
        val result = parser.parseAndAnalyze(
            "upi://pay?pa=sharmageneral@icici&pn=Sharma%20General%20Store&mc=5411&sign=MEUCIQDfakeSig"
        )
        assertEquals(QrPayloadKind.UPI_PAY, result.kind)
        assertEquals(RiskLevel.SAFE, result.riskLevel)
        assertTrue(result.isSignedQr)
    }
}
