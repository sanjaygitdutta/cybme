package com.cybme.app.domain.device

import com.cybme.app.domain.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkAndWifiEvaluatorsTest {

    private val apkEvaluator = ApkRiskEvaluator()
    private val wifiEvaluator = WifiSecurityEvaluator()

    @Test
    fun detectsBankingTrojanOtpAndAccessibilityApkAsCritical() {
        val report = apkEvaluator.evaluate(
            fileName = "RTO_eChallan_Pay.apk",
            packageName = "com.fake.challan",
            appLabel = "Parivahan eChallan",
            versionName = "1.0",
            sha256 = "abcdef123456",
            requestedPermissions = listOf(
                "android.permission.RECEIVE_SMS",
                "android.permission.READ_SMS",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.RECEIVE_BOOT_COMPLETED"
            )
        )
        assertEquals(RiskLevel.CRITICAL, report.riskLevel)
        assertTrue(report.riskScore >= 80)
    }

    @Test
    fun detectsPredatoryExtortionLoanAppPermissionCombo() {
        val report = apkEvaluator.evaluate(
            fileName = "InstantCashLoan.apk",
            packageName = "com.instant.cash7day",
            appLabel = "Quick Cash Loan",
            versionName = "2.1",
            sha256 = "11223344",
            requestedPermissions = listOf(
                "android.permission.READ_CONTACTS",
                "android.permission.READ_CALL_LOG",
                "android.permission.READ_MEDIA_IMAGES"
            )
        )
        assertEquals(RiskLevel.CRITICAL, report.riskLevel)
    }

    @Test
    fun flagsConfirmedMalwareBazaarHashMatch() {
        val report = apkEvaluator.evaluate(
            fileName = "update.apk",
            packageName = "com.test.app",
            appLabel = "System Update",
            versionName = "1.0",
            sha256 = "deadbeef",
            requestedPermissions = emptyList(),
            malwareBazaarMatched = true,
            malwareFamily = "Android.SpyNote.RAT"
        )
        assertEquals(RiskLevel.CRITICAL, report.riskLevel)
        assertEquals(100, report.riskScore)
    }

    @Test
    fun detectsOpenPublicWifiWithProxyAndFailedTlsAsCriticalMitm() {
        val report = wifiEvaluator.evaluate(
            isConnected = true,
            isWifi = true,
            ssid = "Free_Station_WiFi",
            securityTypeLabel = "OPEN (Unencrypted)",
            isEncrypted = false,
            isWeakLegacyCipher = false,
            isCaptivePortal = true,
            hasHttpProxy = true,
            proxyAddress = "10.0.0.1:8080",
            isPrivateDnsActive = false,
            privateDnsHost = null,
            isVpnActive = false,
            tlsProbePassed = false,
            tlsProbeDetail = "Unexpected TLS certificate subject"
        )
        assertEquals(RiskLevel.CRITICAL, report.riskLevel)
        assertEquals(100, report.riskScore)
    }

    @Test
    fun evaluatesEncryptedWpa3WithPrivateDnsAsSafe() {
        val report = wifiEvaluator.evaluate(
            isConnected = true,
            isWifi = true,
            ssid = "HomeFiber_5G",
            securityTypeLabel = "WPA3-SAE (Strong)",
            isEncrypted = true,
            isWeakLegacyCipher = false,
            isCaptivePortal = false,
            hasHttpProxy = false,
            proxyAddress = null,
            isPrivateDnsActive = true,
            privateDnsHost = "dns.quad9.net",
            isVpnActive = false,
            tlsProbePassed = true,
            tlsProbeDetail = "Verified clean TLS handshake"
        )
        assertEquals(RiskLevel.SAFE, report.riskLevel)
        assertEquals(0, report.riskScore)
    }

    @Test
    fun neverFalselyMarksUnverifiedOsWifiCipherAsSafe() {
        val report = wifiEvaluator.evaluate(
            isConnected = true,
            isWifi = true,
            ssid = "Connected Wi-Fi",
            securityTypeLabel = "Unverified by OS (Check Wi-Fi Padlock)",
            isEncrypted = true,
            isSecurityUnverifiedByOs = true,
            isWeakLegacyCipher = false,
            isCaptivePortal = false,
            hasHttpProxy = false,
            proxyAddress = null,
            isPrivateDnsActive = true,
            privateDnsHost = "dns.quad9.net",
            isVpnActive = false,
            tlsProbePassed = true,
            tlsProbeDetail = "Verified clean TLS handshake"
        )
        assertEquals(RiskLevel.CAUTION, report.riskLevel)
    }
}
