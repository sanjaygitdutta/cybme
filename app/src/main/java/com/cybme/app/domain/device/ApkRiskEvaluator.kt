package com.cybme.app.domain.device

import com.cybme.app.domain.model.ApkRiskReport
import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.domain.model.ThreatCategory
import com.cybme.app.domain.model.ThreatFinding
import java.util.Locale

/**
 * Pure static & behavioral risk evaluator for sideloaded APKs (Threat #4: Malware/Trojans/RATs
 * and Threat #7: Predatory Extortion Loan Apps).
 */
class ApkRiskEvaluator {

    private val smsPermissions = setOf(
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS"
    )

    private val overlayOrAccessibility = setOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.SYSTEM_ALERT_WINDOW"
    )

    private val spywarePermissions = setOf(
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "android.permission.READ_CALL_LOG",
        "android.permission.PROCESS_OUTGOING_CALLS",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
        "android.permission.BIND_DEVICE_ADMIN"
    )

    private val extortionLoanPermissions = setOf(
        "android.permission.READ_CONTACTS",
        "android.permission.READ_CALL_LOG",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.READ_MEDIA_IMAGES"
    )

    private val highRiskLureFilenameKeywords = listOf(
        "challan", "rto", "parivahan", "kyc", "sbi", "hdfc", "icici", "axis",
        "pnb", "yono", "aadhaar", "pan", "epfo", "electricity", "bijli",
        "indiapost", "bluedart", "courier", "wedding", "invitation", "shadi",
        "loan", "cash", "credit", "trading", "vip", "support", "customercare"
    )

    fun evaluate(
        fileName: String,
        packageName: String,
        appLabel: String,
        versionName: String,
        sha256: String,
        requestedPermissions: List<String>,
        malwareBazaarMatched: Boolean = false,
        malwareFamily: String? = null
    ): ApkRiskReport {
        val perms = requestedPermissions.toSet()
        val findings = mutableListOf<ThreatFinding>()
        var score = 0

        // 1. Confirmed Open Threat Intelligence / Stalkerware / MalwareBazaar Match
        if (malwareBazaarMatched) {
            score += 100
            findings += ThreatFinding(
                title = "CONFIRMED MALWARE / STALKERWARE (${malwareFamily ?: "Known Android Threat"})",
                detail = "This APK matches an active malware or stalkerware indicator in open threat intelligence (Coalition Against Stalkerware / MalwareBazaar).",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.MALWARE_APK
            )
        }

        // 2. Classic Indian Banking Trojan OTP-Stealer combo
        val hasSms = perms.any { it in smsPermissions }
        val hasAccessibilityOrOverlay = perms.any { it in overlayOrAccessibility }
        val canInstallPackages = "android.permission.REQUEST_INSTALL_PACKAGES" in perms
        val hasDeviceAdmin = "android.permission.BIND_DEVICE_ADMIN" in perms
        val hasBootComplete = "android.permission.RECEIVE_BOOT_COMPLETED" in perms

        if (hasSms && (hasAccessibilityOrOverlay || canInstallPackages || hasDeviceAdmin)) {
            score += 85
            findings += ThreatFinding(
                title = "Banking Trojan / OTP Stealer Permission Signature",
                detail = "Requests SMS access combined with Accessibility/Overlay/Install/Device-Admin control. This exact combination is used by sideloaded Indian banking trojans to silently steal OTPs and drain accounts.",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.MALWARE_APK
            )
        } else if (hasSms) {
            score += 55
            findings += ThreatFinding(
                title = "Reads or Intercepts SMS OTPs",
                detail = "This sideloaded APK requests SMS permissions (${perms.filter { it in smsPermissions }.joinToString(", ") { it.substringAfterLast('.') }}). Genuine utility/challan/wedding apps NEVER need SMS access.",
                severity = RiskLevel.HIGH_RISK,
                category = ThreatCategory.MALWARE_APK
            )
        }

        // 3. RAT / Screen Recording / Remote Control signature
        val hasScreenCapture = "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION" in perms ||
            "android.permission.PROJECT_MEDIA" in perms
        if (hasAccessibilityOrOverlay || hasScreenCapture || hasDeviceAdmin) {
            score += 55
            findings += ThreatFinding(
                title = "Remote Control / Screen-Capture Capability (RAT Risk)",
                detail = "Can draw fake login overlays, read screen content, capture your display, or block uninstallation.",
                severity = RiskLevel.HIGH_RISK,
                category = ThreatCategory.MALWARE_APK
            )
        }

        // 4. Predatory Extortion Loan App signature (Contacts + Gallery + Call Logs)
        val loanBlackmailHits = perms.filter { it in extortionLoanPermissions }
        if ("android.permission.READ_CONTACTS" in perms &&
            ("android.permission.READ_MEDIA_IMAGES" in perms || "android.permission.READ_EXTERNAL_STORAGE" in perms || "android.permission.READ_CALL_LOG" in perms)
        ) {
            score += 65
            findings += ThreatFinding(
                title = "Predatory Loan App / Blackmail Permission Pattern",
                detail = "Requests Contacts alongside Photos/Call Logs (${loanBlackmailHits.joinToString(", ") { it.substringAfterLast('.') }}). Illegal instant loan apps abuse these permissions to morph photos and harass your contacts.",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.FINANCIAL_FRAUD
            )
        }

        // 5. Spyware / Stalkerware surveillance cluster
        val spyHits = perms.filter { it in spywarePermissions }
        if (spyHits.size >= 3) {
            score += 50
            findings += ThreatFinding(
                title = "Surveillance / Spyware Permission Cluster (${spyHits.size} sensitive permissions)",
                detail = "Requests heavy background spying capabilities (${spyHits.take(4).joinToString(", ") { it.substringAfterLast('.') }}).",
                severity = RiskLevel.HIGH_RISK,
                category = ThreatCategory.MALWARE_APK
            )
        }

        // 6. High-risk social-engineering lure filename (RTO Challan, SBI KYC, Wedding Invite APK!)
        val lowerMeta = "$fileName $appLabel $packageName".lowercase(Locale.ROOT)
        val lureMatch = highRiskLureFilenameKeywords.firstOrNull { lowerMeta.contains(it) }
        if (lureMatch != null) {
            score += 35
            findings += ThreatFinding(
                title = "Suspicious Sideloaded Lure Name ('$lureMatch')",
                detail = "Sideloaded APKs named after '$lureMatch' (sent on WhatsApp/SMS) are among India's top banking malware vectors. Official banks, RTO, and couriers NEVER send APK files on WhatsApp.",
                severity = RiskLevel.HIGH_RISK,
                category = ThreatCategory.MALWARE_APK
            )
        }

        if (hasBootComplete && score > 0) {
            score += 10
            findings += ThreatFinding(
                title = "Auto-Starts After Device Reboot",
                detail = "Requests RECEIVE_BOOT_COMPLETED to remain persistent in the background.",
                severity = RiskLevel.CAUTION,
                category = ThreatCategory.MALWARE_APK
            )
        }

        // Baseline caution because ANY sideloaded APK bypasses Play Store review
        if (score == 0) {
            score = 15
            findings += ThreatFinding(
                title = "Sideloaded APK Outside Google Play",
                detail = "No high-risk trojan permission combinations or MalwareBazaar hash hits were found, but sideloaded apps still bypass Google Play Protect review.",
                severity = RiskLevel.CAUTION,
                category = ThreatCategory.MALWARE_APK
            )
        }

        val cappedScore = score.coerceIn(0, 100)
        val riskLevel = when {
            cappedScore >= 70 -> RiskLevel.CRITICAL
            cappedScore >= 40 -> RiskLevel.HIGH_RISK
            cappedScore >= 15 -> RiskLevel.CAUTION
            else -> RiskLevel.SAFE
        }

        val headline = when (riskLevel) {
            RiskLevel.CRITICAL -> "DO NOT INSTALL — MALWARE / TROJAN RISK!"
            RiskLevel.HIGH_RISK -> "High-Risk Sideloaded APK Detected"
            RiskLevel.CAUTION -> "Unverified Sideload — Install Only If You Trust the Source"
            RiskLevel.SAFE -> "Low Permission Risk"
        }

        val advice = when (riskLevel) {
            RiskLevel.CRITICAL, RiskLevel.HIGH_RISK -> listOf(
                "DELETE this APK file immediately — DO NOT install it.",
                "If you already installed it, turn ON Airplane Mode, uninstall it via Settings → Apps, and change banking/UPI passwords from another device.",
                "Disable 'Install unknown apps' for WhatsApp, Telegram, and Chrome."
            )
            else -> listOf(
                "Prefer installing apps directly from the official Google Play Store.",
                "Verify the developer's website before granting sensitive permissions."
            )
        }

        return ApkRiskReport(
            fileName = fileName,
            packageName = packageName,
            appLabel = appLabel,
            versionName = versionName,
            sha256 = sha256,
            requestedPermissions = requestedPermissions,
            malwareBazaarMatched = malwareBazaarMatched,
            malwareFamily = malwareFamily,
            riskLevel = riskLevel,
            riskScore = cappedScore,
            headline = headline,
            findings = findings,
            actionAdvice = advice
        )
    }
}
