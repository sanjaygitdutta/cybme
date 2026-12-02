package com.cybme.app.domain.model

import kotlinx.serialization.Serializable

enum class RiskLevel(val label: String, val priority: Int) {
    SAFE("Safe", 0),
    CAUTION("Caution", 1),
    HIGH_RISK("High Risk", 2),
    CRITICAL("Critical Threat", 3)
}

enum class ThreatCategory(val title: String, val shortTitle: String) {
    SOCIAL_ENGINEERING("Social Engineering & Digital Arrest", "Impersonation"),
    PHISHING_SMISHING("Phishing & Smishing Links", "Phishing"),
    QUISHING_QR("Malicious QR & UPI Fraud", "QR / UPI"),
    MALWARE_APK("Malware, RATs & Malicious APKs", "Malware / APK"),
    CREDENTIAL_BREACH("Credential Theft & Breaches", "Data Breach"),
    NETWORK_WIFI("Unsecured Wi-Fi & MitM", "Wi-Fi / MitM"),
    FINANCIAL_FRAUD("Investment, Job & Loan Frauds", "Financial Fraud")
}

data class ThreatFinding(
    val title: String,
    val detail: String,
    val severity: RiskLevel,
    val category: ThreatCategory
)

enum class QrPayloadKind {
    UPI_PAY,
    UPI_MANDATE,
    UPI_COLLECT,
    PSP_DEEP_LINK,
    WEB_URL,
    APK_DOWNLOAD,
    USSD_CALL_FORWARD,
    WIFI_CONFIG,
    PHONE_OR_SMS,
    PLAIN_TEXT
}

data class QrScanResult(
    val rawPayload: String,
    val kind: QrPayloadKind,
    val riskLevel: RiskLevel,
    val riskScore: Int,
    val headline: String,
    val findings: List<ThreatFinding>,
    val actionAdvice: List<String>,
    val payeeVpa: String? = null,
    val payeeName: String? = null,
    val amount: String? = null,
    val currency: String? = null,
    val transactionNote: String? = null,
    val merchantCode: String? = null,
    val isSignedQr: Boolean = false,
    val mandateFrequency: String? = null,
    val mandateValidity: String? = null,
    val wifiSsid: String? = null,
    val wifiEncryption: String? = null,
    val extractedUrl: String? = null
)

data class UrlScanResult(
    val originalUrl: String,
    val resolvedUrl: String,
    val redirectChain: List<String>,
    val domain: String,
    val isHttps: Boolean,
    val domainAgeDays: Int? = null,
    val matchedBlocklist: Boolean = false,
    val riskLevel: RiskLevel,
    val riskScore: Int,
    val headline: String,
    val findings: List<ThreatFinding>,
    val actionAdvice: List<String>
)

enum class TraiHeaderType(val label: String, val description: String) {
    TRANSACTIONAL("-T (Transactional)", "Verified bank OTPs and instant transaction alerts."),
    SERVICE("-S (Service)", "Verified service alerts like statements, utility bills, and delivery updates."),
    GOVERNMENT("-G (Government)", "Verified Indian Government official communication."),
    PROMOTIONAL("-P (Promotional)", "Commercial marketing or promotional SMS — never click urgent KYC/banking links from -P."),
    PERSONAL_10_DIGIT("10-Digit Personal Number", "Personal mobile number — banks, CBI, TRAI, and utilities do NOT send official alerts from 10-digit numbers."),
    UNKNOWN("Unverified / Unknown", "Sender header not provided or does not match standard TRAI DLT format.")
}

data class ScamMessageResult(
    val originalText: String,
    val senderHeader: String?,
    val traiHeaderType: TraiHeaderType,
    val detectedCategories: List<ThreatCategory>,
    val extractedUrls: List<String>,
    val riskLevel: RiskLevel,
    val riskScore: Int,
    val headline: String,
    val findings: List<ThreatFinding>,
    val actionAdvice: List<String>
)

enum class FinancialFraudType(val label: String) {
    PART_TIME_TASK("Part-Time Task / Job Scam"),
    FAKE_TRADING_CRYPTO("Fake Trading / Crypto / Stock Tip Scam"),
    PREDATORY_LOAN("Predatory / Extortion Loan App"),
    LOTTERY_REWARD("Fake Lottery / Prize / Refund Trap"),
    NONE("No Clear Financial Fraud Detected")
}

data class VerificationResource(
    val title: String,
    val url: String,
    val description: String
)

data class FinancialFraudResult(
    val inputText: String,
    val primaryFraudType: FinancialFraudType,
    val riskLevel: RiskLevel,
    val riskScore: Int,
    val headline: String,
    val findings: List<ThreatFinding>,
    val actionAdvice: List<String>,
    val verificationLinks: List<VerificationResource>
)

data class DigitalArrestTriageInput(
    val claimsPoliceCbiCustomsTrai: Boolean,
    val keptOnVideoOrVoiceCall: Boolean,
    val demandsMoneyTransferOrVerificationAccount: Boolean,
    val asksForOtpOrScreenShareApp: Boolean,
    val calledFromTenDigitOrForeignNumber: Boolean,
    val threatensImmediateArrestOrSecrecy: Boolean
)

data class DigitalArrestTriageResult(
    val riskLevel: RiskLevel,
    val isConfirmedScam: Boolean,
    val headline: String,
    val explanation: String,
    val legalFacts: List<String>,
    val immediateSteps: List<String>
)

enum class CallerType(val label: String) {
    TRAI_1600_BFSI("TRAI 1600/1601 Regulated BFSI / Govt"),
    TRAI_140_TELEMARKETER("TRAI 140 Telemarketer"),
    VERIFIED_HELPLINE("Verified Official Indian Helpline"),
    HIGH_RISK_FOREIGN_VOIP("High-Risk International / VoIP Prefix"),
    USSD_CALL_FORWARD("DANGEROUS Call-Forwarding Shortcode"),
    INDIAN_PERSONAL_MOBILE("10-Digit Indian Mobile Number"),
    USER_BLOCKED("Blocked by You"),
    UNKNOWN("Unclassified Number")
}

@Serializable
data class VerifiedHelpline(
    val id: String,
    val name: String,
    val category: String,
    val phone: String,
    val officialWebsite: String,
    val note: String
)

data class CallerVerificationResult(
    val rawNumber: String,
    val normalizedNumber: String,
    val callerType: CallerType,
    val riskLevel: RiskLevel,
    val headline: String,
    val explanation: String,
    val advice: List<String>,
    val matchedHelpline: VerifiedHelpline? = null
)

data class PasswordCheckResult(
    val breachCount: Int,
    val isPwned: Boolean,
    val strengthScore: Int,
    val strengthLabel: String,
    val riskLevel: RiskLevel,
    val suggestions: List<String>,
    val lookupError: String? = null
)

data class BreachEntry(
    val name: String,
    val date: String,
    val exposedData: List<String>,
    val details: String
)

data class EmailBreachResult(
    val email: String,
    val breachCount: Int,
    val breaches: List<BreachEntry>,
    val riskLevel: RiskLevel,
    val remediationSteps: List<String>,
    val sourceName: String,
    val error: String? = null
)

data class ApkRiskReport(
    val fileName: String,
    val packageName: String,
    val appLabel: String,
    val versionName: String,
    val sha256: String,
    val requestedPermissions: List<String>,
    val malwareBazaarMatched: Boolean,
    val malwareFamily: String?,
    val riskLevel: RiskLevel,
    val riskScore: Int,
    val headline: String,
    val findings: List<ThreatFinding>,
    val actionAdvice: List<String>
)

data class WifiSecurityReport(
    val isConnected: Boolean,
    val isWifi: Boolean,
    val ssid: String,
    val securityTypeLabel: String,
    val isEncrypted: Boolean,
    val isCaptivePortal: Boolean,
    val hasHttpProxy: Boolean,
    val proxyAddress: String?,
    val isPrivateDnsActive: Boolean,
    val privateDnsHost: String?,
    val isVpnActive: Boolean,
    val tlsProbePassed: Boolean?,
    val tlsProbeDetail: String,
    val riskLevel: RiskLevel,
    val riskScore: Int,
    val headline: String,
    val findings: List<ThreatFinding>,
    val actionAdvice: List<String>
)

data class RemoteAccessAppMatch(
    val packageName: String,
    val displayName: String,
    val riskNote: String
)

data class PostureCheckItem(
    val id: String,
    val title: String,
    val statusText: String,
    val detail: String,
    val riskLevel: RiskLevel,
    val settingsAction: String? = null
)

data class DevicePostureReport(
    val shieldScore: Int,
    val installedRemoteAccessApps: List<RemoteAccessAppMatch>,
    val checks: List<PostureCheckItem>,
    val wifiReport: WifiSecurityReport,
    val killChainStatus: com.cybme.app.domain.device.KillChainStatus? = null
)
