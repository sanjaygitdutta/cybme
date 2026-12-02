package com.cybme.app.data.repository

import android.content.Context
import android.net.Uri
import com.cybme.app.data.device.AndroidDeviceAuditor
import com.cybme.app.data.device.ApkFileInspector
import com.cybme.app.data.local.BlockedNumberEntity
import com.cybme.app.data.local.CybmeDatabase
import com.cybme.app.data.local.CybmePreferencesStore
import com.cybme.app.data.local.CybmeUserPreferences
import com.cybme.app.data.local.ScanHistoryEntity
import com.cybme.app.data.local.ThreatDomainEntity
import com.cybme.app.data.local.WatchedEmailEntity
import com.cybme.app.data.remote.SafeThreatNetworkClient
import com.cybme.app.domain.breach.HibpKAnonymityEngine
import com.cybme.app.domain.guardian.FamilyGuardianProfile
import com.cybme.app.domain.model.ApkRiskReport
import com.cybme.app.domain.model.CallerVerificationResult
import com.cybme.app.domain.model.DevicePostureReport
import com.cybme.app.domain.model.DigitalArrestTriageInput
import com.cybme.app.domain.model.DigitalArrestTriageResult
import com.cybme.app.domain.model.EmailBreachResult
import com.cybme.app.domain.model.FinancialFraudResult
import com.cybme.app.domain.model.PasswordCheckResult
import com.cybme.app.domain.model.QrPayloadKind
import com.cybme.app.domain.model.QrScanResult
import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.domain.model.ScamMessageResult
import com.cybme.app.domain.model.UrlScanResult
import com.cybme.app.domain.model.VerifiedHelpline
import com.cybme.app.domain.model.WifiSecurityReport
import com.cybme.app.domain.scam.DigitalArrestTriageEngine
import com.cybme.app.domain.scam.FinancialFraudAnalyzer
import com.cybme.app.domain.scam.SafeAiScamGateway
import com.cybme.app.domain.scam.ScamMessageAnalyzer
import com.cybme.app.domain.telecom.TraiNumberClassifier
import com.cybme.app.domain.upi.UpiUriParser
import com.cybme.app.domain.url.UrlThreatAnalyzer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import java.util.Locale

class CybmeRepository(
    private val context: Context,
    private val database: CybmeDatabase,
    private val preferencesStore: CybmePreferencesStore,
    private val networkClient: SafeThreatNetworkClient,
    private val deviceAuditor: AndroidDeviceAuditor,
    private val apkFileInspector: ApkFileInspector,
    private val aiScamGateway: SafeAiScamGateway = SafeAiScamGateway(),
    private val urlAnalyzer: UrlThreatAnalyzer = UrlThreatAnalyzer(),
    private val upiParser: UpiUriParser = UpiUriParser(urlAnalyzer),
    private val scamAnalyzer: ScamMessageAnalyzer = ScamMessageAnalyzer(urlAnalyzer),
    private val financialFraudAnalyzer: FinancialFraudAnalyzer = FinancialFraudAnalyzer(urlAnalyzer),
    private val digitalArrestTriageEngine: DigitalArrestTriageEngine = DigitalArrestTriageEngine(),
    private val traiClassifier: TraiNumberClassifier = TraiNumberClassifier(),
    private val hibpEngine: HibpKAnonymityEngine = HibpKAnonymityEngine()
) {
    private val json = Json { ignoreUnknownKeys = true }

    @Volatile
    private var cachedHelplines: List<VerifiedHelpline>? = null

    fun observeUserPreferences(): StateFlow<CybmeUserPreferences> = preferencesStore.state
    fun completeOnboarding(userName: String, preferHindi: Boolean, guardianProfile: FamilyGuardianProfile) =
        preferencesStore.completeOnboarding(userName, preferHindi, guardianProfile)
    fun acceptDpdpConsent() = preferencesStore.acceptDpdpConsent()
    fun setPreferHindiAdvice(enabled: Boolean) = preferencesStore.setPreferHindiAdvice(enabled)
    fun saveGuardianProfile(profile: FamilyGuardianProfile) = preferencesStore.saveGuardianProfile(profile)
    fun toggleHardeningTask(taskId: String) = preferencesStore.toggleHardeningTask(taskId)
    fun activeAiProviderLabel(): String = aiScamGateway.activeProviderName

    fun observeRecentScans(): Flow<List<ScanHistoryEntity>> = database.scanHistoryDao().observeRecent()
    fun observeThreatDomainCount(): Flow<Int> = database.threatDomainDao().observeDomainCount()
    fun observeBlockedNumbers(): Flow<List<BlockedNumberEntity>> = database.blockedNumberDao().observeAll()
    fun observeWatchedEmails(): Flow<List<WatchedEmailEntity>> = database.watchedEmailDao().observeAll()

    suspend fun clearScanHistory() = database.scanHistoryDao().clearAll()

    suspend fun eraseAllLocalUserData() = withContext(Dispatchers.IO) {
        database.scanHistoryDao().clearAll()
        database.blockedNumberDao().clearAll()
        database.watchedEmailDao().clearAll()
        preferencesStore.clearAllUserPreferences()
    }

    suspend fun ensureSeedThreatDomainsLoaded() = withContext(Dispatchers.IO) {
        val existing = database.threatDomainDao().getAllDomains()
        if (existing.isEmpty()) {
            val seedDomains = runCatching {
                context.assets.open("seed_phishing_domains.txt").bufferedReader().useLines { lines ->
                    lines.map { it.trim().lowercase(Locale.ROOT) }
                        .filter { it.isNotEmpty() && !it.startsWith("#") }
                        .map { ThreatDomainEntity(domain = it, source = "cybme_india_seed") }
                        .toList()
                }
            }.getOrDefault(emptyList())
            if (seedDomains.isNotEmpty()) {
                database.threatDomainDao().insertAll(seedDomains)
            }
        }
    }

    suspend fun syncOpenThreatFeeds(): Int = withContext(Dispatchers.IO) {
        ensureSeedThreatDomainsLoaded()
        val fetched = networkClient.fetchOpenPhishingDomains()
        if (fetched.isNotEmpty()) {
            database.threatDomainDao().insertAll(
                fetched.map { (domain, source) ->
                    ThreatDomainEntity(domain = domain, source = source)
                }
            )
        }
        fetched.size
    }

    suspend fun loadVerifiedHelplines(): List<VerifiedHelpline> = withContext(Dispatchers.IO) {
        cachedHelplines?.let { return@withContext it }
        val loaded = runCatching {
            val raw = context.assets.open("verified_helplines_in.json").bufferedReader().use { it.readText() }
            json.decodeFromString<List<VerifiedHelpline>>(raw)
        }.getOrDefault(emptyList())
        cachedHelplines = loaded
        loaded
    }

    private suspend fun getBlockedDomainSet(): Set<String> {
        ensureSeedThreatDomainsLoaded()
        return database.threatDomainDao().getAllDomains().toHashSet()
    }

    // --- Threat #3: QR & UPI Pre-Flight Inspector ---
    suspend fun inspectQrPayload(rawPayload: String): QrScanResult {
        val blocked = getBlockedDomainSet()
        var result = upiParser.parseAndAnalyze(rawPayload, blocked)

        // If QR contains a shortened or standard web URL, enrich with live unshortening + RDAP age
        if (result.kind == QrPayloadKind.WEB_URL && !result.extractedUrl.isNullOrBlank()) {
            val enrichedUrl = inspectUrl(result.extractedUrl!!, recordHistory = false)
            result = result.copy(
                riskLevel = enrichedUrl.riskLevel,
                riskScore = enrichedUrl.riskScore,
                headline = "Web Link QR: ${enrichedUrl.headline}",
                findings = enrichedUrl.findings,
                actionAdvice = enrichedUrl.actionAdvice,
                extractedUrl = enrichedUrl.resolvedUrl
            )
        }

        database.scanHistoryDao().insert(
            ScanHistoryEntity(
                category = "QR / UPI",
                targetSummary = result.payeeVpa ?: result.extractedUrl ?: rawPayload.take(48),
                riskLevel = result.riskLevel.name,
                headline = result.headline
            )
        )
        return result
    }

    // --- Threat #2: Phishing URL Inspector (Unshortener + Local Feeds + RDAP) ---
    suspend fun inspectUrl(rawUrl: String, recordHistory: Boolean = true): UrlScanResult {
        val blocked = getBlockedDomainSet()
        val normalized = urlAnalyzer.normalizeUrl(rawUrl)

        var resolvedUrl: String? = null
        var redirectChain: List<String> = emptyList()
        if (urlAnalyzer.isShortener(normalized)) {
            val unshortened = networkClient.unshortenUrlSafely(normalized)
            resolvedUrl = unshortened.finalUrl
            redirectChain = unshortened.redirectChain
        }

        val finalHost = urlAnalyzer.extractHost(resolvedUrl ?: normalized)
        val domainAgeDays = if (finalHost.isNotBlank()) {
            networkClient.fetchDomainAgeDays(finalHost)
        } else {
            null
        }

        val result = urlAnalyzer.analyze(
            rawUrl = rawUrl,
            resolvedUrl = resolvedUrl,
            redirectChain = redirectChain,
            domainAgeDays = domainAgeDays,
            blockedDomains = blocked
        )

        if (recordHistory) {
            database.scanHistoryDao().insert(
                ScanHistoryEntity(
                    category = "Link / URL",
                    targetSummary = result.domain.ifBlank { rawUrl.take(48) },
                    riskLevel = result.riskLevel.name,
                    headline = result.headline
                )
            )
        }
        return result
    }

    // --- Threats #1 & #2: Message / SMS / WhatsApp / OCR Scam Analyzer (with optional PII-redacted AI hook) ---
    suspend fun inspectScamMessage(messageText: String, senderHeader: String? = null): ScamMessageResult {
        val blocked = getBlockedDomainSet()
        val preferHindi = preferencesStore.state.value.preferHindiAdvice
        var result = scamAnalyzer.analyze(
            messageText = messageText,
            senderHeader = senderHeader,
            blockedDomains = blocked,
            preferHindiAdvice = preferHindi
        )

        // Optional pluggable AI second-opinion (always PII-redacted via PiiRedactor before any call)
        val aiSecondOpinion = aiScamGateway.evaluateSafely(messageText)
        if (aiSecondOpinion != null && aiSecondOpinion.riskLevel.priority > result.riskLevel.priority) {
            result = result.copy(
                riskLevel = aiSecondOpinion.riskLevel,
                headline = "${result.headline} (AI Verified: ${aiSecondOpinion.providerName})"
            )
        }

        database.scanHistoryDao().insert(
            ScanHistoryEntity(
                category = "Scam / SMS",
                targetSummary = senderHeader?.takeIf { it.isNotBlank() } ?: messageText.take(48),
                riskLevel = result.riskLevel.name,
                headline = result.headline
            )
        )
        return result
    }

    // --- Threat #7: Investment, Job & Predatory Loan Fraud Analyzer ---
    suspend fun inspectFinancialFraud(inputText: String): FinancialFraudResult {
        val blocked = getBlockedDomainSet()
        val result = financialFraudAnalyzer.analyze(inputText, blocked)
        database.scanHistoryDao().insert(
            ScanHistoryEntity(
                category = "Financial Fraud",
                targetSummary = result.primaryFraudType.label,
                riskLevel = result.riskLevel.name,
                headline = result.headline
            )
        )
        return result
    }

    // --- Threat #1: Interactive Digital Arrest Reality Check ---
    fun evaluateDigitalArrest(input: DigitalArrestTriageInput): DigitalArrestTriageResult {
        return digitalArrestTriageEngine.evaluate(input)
    }

    // --- Threat #1: Call / TRAI 1600 Number Verification & Blocklist ---
    suspend fun verifyPhoneNumber(rawNumber: String): CallerVerificationResult {
        val helplines = loadVerifiedHelplines()
        val blocked = database.blockedNumberDao().getAllNumbers().toHashSet()
        val result = traiClassifier.classify(rawNumber, helplines, blocked)
        database.scanHistoryDao().insert(
            ScanHistoryEntity(
                category = "Caller Check",
                targetSummary = result.normalizedNumber,
                riskLevel = result.riskLevel.name,
                headline = result.headline
            )
        )
        return result
    }

    suspend fun classifyIncomingCallFast(rawNumber: String): CallerVerificationResult {
        val helplines = loadVerifiedHelplines()
        val blocked = database.blockedNumberDao().getAllNumbers().toHashSet()
        return traiClassifier.classify(rawNumber, helplines, blocked)
    }

    suspend fun blockPhoneNumber(rawNumber: String, label: String = "Reported Scam") {
        val norm = traiClassifier.normalize(rawNumber)
        if (norm.isNotBlank()) {
            database.blockedNumberDao().upsert(BlockedNumberEntity(normalizedNumber = norm, label = label))
        }
    }

    suspend fun unblockPhoneNumber(normalizedNumber: String) {
        database.blockedNumberDao().delete(normalizedNumber)
    }

    // --- Threat #5: Zero-Knowledge Password Breach Check (HIBP k-Anonymity) ---
    suspend fun checkPasswordExposure(password: String): PasswordCheckResult {
        val (prefix5, suffix) = hibpEngine.splitForKAnonymity(password)
        val rangeResult = networkClient.fetchHibpPasswordRange(prefix5)
        val checkResult = rangeResult.fold(
            onSuccess = { body ->
                val count = hibpEngine.parseRangeResponse(suffix, body)
                hibpEngine.evaluatePassword(password, count, lookupError = null)
            },
            onFailure = { err ->
                hibpEngine.evaluatePassword(
                    password,
                    breachCount = 0,
                    lookupError = "Offline strength check completed (HIBP lookup unavailable: ${err.message ?: "network error"})."
                )
            }
        )
        database.scanHistoryDao().insert(
            ScanHistoryEntity(
                category = "Password",
                targetSummary = "Password Audit (Zero-Knowledge)",
                riskLevel = checkResult.riskLevel.name,
                headline = if (checkResult.isPwned) "Exposed in ${checkResult.breachCount} breaches" else "Strength: ${checkResult.strengthLabel}"
            )
        )
        return checkResult
    }

    fun generateStrongPassword(): String = hibpEngine.generateStrongPassword()

    // --- Threat #5: Email Breach Monitor (XposedOrNot + Local Watchlist) ---
    suspend fun checkEmailBreaches(email: String, saveToWatchlist: Boolean = true): EmailBreachResult {
        val cleanEmail = email.trim().lowercase(Locale.ROOT)
        val response = networkClient.fetchBreaches(cleanEmail)
        val result = response.fold(
            onSuccess = { breaches ->
                val exposedClasses = breaches.flatMap { it.exposedData }.toSet()
                val risk = when {
                    breaches.size >= 3 -> RiskLevel.CRITICAL
                    breaches.isNotEmpty() -> RiskLevel.HIGH_RISK
                    else -> RiskLevel.SAFE
                }
                EmailBreachResult(
                    email = cleanEmail,
                    breachCount = breaches.size,
                    breaches = breaches,
                    riskLevel = risk,
                    remediationSteps = if (breaches.isNotEmpty()) {
                        hibpEngine.buildBreachRemediationSteps(exposedClasses)
                    } else {
                        listOf("No known third-party breaches found. Keep unique passwords & app-based 2FA enabled.")
                    },
                    sourceName = networkClient.sourceName
                )
            },
            onFailure = { err ->
                EmailBreachResult(
                    email = cleanEmail,
                    breachCount = 0,
                    breaches = emptyList(),
                    riskLevel = RiskLevel.CAUTION,
                    remediationSteps = listOf("Check your internet connection and retry breach scan."),
                    sourceName = networkClient.sourceName,
                    error = err.message ?: "Unable to reach breach lookup API."
                )
            }
        )

        if (saveToWatchlist && result.error == null) {
            database.watchedEmailDao().upsert(
                WatchedEmailEntity(
                    email = cleanEmail,
                    lastBreachCount = result.breachCount,
                    lastRiskLevel = result.riskLevel.name
                )
            )
        }

        database.scanHistoryDao().insert(
            ScanHistoryEntity(
                category = "Data Breach",
                targetSummary = cleanEmail,
                riskLevel = result.riskLevel.name,
                headline = if (result.breachCount > 0) "Found in ${result.breachCount} breaches" else "No breaches detected"
            )
        )
        return result
    }

    suspend fun removeWatchedEmail(email: String) = database.watchedEmailDao().delete(email)

    // --- Threats #4 & #7: On-Demand APK File Pre-Inspector ---
    suspend fun inspectApkFile(uri: Uri): Result<ApkRiskReport> {
        val result = apkFileInspector.inspectApkUri(uri)
        result.onSuccess { report ->
            database.scanHistoryDao().insert(
                ScanHistoryEntity(
                    category = "APK Malware",
                    targetSummary = report.fileName,
                    riskLevel = report.riskLevel.name,
                    headline = report.headline
                )
            )
        }
        return result
    }

    // --- Threats #4 & #6: Device Posture, Remote Access Detector & Wi-Fi MitM Audit ---
    suspend fun runDeviceAndWifiAudit(runLiveTlsProbe: Boolean = true): DevicePostureReport {
        return deviceAuditor.runFullDeviceAudit(runLiveTlsProbe)
    }

    suspend fun runWifiAuditOnly(runLiveTlsProbe: Boolean = true): WifiSecurityReport {
        return deviceAuditor.auditWifiSecurity(runLiveTlsProbe)
    }
}
