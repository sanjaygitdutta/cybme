package com.cybme.app.ui

import android.content.Context
import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.cybme.app.data.local.BlockedNumberEntity
import com.cybme.app.data.local.CybmeUserPreferences
import com.cybme.app.data.local.ScanHistoryEntity
import com.cybme.app.data.local.WatchedEmailEntity
import com.cybme.app.data.repository.CybmeRepository
import com.cybme.app.domain.guardian.FamilyGuardianProfile
import com.cybme.app.domain.model.ApkRiskReport
import com.cybme.app.domain.model.CallerVerificationResult
import com.cybme.app.domain.model.DevicePostureReport
import com.cybme.app.domain.model.DigitalArrestTriageInput
import com.cybme.app.domain.model.DigitalArrestTriageResult
import com.cybme.app.domain.model.EmailBreachResult
import com.cybme.app.domain.model.FinancialFraudResult
import com.cybme.app.domain.model.PasswordCheckResult
import com.cybme.app.domain.model.QrScanResult
import com.cybme.app.domain.model.ScamMessageResult
import com.cybme.app.domain.model.UrlScanResult
import com.cybme.app.domain.model.VerifiedHelpline
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.devanagari.DevanagariTextRecognizerOptions
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class CybmeUiState(
    val isLoading: Boolean = false,
    val statusBanner: String? = null,
    // QR / UPI (Threat #3)
    val qrResult: QrScanResult? = null,
    // URL Phishing (Threat #2)
    val urlInput: String = "",
    val urlResult: UrlScanResult? = null,
    // SMS / WhatsApp Scam & OCR (Threats #1 & #2)
    val messageSenderInput: String = "",
    val messageInput: String = "",
    val scamMessageResult: ScamMessageResult? = null,
    // Investment, Job & Loan Fraud (Threat #7)
    val financialInput: String = "",
    val financialResult: FinancialFraudResult? = null,
    // Digital Arrest Interactive Triage (Threat #1)
    val triageInput: DigitalArrestTriageInput = DigitalArrestTriageInput(
        claimsPoliceCbiCustomsTrai = false,
        keptOnVideoOrVoiceCall = false,
        demandsMoneyTransferOrVerificationAccount = false,
        asksForOtpOrScreenShareApp = false,
        calledFromTenDigitOrForeignNumber = false,
        threatensImmediateArrestOrSecrecy = false
    ),
    val triageResult: DigitalArrestTriageResult? = null,
    // Call / TRAI / Helplines (Threat #1)
    val phoneInput: String = "",
    val callerResult: CallerVerificationResult? = null,
    val verifiedHelplines: List<VerifiedHelpline> = emptyList(),
    // Password & Data Breach (Threat #5)
    val passwordResult: PasswordCheckResult? = null,
    val generatedPassword: String? = null,
    val emailInput: String = "",
    val emailBreachResult: EmailBreachResult? = null,
    // Device Posture, Wi-Fi MitM & APK Inspector (Threats #4, #6, #7)
    val devicePosture: DevicePostureReport? = null,
    val apkRiskReport: ApkRiskReport? = null,
    val apkInspectError: String? = null
)

class CybmeViewModel(
    private val repository: CybmeRepository
) : ViewModel() {

    private val _uiState = MutableStateFlow(CybmeUiState())
    val uiState: StateFlow<CybmeUiState> = _uiState.asStateFlow()

    val userPreferences: StateFlow<CybmeUserPreferences> = repository.observeUserPreferences()

    val recentScans: StateFlow<List<ScanHistoryEntity>> = repository.observeRecentScans()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val threatDomainCount: StateFlow<Int> = repository.observeThreatDomainCount()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)

    val blockedNumbers: StateFlow<List<BlockedNumberEntity>> = repository.observeBlockedNumbers()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val watchedEmails: StateFlow<List<WatchedEmailEntity>> = repository.observeWatchedEmails()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val activeAiEngineLabel: String get() = repository.activeAiProviderLabel()

    fun completeOnboarding(userName: String, preferHindi: Boolean, guardianProfile: FamilyGuardianProfile) {
        repository.completeOnboarding(userName, preferHindi, guardianProfile)
        _uiState.update {
            it.copy(
                statusBanner = if (userName.isNotBlank()) {
                    "Welcome, $userName! Your 7-Threat Cybme Shield is active."
                } else {
                    "Your 7-Threat Cybme Shield is now active."
                }
            )
        }
    }

    fun acceptDpdpConsent() {
        repository.acceptDpdpConsent()
    }

    fun setPreferHindiAdvice(enabled: Boolean) {
        repository.setPreferHindiAdvice(enabled)
        _uiState.update {
            it.copy(statusBanner = if (enabled) "हिन्दी सलाह मोड सक्रिय (Hindi Verdict Mode ON)" else "English Verdict Mode ON")
        }
        // Re-evaluate any currently displayed message immediately in the newly selected language
        val activeMsg = _uiState.value.messageInput.trim()
        if (activeMsg.isNotBlank() && _uiState.value.scamMessageResult != null) {
            inspectMessage(overrideText = activeMsg, overrideSender = _uiState.value.messageSenderInput)
        }
    }

    /**
     * Unified single-coroutine Security & Wi-Fi Checkup (eliminates concurrent isLoading flicker).
     */
    fun runFullSecurityCheckup() {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, statusBanner = "Running device, Wi-Fi TLS probe & threat feed sync...") }
            val posture = repository.runDeviceAndWifiAudit(runLiveTlsProbe = true)
            val syncedCount = repository.syncOpenThreatFeeds()
            _uiState.update {
                it.copy(
                    isLoading = false,
                    devicePosture = posture,
                    statusBanner = buildString {
                        append("Checkup complete · Shield Score ${posture.shieldScore}/100")
                        if (syncedCount > 0) append(" · Synced $syncedCount threat domains")
                    }
                )
            }
        }
    }

    fun saveGuardianProfile(profile: FamilyGuardianProfile) {
        repository.saveGuardianProfile(profile)
        _uiState.update { it.copy(statusBanner = "Family Guardian & Verbal Safe-Word saved locally.") }
    }

    fun toggleHardeningTask(taskId: String) {
        repository.toggleHardeningTask(taskId)
    }

    fun eraseAllLocalUserData() {
        viewModelScope.launch {
            repository.eraseAllLocalUserData()
            _uiState.update {
                CybmeUiState(
                    verifiedHelplines = it.verifiedHelplines,
                    statusBanner = "DPDP Right to Erasure: All local scan history, watchlist, blocked numbers & preferences deleted."
                )
            }
        }
    }

    /**
     * Smart Share Sheet Image Router:
     * Checks for a QR code FIRST (so WhatsApp payment/scam QR images route directly to QR/UPI Pre-Flight);
     * if no QR code exists, automatically falls back to ML Kit on-device OCR for Scam Message analysis.
     */
    fun handleSharedImageSmart(
        context: Context,
        uri: Uri,
        onRoutedToQr: () -> Unit,
        onRoutedToScamOcr: () -> Unit
    ) {
        try {
            val image = InputImage.fromFilePath(context, uri)
            val scanner = BarcodeScanning.getClient()
            _uiState.update { it.copy(isLoading = true, statusBanner = "Inspecting shared image for QR code or text...") }
            scanner.process(image)
                .addOnSuccessListener { barcodes ->
                    val qrRaw = barcodes.firstOrNull { !it.rawValue.isNullOrBlank() }?.rawValue
                    if (qrRaw != null) {
                        _uiState.update { it.copy(statusBanner = "QR detected in shared image — inspecting safely...") }
                        onRoutedToQr()
                        inspectQrRaw(qrRaw)
                    } else {
                        onRoutedToScamOcr()
                        runOcrOnScreenshot(context, uri)
                    }
                }
                .addOnFailureListener {
                    onRoutedToScamOcr()
                    runOcrOnScreenshot(context, uri)
                }
        } catch (_: Exception) {
            onRoutedToScamOcr()
            runOcrOnScreenshot(context, uri)
        }
    }

    init {
        viewModelScope.launch {
            repository.ensureSeedThreatDomainsLoaded()
            val helplines = repository.loadVerifiedHelplines()
            _uiState.update { it.copy(verifiedHelplines = helplines) }
        }
        refreshDeviceAndWifiAudit(runLiveTlsProbe = false)
    }

    fun clearStatusBanner() {
        _uiState.update { it.copy(statusBanner = null) }
    }

    fun syncOpenThreatFeeds() {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, statusBanner = "Syncing OpenPhish & URLhaus feeds...") }
            val count = repository.syncOpenThreatFeeds()
            _uiState.update {
                it.copy(
                    isLoading = false,
                    statusBanner = if (count > 0) {
                        "Synced $count active phishing/malware domains locally."
                    } else {
                        "Offline or feed unreachable — using local cached threat list."
                    }
                )
            }
        }
    }

    fun clearHistory() {
        viewModelScope.launch {
            repository.clearScanHistory()
            _uiState.update { it.copy(statusBanner = "Local scan history cleared.") }
        }
    }

    // --- QR / UPI ---
    fun inspectQrRaw(rawPayload: String) {
        if (rawPayload.isBlank()) return
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true) }
            val result = repository.inspectQrPayload(rawPayload)
            _uiState.update { it.copy(isLoading = false, qrResult = result) }
        }
    }

    fun clearQrResult() {
        _uiState.update { it.copy(qrResult = null) }
    }

    fun decodeQrFromImageUri(context: Context, uri: Uri) {
        try {
            val image = InputImage.fromFilePath(context, uri)
            val scanner = BarcodeScanning.getClient()
            _uiState.update { it.copy(isLoading = true, statusBanner = "Scanning image for QR code...") }
            scanner.process(image)
                .addOnSuccessListener { barcodes ->
                    val raw = barcodes.firstOrNull { !it.rawValue.isNullOrBlank() }?.rawValue
                    if (raw != null) {
                        _uiState.update { it.copy(statusBanner = null) }
                        inspectQrRaw(raw)
                    } else {
                        _uiState.update {
                            it.copy(
                                isLoading = false,
                                statusBanner = "No QR code found in that image. Try cropping closer to the QR."
                            )
                        }
                    }
                }
                .addOnFailureListener { err ->
                    _uiState.update {
                        it.copy(
                            isLoading = false,
                            statusBanner = "QR image scan failed: ${err.message ?: "unknown error"}"
                        )
                    }
                }
        } catch (e: Exception) {
            _uiState.update {
                it.copy(isLoading = false, statusBanner = "Could not load image: ${e.message}")
            }
        }
    }

    // --- URL Phishing ---
    fun updateUrlInput(value: String) {
        _uiState.update { it.copy(urlInput = value) }
    }

    fun inspectUrl(overrideUrl: String? = null) {
        val target = (overrideUrl ?: _uiState.value.urlInput).trim()
        if (target.isBlank()) return
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, urlInput = target) }
            val result = repository.inspectUrl(target)
            _uiState.update { it.copy(isLoading = false, urlResult = result) }
        }
    }

    // --- Scam Message & Screenshot OCR ---
    fun updateMessageSender(value: String) {
        _uiState.update { it.copy(messageSenderInput = value) }
    }

    fun updateMessageInput(value: String) {
        _uiState.update { it.copy(messageInput = value) }
    }

    fun inspectMessage(overrideText: String? = null, overrideSender: String? = null) {
        val text = (overrideText ?: _uiState.value.messageInput).trim()
        val sender = overrideSender ?: _uiState.value.messageSenderInput
        if (text.isBlank()) return
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, messageInput = text, messageSenderInput = sender) }
            val result = repository.inspectScamMessage(text, sender)
            _uiState.update { it.copy(isLoading = false, scamMessageResult = result) }
        }
    }

    /**
     * Dual-Script On-Device OCR (Devanagari for Hindi/Marathi + Latin for English/Hinglish).
     * Runs Devanagari recognizer first (which recognizes both Devanagari & Latin characters!)
     * and falls back to standard Latin recognizer if needed.
     */
    fun runOcrOnScreenshot(context: Context, uri: Uri) {
        try {
            val image = InputImage.fromFilePath(context, uri)
            val devanagariRecognizer = TextRecognition.getClient(
                DevanagariTextRecognizerOptions.Builder().build()
            )
            _uiState.update { it.copy(isLoading = true, statusBanner = "Reading Hindi / English screenshot on-device (OCR)...") }
            devanagariRecognizer.process(image)
                .addOnSuccessListener { visionText ->
                    val extracted = visionText.text.trim()
                    devanagariRecognizer.close()
                    if (extracted.isNotBlank()) {
                        _uiState.update { it.copy(statusBanner = "Text extracted from screenshot — analyzing for scams...") }
                        inspectMessage(overrideText = extracted)
                    } else {
                        runLatinOcrFallback(image)
                    }
                }
                .addOnFailureListener {
                    devanagariRecognizer.close()
                    runLatinOcrFallback(image)
                }
        } catch (e: Exception) {
            _uiState.update {
                it.copy(isLoading = false, statusBanner = "Could not open screenshot: ${e.message}")
            }
        }
    }

    private fun runLatinOcrFallback(image: InputImage) {
        val latinRecognizer = TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS)
        latinRecognizer.process(image)
            .addOnSuccessListener { visionText ->
                val extracted = visionText.text.trim()
                latinRecognizer.close()
                if (extracted.isNotBlank()) {
                    _uiState.update { it.copy(statusBanner = "Text extracted from screenshot — analyzing for scams...") }
                    inspectMessage(overrideText = extracted)
                } else {
                    _uiState.update {
                        it.copy(isLoading = false, statusBanner = "No readable text found in screenshot.")
                    }
                }
            }
            .addOnFailureListener { err ->
                latinRecognizer.close()
                _uiState.update {
                    it.copy(isLoading = false, statusBanner = "Screenshot OCR failed: ${err.message ?: "unknown error"}")
                }
            }
    }

    // --- Financial / Job / Loan Fraud (Threat #7) ---
    fun updateFinancialInput(value: String) {
        _uiState.update { it.copy(financialInput = value) }
    }

    fun inspectFinancialFraud(overrideText: String? = null) {
        val text = (overrideText ?: _uiState.value.financialInput).trim()
        if (text.isBlank()) return
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, financialInput = text) }
            val result = repository.inspectFinancialFraud(text)
            _uiState.update { it.copy(isLoading = false, financialResult = result) }
        }
    }

    // --- Digital Arrest Interactive Triage (Threat #1) ---
    fun updateTriageInput(transform: (DigitalArrestTriageInput) -> DigitalArrestTriageInput) {
        _uiState.update { state ->
            val updated = transform(state.triageInput)
            state.copy(
                triageInput = updated,
                triageResult = repository.evaluateDigitalArrest(updated)
            )
        }
    }

    fun resetTriage() {
        val clean = DigitalArrestTriageInput(
            claimsPoliceCbiCustomsTrai = false,
            keptOnVideoOrVoiceCall = false,
            demandsMoneyTransferOrVerificationAccount = false,
            asksForOtpOrScreenShareApp = false,
            calledFromTenDigitOrForeignNumber = false,
            threatensImmediateArrestOrSecrecy = false
        )
        _uiState.update { it.copy(triageInput = clean, triageResult = null) }
    }

    // --- Phone Number / TRAI / Call Blocklist ---
    fun updatePhoneInput(value: String) {
        _uiState.update { it.copy(phoneInput = value) }
    }

    fun verifyPhoneNumber(overrideNumber: String? = null) {
        val target = (overrideNumber ?: _uiState.value.phoneInput).trim()
        if (target.isBlank()) return
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, phoneInput = target) }
            val result = repository.verifyPhoneNumber(target)
            _uiState.update { it.copy(isLoading = false, callerResult = result) }
        }
    }

    fun blockNumber(number: String, label: String = "Scam Caller") {
        viewModelScope.launch {
            repository.blockPhoneNumber(number, label)
            _uiState.update { it.copy(statusBanner = "Blocked $number in Cybme Call Shield.") }
        }
    }

    fun unblockNumber(number: String) {
        viewModelScope.launch {
            repository.unblockPhoneNumber(number)
        }
    }

    // --- Password & Email Breach (Threat #5) ---
    fun checkPassword(password: String) {
        if (password.isBlank()) return
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true) }
            val res = repository.checkPasswordExposure(password)
            _uiState.update { it.copy(isLoading = false, passwordResult = res) }
        }
    }

    fun generatePassword() {
        _uiState.update { it.copy(generatedPassword = repository.generateStrongPassword()) }
    }

    fun updateEmailInput(value: String) {
        _uiState.update { it.copy(emailInput = value) }
    }

    fun checkEmailBreaches(overrideEmail: String? = null) {
        val target = (overrideEmail ?: _uiState.value.emailInput).trim()
        if (target.isBlank() || !target.contains("@")) {
            _uiState.update { it.copy(statusBanner = "Enter a valid email address to scan breaches.") }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, emailInput = target) }
            val res = repository.checkEmailBreaches(target, saveToWatchlist = true)
            _uiState.update { it.copy(isLoading = false, emailBreachResult = res) }
        }
    }

    fun removeWatchedEmail(email: String) {
        viewModelScope.launch {
            repository.removeWatchedEmail(email)
        }
    }

    // --- Device Posture, Wi-Fi MitM & APK Inspector (Threats #4, #6, #7) ---
    fun refreshDeviceAndWifiAudit(runLiveTlsProbe: Boolean = true) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = runLiveTlsProbe) }
            val posture = repository.runDeviceAndWifiAudit(runLiveTlsProbe)
            _uiState.update { it.copy(isLoading = false, devicePosture = posture) }
        }
    }

    fun inspectApkUri(uri: Uri) {
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isLoading = true,
                    apkInspectError = null,
                    statusBanner = "Analyzing APK permissions & MalwareBazaar SHA-256..."
                )
            }
            val result = repository.inspectApkFile(uri)
            result.fold(
                onSuccess = { report ->
                    _uiState.update {
                        it.copy(isLoading = false, apkRiskReport = report, statusBanner = null)
                    }
                },
                onFailure = { err ->
                    _uiState.update {
                        it.copy(
                            isLoading = false,
                            apkInspectError = err.message ?: "Could not parse selected file as an Android APK.",
                            statusBanner = null
                        )
                    }
                }
            )
        }
    }

    // --- Share Sheet incoming content handler ---
    fun handleSharedText(text: String) {
        val trimmed = text.trim()
        if (trimmed.isBlank()) return
        if (trimmed.startsWith("upi://", ignoreCase = true) ||
            trimmed.startsWith("phonepe://", ignoreCase = true) ||
            trimmed.startsWith("paytmmp://", ignoreCase = true)
        ) {
            inspectQrRaw(trimmed)
        } else if (trimmed.startsWith("http://", ignoreCase = true) || trimmed.startsWith("https://", ignoreCase = true)) {
            inspectUrl(trimmed)
        } else {
            inspectMessage(overrideText = trimmed)
        }
    }

    companion object {
        fun factory(repository: CybmeRepository): ViewModelProvider.Factory =
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T {
                    return CybmeViewModel(repository) as T
                }
            }
    }
}
