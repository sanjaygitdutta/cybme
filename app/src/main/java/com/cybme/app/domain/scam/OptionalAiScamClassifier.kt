package com.cybme.app.domain.scam

import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.domain.privacy.PiiRedactor

data class AiScamAssessment(
    val riskLevel: RiskLevel,
    val confidence: Float,
    val explanation: String,
    val providerName: String
)

/**
 * Clean pluggable interface for an optional Cloud / On-Device LLM Scam Classifier (e.g. Gemini Flash / Nano).
 * Always receives PII-redacted text via [PiiRedactor] so raw Aadhaar/PAN/OTP/phone never leaves the device.
 */
interface OptionalAiScamClassifier {
    val isConfigured: Boolean
    val providerName: String
    suspend fun classifyRedactedText(redactedText: String): AiScamAssessment?
}

/**
 * Default zero-cost Phase 1 implementation: runs 100% offline with deterministic multilingual rules
 * while keeping the architecture ready to plug in Gemini / OpenAI / on-device TFLite with zero UI refactor.
 */
class DisabledOptionalAiClassifier : OptionalAiScamClassifier {
    override val isConfigured: Boolean = false
    override val providerName: String = "On-Device Rules Only (Offline Free Mode)"

    override suspend fun classifyRedactedText(redactedText: String): AiScamAssessment? = null
}

/**
 * Safe wrapper ensuring PII is always scrubbed before delegating to any configured AI provider.
 */
class SafeAiScamGateway(
    private val delegate: OptionalAiScamClassifier = DisabledOptionalAiClassifier()
) {
    val isCloudAiEnabled: Boolean get() = delegate.isConfigured
    val activeProviderName: String get() = delegate.providerName

    suspend fun evaluateSafely(rawText: String): AiScamAssessment? {
        if (!delegate.isConfigured) return null
        val redacted = PiiRedactor.redact(rawText)
        return delegate.classifyRedactedText(redacted)
    }
}
