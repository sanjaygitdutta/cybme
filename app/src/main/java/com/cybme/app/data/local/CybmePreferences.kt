package com.cybme.app.data.local

import android.content.Context
import com.cybme.app.domain.guardian.FamilyGuardianProfile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class HardeningTask(
    val id: String,
    val title: String,
    val description: String,
    val threatCovered: String,
    val completed: Boolean
)

data class CybmeUserPreferences(
    val dpdpConsentAccepted: Boolean = false,
    val userDisplayName: String = "",
    val preferHindiAdvice: Boolean = false,
    val guardianProfile: FamilyGuardianProfile = FamilyGuardianProfile(),
    val completedHardeningIds: Set<String> = emptySet()
)

class CybmePreferencesStore(context: Context) {

    private val prefs = context.applicationContext.getSharedPreferences(
        "cybme_user_prefs",
        Context.MODE_PRIVATE
    )

    private val _state = MutableStateFlow(load())
    val state: StateFlow<CybmeUserPreferences> = _state.asStateFlow()

    private fun load(): CybmeUserPreferences {
        return CybmeUserPreferences(
            dpdpConsentAccepted = prefs.getBoolean(KEY_DPDP_CONSENT, false),
            userDisplayName = prefs.getString(KEY_USER_NAME, "").orEmpty(),
            preferHindiAdvice = prefs.getBoolean(KEY_HINDI_ADVICE, false),
            guardianProfile = FamilyGuardianProfile(
                guardianName = prefs.getString(KEY_GUARDIAN_NAME, "").orEmpty(),
                guardianPhone = prefs.getString(KEY_GUARDIAN_PHONE, "").orEmpty(),
                verbalSafeWord = prefs.getString(KEY_SAFE_WORD, "").orEmpty()
            ),
            completedHardeningIds = prefs.getStringSet(KEY_HARDENING_DONE, emptySet())?.toSet() ?: emptySet()
        )
    }

    fun completeOnboarding(
        userName: String,
        preferHindi: Boolean,
        guardianProfile: FamilyGuardianProfile
    ) {
        prefs.edit()
            .putBoolean(KEY_DPDP_CONSENT, true)
            .putString(KEY_USER_NAME, userName.trim())
            .putBoolean(KEY_HINDI_ADVICE, preferHindi)
            .apply {
                if (guardianProfile.guardianName.isNotBlank() || guardianProfile.guardianPhone.isNotBlank()) {
                    putString(KEY_GUARDIAN_NAME, guardianProfile.guardianName.trim())
                    putString(KEY_GUARDIAN_PHONE, guardianProfile.guardianPhone.trim())
                    putString(KEY_SAFE_WORD, guardianProfile.verbalSafeWord.trim())
                }
            }
            .apply()
        _state.value = load()
    }

    fun acceptDpdpConsent() {
        prefs.edit().putBoolean(KEY_DPDP_CONSENT, true).apply()
        _state.value = load()
    }

    fun setPreferHindiAdvice(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_HINDI_ADVICE, enabled).apply()
        _state.value = load()
    }

    fun saveGuardianProfile(profile: FamilyGuardianProfile) {
        prefs.edit()
            .putString(KEY_GUARDIAN_NAME, profile.guardianName.trim())
            .putString(KEY_GUARDIAN_PHONE, profile.guardianPhone.trim())
            .putString(KEY_SAFE_WORD, profile.verbalSafeWord.trim())
            .apply()
        _state.value = load()
    }

    fun toggleHardeningTask(taskId: String) {
        val current = _state.value.completedHardeningIds.toMutableSet()
        if (!current.add(taskId)) {
            current.remove(taskId)
        }
        prefs.edit().putStringSet(KEY_HARDENING_DONE, current).apply()
        _state.value = load()
    }

    fun clearAllUserPreferences() {
        prefs.edit().clear().apply()
        _state.value = load()
    }

    companion object {
        private const val KEY_DPDP_CONSENT = "dpdp_consent_accepted"
        private const val KEY_USER_NAME = "user_display_name"
        private const val KEY_HINDI_ADVICE = "prefer_hindi_advice"
        private const val KEY_GUARDIAN_NAME = "guardian_name"
        private const val KEY_GUARDIAN_PHONE = "guardian_phone"
        private const val KEY_SAFE_WORD = "verbal_safe_word"
        private const val KEY_HARDENING_DONE = "hardening_done_ids"

        fun defaultHardeningTasks(completedIds: Set<String>): List<HardeningTask> = listOf(
            HardeningTask(
                id = "whatsapp_linked",
                title = "Audit WhatsApp Linked Devices",
                description = "Open WhatsApp → Linked Devices and log out any unfamiliar browser/computer sessions.",
                threatCovered = "Account Hijacking",
                completed = "whatsapp_linked" in completedIds
            ),
            HardeningTask(
                id = "whatsapp_2fa",
                title = "Enable WhatsApp Two-Step PIN",
                description = "WhatsApp → Settings → Account → Two-step verification prevents SIM-swap account takeover.",
                threatCovered = "SIM Swap / Hijack",
                completed = "whatsapp_2fa" in completedIds
            ),
            HardeningTask(
                id = "aadhaar_lock",
                title = "Lock Aadhaar Biometrics (mAadhaar)",
                description = "Locking Aadhaar biometrics stops unauthorized AePS fingerprint cash withdrawal frauds.",
                threatCovered = "Identity / PII Theft",
                completed = "aadhaar_lock" in completedIds
            ),
            HardeningTask(
                id = "passkeys_auth",
                title = "Switch Email & Banking to Authenticator / Passkeys",
                description = "Move critical accounts off SMS OTP so call-forwarding or SIM swaps cannot hijack them.",
                threatCovered = "Credential Breach",
                completed = "passkeys_auth" in completedIds
            ),
            HardeningTask(
                id = "browser_push",
                title = "Clear Scam Browser Push Notifications",
                description = "Chrome → Settings → Site settings → Notifications: block shady sites sending fake virus/bank popups.",
                threatCovered = "Browser Adware",
                completed = "browser_push" in completedIds
            ),
            HardeningTask(
                id = "call_forward_reset",
                title = "Verify Zero Call Forwarding (Dial ##002#)",
                description = "Cancels any hidden *401* or *21* forwarding sequences silently diverting OTP calls.",
                threatCovered = "OTP Forwarding",
                completed = "call_forward_reset" in completedIds
            ),
            HardeningTask(
                id = "cibil_audit",
                title = "Check CIBIL / Credit Report & Sanchar Saathi SIMs",
                description = "Ensure no scammer issued unauthorized SIM cards or loans using your leaked PAN/Aadhaar.",
                threatCovered = "Data Breach / Loan Fraud",
                completed = "cibil_audit" in completedIds
            )
        )
    }
}
