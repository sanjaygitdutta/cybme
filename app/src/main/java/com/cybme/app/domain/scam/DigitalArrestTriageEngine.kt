package com.cybme.app.domain.scam

import com.cybme.app.domain.model.DigitalArrestTriageInput
import com.cybme.app.domain.model.DigitalArrestTriageResult
import com.cybme.app.domain.model.RiskLevel

/**
 * Interactive 30-second Panic Reality-Check for Threat #1 (Social Engineering & "Digital Arrest" Scams).
 */
class DigitalArrestTriageEngine {

    fun evaluate(input: DigitalArrestTriageInput): DigitalArrestTriageResult {
        val redFlagCount = listOf(
            input.claimsPoliceCbiCustomsTrai,
            input.keptOnVideoOrVoiceCall,
            input.demandsMoneyTransferOrVerificationAccount,
            input.asksForOtpOrScreenShareApp,
            input.calledFromTenDigitOrForeignNumber,
            input.threatensImmediateArrestOrSecrecy
        ).count { it }

        val confirmedScam = input.demandsMoneyTransferOrVerificationAccount ||
            input.asksForOtpOrScreenShareApp ||
            (input.claimsPoliceCbiCustomsTrai && (input.keptOnVideoOrVoiceCall || input.threatensImmediateArrestOrSecrecy)) ||
            redFlagCount >= 2

        val legalFacts = listOf(
            "FACT 1: There is NO such thing as 'Digital Arrest' under Indian law. Police, CBI, ED, Customs, and Courts NEVER arrest or interrogate people over WhatsApp/Skype video calls.",
            "FACT 2: No government agency or RBI officer EVER asks you to transfer money to a 'safe/verification account' to prove innocence.",
            "FACT 3: Official bank service calls in India use the TRAI 1600/1601 series — never random 10-digit mobile numbers or foreign VoIP numbers.",
            "FACT 4: Scammers use fake police uniforms, forged Supreme Court PDFs, and AI-cloned voices specifically to trigger panic and keep you isolated from family."
        )

        return when {
            confirmedScam -> DigitalArrestTriageResult(
                riskLevel = RiskLevel.CRITICAL,
                isConfirmedScam = true,
                headline = "100% SCAM — HANG UP IMMEDIATELY!",
                explanation = "You are being targeted by an organized 'Digital Arrest' / Impersonation scam ($redFlagCount/6 critical scam indicators matched). You are NOT in legal trouble.",
                legalFacts = legalFacts,
                immediateSteps = listOf(
                    "DISCONNECT the phone or video call right now — do not keep listening to threats.",
                    "DO NOT transfer any money, share any OTP, or install AnyDesk/TeamViewer.",
                    "Call a trusted family member or your local police station directly to calm down and verify.",
                    "If you already shared banking details or sent money, dial 1930 IMMEDIATELY and freeze your bank account."
                )
            )
            redFlagCount == 1 -> DigitalArrestTriageResult(
                riskLevel = RiskLevel.HIGH_RISK,
                isConfirmedScam = false,
                headline = "High Impersonation Risk — Verify Independently",
                explanation = "At least one classic impersonation warning sign is present. Do not trust the caller's identity on their word alone.",
                legalFacts = legalFacts,
                immediateSteps = listOf(
                    "Hang up and call the official verified number from Cybme's Helpline Directory.",
                    "Never share OTPs, Aadhaar/PAN photos, or screen access on an inbound call."
                )
            )
            else -> DigitalArrestTriageResult(
                riskLevel = RiskLevel.SAFE,
                isConfirmedScam = false,
                headline = "No Active Digital Arrest Indicators Selected",
                explanation = "Stay alert: if any caller ever switches to threats, secrecy, video-call detention, OTPs, or money transfers, hang up immediately.",
                legalFacts = legalFacts,
                immediateSteps = listOf(
                    "Save a secret family 'safe word' to protect against AI voice-cloning emergency scams.",
                    "Enable Cybme Live Call Screening to flag high-risk numbers automatically."
                )
            )
        }
    }
}
