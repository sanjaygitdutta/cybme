package com.cybme.app.domain.scam

import com.cybme.app.domain.model.FinancialFraudResult
import com.cybme.app.domain.model.FinancialFraudType
import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.domain.model.ThreatCategory
import com.cybme.app.domain.model.ThreatFinding
import com.cybme.app.domain.model.VerificationResource
import com.cybme.app.domain.url.UrlThreatAnalyzer
import java.util.Locale

/**
 * Dedicated engine for Threat #7: Investment, Job & Financial Frauds
 * (Fake trading/crypto apps, Telegram/WhatsApp part-time task scams, and predatory extortion loan apps).
 */
class FinancialFraudAnalyzer(
    private val urlThreatAnalyzer: UrlThreatAnalyzer = UrlThreatAnalyzer()
) {
    private val taskJobPatterns = listOf(
        "part time job", "part-time job", "work from home", "like youtube",
        "subscribe youtube", "google maps review", "hotel review", "amazon rating",
        "prepaid task", "welfare task", "merchant task", "receptionist on telegram",
        "telegram mentor", "salary per day", "earn daily", "₹3000", "₹5000", "rs 5000",
        "registration fee", "security deposit", "training fee", "task completed",
        "घर बैठे कमाएं", "पार्ट टाइम जॉब", "टास्क पूरा"
    )

    private val tradingCryptoPatterns = listOf(
        "guaranteed return", "guaranteed profit", "double your money", "200% profit",
        "100% accuracy", "upper circuit", "insider stock", "vip trading group",
        "institutional account", "block trade", "ipo allotment quota", "usdt arbitrage",
        "forex robot", "crypto mining pool", "binary trading", "withdraw tax fee",
        "pay 20% tax to withdraw", "account frozen deposit more", "sebi insider",
        "गारंटीड रिटर्न", "वीआईपी ग्रुप", "ट्रेडिंग टिप्स"
    )

    private val predatoryLoanPatterns = listOf(
        "7 day loan", "7-day loan", "instant loan no cibil", "zero document loan",
        "aadhaar pan instant cash", "processing fee 30%", "processing fee 40%",
        "morphed photo", "send to your contacts", "contact list leak",
        "harassment call", "loan repayment threat", "whatsapp loan app",
        "तुरंत लोन", "बिना सिबिल लोन"
    )

    private val lotteryRewardPatterns = listOf(
        "kbc lottery", "whatsapp winner", "won ₹25 lakh", "won 25 lakh",
        "lucky draw winner", "processing fee for prize", "gift voucher won",
        "scratch card winner", "लॉटरी जीती"
    )

    fun analyze(
        inputText: String,
        blockedDomains: Set<String> = emptySet()
    ): FinancialFraudResult {
        val text = inputText.trim()
        val lower = text.lowercase(Locale.ROOT)
        val findings = mutableListOf<ThreatFinding>()

        val taskHits = taskJobPatterns.filter { lower.contains(it) }
        val tradingHits = tradingCryptoPatterns.filter { lower.contains(it) }
        val loanHits = predatoryLoanPatterns.filter { lower.contains(it) }
        val lotteryHits = lotteryRewardPatterns.filter { lower.contains(it) }

        val taskScore = (taskHits.size * 35).coerceAtMost(95)
        val tradingScore = (tradingHits.size * 38).coerceAtMost(95)
        val loanScore = (loanHits.size * 40).coerceAtMost(95)
        val lotteryScore = (lotteryHits.size * 45).coerceAtMost(95)

        if (taskHits.isNotEmpty()) {
            findings += ThreatFinding(
                title = "Part-Time Task / Fake Job Scam Signals",
                detail = "Matched known task-fraud hooks (${taskHits.take(4).joinToString(", ")}). Scammers pay small ₹150–₹500 initial payouts to build trust, then steal lakhs via 'prepaid merchant tasks'.",
                severity = if (taskScore >= 65) RiskLevel.CRITICAL else RiskLevel.HIGH_RISK,
                category = ThreatCategory.FINANCIAL_FRAUD
            )
        }

        if (tradingHits.isNotEmpty()) {
            findings += ThreatFinding(
                title = "Fake Trading / Pig-Butchering Investment Signals",
                detail = "Matched fraudulent investment promises (${tradingHits.take(4).joinToString(", ")}). Legitimate SEBI-registered brokers NEVER guarantee profits, run WhatsApp VIP IPO groups, or ask for 'withdrawal tax' deposits.",
                severity = if (tradingScore >= 65) RiskLevel.CRITICAL else RiskLevel.HIGH_RISK,
                category = ThreatCategory.FINANCIAL_FRAUD
            )
        }

        if (loanHits.isNotEmpty()) {
            findings += ThreatFinding(
                title = "Illegal / Predatory Instant Loan App Signals",
                detail = "Matched illegal loan / extortion cues (${loanHits.take(4).joinToString(", ")}). RBI guidelines ban 7-day extortion loans and forbid loan apps from harvesting your contacts or gallery.",
                severity = if (loanScore >= 65) RiskLevel.CRITICAL else RiskLevel.HIGH_RISK,
                category = ThreatCategory.FINANCIAL_FRAUD
            )
        }

        if (lotteryHits.isNotEmpty()) {
            findings += ThreatFinding(
                title = "Fake Lottery / Advance-Fee Reward Trap",
                detail = "Matched advance-fee prize lures (${lotteryHits.take(3).joinToString(", ")}).",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.FINANCIAL_FRAUD
            )
        }

        // Check if Telegram / WhatsApp group + money transfer is combined
        val pushesToTelegram = lower.contains("telegram") || lower.contains("t.me/")
        val mentionsDeposit = lower.contains("deposit") || lower.contains("invest") || lower.contains("recharge") || lower.contains("transfer")
        var bonusScore = 0
        if (pushesToTelegram && mentionsDeposit) {
            bonusScore += 30
            findings += ThreatFinding(
                title = "Telegram Money-Deposit Funnel",
                detail = "Moving victims from WhatsApp/Instagram to Telegram groups to deposit funds is the #1 Indian investment & task scam pattern.",
                severity = RiskLevel.HIGH_RISK,
                category = ThreatCategory.FINANCIAL_FRAUD
            )
        }

        // Check embedded URLs
        val urls = UrlThreatAnalyzer.extractUrlsFromText(text)
        urls.forEach { url ->
            val res = urlThreatAnalyzer.analyze(url, blockedDomains = blockedDomains)
            if (res.riskLevel.priority >= RiskLevel.HIGH_RISK.priority) {
                bonusScore += 30
                findings += ThreatFinding(
                    title = "High-Risk Financial / Trading Link (${res.domain})",
                    detail = res.findings.firstOrNull()?.detail ?: res.headline,
                    severity = res.riskLevel,
                    category = ThreatCategory.FINANCIAL_FRAUD
                )
            }
        }

        val maxCategoryScore = maxOf(taskScore, tradingScore, loanScore, lotteryScore)
        val totalScore = (maxCategoryScore + bonusScore).coerceIn(0, 100)

        val primaryType = when {
            maxCategoryScore == 0 -> FinancialFraudType.NONE
            tradingScore == maxCategoryScore -> FinancialFraudType.FAKE_TRADING_CRYPTO
            loanScore == maxCategoryScore -> FinancialFraudType.PREDATORY_LOAN
            taskScore == maxCategoryScore -> FinancialFraudType.PART_TIME_TASK
            else -> FinancialFraudType.LOTTERY_REWARD
        }

        val riskLevel = when {
            totalScore >= 70 -> RiskLevel.CRITICAL
            totalScore >= 35 -> RiskLevel.HIGH_RISK
            totalScore >= 15 -> RiskLevel.CAUTION
            else -> RiskLevel.SAFE
        }

        val headline = when (riskLevel) {
            RiskLevel.CRITICAL -> "CONFIRMED ${primaryType.label.uppercase(Locale.ROOT)} PATTERN"
            RiskLevel.HIGH_RISK -> "High Risk: ${primaryType.label}"
            RiskLevel.CAUTION -> "Financial Red Flags — Verify Official Registration"
            RiskLevel.SAFE -> "No Obvious Financial Fraud Script Matched"
        }

        val verificationLinks = listOf(
            VerificationResource(
                title = "SEBI Registered Brokers & Advisors Check",
                url = "https://www.sebi.gov.in/sebiweb/other/OtherAction.do?doRecognisedFpi=yes&intmId=13",
                description = "Verify if a stock broker, trading app, or investment advisor is legally registered with SEBI."
            ),
            VerificationResource(
                title = "RBI Alert List (Unauthorized Forex & Trading)",
                url = "https://www.rbi.org.in/Scripts/bs_viewcontent.aspx?Id=4235",
                description = "Check official RBI warning list of unauthorized trading & forex platforms."
            ),
            VerificationResource(
                title = "RBI Sachet Portal (Report Illegal Loan / Deposit Schemes)",
                url = "https://sachet.rbi.org.in",
                description = "Check registered NBFCs and report predatory loan or illegal deposit schemes."
            ),
            VerificationResource(
                title = "National Cyber Crime Portal (1930 / NCRP)",
                url = "https://cybercrime.gov.in",
                description = "File an official cyber financial fraud complaint immediately."
            )
        )

        val advice = when (primaryType) {
            FinancialFraudType.PART_TIME_TASK -> listOf(
                "STOP immediately — NEVER pay any 'prepaid task', 'VIP upgrade', or 'unlock withdrawal' deposit.",
                "Legitimate employers never ask you to transfer money to earn salary.",
                "Block the Telegram mentor/receptionist and report bank/UPI accounts on 1930."
            )
            FinancialFraudType.FAKE_TRADING_CRYPTO -> listOf(
                "Fake trading apps show fabricated profits on-screen to lure bigger deposits — withdrawals are never real.",
                "Verify every broker directly on sebi.gov.in and check RBI's Forex Alert List before investing ₹1.",
                "Never pay '20% tax' or 'verification fees' to unlock a frozen trading balance."
            )
            FinancialFraudType.PREDATORY_LOAN -> listOf(
                "Do NOT install loan APKs sent on WhatsApp. Inspect any APK first in Cybme's Device tab.",
                "Never grant Contacts, Call Logs, or Photo Gallery permissions to a loan app.",
                "If being blackmailed, DO NOT keep paying extortion money—preserve screenshots and file on cybercrime.gov.in (1930)."
            )
            FinancialFraudType.LOTTERY_REWARD -> listOf(
                "You cannot win a lottery you never entered. Never pay 'GST/processing fee' to claim a prize."
            )
            FinancialFraudType.NONE -> listOf(
                "Always verify investment platforms on SEBI/RBI portals before transferring funds."
            )
        }

        return FinancialFraudResult(
            inputText = text,
            primaryFraudType = primaryType,
            riskLevel = riskLevel,
            riskScore = totalScore,
            headline = headline,
            findings = findings,
            actionAdvice = advice,
            verificationLinks = verificationLinks
        )
    }
}
