package com.cybme.app.ui.screens

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AccountBalance
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.DocumentScanner
import androidx.compose.material.icons.filled.FamilyRestroom
import androidx.compose.material.icons.filled.GppBad
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.PhoneInTalk
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.ReportProblem
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.WifiLock
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.cybme.app.data.local.CybmePreferencesStore
import com.cybme.app.data.local.CybmeUserPreferences
import com.cybme.app.data.local.ScanHistoryEntity
import com.cybme.app.domain.guardian.FamilyGuardianEngine
import com.cybme.app.domain.guardian.FamilyGuardianProfile
import com.cybme.app.domain.model.DigitalArrestTriageInput
import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.ui.CybmeUiState
import com.cybme.app.ui.components.AdviceCard
import com.cybme.app.ui.components.PulsingStatusPill
import com.cybme.app.ui.components.QuickActionGlassTile
import com.cybme.app.ui.components.RiskBadge
import com.cybme.app.ui.components.SectionHeader
import com.cybme.app.ui.components.ShieldScoreRing
import com.cybme.app.ui.components.ThreatTileCard
import com.cybme.app.ui.components.VerdictBanner
import com.cybme.app.ui.theme.HeroDarkGradient
import com.cybme.app.ui.theme.RiskCautionAmber
import com.cybme.app.ui.theme.RiskCriticalRed
import com.cybme.app.ui.theme.RiskHighOrange
import com.cybme.app.ui.theme.RiskSafeGreen
import com.cybme.app.ui.theme.ShieldCyan
import com.cybme.app.ui.theme.ShieldEmerald
import com.cybme.app.ui.theme.accentColor
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale

@Composable
fun HomeScreen(
    uiState: CybmeUiState,
    userPreferences: CybmeUserPreferences,
    recentScans: List<ScanHistoryEntity>,
    threatDomainCount: Int,
    onNavigateToQr: () -> Unit,
    onNavigateToScam: (initialSubTab: Int) -> Unit,
    onNavigateToCallBreach: (initialSubTab: Int) -> Unit,
    onNavigateToDeviceWifi: () -> Unit,
    onRunFullCheckup: () -> Unit,
    onUpdateTriage: ((DigitalArrestTriageInput) -> DigitalArrestTriageInput) -> Unit,
    onResetTriage: () -> Unit,
    onSaveGuardianProfile: (FamilyGuardianProfile) -> Unit,
    onSyncFeeds: () -> Unit,
    onClearHistory: () -> Unit,
    onEraseAllDpdpData: () -> Unit
) {
    val context = LocalContext.current
    var showDigitalArrestTriage by remember { mutableStateOf(false) }
    var showEmergencyKit by remember { mutableStateOf(false) }
    var showGuardianEditor by remember { mutableStateOf(false) }

    val posture = uiState.devicePosture
    val score = posture?.shieldScore ?: 85
    val killChain = posture?.killChainStatus
    val wifiReport = posture?.wifiReport
    val ratCount = posture?.installedRemoteAccessApps?.size ?: 0
    val guardian = userPreferences.guardianProfile
    val totalHardening = CybmePreferencesStore.defaultHardeningTasks(userPreferences.completedHardeningIds).size
    val doneHardening = userPreferences.completedHardeningIds.size

    val greeting = remember(userPreferences.userDisplayName, userPreferences.preferHindiAdvice) {
        val hour = Calendar.getInstance().get(Calendar.HOUR_OF_DAY)
        val prefix = if (userPreferences.preferHindiAdvice) {
            when {
                hour < 12 -> "सुप्रभात"
                hour < 17 -> "नमस्ते"
                else -> "शुभ संध्या"
            }
        } else {
            when {
                hour < 12 -> "Good Morning"
                hour < 17 -> "Good Afternoon"
                else -> "Good Evening"
            }
        }
        val name = userPreferences.userDisplayName.trim()
        if (name.isNotBlank()) "$prefix, $name" else prefix
    }

    val overallRiskColor = when {
        killChain?.riskLevel == RiskLevel.CRITICAL || score < 55 -> RiskCriticalRed
        score < 80 -> RiskCautionAmber
        else -> ShieldEmerald
    }
    val statusPillText = when {
        killChain?.riskLevel == RiskLevel.CRITICAL -> "LIVE SCAM ALERT"
        score < 55 -> "ACTION REQUIRED"
        score < 80 -> "REVIEW SETTINGS"
        else -> "SHIELD ACTIVE"
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // 1. Personalized Greeting Header + Live Pulsing Shield Pill
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = greeting,
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.ExtraBold,
                        color = MaterialTheme.colorScheme.onBackground
                    )
                    Text(
                        text = if (userPreferences.preferHindiAdvice) {
                            "7 प्रमुख साइबर खतरों से रीयल-टाइम सुरक्षा"
                        } else {
                            "7-Threat Everyday India Cyber Defense"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Spacer(Modifier.width(8.dp))
                PulsingStatusPill(text = statusPillText, color = overallRiskColor)
            }
        }

        // 2. LIVE KILL-CHAIN ALERT (Only visible if active call + screen-share / RAT risk detected)
        if (killChain != null && killChain.riskLevel.priority >= RiskLevel.HIGH_RISK.priority) {
            item {
                VerdictBanner(
                    riskLevel = killChain.riskLevel,
                    headline = killChain.headline,
                    subtitle = killChain.detail
                )
            }
        }

        // 3. Flagship Luminous Hero Shield Command Card
        item {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(24.dp))
                    .background(HeroDarkGradient)
                    .border(
                        width = 1.2.dp,
                        color = overallRiskColor.copy(alpha = 0.42f),
                        shape = RoundedCornerShape(24.dp)
                    )
                    .padding(18.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        ShieldScoreRing(score = score)
                        Spacer(Modifier.width(16.dp))
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(
                                text = when {
                                    score >= 80 -> "Strong Protection"
                                    score >= 55 -> "Moderate Shield"
                                    else -> "Risks Detected"
                                },
                                style = MaterialTheme.typography.titleLarge,
                                fontWeight = FontWeight.ExtraBold,
                                color = Color.White
                            )
                            HeroMetricRow(
                                label = "Wi-Fi & Device",
                                value = wifiReport?.riskLevel?.label ?: "Auditing...",
                                valueColor = wifiReport?.riskLevel?.accentColor() ?: ShieldCyan
                            )
                            HeroMetricRow(
                                label = "Hardening",
                                value = "$doneHardening/$totalHardening completed",
                                valueColor = if (doneHardening == totalHardening) RiskSafeGreen else ShieldCyan
                            )
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Text(
                                    text = "$threatDomainCount threat domains synced",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = Color(0xFFA7B8D9)
                                )
                                IconButton(
                                    onClick = onSyncFeeds,
                                    modifier = Modifier.size(22.dp)
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.Refresh,
                                        contentDescription = "Sync Threat Feeds",
                                        tint = ShieldEmerald,
                                        modifier = Modifier.size(16.dp)
                                    )
                                }
                            }
                        }
                    }

                    Button(
                        onClick = onRunFullCheckup,
                        enabled = !uiState.isLoading,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(46.dp),
                        shape = RoundedCornerShape(13.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = ShieldEmerald,
                            contentColor = Color(0xFF002114)
                        )
                    ) {
                        Icon(Icons.Default.VerifiedUser, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (uiState.isLoading) "Running Security Checkup..." else "Run Full Security & Wi-Fi Checkup",
                            fontWeight = FontWeight.ExtraBold
                        )
                    }
                }
            }
        }

        // 4. Thumb-Zone 1-Tap Quick Actions Strip
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                QuickActionGlassTile(
                    icon = Icons.Default.QrCodeScanner,
                    label = "Scan QR",
                    accentColor = ShieldEmerald,
                    onClick = onNavigateToQr,
                    modifier = Modifier.weight(1f)
                )
                QuickActionGlassTile(
                    icon = Icons.Default.DocumentScanner,
                    label = "Scam OCR",
                    accentColor = ShieldCyan,
                    onClick = { onNavigateToScam(0) },
                    modifier = Modifier.weight(1f)
                )
                QuickActionGlassTile(
                    icon = Icons.Default.Android,
                    label = "Scan APK",
                    accentColor = RiskCautionAmber,
                    onClick = onNavigateToDeviceWifi,
                    modifier = Modifier.weight(1f)
                )
                QuickActionGlassTile(
                    icon = Icons.Default.ReportProblem,
                    label = "1930 SOS",
                    accentColor = RiskCriticalRed,
                    onClick = {
                        showEmergencyKit = !showEmergencyKit
                        if (showEmergencyKit) showDigitalArrestTriage = false
                    },
                    modifier = Modifier.weight(1f)
                )
            }
        }

        // 5. Sleek SOS / Digital Arrest Emergency Strip
        item {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(18.dp))
                    .background(RiskCriticalRed.copy(alpha = 0.12f))
                    .border(1.dp, RiskCriticalRed.copy(alpha = 0.42f), RoundedCornerShape(18.dp))
                    .padding(14.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(34.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(RiskCriticalRed.copy(alpha = 0.2f)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = Icons.Default.ReportProblem,
                                contentDescription = null,
                                tint = RiskCriticalRed,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Bank / Police / CBI Call Threat?",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = "30-second Digital Arrest reality check or instant 1930 & ##002# rescue",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = {
                                showDigitalArrestTriage = !showDigitalArrestTriage
                                if (showDigitalArrestTriage) showEmergencyKit = false
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = RiskCriticalRed),
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(if (showDigitalArrestTriage) "Hide Check" else "30s Reality Check", maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = {
                                showEmergencyKit = !showEmergencyKit
                                if (showEmergencyKit) showDigitalArrestTriage = false
                            },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(if (showEmergencyKit) "Hide SOS Kit" else "1930 Panic Kit", maxLines = 1)
                        }
                    }
                }
            }
        }

        // Smoothly Animated Digital Arrest Reality Check
        item {
            AnimatedVisibility(
                visible = showDigitalArrestTriage,
                enter = expandVertically() + fadeIn(),
                exit = shrinkVertically() + fadeOut()
            ) {
                DigitalArrestTriageCard(
                    uiState = uiState,
                    onUpdate = onUpdateTriage,
                    onReset = onResetTriage,
                    onDial1930 = { openDialer(context, "1930") },
                    onAlertFamily = {
                        triggerGuardianOrShareAlert(
                            context = context,
                            profile = guardian,
                            threatType = "Digital Arrest / Impersonation Call",
                            threatSummary = uiState.triageResult?.headline ?: "Suspicious police/bank call"
                        )
                    }
                )
            }
        }

        // Smoothly Animated 1930 Golden-Hour Emergency Kit
        item {
            AnimatedVisibility(
                visible = showEmergencyKit,
                enter = expandVertically() + fadeIn(),
                exit = shrinkVertically() + fadeOut()
            ) {
                EmergencyPanicKitCard(
                    onDial1930 = { openDialer(context, "1930") },
                    onCancelForwarding = { openDialer(context, "##002#") },
                    onOpenNcrp = { openBrowser(context, "https://cybercrime.gov.in") },
                    onOpenChakshu = { openBrowser(context, "https://sancharsaathi.gov.in") },
                    onAlertFamily = {
                        triggerGuardianOrShareAlert(
                            context = context,
                            profile = guardian,
                            threatType = "Cyber Fraud Emergency",
                            threatSummary = "Urgent verification needed before transferring money or sharing OTP"
                        )
                    }
                )
            }
        }

        // 6. Family Shield / Guardian Mode + Voice-Clone Safe-Word Card
        item {
            FamilyGuardianHomeCard(
                profile = guardian,
                expanded = showGuardianEditor,
                onToggleExpand = { showGuardianEditor = !showGuardianEditor },
                onSave = {
                    onSaveGuardianProfile(it)
                    showGuardianEditor = false
                },
                onCallGuardian = {
                    if (guardian.isConfigured) openDialer(context, guardian.guardianPhone)
                },
                onWhatsAppGuardian = {
                    triggerGuardianOrShareAlert(
                        context = context,
                        profile = guardian,
                        threatType = "Safety Verification Check",
                        threatSummary = "Please call me to verify a suspicious message or call"
                    )
                }
            )
        }

        // 7. All 7 Everyday Cyber Threats — Live Protection Radar Grid
        item {
            SectionHeader(
                title = "7-Threat Protection Radar",
                subtitle = "Live status across every major consumer cyber risk in India."
            )
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    ThreatTileCard(
                        icon = Icons.Default.PhoneInTalk,
                        title = "1. Impersonation",
                        subtitle = "Call Shield, TRAI 1600 & Digital Arrest",
                        accentColor = RiskCriticalRed,
                        statusBadge = "Shield On",
                        statusColor = ShieldEmerald,
                        onClick = { onNavigateToCallBreach(0) },
                        modifier = Modifier.weight(1f)
                    )
                    ThreatTileCard(
                        icon = Icons.Default.Link,
                        title = "2. Phishing / SMS",
                        subtitle = "Links, TRAI -T/-P & 8-Lang OCR",
                        accentColor = RiskHighOrange,
                        statusBadge = "${threatDomainCount}+ Rules",
                        statusColor = ShieldCyan,
                        onClick = { onNavigateToScam(0) },
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    ThreatTileCard(
                        icon = Icons.Default.QrCodeScanner,
                        title = "3. QR / UPI Fraud",
                        subtitle = "Mandate, Refund & APK QR Guard",
                        accentColor = ShieldEmerald,
                        statusBadge = "Pre-Flight",
                        statusColor = ShieldEmerald,
                        onClick = onNavigateToQr,
                        modifier = Modifier.weight(1f)
                    )
                    ThreatTileCard(
                        icon = Icons.Default.GppBad,
                        title = "4. APK Malware",
                        subtitle = "APK Scanner & AnyDesk/RAT Guard",
                        accentColor = RiskCautionAmber,
                        statusBadge = if (ratCount > 0) "$ratCount RAT Found" else "Clean",
                        statusColor = if (ratCount > 0) RiskCriticalRed else RiskSafeGreen,
                        onClick = onNavigateToDeviceWifi,
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    ThreatTileCard(
                        icon = Icons.Default.Key,
                        title = "5. Data Breaches",
                        subtitle = "k-Anonymity Passwords & Watchlist",
                        accentColor = ShieldCyan,
                        statusBadge = "$doneHardening/$totalHardening Safe",
                        statusColor = if (doneHardening >= 4) RiskSafeGreen else RiskCautionAmber,
                        onClick = { onNavigateToCallBreach(1) },
                        modifier = Modifier.weight(1f)
                    )
                    ThreatTileCard(
                        icon = Icons.Default.WifiLock,
                        title = "6. Wi-Fi & MitM",
                        subtitle = "Encryption, Proxy, TLS & Private DNS",
                        accentColor = ShieldEmerald,
                        statusBadge = wifiReport?.riskLevel?.label ?: "Ready",
                        statusColor = wifiReport?.riskLevel?.accentColor() ?: ShieldCyan,
                        onClick = onNavigateToDeviceWifi,
                        modifier = Modifier.weight(1f)
                    )
                }
                ThreatTileCard(
                    icon = Icons.Default.AccountBalance,
                    title = "7. Investment, Job & Predatory Loan Frauds",
                    subtitle = "Telegram task traps, fake VIP trading groups, 7-day extortion loan APKs & SEBI/RBI checks",
                    accentColor = RiskHighOrange,
                    statusBadge = "SEBI / RBI",
                    statusColor = ShieldCyan,
                    onClick = { onNavigateToScam(2) },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        // 8. Recent Local Scan Activity
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                SectionHeader(
                    title = "Recent Activity",
                    subtitle = "100% private local log stored on your device.",
                    modifier = Modifier.weight(1f)
                )
                if (recentScans.isNotEmpty()) {
                    TextButton(onClick = onClearHistory) {
                        Icon(Icons.Default.DeleteOutline, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Clear")
                    }
                }
            }
        }

        if (recentScans.isEmpty()) {
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(Icons.Default.Security, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Spacer(Modifier.width(12.dp))
                        Text(
                            text = "Your local activity feed is clean. Scan any UPI QR, share a WhatsApp message to Cybme, or tap 'Run Full Security Checkup' above.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        } else {
            items(recentScans.take(8), key = { it.id }) { item ->
                val risk = runCatching { RiskLevel.valueOf(item.riskLevel) }.getOrDefault(RiskLevel.CAUTION)
                val formattedTime = remember(item.timestampMs) {
                    SimpleDateFormat("dd MMM, hh:mm a", Locale.getDefault()).format(Date(item.timestampMs))
                }
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "${item.category} · $formattedTime",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.secondary
                            )
                            Text(
                                text = item.headline,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1
                            )
                            Text(
                                text = item.targetSummary,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        RiskBadge(riskLevel = risk)
                    }
                }
            }
        }

        // 9. DPDP Privacy Control Footer (Right to Erasure)
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "DPDP Privacy Control",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "Zero contact uploads · On-device first · Erase all local data anytime.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    OutlinedButton(onClick = onEraseAllDpdpData) {
                        Icon(Icons.Default.DeleteForever, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Erase All")
                    }
                }
            }
        }
    }
}

@Composable
private fun HeroMetricRow(
    label: String,
    value: String,
    valueColor: Color
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = Color(0xFFA7B8D9)
        )
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.Bold,
            color = valueColor
        )
    }
}

@Composable
private fun FamilyGuardianHomeCard(
    profile: FamilyGuardianProfile,
    expanded: Boolean,
    onToggleExpand: () -> Unit,
    onSave: (FamilyGuardianProfile) -> Unit,
    onCallGuardian: () -> Unit,
    onWhatsAppGuardian: () -> Unit
) {
    var name by remember(profile.guardianName) { mutableStateOf(profile.guardianName) }
    var phone by remember(profile.guardianPhone) { mutableStateOf(profile.guardianPhone) }
    var safeWord by remember(profile.verbalSafeWord) { mutableStateOf(profile.verbalSafeWord) }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f), RoundedCornerShape(18.dp)),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                    Box(
                        modifier = Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(ShieldEmerald.copy(alpha = 0.14f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Default.FamilyRestroom,
                            contentDescription = null,
                            tint = ShieldEmerald,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text(
                            text = "Family Shield & Voice-Clone Safe-Word",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = if (profile.isConfigured) {
                                "Guardian: ${profile.guardianName} (${profile.guardianPhone})"
                            } else {
                                "Protect parents/elders & defeat AI voice-cloning scams"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                TextButton(onClick = onToggleExpand) {
                    Text(if (expanded) "Close" else if (profile.isConfigured) "Edit" else "Setup")
                }
            }

            if (profile.isConfigured && !expanded) {
                if (profile.verbalSafeWord.isNotBlank()) {
                    Text(
                        text = "AI Voice-Clone Safe-Word active — ask emergency callers for your secret word first.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.secondary
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilledTonalButton(onClick = onCallGuardian, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Default.Call, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Call ${profile.guardianName}", maxLines = 1)
                    }
                    OutlinedButton(onClick = onWhatsAppGuardian, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("WhatsApp Alert", maxLines = 1)
                    }
                }
            }

            AnimatedVisibility(visible = expanded) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text("Trusted Guardian Name (e.g. Son / Daughter / Spouse)") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true
                    )
                    OutlinedTextField(
                        value = phone,
                        onValueChange = { phone = it },
                        label = { Text("Guardian Phone / WhatsApp Number") },
                        placeholder = { Text("10-digit Indian mobile number") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true
                    )
                    OutlinedTextField(
                        value = safeWord,
                        onValueChange = { safeWord = it },
                        label = { Text("Secret Family Verbal Safe-Word (AI Voice-Clone Defense)") },
                        placeholder = { Text("e.g. a private family nickname only you both know") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true
                    )
                    AdviceCard(
                        title = "AI Voice-Cloning Defense",
                        steps = FamilyGuardianEngine.voiceCloningDefenseTips(safeWord)
                    )
                    Button(
                        onClick = { onSave(FamilyGuardianProfile(name, phone, safeWord)) },
                        enabled = name.isNotBlank() && phone.filter { it.isDigit() }.length >= 10,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Save Family Guardian Locally")
                    }
                }
            }
        }
    }
}

@Composable
private fun DigitalArrestTriageCard(
    uiState: CybmeUiState,
    onUpdate: ((DigitalArrestTriageInput) -> DigitalArrestTriageInput) -> Unit,
    onReset: () -> Unit,
    onDial1930: () -> Unit,
    onAlertFamily: () -> Unit
) {
    val input = uiState.triageInput
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "30-Second Digital Arrest Reality Check",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                TextButton(onClick = onReset) { Text("Reset") }
            }
            Text(
                text = "Tick everything happening on the call right now:",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            TriageCheckboxRow(
                checked = input.claimsPoliceCbiCustomsTrai,
                label = "Caller claims to be Police, CBI, ED, Customs, TRAI, or Bank Fraud Dept",
                onCheckedChange = { v -> onUpdate { it.copy(claimsPoliceCbiCustomsTrai = v) } }
            )
            TriageCheckboxRow(
                checked = input.keptOnVideoOrVoiceCall,
                label = "Keeping you continuously on WhatsApp/Skype video or voice call",
                onCheckedChange = { v -> onUpdate { it.copy(keptOnVideoOrVoiceCall = v) } }
            )
            TriageCheckboxRow(
                checked = input.demandsMoneyTransferOrVerificationAccount,
                label = "Asking to transfer money to a 'safe/RBI verification' account or pay fine",
                onCheckedChange = { v -> onUpdate { it.copy(demandsMoneyTransferOrVerificationAccount = v) } }
            )
            TriageCheckboxRow(
                checked = input.asksForOtpOrScreenShareApp,
                label = "Asking for SMS OTP, UPI PIN, Aadhaar/PAN, or to install AnyDesk/TeamViewer",
                onCheckedChange = { v -> onUpdate { it.copy(asksForOtpOrScreenShareApp = v) } }
            )
            TriageCheckboxRow(
                checked = input.calledFromTenDigitOrForeignNumber,
                label = "Call came from a 10-digit mobile number or international prefix (not 1600)",
                onCheckedChange = { v -> onUpdate { it.copy(calledFromTenDigitOrForeignNumber = v) } }
            )
            TriageCheckboxRow(
                checked = input.threatensImmediateArrestOrSecrecy,
                label = "Threatening immediate arrest/case and ordering you NOT to tell family",
                onCheckedChange = { v -> onUpdate { it.copy(threatensImmediateArrestOrSecrecy = v) } }
            )

            val result = uiState.triageResult
            if (result != null) {
                HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                VerdictBanner(
                    riskLevel = result.riskLevel,
                    headline = result.headline,
                    subtitle = result.explanation
                )
                AdviceCard(title = "Immediate Survival Steps", steps = result.immediateSteps)
                AdviceCard(title = "Indian Legal Facts", steps = result.legalFacts)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = onDial1930,
                        colors = ButtonDefaults.buttonColors(containerColor = RiskCriticalRed),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Default.Call, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Dial 1930")
                    }
                    FilledTonalButton(
                        onClick = onAlertFamily,
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Alert Family")
                    }
                }
            }
        }
    }
}

@Composable
private fun TriageCheckboxRow(
    checked: Boolean,
    label: String,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f))
            .padding(horizontal = 8.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Checkbox(checked = checked, onCheckedChange = onCheckedChange)
        Spacer(Modifier.width(6.dp))
        Text(text = label, style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun EmergencyPanicKitCard(
    onDial1930: () -> Unit,
    onCancelForwarding: () -> Unit,
    onOpenNcrp: () -> Unit,
    onOpenChakshu: () -> Unit,
    onAlertFamily: () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                text = "Golden-Hour Cyber Fraud Emergency Kit",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = RiskCriticalRed
            )
            Text(
                text = "Reporting within the first 1–2 hours dramatically increases the chance of freezing scammer accounts via I4C / CFCFRMS.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = onDial1930,
                    colors = ButtonDefaults.buttonColors(containerColor = RiskCriticalRed),
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Call 1930 Now")
                }
                FilledTonalButton(
                    onClick = onCancelForwarding,
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Dial ##002#")
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                OutlinedButton(onClick = onOpenNcrp, modifier = Modifier.weight(1f)) {
                    Text("cybercrime.gov.in", maxLines = 1)
                }
                OutlinedButton(onClick = onOpenChakshu, modifier = Modifier.weight(1f)) {
                    Text("Sanchar Saathi", maxLines = 1)
                }
            }
            FilledTonalButton(onClick = onAlertFamily, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Send Emergency Help Alert to Family Member")
            }
            AdviceCard(
                title = "Golden-Hour Action Steps",
                steps = listOf(
                    "Call 1930 immediately with your UPI UTR / Transaction Reference ID and exact debit amount.",
                    "Dial ##002# to instantly wipe any hidden *401*/*21* call/OTP forwarding.",
                    "Uninstall AnyDesk/TeamViewer or any suspicious WhatsApp APK immediately (use Airplane Mode if phone acts on its own).",
                    "Open WhatsApp → Linked Devices and log out all unrecognized browsers/computers."
                )
            )
        }
    }
}

fun openDialer(context: Context, number: String) {
    runCatching {
        val intent = Intent(Intent.ACTION_DIAL, Uri.parse("tel:${Uri.encode(number)}"))
        context.startActivity(intent)
    }
}

fun openBrowser(context: Context, url: String) {
    runCatching {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
        context.startActivity(intent)
    }
}

fun triggerGuardianOrShareAlert(
    context: Context,
    profile: FamilyGuardianProfile,
    threatType: String,
    threatSummary: String
) {
    val msg = FamilyGuardianEngine.buildAlertMessage(profile.guardianName, threatType, threatSummary)
    if (profile.isConfigured) {
        val waUrl = FamilyGuardianEngine.buildWhatsAppUrl(profile.guardianPhone, msg)
        val launched = runCatching {
            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(waUrl)))
            true
        }.getOrDefault(false)
        if (launched) return
    }
    shareFamilyPanicAlert(context, msg)
}

fun shareFamilyPanicAlert(
    context: Context,
    customMessage: String = "URGENT CYBER SAFETY CHECK (via Cybme): I just received a suspicious call/message claiming urgent bank/police/KYC action. Please call me back immediately to help verify before I transfer money or share any details!"
) {
    runCatching {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, customMessage)
        }
        context.startActivity(Intent.createChooser(intent, "Alert a Trusted Family Member"))
    }
}
