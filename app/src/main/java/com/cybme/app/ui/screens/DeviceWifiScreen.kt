package com.cybme.app.ui.screens

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.WifiLock
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.cybme.app.domain.guardian.FamilyGuardianProfile
import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.ui.CybmeUiState
import com.cybme.app.ui.components.AdviceCard
import com.cybme.app.ui.components.FindingCard
import com.cybme.app.ui.components.RiskBadge
import com.cybme.app.ui.components.SectionHeader
import com.cybme.app.ui.components.VerdictBanner
import com.cybme.app.ui.theme.RiskCriticalRed

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DeviceWifiScreen(
    uiState: CybmeUiState,
    guardianProfile: FamilyGuardianProfile,
    onRunFullAudit: () -> Unit,
    onInspectApkUri: (Uri) -> Unit
) {
    val context = LocalContext.current

    // Store-safe Storage Access Framework (SAF) APK picker — zero restricted storage or QUERY_ALL_PACKAGES permission!
    val apkPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) onInspectApkUri(uri)
    }

    val posture = uiState.devicePosture
    val wifi = posture?.wifiReport

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // --- 1. Threat #4 & #7: On-Demand Sideloaded APK Malware & Predatory Loan Inspector ---
        item {
            SectionHeader(
                title = "APK Malware, Trojan & Loan App Inspector",
                subtitle = "Inspect any .apk downloaded from WhatsApp, Telegram, or Chrome BEFORE installing it — detects SMS OTP stealers, RATs, predatory extortion loan permissions, and MalwareBazaar hashes."
            )
        }
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Button(
                        onClick = {
                            apkPicker.launch(arrayOf("application/vnd.android.package-archive", "*/*"))
                        },
                        enabled = !uiState.isLoading,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Android, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Pick Downloaded .apk File to Scan")
                    }
                    if (!uiState.apkInspectError.isNullOrBlank()) {
                        Text(
                            text = uiState.apkInspectError,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
            }
        }

        val apk = uiState.apkRiskReport
        if (apk != null) {
            item {
                VerdictBanner(
                    riskLevel = apk.riskLevel,
                    headline = apk.headline,
                    subtitle = "${apk.appLabel} (${apk.packageName} v${apk.versionName})\nSHA-256: ${apk.sha256.take(24)}... · Score: ${apk.riskScore}/100"
                )
            }
            items(apk.findings) { finding ->
                FindingCard(finding = finding)
            }
            item {
                AdviceCard(steps = apk.actionAdvice)
            }
            if (apk.riskLevel == RiskLevel.CRITICAL) {
                item {
                    FilledTonalButton(
                        onClick = {
                            triggerGuardianOrShareAlert(
                                context = context,
                                profile = guardianProfile,
                                threatType = "Malicious Sideloaded APK",
                                threatSummary = "${apk.fileName}: ${apk.headline}"
                            )
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(
                            if (guardianProfile.isConfigured) {
                                "Alert Guardian (${guardianProfile.guardianName}) on WhatsApp"
                            } else {
                                "Warn a Family Member About This Malicious APK"
                            }
                        )
                    }
                }
            }
            if (apk.requestedPermissions.isNotEmpty()) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                    ) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                text = "Declared APK Permissions (${apk.requestedPermissions.size})",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = apk.requestedPermissions.take(15).joinToString(" · ") { it.substringAfterLast('.') },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }

        // --- 2. Installed Screen-Sharing / Remote Access Tool (RAT) Alert ---
        if (posture != null && posture.installedRemoteAccessApps.isNotEmpty()) {
            item {
                SectionHeader(
                    title = "Screen-Sharing / Remote Access Apps Found!",
                    subtitle = "Top tool used by bank KYC & Digital Arrest scammers to steal OTPs in real time."
                )
            }
            items(posture.installedRemoteAccessApps, key = { it.packageName }) { rat ->
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    colors = CardDefaults.cardColors(containerColor = RiskCriticalRed.copy(alpha = 0.14f))
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(rat.displayName, fontWeight = FontWeight.Bold)
                            Text(
                                rat.riskNote,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Button(
                            onClick = {
                                // Opens Android App Info (Uninstall + Force Stop + Permissions) reliably on all API levels without REQUEST_DELETE_PACKAGES!
                                val opened = runCatching {
                                    context.startActivity(
                                        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${rat.packageName}"))
                                    )
                                    true
                                }.getOrDefault(false)
                                if (!opened) {
                                    openAndroidSettings(context, Settings.ACTION_APPLICATION_SETTINGS)
                                }
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = RiskCriticalRed)
                        ) {
                            Icon(Icons.Default.DeleteForever, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Uninstall")
                        }
                    }
                }
            }
        }

        // --- 3. Threat #6: Real-Time Wi-Fi & MitM Security Auditor ---
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                SectionHeader(
                    title = "Wi-Fi & Network MitM Shield",
                    subtitle = "Encryption, Captive Portal, HTTP Proxy, Private DNS & Live TLS Certificate Probe.",
                    modifier = Modifier.weight(1f)
                )
                FilledTonalButton(
                    onClick = onRunFullAudit,
                    enabled = !uiState.isLoading
                ) {
                    Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Live Probe")
                }
            }
        }

        if (wifi != null) {
            item {
                VerdictBanner(
                    riskLevel = wifi.riskLevel,
                    headline = wifi.headline,
                    subtitle = "${wifi.ssid} · ${wifi.securityTypeLabel} · Private DNS: ${if (wifi.isPrivateDnsActive) wifi.privateDnsHost ?: "Active" else "OFF"}"
                )
            }
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.WifiLock, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                            Spacer(Modifier.width(8.dp))
                            Text("Network Inspection Telemetry", fontWeight = FontWeight.Bold)
                        }
                        Text("Encryption: ${wifi.securityTypeLabel}", style = MaterialTheme.typography.bodySmall)
                        Text("Captive Portal: ${if (wifi.isCaptivePortal) "YES (High Caution)" else "None"}", style = MaterialTheme.typography.bodySmall)
                        Text("HTTP Proxy MitM: ${if (wifi.hasHttpProxy) "DETECTED (${wifi.proxyAddress})" else "Clean (None)"}", style = MaterialTheme.typography.bodySmall)
                        Text("VPN Tunnel: ${if (wifi.isVpnActive) "Active" else "Off"}", style = MaterialTheme.typography.bodySmall)
                        Text("TLS Handshake Probe: ${wifi.tlsProbeDetail}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "1-Tap Free Encrypted Security DNS (Blocks MitM DNS Spoofing & Phishing):",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.secondary
                        )
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            AssistChip(
                                onClick = { copyToClipboard(context, "Quad9 Security DNS", "dns.quad9.net") },
                                leadingIcon = { Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(14.dp)) },
                                label = { Text("Copy dns.quad9.net") }
                            )
                            AssistChip(
                                onClick = { copyToClipboard(context, "Cloudflare Security DNS", "security.cloudflare-dns.com") },
                                leadingIcon = { Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(14.dp)) },
                                label = { Text("Copy Cloudflare Malware DNS") }
                            )
                        }
                        OutlinedButton(
                            onClick = { openAndroidSettings(context, Settings.ACTION_WIRELESS_SETTINGS) },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Default.Settings, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Open Network & Private DNS Settings")
                        }
                    }
                }
            }
            items(wifi.findings) { finding ->
                FindingCard(finding = finding)
            }
            item {
                AdviceCard(title = "Wi-Fi Protection Recommendations", steps = wifi.actionAdvice)
            }
        }

        // --- 4. Live Call + Screen-Share Kill-Chain & Device Security Posture ---
        if (posture != null) {
            val killChain = posture.killChainStatus
            if (killChain != null) {
                item {
                    VerdictBanner(
                        riskLevel = killChain.riskLevel,
                        headline = "Kill-Chain Guard: ${killChain.headline}",
                        subtitle = killChain.detail
                    )
                }
            }
            item {
                SectionHeader(
                    title = "Device Security & Anti-Spyware Posture",
                    subtitle = "Verify OS hardening and inspect hidden stalkerware/accessibility services."
                )
            }
            items(posture.checks, key = { it.id }) { check ->
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(check.title, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                            RiskBadge(riskLevel = check.riskLevel)
                        }
                        Text(
                            text = check.statusText,
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.secondary
                        )
                        Text(
                            text = check.detail,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (check.settingsAction != null && check.riskLevel != RiskLevel.SAFE) {
                            OutlinedButton(
                                onClick = { openAndroidSettings(context, check.settingsAction) },
                                modifier = Modifier.padding(top = 4.dp)
                            ) {
                                Text("Review in Android Settings")
                            }
                        }
                    }
                }
            }
        }

        // Anti-Spyware / Banking Trojan Deep Settings Shortcuts
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "Anti-Spyware Quick Audit Shortcuts",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Hidden banking trojans and stalkerware abuse Accessibility Services, Notification Listeners, and Device Admin privileges. Review these 3 Android menus monthly:",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        FilledTonalButton(onClick = { openPlayProtectSettings(context) }) {
                            Text("Google Play Protect")
                        }
                        FilledTonalButton(onClick = { openAndroidSettings(context, Settings.ACTION_ACCESSIBILITY_SETTINGS) }) {
                            Text("Accessibility Services")
                        }
                        FilledTonalButton(onClick = { openAndroidSettings(context, Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS) }) {
                            Text("Notification Access")
                        }
                        FilledTonalButton(onClick = { openAndroidSettings(context, Settings.ACTION_SECURITY_SETTINGS) }) {
                            Text("Device Admin & Security")
                        }
                        FilledTonalButton(onClick = { openUnknownSourcesSettings(context) }) {
                            Text("Install Unknown Apps")
                        }
                        FilledTonalButton(onClick = { openBrowserNotificationsSettings(context) }) {
                            Text("Browser Push Adware")
                        }
                    }
                }
            }
        }
    }
}

private fun openPlayProtectSettings(context: android.content.Context) {
    val launched = runCatching {
        val intent = Intent().apply {
            setClassName(
                "com.google.android.gms",
                "com.google.android.gms.security.settings.VerifyAppsSettingsActivity"
            )
        }
        context.startActivity(intent)
        true
    }.getOrDefault(false)
    if (!launched) {
        openAndroidSettings(context, Settings.ACTION_SECURITY_SETTINGS)
    }
}

private fun openUnknownSourcesSettings(context: android.content.Context) {
    // Some Android 12-15 OEMs require a package URI on ACTION_MANAGE_UNKNOWN_APP_SOURCES; fall back safely!
    val openedGlobal = runCatching {
        context.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES))
        true
    }.getOrDefault(false)
    if (!openedGlobal) {
        val openedSelf = runCatching {
            context.startActivity(
                Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${context.packageName}"))
            )
            true
        }.getOrDefault(false)
        if (!openedSelf) {
            openAndroidSettings(context, Settings.ACTION_SECURITY_SETTINGS)
        }
    }
}

private fun openBrowserNotificationsSettings(context: android.content.Context) {
    val openedChrome = runCatching {
        context.packageManager.getPackageInfo("com.android.chrome", 0)
        val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
            putExtra(Settings.EXTRA_APP_PACKAGE, "com.android.chrome")
        }
        context.startActivity(intent)
        true
    }.getOrDefault(false)
    if (!openedChrome) {
        val openedAll = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.S) {
            runCatching {
                context.startActivity(Intent(Settings.ACTION_ALL_APPS_NOTIFICATION_SETTINGS))
                true
            }.getOrDefault(false)
        } else {
            false
        }
        if (!openedAll) {
            openAndroidSettings(context, Settings.ACTION_APPLICATION_SETTINGS)
        }
    }
}

private fun openAndroidSettings(context: android.content.Context, action: String) {
    runCatching {
        context.startActivity(Intent(action))
    }.onFailure {
        runCatching {
            context.startActivity(Intent(Settings.ACTION_SETTINGS))
        }
    }
}
