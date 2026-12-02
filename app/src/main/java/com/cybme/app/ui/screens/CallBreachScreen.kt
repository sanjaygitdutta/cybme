package com.cybme.app.ui.screens

import android.Manifest
import android.app.role.RoleManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.DisposableEffect
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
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
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.PhoneInTalk
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.cybme.app.data.local.BlockedNumberEntity
import com.cybme.app.data.local.CybmePreferencesStore
import com.cybme.app.data.local.WatchedEmailEntity
import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.ui.CybmeUiState
import com.cybme.app.ui.components.AdviceCard
import com.cybme.app.ui.components.RiskBadge
import com.cybme.app.ui.components.SectionHeader
import com.cybme.app.ui.components.VerdictBanner
import com.cybme.app.ui.theme.accentColor

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CallBreachScreen(
    uiState: CybmeUiState,
    selectedSubTab: Int,
    blockedNumbers: List<BlockedNumberEntity>,
    watchedEmails: List<WatchedEmailEntity>,
    completedHardeningIds: Set<String>,
    onSelectSubTab: (Int) -> Unit,
    onUpdatePhoneInput: (String) -> Unit,
    onVerifyPhone: () -> Unit,
    onBlockNumber: (String, String) -> Unit,
    onUnblockNumber: (String) -> Unit,
    onCheckPassword: (String) -> Unit,
    onGeneratePassword: () -> Unit,
    onUpdateEmailInput: (String) -> Unit,
    onCheckEmail: (String?) -> Unit,
    onRemoveWatchedEmail: (String) -> Unit,
    onToggleHardeningTask: (String) -> Unit
) {
    val context = LocalContext.current
    var helplineQuery by remember { mutableStateOf("") }
    var passwordInput by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }

    val lifecycleOwner = LocalLifecycleOwner.current
    var callRoleHeld by remember { mutableStateOf(isCallScreeningRoleHeld(context)) }
    var notificationsGranted by remember { mutableStateOf(areNotificationsGranted(context)) }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                callRoleHeld = isCallScreeningRoleHeld(context)
                notificationsGranted = areNotificationsGranted(context)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        notificationsGranted = granted
    }

    val roleLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) {
        callRoleHeld = isCallScreeningRoleHeld(context)
        if (callRoleHeld && !notificationsGranted && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        TabRow(selectedTabIndex = selectedSubTab) {
            Tab(
                selected = selectedSubTab == 0,
                onClick = { onSelectSubTab(0) },
                text = { Text("Call & TRAI", maxLines = 1) }
            )
            Tab(
                selected = selectedSubTab == 1,
                onClick = { onSelectSubTab(1) },
                text = { Text("Passwords", maxLines = 1) }
            )
            Tab(
                selected = selectedSubTab == 2,
                onClick = { onSelectSubTab(2) },
                text = { Text("Breaches", maxLines = 1) }
            )
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            when (selectedSubTab) {
                // --- Sub-tab 0: Live Call Shield, TRAI 1600/140 Verifier & Verified Helplines ---
                0 -> {
                    item {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(16.dp),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                        ) {
                            Column(
                                modifier = Modifier.padding(14.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = "Live Incoming Call Shield",
                                        style = MaterialTheme.typography.titleMedium,
                                        fontWeight = FontWeight.Bold
                                    )
                                    RiskBadge(
                                        riskLevel = if (callRoleHeld && notificationsGranted) RiskLevel.SAFE else RiskLevel.CAUTION
                                    )
                                }
                                Text(
                                    text = "Uses Android's native CallScreeningService (zero contact-book scraping, zero call-log harvesting) to silently reject your blocked scammers and warn on foreign VoIP scam prefixes.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                                    Button(
                                        onClick = {
                                            val rm = context.getSystemService(RoleManager::class.java)
                                            if (rm != null && rm.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING)) {
                                                roleLauncher.launch(rm.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING))
                                            }
                                        },
                                        enabled = !callRoleHeld,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Icon(Icons.Default.PhoneInTalk, contentDescription = null, modifier = Modifier.size(18.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text(
                                            if (callRoleHeld) "Live Call Screening Active" else "Enable Cybme Live Call Screening"
                                        )
                                    }
                                    if (!notificationsGranted && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                        OutlinedButton(
                                            onClick = {
                                                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                            },
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Text("Allow Scam Call Alert Notifications (Required on Android 13+)")
                                        }
                                    }
                                } else {
                                    Text(
                                        text = "Live background call screening requires Android 10+. Manual TRAI 1600 checks & Verified Helplines below work on all Android versions.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.secondary
                                    )
                                }
                            }
                        }
                    }

                    // TRAI 1600 / 140 / VoIP Number Classifier
                    item {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(16.dp),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                        ) {
                            Column(
                                modifier = Modifier.padding(14.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                SectionHeader(
                                    title = "Verify Caller Number (TRAI 1600 / Scam Prefix)",
                                    subtitle = "Legitimate Indian banks use 1600/1601 series. Check any unknown number or shortcode before calling back."
                                )
                                OutlinedTextField(
                                    value = uiState.phoneInput,
                                    onValueChange = onUpdatePhoneInput,
                                    label = { Text("Phone Number or USSD Code") },
                                    placeholder = { Text("e.g. 1600123456, +85598765432, or *401*...") },
                                    modifier = Modifier.fillMaxWidth(),
                                    singleLine = true
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Button(
                                        onClick = onVerifyPhone,
                                        enabled = uiState.phoneInput.isNotBlank(),
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Text("Verify Number")
                                    }
                                    OutlinedButton(
                                        onClick = {
                                            if (uiState.phoneInput.isNotBlank()) {
                                                onBlockNumber(uiState.phoneInput, "User Blocked Scam")
                                            }
                                        },
                                        enabled = uiState.phoneInput.isNotBlank()
                                    ) {
                                        Icon(Icons.Default.Block, contentDescription = null, modifier = Modifier.size(16.dp))
                                        Spacer(Modifier.width(4.dp))
                                        Text("Block")
                                    }
                                }
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    AssistChip(
                                        onClick = {
                                            onUpdatePhoneInput("1600112233")
                                            onVerifyPhone()
                                        },
                                        label = { Text("TRAI 1600 Bank") }
                                    )
                                    AssistChip(
                                        onClick = {
                                            onUpdatePhoneInput("+85598765432")
                                            onVerifyPhone()
                                        },
                                        label = { Text("Cambodia +855") }
                                    )
                                    AssistChip(
                                        onClick = {
                                            onUpdatePhoneInput("*401*9876543210")
                                            onVerifyPhone()
                                        },
                                        label = { Text("*401* Forward") }
                                    )
                                }
                            }
                        }
                    }

                    val callRes = uiState.callerResult
                    if (callRes != null) {
                        item {
                            VerdictBanner(
                                riskLevel = callRes.riskLevel,
                                headline = callRes.headline,
                                subtitle = "${callRes.callerType.label}\n${callRes.explanation}"
                            )
                        }
                        item {
                            AdviceCard(steps = callRes.advice)
                        }
                    }

                    // User Blocked Numbers
                    if (blockedNumbers.isNotEmpty()) {
                        item {
                            SectionHeader(
                                title = "Your Blocked Scam Numbers (${blockedNumbers.size})",
                                subtitle = "Automatically rejected by Cybme Live Call Shield."
                            )
                        }
                        items(blockedNumbers, key = { it.normalizedNumber }) { blocked ->
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(12.dp),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 12.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Column {
                                        Text(blocked.normalizedNumber, fontWeight = FontWeight.Bold)
                                        Text(
                                            blocked.label,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    IconButton(onClick = { onUnblockNumber(blocked.normalizedNumber) }) {
                                        Icon(Icons.Default.DeleteOutline, contentDescription = "Unblock")
                                    }
                                }
                            }
                        }
                    }

                    // Verified Official Indian Customer Care Directory (Defeats Google Search/Maps Fake Support Scams!)
                    item {
                        SectionHeader(
                            title = "Verified Official Indian Helpline Directory",
                            subtitle = "Never search bank customer care on Google — use verified official toll-free numbers offline."
                        )
                    }
                    item {
                        OutlinedTextField(
                            value = helplineQuery,
                            onValueChange = { helplineQuery = it },
                            label = { Text("Search Bank, UPI App, Telecom, or Govt Helpline") },
                            placeholder = { Text("e.g. SBI, HDFC, PhonePe, RBI, 1930, UIDAI...") },
                            modifier = Modifier.fillMaxWidth(),
                            singleLine = true
                        )
                    }

                    val filteredHelplines = uiState.verifiedHelplines.filter { h ->
                        helplineQuery.isBlank() ||
                            h.name.contains(helplineQuery, ignoreCase = true) ||
                            h.category.contains(helplineQuery, ignoreCase = true) ||
                            h.phone.contains(helplineQuery, ignoreCase = true)
                    }
                    items(filteredHelplines, key = { it.id }) { helpline ->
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
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Icon(
                                            Icons.Default.VerifiedUser,
                                            contentDescription = null,
                                            tint = MaterialTheme.colorScheme.primary,
                                            modifier = Modifier.size(16.dp)
                                        )
                                        Spacer(Modifier.width(6.dp))
                                        Text(
                                            text = helpline.name,
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.Bold
                                        )
                                    }
                                    Text(
                                        text = helpline.category,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.secondary
                                    )
                                }
                                Text(
                                    text = helpline.note,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Row(
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    modifier = Modifier.padding(top = 4.dp)
                                ) {
                                    FilledTonalButton(onClick = { openDialer(context, helpline.phone) }) {
                                        Icon(Icons.Default.Call, contentDescription = null, modifier = Modifier.size(15.dp))
                                        Spacer(Modifier.width(4.dp))
                                        Text(helpline.phone)
                                    }
                                    OutlinedButton(onClick = { openBrowser(context, helpline.officialWebsite) }) {
                                        Icon(Icons.AutoMirrored.Filled.OpenInNew, contentDescription = null, modifier = Modifier.size(15.dp))
                                        Spacer(Modifier.width(4.dp))
                                        Text("Official Site")
                                    }
                                }
                            }
                        }
                    }
                }

                // --- Sub-tab 1: Zero-Knowledge HIBP Password Exposure & Generator (Threat #5) ---
                1 -> {
                    item {
                        SectionHeader(
                            title = "Zero-Knowledge Password Breach Check",
                            subtitle = "Uses HIBP k-Anonymity: only the first 5 characters of your password's SHA-1 hash are sent — your password NEVER leaves your phone."
                        )
                    }
                    item {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(16.dp),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                        ) {
                            Column(
                                modifier = Modifier.padding(14.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                OutlinedTextField(
                                    value = passwordInput,
                                    onValueChange = { passwordInput = it },
                                    label = { Text("Enter Password to Audit Safely") },
                                    visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                                    trailingIcon = {
                                        IconButton(onClick = { showPassword = !showPassword }) {
                                            Icon(
                                                imageVector = if (showPassword) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                                contentDescription = "Toggle password visibility"
                                            )
                                        }
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                    singleLine = true
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Button(
                                        onClick = { onCheckPassword(passwordInput) },
                                        enabled = passwordInput.isNotBlank() && !uiState.isLoading,
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Icon(Icons.Default.Key, contentDescription = null, modifier = Modifier.size(18.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text("Check Breaches")
                                    }
                                    FilledTonalButton(onClick = onGeneratePassword) {
                                        Text("Generate Strong")
                                    }
                                }

                                val generated = uiState.generatedPassword
                                if (!generated.isNullOrBlank()) {
                                    Card(
                                        shape = RoundedCornerShape(12.dp),
                                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
                                    ) {
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(horizontal = 12.dp, vertical = 8.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.SpaceBetween
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text("Suggested Strong Password", style = MaterialTheme.typography.labelSmall)
                                                Text(generated, fontWeight = FontWeight.Bold)
                                            }
                                            IconButton(onClick = { copyToClipboard(context, "Cybme Strong Password", generated) }) {
                                                Icon(Icons.Default.ContentCopy, contentDescription = "Copy Password")
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    val pwRes = uiState.passwordResult
                    if (pwRes != null) {
                        item {
                            VerdictBanner(
                                riskLevel = pwRes.riskLevel,
                                headline = if (pwRes.isPwned) {
                                    "LEAKED IN ${pwRes.breachCount} KNOWN BREACHES!"
                                } else {
                                    "Not Found in Leaked Passwords · Strength: ${pwRes.strengthLabel}"
                                },
                                subtitle = pwRes.lookupError ?: "Verified via HIBP k-Anonymity (5-char SHA-1 prefix only)."
                            )
                        }
                        item {
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(14.dp),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                            ) {
                                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(
                                        text = "Password Strength: ${pwRes.strengthScore}/100 (${pwRes.strengthLabel})",
                                        style = MaterialTheme.typography.labelLarge,
                                        fontWeight = FontWeight.Bold
                                    )
                                    LinearProgressIndicator(
                                        progress = { pwRes.strengthScore / 100f },
                                        color = pwRes.riskLevel.accentColor(),
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                }
                            }
                        }
                        item {
                            AdviceCard(title = "Credential Security Guidance", steps = pwRes.suggestions)
                        }
                    }
                }

                // --- Sub-tab 2: Email Data Breach Monitor & Account Takeover Hardening (Threat #5) ---
                else -> {
                    item {
                        SectionHeader(
                            title = "Email Data Breach & Exposure Monitor",
                            subtitle = "Check if your email, phone, or passwords leaked in third-party breaches and get tailored account-takeover protection steps."
                        )
                    }
                    item {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(16.dp),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                        ) {
                            Column(
                                modifier = Modifier.padding(14.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                OutlinedTextField(
                                    value = uiState.emailInput,
                                    onValueChange = onUpdateEmailInput,
                                    label = { Text("Your Email Address") },
                                    placeholder = { Text("you@example.com") },
                                    modifier = Modifier.fillMaxWidth(),
                                    singleLine = true
                                )
                                Button(
                                    onClick = { onCheckEmail(null) },
                                    enabled = uiState.emailInput.contains("@") && !uiState.isLoading,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Icon(Icons.Default.Email, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Scan Data Breaches")
                                }
                            }
                        }
                    }

                    val breachRes = uiState.emailBreachResult
                    if (breachRes != null) {
                        item {
                            VerdictBanner(
                                riskLevel = breachRes.riskLevel,
                                headline = if (breachRes.error != null) {
                                    "Breach Lookup Unavailable"
                                } else if (breachRes.breachCount > 0) {
                                    "Found in ${breachRes.breachCount} Third-Party Data Breaches"
                                } else {
                                    "Good News: No Known Breaches for ${breachRes.email}"
                                },
                                subtitle = breachRes.error ?: "Source: ${breachRes.sourceName}"
                            )
                        }
                        items(breachRes.breaches) { entry ->
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(14.dp),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                            ) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Text(entry.name, fontWeight = FontWeight.Bold)
                                        Text(
                                            entry.date,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.secondary
                                        )
                                    }
                                    Text(
                                        text = "Exposed: ${entry.exposedData.joinToString(", ")}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.error
                                    )
                                    Text(
                                        text = entry.details,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 3
                                    )
                                }
                            }
                        }
                        item {
                            AdviceCard(title = "Account Takeover Recovery Checklist", steps = breachRes.remediationSteps)
                        }
                    }

                    if (watchedEmails.isNotEmpty()) {
                        item {
                            SectionHeader(
                                title = "Monitored Emails (Local Watchlist)",
                                subtitle = "Tap Re-Check anytime to monitor for new company breaches."
                            )
                        }
                        items(watchedEmails, key = { it.email }) { watched ->
                            val risk = runCatching { RiskLevel.valueOf(watched.lastRiskLevel) }.getOrDefault(RiskLevel.SAFE)
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(12.dp),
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
                                        Text(watched.email, fontWeight = FontWeight.SemiBold)
                                        Text(
                                            "${watched.lastBreachCount} breaches found",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    RiskBadge(riskLevel = risk)
                                    IconButton(onClick = { onCheckEmail(watched.email) }) {
                                        Icon(Icons.Default.Email, contentDescription = "Re-check")
                                    }
                                    IconButton(onClick = { onRemoveWatchedEmail(watched.email) }) {
                                        Icon(Icons.Default.DeleteOutline, contentDescription = "Remove")
                                    }
                                }
                            }
                        }
                    }

                    // Persistent Interactive Account, Phone & SIM Takeover Hardening Checklist
                    val hardeningTasks = CybmePreferencesStore.defaultHardeningTasks(completedHardeningIds)
                    val completedCount = hardeningTasks.count { it.completed }
                    item {
                        SectionHeader(
                            title = "Account, Phone & SIM Hardening Checklist ($completedCount/${hardeningTasks.size})",
                            subtitle = "Protect against SIM swaps, WhatsApp session hijacking, Aadhaar AePS fraud & browser push-adware."
                        )
                    }
                    items(hardeningTasks, key = { it.id }) { task ->
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 10.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.Top
                            ) {
                                Checkbox(
                                    checked = task.completed,
                                    onCheckedChange = { onToggleHardeningTask(task.id) }
                                )
                                Spacer(Modifier.width(6.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Text(
                                            text = task.title,
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.SemiBold,
                                            modifier = Modifier.weight(1f)
                                        )
                                        Text(
                                            text = task.threatCovered,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.secondary
                                        )
                                    }
                                    Spacer(Modifier.height(2.dp))
                                    Text(
                                        text = task.description,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun isCallScreeningRoleHeld(context: Context): Boolean {
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        val rm = context.getSystemService(RoleManager::class.java)
        rm?.isRoleHeld(RoleManager.ROLE_CALL_SCREENING) == true
    } else {
        false
    }
}

private fun areNotificationsGranted(context: Context): Boolean {
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.POST_NOTIFICATIONS
        ) == PackageManager.PERMISSION_GRANTED
    } else {
        true
    }
}

fun copyToClipboard(context: Context, label: String, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText(label, text))
    Toast.makeText(context, "$label copied", Toast.LENGTH_SHORT).show()
}
