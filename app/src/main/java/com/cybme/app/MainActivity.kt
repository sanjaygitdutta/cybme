package com.cybme.app

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.animation.Crossfade
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.DevicesOther
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybme.app.data.local.CybmeUserPreferences
import com.cybme.app.ui.CybmeUiState
import com.cybme.app.ui.CybmeViewModel
import com.cybme.app.ui.screens.CallBreachScreen
import com.cybme.app.ui.screens.DeviceWifiScreen
import com.cybme.app.ui.screens.HomeScreen
import com.cybme.app.ui.screens.QrUpiScreen
import com.cybme.app.ui.screens.ScamFraudScreen
import com.cybme.app.ui.screens.WelcomeScreen
import com.cybme.app.ui.theme.CybmeTheme

private enum class CybmeTab(val label: String, val icon: ImageVector) {
    SHIELD("Shield", Icons.Default.Shield),
    QR_UPI("QR & UPI", Icons.Default.QrCodeScanner),
    SCAM("Scam", Icons.Default.Security),
    CALL_BREACH("Call/Leak", Icons.Default.Call),
    DEVICE("Device", Icons.Default.DevicesOther)
}

class MainActivity : ComponentActivity() {

    private val viewModel: CybmeViewModel by viewModels {
        CybmeViewModel.factory((application as CybmeApplication).container.repository)
    }

    private var initialTabOverride by mutableIntStateOf(0)
    private var initialScamSubTab by mutableIntStateOf(0)
    private var routeSequence by mutableIntStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        handleIncomingShareIntent(intent)

        setContent {
            CybmeTheme {
                CybmeMainApp(
                    viewModel = viewModel,
                    externalTabRequest = initialTabOverride,
                    externalScamSubTab = initialScamSubTab,
                    routeSequence = routeSequence
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingShareIntent(intent)
    }

    private fun handleIncomingShareIntent(intent: Intent?) {
        if (intent?.action != Intent.ACTION_SEND) return
        val mime = intent.type.orEmpty()
        when {
            mime.startsWith("text/") -> {
                val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT).orEmpty().trim()
                if (sharedText.isNotBlank()) {
                    viewModel.handleSharedText(sharedText)
                    when {
                        sharedText.startsWith("upi://", ignoreCase = true) -> initialTabOverride = CybmeTab.QR_UPI.ordinal
                        sharedText.startsWith("http://", ignoreCase = true) || sharedText.startsWith("https://", ignoreCase = true) -> {
                            initialTabOverride = CybmeTab.SCAM.ordinal
                            initialScamSubTab = 1
                        }
                        else -> {
                            initialTabOverride = CybmeTab.SCAM.ordinal
                            initialScamSubTab = 0
                        }
                    }
                    routeSequence++
                }
            }
            mime.startsWith("image/") -> {
                val imageUri: Uri? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(Intent.EXTRA_STREAM)
                }
                if (imageUri != null) {
                    viewModel.handleSharedImageSmart(
                        context = this,
                        uri = imageUri,
                        onRoutedToQr = {
                            initialTabOverride = CybmeTab.QR_UPI.ordinal
                            routeSequence++
                        },
                        onRoutedToScamOcr = {
                            initialTabOverride = CybmeTab.SCAM.ordinal
                            initialScamSubTab = 0
                            routeSequence++
                        }
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun CybmeMainApp(
    viewModel: CybmeViewModel,
    externalTabRequest: Int,
    externalScamSubTab: Int,
    routeSequence: Int
) {
    val context = LocalContext.current
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val userPrefs by viewModel.userPreferences.collectAsStateWithLifecycle()
    val recentScans by viewModel.recentScans.collectAsStateWithLifecycle()
    val threatDomainCount by viewModel.threatDomainCount.collectAsStateWithLifecycle()
    val blockedNumbers by viewModel.blockedNumbers.collectAsStateWithLifecycle()
    val watchedEmails by viewModel.watchedEmails.collectAsStateWithLifecycle()

    var currentTab by rememberSaveable { mutableIntStateOf(externalTabRequest) }
    var scamSubTab by rememberSaveable { mutableIntStateOf(externalScamSubTab) }
    var callBreachSubTab by rememberSaveable { mutableIntStateOf(0) }
    var replayWelcome by rememberSaveable { mutableStateOf(false) }
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(routeSequence) {
        if (routeSequence > 0) {
            currentTab = externalTabRequest
            scamSubTab = externalScamSubTab
        }
    }

    LaunchedEffect(uiState.statusBanner) {
        val msg = uiState.statusBanner
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearStatusBanner()
        }
    }

    // Full-Screen Animated Welcome & Onboarding Flow (First Launch or User Replay)
    if (!userPrefs.dpdpConsentAccepted || replayWelcome) {
        WelcomeScreen(
            initialName = userPrefs.userDisplayName,
            initialHindi = userPrefs.preferHindiAdvice,
            initialGuardian = userPrefs.guardianProfile,
            onFinishOnboarding = { name, hindi, guardian ->
                viewModel.completeOnboarding(name, hindi, guardian)
                replayWelcome = false
            }
        )
        return
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(30.dp)
                                .clip(RoundedCornerShape(9.dp))
                                .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.16f))
                                .border(
                                    1.dp,
                                    MaterialTheme.colorScheme.primary.copy(alpha = 0.45f),
                                    RoundedCornerShape(9.dp)
                                ),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = Icons.Default.Shield,
                                contentDescription = "Cybme",
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                        Spacer(Modifier.width(9.dp))
                        Text(
                            text = "Cybme",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.ExtraBold
                        )
                    }
                },
                actions = {
                    FilterChip(
                        selected = userPrefs.preferHindiAdvice,
                        onClick = { viewModel.setPreferHindiAdvice(!userPrefs.preferHindiAdvice) },
                        label = {
                            Text(if (userPrefs.preferHindiAdvice) "हिन्दी" else "EN / हिं")
                        }
                    )
                    IconButton(onClick = { replayWelcome = true }) {
                        Icon(
                            imageVector = Icons.Default.Info,
                            contentDescription = "Welcome Guide & Privacy",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                    titleContentColor = MaterialTheme.colorScheme.onBackground
                )
            )
        },
        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
        bottomBar = {
            NavigationBar(
                containerColor = MaterialTheme.colorScheme.surface,
                tonalElevation = 0.dp
            ) {
                CybmeTab.entries.forEachIndexed { index, tab ->
                    NavigationBarItem(
                        selected = currentTab == index,
                        onClick = { currentTab = index },
                        icon = { Icon(tab.icon, contentDescription = tab.label) },
                        label = { Text(tab.label, maxLines = 1) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = MaterialTheme.colorScheme.primary,
                            selectedTextColor = MaterialTheme.colorScheme.primary,
                            indicatorColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.16f),
                            unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    )
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            if (uiState.isLoading) {
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth(),
                    color = MaterialTheme.colorScheme.primary
                )
            }
            Box(modifier = Modifier.weight(1f)) {
                Crossfade(
                    targetState = CybmeTab.entries[currentTab],
                    label = "cybme_tab_crossfade"
                ) { activeTab ->
                    when (activeTab) {
                        CybmeTab.SHIELD -> HomeScreen(
                            uiState = uiState,
                            userPreferences = userPrefs,
                            recentScans = recentScans,
                            threatDomainCount = threatDomainCount,
                            onNavigateToQr = { currentTab = CybmeTab.QR_UPI.ordinal },
                            onNavigateToScam = { sub ->
                                scamSubTab = sub
                                currentTab = CybmeTab.SCAM.ordinal
                            },
                            onNavigateToCallBreach = { sub ->
                                callBreachSubTab = sub
                                currentTab = CybmeTab.CALL_BREACH.ordinal
                            },
                            onNavigateToDeviceWifi = { currentTab = CybmeTab.DEVICE.ordinal },
                            onRunFullCheckup = viewModel::runFullSecurityCheckup,
                            onUpdateTriage = viewModel::updateTriageInput,
                            onResetTriage = viewModel::resetTriage,
                            onSaveGuardianProfile = viewModel::saveGuardianProfile,
                            onSyncFeeds = viewModel::syncOpenThreatFeeds,
                            onClearHistory = viewModel::clearHistory,
                            onEraseAllDpdpData = viewModel::eraseAllLocalUserData
                        )

                        CybmeTab.QR_UPI -> QrUpiScreen(
                            uiState = uiState,
                            guardianProfile = userPrefs.guardianProfile,
                            onInspectQrPayload = viewModel::inspectQrRaw,
                            onDecodeQrImage = { uri -> viewModel.decodeQrFromImageUri(context, uri) },
                            onClearResult = viewModel::clearQrResult
                        )

                        CybmeTab.SCAM -> ScamFraudScreen(
                            uiState = uiState,
                            selectedSubTab = scamSubTab,
                            onSelectSubTab = { scamSubTab = it },
                            onUpdateMessageSender = viewModel::updateMessageSender,
                            onUpdateMessageInput = viewModel::updateMessageInput,
                            onInspectMessage = { viewModel.inspectMessage() },
                            onScanScreenshotOcr = { uri -> viewModel.runOcrOnScreenshot(context, uri) },
                            onUpdateUrlInput = viewModel::updateUrlInput,
                            onInspectUrl = { viewModel.inspectUrl() },
                            onUpdateFinancialInput = viewModel::updateFinancialInput,
                            onInspectFinancialFraud = { viewModel.inspectFinancialFraud() }
                        )

                        CybmeTab.CALL_BREACH -> CallBreachScreen(
                            uiState = uiState,
                            selectedSubTab = callBreachSubTab,
                            blockedNumbers = blockedNumbers,
                            watchedEmails = watchedEmails,
                            completedHardeningIds = userPrefs.completedHardeningIds,
                            onSelectSubTab = { callBreachSubTab = it },
                            onUpdatePhoneInput = viewModel::updatePhoneInput,
                            onVerifyPhone = { viewModel.verifyPhoneNumber() },
                            onBlockNumber = viewModel::blockNumber,
                            onUnblockNumber = viewModel::unblockNumber,
                            onCheckPassword = viewModel::checkPassword,
                            onGeneratePassword = viewModel::generatePassword,
                            onUpdateEmailInput = viewModel::updateEmailInput,
                            onCheckEmail = viewModel::checkEmailBreaches,
                            onRemoveWatchedEmail = viewModel::removeWatchedEmail,
                            onToggleHardeningTask = viewModel::toggleHardeningTask
                        )

                        CybmeTab.DEVICE -> DeviceWifiScreen(
                            uiState = uiState,
                            guardianProfile = userPrefs.guardianProfile,
                            onRunFullAudit = { viewModel.refreshDeviceAndWifiAudit(runLiveTlsProbe = true) },
                            onInspectApkUri = viewModel::inspectApkUri
                        )
                    }
                }
            }
        }
    }
}

@Preview(showBackground = true)
@Composable
fun HomeDashboardPreview() {
    CybmeTheme(darkTheme = true) {
        HomeScreen(
            uiState = CybmeUiState(),
            userPreferences = CybmeUserPreferences(
                dpdpConsentAccepted = true,
                userDisplayName = "Aarav"
            ),
            recentScans = emptyList(),
            threatDomainCount = 1420,
            onNavigateToQr = {},
            onNavigateToScam = {},
            onNavigateToCallBreach = {},
            onNavigateToDeviceWifi = {},
            onRunFullCheckup = {},
            onUpdateTriage = {},
            onResetTriage = {},
            onSaveGuardianProfile = {},
            onSyncFeeds = {},
            onClearHistory = {},
            onEraseAllDpdpData = {}
        )
    }
}
