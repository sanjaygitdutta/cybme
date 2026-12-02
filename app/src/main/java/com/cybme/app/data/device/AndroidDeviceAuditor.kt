package com.cybme.app.data.device

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.display.DisplayManager
import android.media.AudioManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.nfc.NfcAdapter
import android.os.Build
import android.provider.Settings
import android.view.Display
import com.cybme.app.data.remote.SafeThreatNetworkClient
import com.cybme.app.domain.device.KillChainGuardEvaluator
import com.cybme.app.domain.device.KillChainStatus
import com.cybme.app.domain.device.WifiSecurityEvaluator
import com.cybme.app.domain.model.DevicePostureReport
import com.cybme.app.domain.model.PostureCheckItem
import com.cybme.app.domain.model.RemoteAccessAppMatch
import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.domain.model.WifiSecurityReport
import java.io.File
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/**
 * Store-safe Android Device Posture, Remote-Access/RAT Detector, Live Kill-Chain Guard,
 * and Real-Time Wi-Fi MitM Auditor.
 * Uses Android's Play-compliant targeted <queries> manifest entries (zero QUERY_ALL_PACKAGES).
 */
class AndroidDeviceAuditor(
    private val context: Context,
    private val networkClient: SafeThreatNetworkClient,
    private val wifiEvaluator: WifiSecurityEvaluator = WifiSecurityEvaluator(),
    private val killChainEvaluator: KillChainGuardEvaluator = KillChainGuardEvaluator()
) {
    private val knownRemoteAccessPackages = listOf(
        Triple("com.anydesk.anydeskandroid", "AnyDesk Remote Desktop", "Top remote-control app abused in Indian bank & KYC screen-sharing scams."),
        Triple("com.teamviewer.quicksupport.market", "TeamViewer QuickSupport", "Allows remote viewing/control — NEVER share its ID with bank/support callers."),
        Triple("com.teamviewer.teamviewer.market.mobile", "TeamViewer Remote Control", "Remote access client installed on device."),
        Triple("com.teamviewer.host.market", "TeamViewer Host", "Allows unattended remote access to your phone — uninstall unless required."),
        Triple("com.carriez.flutter_hbb", "RustDesk Remote Desktop", "Open-source remote access tool increasingly abused in financial scams."),
        Triple("com.sand.airdroid", "AirDroid", "Can mirror SMS notifications & phone screen remotely."),
        Triple("com.sand.airdroidkid", "AirDroid Kids / Monitoring", "Deep device monitoring utility — verify you intentionally installed it."),
        Triple("com.zoho.assist.agent", "Zoho Assist Customer", "Screen-sharing support tool — remove after legitimate support ends."),
        Triple("com.splashtop.remote.pad.v2", "Splashtop Remote", "Remote desktop access utility."),
        Triple("com.awesun.control.oversea", "AweSun Remote Desktop", "Remote control app — never install at a stranger's request."),
        Triple("com.alpemix.alpemix", "Alpemix Remote Support", "Remote support screen-sharing app."),
        Triple("com.rsupport.mvagent", "Mobizen / RemoteSupport", "Remote screen support agent.")
    )

    fun detectInstalledRemoteAccessApps(): List<RemoteAccessAppMatch> {
        val pm = context.packageManager
        return knownRemoteAccessPackages.mapNotNull { (pkg, name, note) ->
            val installed = try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkg, 0)
                }
                true
            } catch (_: PackageManager.NameNotFoundException) {
                false
            } catch (_: Exception) {
                false
            }
            if (installed) RemoteAccessAppMatch(pkg, name, note) else null
        }
    }

    suspend fun auditWifiSecurity(runLiveTlsProbe: Boolean = true): WifiSecurityReport {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val activeNetwork = cm.activeNetwork
        val caps = activeNetwork?.let { cm.getNetworkCapabilities(it) }
        val linkProps = activeNetwork?.let { cm.getLinkProperties(it) }

        if (activeNetwork == null || caps == null) {
            return wifiEvaluator.evaluate(
                isConnected = false,
                isWifi = false,
                ssid = "Offline",
                securityTypeLabel = "Disconnected",
                isEncrypted = true,
                isWeakLegacyCipher = false,
                isCaptivePortal = false,
                hasHttpProxy = false,
                proxyAddress = null,
                isPrivateDnsActive = false,
                privateDnsHost = null,
                isVpnActive = false,
                tlsProbePassed = null,
                tlsProbeDetail = "Device is offline."
            )
        }

        val isWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        val isVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        val isCaptivePortal = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)

        val isPrivateDnsActive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            linkProps?.isPrivateDnsActive == true
        } else {
            false
        }
        val privateDnsHost = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            linkProps?.privateDnsServerName
        } else {
            null
        }

        val linkProxy = linkProps?.httpProxy
        val sysProxyHost = System.getProperty("http.proxyHost")
        val proxyAddress = when {
            linkProxy != null && !linkProxy.host.isNullOrBlank() -> "${linkProxy.host}:${linkProxy.port}"
            !sysProxyHost.isNullOrBlank() -> "$sysProxyHost:${System.getProperty("http.proxyPort") ?: ""}"
            else -> null
        }
        val hasProxy = !proxyAddress.isNullOrBlank()

        var ssid = if (isWifi) "Connected Wi-Fi" else "Mobile Data (4G/5G)"
        var securityLabel = if (isWifi) "Unverified by OS (Check Wi-Fi Padlock)" else "Cellular Encrypted"
        var isEncrypted = true
        var isSecurityUnverified = isWifi
        var isWeakLegacy = false

        if (isWifi) {
            val wifiInfo = extractWifiInfo(caps)
            val rawSsid = wifiInfo?.ssid?.trim('"')
            if (!rawSsid.isNullOrBlank() && rawSsid != "<unknown ssid>") {
                ssid = rawSsid
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && wifiInfo != null) {
                when (wifiInfo.currentSecurityType) {
                    WifiInfo.SECURITY_TYPE_OPEN -> {
                        securityLabel = "OPEN (Unencrypted)"
                        isEncrypted = false
                        isSecurityUnverified = false
                    }
                    WifiInfo.SECURITY_TYPE_WEP -> {
                        securityLabel = "WEP (Broken Legacy Cipher)"
                        isEncrypted = true
                        isWeakLegacy = true
                        isSecurityUnverified = false
                    }
                    WifiInfo.SECURITY_TYPE_PSK -> {
                        securityLabel = "WPA2-PSK"
                        isEncrypted = true
                        isSecurityUnverified = false
                    }
                    WifiInfo.SECURITY_TYPE_SAE -> {
                        securityLabel = "WPA3-SAE (Strong)"
                        isEncrypted = true
                        isSecurityUnverified = false
                    }
                    WifiInfo.SECURITY_TYPE_OWE -> {
                        securityLabel = "Enhanced Open (OWE)"
                        isEncrypted = true
                        isSecurityUnverified = false
                    }
                    WifiInfo.SECURITY_TYPE_EAP, WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE -> {
                        securityLabel = "WPA2/WPA3 Enterprise"
                        isEncrypted = true
                        isSecurityUnverified = false
                    }
                    else -> {
                        securityLabel = "Unverified by OS (Check Wi-Fi Padlock)"
                        isEncrypted = true
                        isSecurityUnverified = true
                    }
                }
            }
        }

        val tlsProbe = if (runLiveTlsProbe) {
            networkClient.runWifiTlsSanityProbe()
        } else {
            null
        }

        return wifiEvaluator.evaluate(
            isConnected = true,
            isWifi = isWifi,
            ssid = ssid,
            securityTypeLabel = securityLabel,
            isEncrypted = isEncrypted,
            isSecurityUnverifiedByOs = isSecurityUnverified,
            isWeakLegacyCipher = isWeakLegacy,
            isCaptivePortal = isCaptivePortal,
            hasHttpProxy = hasProxy,
            proxyAddress = proxyAddress,
            isPrivateDnsActive = isPrivateDnsActive,
            privateDnsHost = privateDnsHost,
            isVpnActive = isVpn,
            tlsProbePassed = tlsProbe?.passed,
            tlsProbeDetail = tlsProbe?.detail ?: "Tap 'Live Probe' to verify TLS certificates."
        )
    }

    fun inspectLiveKillChain(installedRemoteAppsCount: Int): KillChainStatus {
        val audioManager = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
        val mode = audioManager?.mode ?: AudioManager.MODE_NORMAL
        val isCallActive = mode == AudioManager.MODE_IN_CALL || mode == AudioManager.MODE_IN_COMMUNICATION

        val displayManager = context.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
        val extraDisplays = displayManager?.displays?.count { it.displayId != Display.DEFAULT_DISPLAY } ?: 0

        return killChainEvaluator.evaluate(
            isCallActive = isCallActive,
            activeExternalOrVirtualDisplays = extraDisplays,
            installedRemoteAccessAppsCount = installedRemoteAppsCount
        )
    }

    suspend fun runFullDeviceAudit(runLiveTlsProbe: Boolean = true): DevicePostureReport {
        val ratApps = detectInstalledRemoteAccessApps()
        val killChainStatus = inspectLiveKillChain(ratApps.size)
        val wifiReport = auditWifiSecurity(runLiveTlsProbe)
        val checks = mutableListOf<PostureCheckItem>()
        var penalty = 0

        if (killChainStatus.riskLevel == RiskLevel.CRITICAL) {
            penalty += 30
        } else if (killChainStatus.riskLevel == RiskLevel.HIGH_RISK) {
            penalty += 15
        }

        // 1. Remote Access / Screen-Sharing Apps Check
        if (ratApps.isNotEmpty()) {
            penalty += 25
            checks += PostureCheckItem(
                id = "remote_access",
                title = "Screen-Sharing / Remote Access Apps",
                statusText = "${ratApps.size} Installed (${ratApps.joinToString(", ") { it.displayName }})",
                detail = "Scammers use AnyDesk/TeamViewer/RustDesk to watch OTPs and drain bank accounts. Uninstall immediately if you do not actively need them.",
                riskLevel = RiskLevel.HIGH_RISK,
                settingsAction = Settings.ACTION_APPLICATION_SETTINGS
            )
        } else {
            checks += PostureCheckItem(
                id = "remote_access",
                title = "Screen-Sharing / Remote Access Apps",
                statusText = "None Detected",
                detail = "No high-risk remote control apps (AnyDesk, TeamViewer, RustDesk, AirDroid) detected.",
                riskLevel = RiskLevel.SAFE
            )
        }

        // 2. Device Screen Lock / Biometrics
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val isDeviceSecure = km.isDeviceSecure
        if (!isDeviceSecure) {
            penalty += 25
            checks += PostureCheckItem(
                id = "screen_lock",
                title = "Device Screen Lock / PIN",
                statusText = "Not Protected",
                detail = "Anyone holding your phone can access UPI apps, SMS OTPs, and WhatsApp. Set a strong PIN/Biometric lock now.",
                riskLevel = RiskLevel.CRITICAL,
                settingsAction = Settings.ACTION_SECURITY_SETTINGS
            )
        } else {
            checks += PostureCheckItem(
                id = "screen_lock",
                title = "Device Screen Lock / PIN",
                statusText = "Enabled",
                detail = "Your device requires PIN, pattern, password, or biometric unlock.",
                riskLevel = RiskLevel.SAFE
            )
        }

        // 3. USB Debugging (ADB) & Developer Options
        val adbEnabled = Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        val devOptionsEnabled = Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        if (adbEnabled) {
            penalty += 15
            checks += PostureCheckItem(
                id = "usb_debugging",
                title = "USB Debugging (ADB) & Developer Mode",
                statusText = "USB Debugging Enabled (Caution)",
                detail = "USB Debugging increases attack surface on public charging kiosks ('juice jacking') and can be abused to sideload spyware.",
                riskLevel = RiskLevel.CAUTION,
                settingsAction = Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS
            )
        } else if (devOptionsEnabled) {
            penalty += 5
            checks += PostureCheckItem(
                id = "usb_debugging",
                title = "Developer Options",
                statusText = "Enabled (USB Debugging Off)",
                detail = "Unless you develop Android apps, keeping Developer Options off reduces accidental security weakening.",
                riskLevel = RiskLevel.CAUTION,
                settingsAction = Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS
            )
        } else {
            checks += PostureCheckItem(
                id = "usb_debugging",
                title = "USB Debugging & Developer Mode",
                statusText = "Disabled",
                detail = "Developer Options and USB Debugging are safely turned off.",
                riskLevel = RiskLevel.SAFE
            )
        }

        // 4. Android Security Patch Level Age
        val patchStr = Build.VERSION.SECURITY_PATCH
        val patchMonthsOld = computePatchAgeMonths(patchStr)
        if (patchMonthsOld != null && patchMonthsOld >= 6) {
            penalty += 15
            checks += PostureCheckItem(
                id = "security_patch",
                title = "Android Security Patch",
                statusText = "$patchStr ($patchMonthsOld+ months old)",
                detail = "Older Android patches can miss critical zero-click security fixes. Check System Updates.",
                riskLevel = RiskLevel.CAUTION,
                settingsAction = Settings.ACTION_SETTINGS
            )
        } else {
            checks += PostureCheckItem(
                id = "security_patch",
                title = "Android Security Patch",
                statusText = patchStr,
                detail = "Android ${Build.VERSION.RELEASE} security patch level is reasonably current.",
                riskLevel = RiskLevel.SAFE
            )
        }

        // 5. Root / Test-Keys Tampering Heuristic
        val suspiciousRoot = isPotentiallyRooted()
        if (suspiciousRoot) {
            penalty += 25
            checks += PostureCheckItem(
                id = "root_check",
                title = "System Integrity / Root Check",
                statusText = "Root / Test-Keys Indicator Found",
                detail = "Rooted devices bypass Android's app sandbox, making banking apps and OTPs far easier for malware to steal.",
                riskLevel = RiskLevel.HIGH_RISK
            )
        } else {
            checks += PostureCheckItem(
                id = "root_check",
                title = "System Integrity / Root Check",
                statusText = "Clean (Non-Rooted)",
                detail = "Standard Android app sandbox integrity appears intact.",
                riskLevel = RiskLevel.SAFE
            )
        }

        // 6. NFC Active Awareness (GhostTap / Contactless Relay)
        val nfcEnabled = try {
            NfcAdapter.getDefaultAdapter(context)?.isEnabled == true
        } catch (_: Exception) {
            false
        }
        if (nfcEnabled) {
            penalty += 5
            checks += PostureCheckItem(
                id = "nfc_state",
                title = "NFC Tap-to-Pay Radio",
                statusText = "Currently ON",
                detail = "Turn NFC off in Quick Settings when not making contactless payments to eliminate NFC relay ('GhostTap') risk in crowded transit.",
                riskLevel = RiskLevel.CAUTION,
                settingsAction = Settings.ACTION_NFC_SETTINGS
            )
        } else {
            checks += PostureCheckItem(
                id = "nfc_state",
                title = "NFC Tap-to-Pay Radio",
                statusText = "Off / Not Present",
                detail = "Protected against passive contactless NFC relay attacks.",
                riskLevel = RiskLevel.SAFE
            )
        }

        // 7. Wi-Fi & Private DNS contribution to Shield Score
        when (wifiReport.riskLevel) {
            RiskLevel.CRITICAL -> penalty += 25
            RiskLevel.HIGH_RISK -> penalty += 15
            RiskLevel.CAUTION -> penalty += 8
            RiskLevel.SAFE -> Unit
        }

        val shieldScore = (100 - penalty).coerceIn(10, 100)
        return DevicePostureReport(
            shieldScore = shieldScore,
            installedRemoteAccessApps = ratApps,
            checks = checks,
            wifiReport = wifiReport,
            killChainStatus = killChainStatus
        )
    }

    private fun extractWifiInfo(caps: NetworkCapabilities): WifiInfo? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val info = caps.transportInfo as? WifiInfo
            if (info != null) return info
        }
        return try {
            val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
            @Suppress("DEPRECATION")
            wm.connectionInfo
        } catch (_: Exception) {
            null
        }
    }

    private fun computePatchAgeMonths(patchStr: String): Int? {
        return try {
            val parsed = LocalDate.parse(patchStr)
            ChronoUnit.MONTHS.between(parsed, LocalDate.now()).toInt().coerceAtLeast(0)
        } catch (_: Exception) {
            null
        }
    }

    private fun isPotentiallyRooted(): Boolean {
        val buildTags = Build.TAGS
        if (buildTags != null && buildTags.contains("test-keys")) return true
        val suPaths = listOf(
            "/system/app/Superuser.apk",
            "/sbin/su",
            "/system/bin/su",
            "/system/xbin/su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/system/sd/xbin/su",
            "/su/bin/su"
        )
        return suPaths.any { File(it).exists() }
    }
}
