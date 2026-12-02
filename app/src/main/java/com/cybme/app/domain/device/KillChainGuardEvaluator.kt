package com.cybme.app.domain.device

import com.cybme.app.domain.model.RiskLevel

data class KillChainStatus(
    val isCallActive: Boolean,
    val activeExternalOrVirtualDisplays: Int,
    val installedRemoteAccessAppsCount: Int,
    val riskLevel: RiskLevel,
    val headline: String,
    val detail: String
)

/**
 * Store-safe Live "Scam Kill-Chain" Behavioral Guard.
 * Combines AudioManager call state + DisplayManager active virtual/cast display detection
 * + Play-safe installed remote-access app detection to interrupt live screen-sharing bank scams.
 */
class KillChainGuardEvaluator {

    fun evaluate(
        isCallActive: Boolean,
        activeExternalOrVirtualDisplays: Int,
        installedRemoteAccessAppsCount: Int
    ): KillChainStatus {
        return when {
            isCallActive && activeExternalOrVirtualDisplays > 0 -> KillChainStatus(
                isCallActive = true,
                activeExternalOrVirtualDisplays = activeExternalOrVirtualDisplays,
                installedRemoteAccessAppsCount = installedRemoteAccessAppsCount,
                riskLevel = RiskLevel.CRITICAL,
                headline = "LIVE SCAM TRAP: Call + Screen-Sharing Active!",
                detail = "A voice/video call AND a virtual/casting screen display are active right now. NEVER open UPI, banking apps, or read SMS OTPs while sharing your screen!"
            )
            isCallActive && installedRemoteAccessAppsCount > 0 -> KillChainStatus(
                isCallActive = true,
                activeExternalOrVirtualDisplays = activeExternalOrVirtualDisplays,
                installedRemoteAccessAppsCount = installedRemoteAccessAppsCount,
                riskLevel = RiskLevel.HIGH_RISK,
                headline = "Caution: Active Call With Remote-Access App Installed",
                detail = "You have $installedRemoteAccessAppsCount remote-control app(s) installed while a call is active. Never share your AnyDesk/TeamViewer ID with any caller."
            )
            activeExternalOrVirtualDisplays > 0 -> KillChainStatus(
                isCallActive = false,
                activeExternalOrVirtualDisplays = activeExternalOrVirtualDisplays,
                installedRemoteAccessAppsCount = installedRemoteAccessAppsCount,
                riskLevel = RiskLevel.CAUTION,
                headline = "Screen Cast / Virtual Display Active",
                detail = "$activeExternalOrVirtualDisplays external/virtual display detected. Avoid typing banking passwords or UPI PINs while casting or recording."
            )
            else -> KillChainStatus(
                isCallActive = false,
                activeExternalOrVirtualDisplays = 0,
                installedRemoteAccessAppsCount = installedRemoteAccessAppsCount,
                riskLevel = RiskLevel.SAFE,
                headline = "Kill-Chain Guard Clear",
                detail = "No active screen-sharing session detected during a call."
            )
        }
    }
}
