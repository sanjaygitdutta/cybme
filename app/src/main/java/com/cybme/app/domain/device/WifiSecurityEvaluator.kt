package com.cybme.app.domain.device

import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.domain.model.ThreatCategory
import com.cybme.app.domain.model.ThreatFinding
import com.cybme.app.domain.model.WifiSecurityReport

/**
 * Pure risk evaluator for Threat #6: Network & Wi-Fi Attacks
 * (Unsecured public hotspots, WEP/TKIP weak encryption, Captive Portals, HTTP Proxy MitM,
 * missing Private DNS / DoT, and failed TLS handshake probes).
 */
class WifiSecurityEvaluator {

    fun evaluate(
        isConnected: Boolean,
        isWifi: Boolean,
        ssid: String,
        securityTypeLabel: String,
        isEncrypted: Boolean,
        isSecurityUnverifiedByOs: Boolean = false,
        isWeakLegacyCipher: Boolean,
        isCaptivePortal: Boolean,
        hasHttpProxy: Boolean,
        proxyAddress: String?,
        isPrivateDnsActive: Boolean,
        privateDnsHost: String?,
        isVpnActive: Boolean,
        tlsProbePassed: Boolean?,
        tlsProbeDetail: String
    ): WifiSecurityReport {
        if (!isConnected) {
            return WifiSecurityReport(
                isConnected = false,
                isWifi = false,
                ssid = "Offline",
                securityTypeLabel = "Disconnected",
                isEncrypted = true,
                isCaptivePortal = false,
                hasHttpProxy = false,
                proxyAddress = null,
                isPrivateDnsActive = isPrivateDnsActive,
                privateDnsHost = privateDnsHost,
                isVpnActive = isVpnActive,
                tlsProbePassed = null,
                tlsProbeDetail = "No active network connection to test.",
                riskLevel = RiskLevel.SAFE,
                riskScore = 0,
                headline = "No Active Network Connection",
                findings = emptyList(),
                actionAdvice = listOf("Connect to Wi-Fi or mobile data to run a network security audit.")
            )
        }

        val findings = mutableListOf<ThreatFinding>()
        var score = 0

        if (isWifi && !isEncrypted) {
            score += 65
            findings += ThreatFinding(
                title = "Unencrypted Open Wi-Fi Network ($securityTypeLabel)",
                detail = "Anyone on this Wi-Fi hotspot can intercept unencrypted traffic or launch Evil-Twin Man-in-the-Middle (MitM) attacks.",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.NETWORK_WIFI
            )
        } else if (isWifi && isWeakLegacyCipher) {
            score += 45
            findings += ThreatFinding(
                title = "Outdated Weak Wi-Fi Encryption ($securityTypeLabel)",
                detail = "WEP and legacy WPA-TKIP can be cracked rapidly by nearby attackers.",
                severity = RiskLevel.HIGH_RISK,
                category = ThreatCategory.NETWORK_WIFI
            )
        } else if (isWifi && isSecurityUnverifiedByOs) {
            score += 20
            findings += ThreatFinding(
                title = "Wi-Fi Cipher Hidden by Android Privacy Sandbox",
                detail = "Android did not expose the Wi-Fi cipher type to non-location apps. Check the padlock icon next to your Wi-Fi name and rely on the Live TLS Probe & Private DNS below.",
                severity = RiskLevel.CAUTION,
                category = ThreatCategory.NETWORK_WIFI
            )
        }

        if (isCaptivePortal) {
            score += 35
            findings += ThreatFinding(
                title = "Public Captive Portal Active",
                detail = "This Wi-Fi intercepts web traffic through a login splash page. Avoid banking, UPI, or typing email passwords while on public captive hotspots.",
                severity = RiskLevel.HIGH_RISK,
                category = ThreatCategory.NETWORK_WIFI
            )
        }

        if (hasHttpProxy) {
            score += 55
            findings += ThreatFinding(
                title = "HTTP Proxy Configured (${proxyAddress ?: "Active"})",
                detail = "A network proxy routes your traffic through an intermediary server — a common MitM interception setup on hostile Wi-Fi networks.",
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.NETWORK_WIFI
            )
        }

        if (tlsProbePassed == false) {
            score += 75
            findings += ThreatFinding(
                title = "HTTPS / TLS Certificate Inspection Failed!",
                detail = tlsProbeDetail,
                severity = RiskLevel.CRITICAL,
                category = ThreatCategory.NETWORK_WIFI
            )
        }

        if (!isPrivateDnsActive) {
            score += 20
            findings += ThreatFinding(
                title = "Encrypted Private DNS (DoT) Is OFF",
                detail = "Unencrypted DNS lets public Wi-Fi routers monitor visited sites or hijack banking domains via DNS spoofing.",
                severity = RiskLevel.CAUTION,
                category = ThreatCategory.NETWORK_WIFI
            )
        }

        // VPN softens passive Wi-Fi eavesdropping risk slightly (except proxy/TLS failures)
        if (isVpnActive && score in 20..65 && tlsProbePassed != false && !hasHttpProxy) {
            score = (score - 20).coerceAtLeast(10)
            findings += ThreatFinding(
                title = "Active VPN Tunnel Detected",
                detail = "Your VPN adds an encryption layer over the local network.",
                severity = RiskLevel.SAFE,
                category = ThreatCategory.NETWORK_WIFI
            )
        }

        val cappedScore = score.coerceIn(0, 100)
        val riskLevel = when {
            cappedScore >= 70 -> RiskLevel.CRITICAL
            cappedScore >= 40 -> RiskLevel.HIGH_RISK
            cappedScore >= 15 -> RiskLevel.CAUTION
            else -> RiskLevel.SAFE
        }

        val headline = when (riskLevel) {
            RiskLevel.CRITICAL -> "DANGEROUS NETWORK — MitM / INTERCEPTION RISK!"
            RiskLevel.HIGH_RISK -> "Unsafe Public Wi-Fi Detected"
            RiskLevel.CAUTION -> if (isWifi) "Wi-Fi Encrypted — Harden Private DNS" else "Mobile Data Active — Enable Private DNS"
            RiskLevel.SAFE -> if (isWifi) "Secure Encrypted Wi-Fi ($securityTypeLabel)" else "Secure Mobile Data + Private DNS"
        }

        val advice = buildList {
            if (riskLevel.priority >= RiskLevel.HIGH_RISK.priority) {
                add("Switch to 4G/5G Mobile Data immediately before opening UPI, banking, or email apps.")
                add("Do not click 'Proceed Anyway' on any browser SSL/certificate warning.")
            }
            if (!isPrivateDnsActive) {
                add("Enable Android Private DNS with Quad9 (dns.quad9.net) or Cloudflare Security (security.cloudflare-dns.com) to block DNS hijacking and phishing domains for free.")
            }
            if (hasHttpProxy) {
                add("Remove any unrecognized HTTP proxy in Wi-Fi network advanced settings.")
            }
            if (isEmpty()) {
                add("Network encryption and Private DNS look healthy.")
            }
        }

        return WifiSecurityReport(
            isConnected = true,
            isWifi = isWifi,
            ssid = ssid,
            securityTypeLabel = securityTypeLabel,
            isEncrypted = isEncrypted,
            isCaptivePortal = isCaptivePortal,
            hasHttpProxy = hasHttpProxy,
            proxyAddress = proxyAddress,
            isPrivateDnsActive = isPrivateDnsActive,
            privateDnsHost = privateDnsHost,
            isVpnActive = isVpnActive,
            tlsProbePassed = tlsProbePassed,
            tlsProbeDetail = tlsProbeDetail,
            riskLevel = riskLevel,
            riskScore = cappedScore,
            headline = headline,
            findings = findings,
            actionAdvice = advice
        )
    }
}
