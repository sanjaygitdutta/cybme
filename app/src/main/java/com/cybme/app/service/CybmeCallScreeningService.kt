package com.cybme.app.service

import android.Manifest
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.telecom.Call
import android.telecom.CallScreeningService
import androidx.annotation.RequiresApi
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.cybme.app.CybmeApplication
import com.cybme.app.R
import com.cybme.app.domain.model.CallerType
import com.cybme.app.domain.model.RiskLevel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Native Google-Play-compliant CallScreeningService (Android 10+ / API 29+).
 * Screens incoming calls against user blocked scam numbers, TRAI 1600/140 rules,
 * and high-risk scam VoIP prefixes WITHOUT requesting restricted READ_CALL_LOG permission.
 */
@RequiresApi(Build.VERSION_CODES.Q)
class CybmeCallScreeningService : CallScreeningService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onScreenCall(callDetails: Call.Details) {
        if (callDetails.callDirection != Call.Details.DIRECTION_INCOMING) {
            respondToCall(callDetails, CallResponse.Builder().build())
            return
        }

        val rawNumber = callDetails.handle?.schemeSpecificPart.orEmpty()
        if (rawNumber.isBlank()) {
            respondToCall(callDetails, CallResponse.Builder().build())
            return
        }

        scope.launch {
            val app = applicationContext as? CybmeApplication
            val result = app?.container?.repository?.classifyIncomingCallFast(rawNumber)

            val responseBuilder = CallResponse.Builder()
            if (result != null) {
                when (result.callerType) {
                    CallerType.USER_BLOCKED -> {
                        responseBuilder
                            .setDisallowCall(true)
                            .setRejectCall(true)
                            .setSkipCallLog(false)
                            .setSkipNotification(true)
                    }
                    CallerType.HIGH_RISK_FOREIGN_VOIP -> {
                        postScamCallAlert(
                            title = "Cybme Scam Warning: ${result.normalizedNumber}",
                            body = "${result.headline}. Police, CBI & Banks NEVER call from foreign VoIP prefixes."
                        )
                    }
                    CallerType.TRAI_140_TELEMARKETER -> {
                        postScamCallAlert(
                            title = "TRAI 140 Telemarketer Call",
                            body = "Incoming promotional call from ${result.normalizedNumber}."
                        )
                    }
                    else -> {
                        if (result.riskLevel == RiskLevel.CRITICAL) {
                            postScamCallAlert(
                                title = "Cybme High-Risk Call Alert",
                                body = result.headline
                            )
                        }
                    }
                }
            }
            respondToCall(callDetails, responseBuilder.build())
        }
    }

    private fun postScamCallAlert(title: String, body: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return
        }
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val notification = NotificationCompat.Builder(this, CybmeApplication.CHANNEL_SCAM_ALERTS)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        nm.notify((System.currentTimeMillis() % 10000).toInt(), notification)
    }
}
