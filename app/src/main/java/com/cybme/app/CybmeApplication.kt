package com.cybme.app

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import com.cybme.app.data.worker.ThreatFeedSyncWorker
import com.cybme.app.di.AppContainer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class CybmeApplication : Application() {

    lateinit var container: AppContainer
        private set

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
        createNotificationChannels()
        appScope.launch {
            container.repository.ensureSeedThreatDomainsLoaded()
        }
        ThreatFeedSyncWorker.schedulePeriodicSync(this)
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_SCAM_ALERTS,
                "Cybme Live Scam & Call Alerts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "High-priority warnings for scam caller prefixes and security alerts."
            }
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.createNotificationChannel(channel)
        }
    }

    companion object {
        const val CHANNEL_SCAM_ALERTS = "cybme_scam_alerts"
    }
}
