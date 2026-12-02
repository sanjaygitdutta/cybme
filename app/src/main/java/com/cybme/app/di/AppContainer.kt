package com.cybme.app.di

import android.content.Context
import com.cybme.app.data.device.AndroidDeviceAuditor
import com.cybme.app.data.device.ApkFileInspector
import com.cybme.app.data.local.CybmeDatabase
import com.cybme.app.data.local.CybmePreferencesStore
import com.cybme.app.data.remote.SafeThreatNetworkClient
import com.cybme.app.data.repository.CybmeRepository
import com.cybme.app.domain.scam.SafeAiScamGateway

class AppContainer(context: Context) {
    private val appContext = context.applicationContext
    val database: CybmeDatabase = CybmeDatabase.build(appContext)
    val preferencesStore: CybmePreferencesStore = CybmePreferencesStore(appContext)
    val networkClient: SafeThreatNetworkClient = SafeThreatNetworkClient()
    val deviceAuditor: AndroidDeviceAuditor = AndroidDeviceAuditor(appContext, networkClient)
    val apkFileInspector: ApkFileInspector = ApkFileInspector(appContext, networkClient)
    val aiScamGateway: SafeAiScamGateway = SafeAiScamGateway()
    val repository: CybmeRepository = CybmeRepository(
        context = appContext,
        database = database,
        preferencesStore = preferencesStore,
        networkClient = networkClient,
        deviceAuditor = deviceAuditor,
        apkFileInspector = apkFileInspector,
        aiScamGateway = aiScamGateway
    )
}
