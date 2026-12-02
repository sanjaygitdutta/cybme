package com.cybme.app.data.device

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import com.cybme.app.data.remote.SafeThreatNetworkClient
import com.cybme.app.domain.device.ApkRiskEvaluator
import com.cybme.app.domain.model.ApkRiskReport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest
import java.util.Locale

/**
 * Store-safe On-Demand APK File Pre-Inspector.
 * Uses Storage Access Framework (ACTION_OPEN_DOCUMENT) so users can inspect WhatsApp/Downloads APKs
 * BEFORE installing them — requiring ZERO restricted QUERY_ALL_PACKAGES or storage permissions.
 *
 * Inspects <uses-permission>, <service android:permission=...> (Accessibility/NotificationListener),
 * and <receiver android:permission=...> (Device Admin) so real Banking Trojans & Stalkerware are caught!
 */
class ApkFileInspector(
    private val context: Context,
    private val networkClient: SafeThreatNetworkClient,
    private val evaluator: ApkRiskEvaluator = ApkRiskEvaluator()
) {
    suspend fun inspectApkUri(uri: Uri): Result<ApkRiskReport> = withContext(Dispatchers.IO) {
        runCatching {
            val displayName = resolveFileName(uri) ?: "selected_app.apk"
            val tempFile = File.createTempFile("cybme_inspect_", ".apk", context.cacheDir)
            try {
                val digest = MessageDigest.getInstance("SHA-256")
                context.contentResolver.openInputStream(uri)?.use { input ->
                    tempFile.outputStream().use { output ->
                        val buffer = ByteArray(16 * 1024)
                        var read = input.read(buffer)
                        while (read != -1) {
                            digest.update(buffer, 0, read)
                            output.write(buffer, 0, read)
                            read = input.read(buffer)
                        }
                    }
                } ?: error("Unable to open the selected APK file.")

                val sha256 = digest.digest().joinToString("") { String.format(Locale.ROOT, "%02x", it) }

                val pm = context.packageManager
                val flags = PackageManager.GET_PERMISSIONS or
                    PackageManager.GET_SERVICES or
                    PackageManager.GET_RECEIVERS

                val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageArchiveInfo(
                        tempFile.absolutePath,
                        PackageManager.PackageInfoFlags.of(flags.toLong())
                    )
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageArchiveInfo(tempFile.absolutePath, flags)
                } ?: error("This file is not a valid Android APK archive.")

                val appInfo = pkgInfo.applicationInfo
                appInfo?.sourceDir = tempFile.absolutePath
                appInfo?.publicSourceDir = tempFile.absolutePath
                val appLabel = appInfo?.loadLabel(pm)?.toString().orEmpty().ifBlank { displayName }
                val packageName = pkgInfo.packageName ?: "unknown.package"
                val versionName = pkgInfo.versionName ?: "Unknown"

                // Combine <uses-permission> + component-level <service> & <receiver> permissions
                // (Real Android banking trojans bind AccessibilityService & DeviceAdmin on services/receivers!)
                val allCapabilities = linkedSetOf<String>()
                pkgInfo.requestedPermissions?.let { allCapabilities.addAll(it) }
                pkgInfo.services?.mapNotNull { it.permission }?.let { allCapabilities.addAll(it) }
                pkgInfo.receivers?.mapNotNull { it.permission }?.let { allCapabilities.addAll(it) }

                // Check official Coalition Against Stalkerware open indicator feed + optional MalwareBazaar
                val intelResult = networkClient.lookupApkMalwareIntelligence(
                    packageName = packageName,
                    sha256 = sha256
                )

                evaluator.evaluate(
                    fileName = displayName,
                    packageName = packageName,
                    appLabel = appLabel,
                    versionName = versionName,
                    sha256 = sha256,
                    requestedPermissions = allCapabilities.toList(),
                    malwareBazaarMatched = intelResult.matched,
                    malwareFamily = intelResult.family
                )
            } finally {
                tempFile.delete()
            }
        }
    }

    private fun resolveFileName(uri: Uri): String? {
        return try {
            context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (nameIndex >= 0 && cursor.moveToFirst()) cursor.getString(nameIndex) else null
            }
        } catch (_: Exception) {
            null
        }
    }
}
