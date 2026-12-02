package com.cybme.app.ui.screens

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.OptIn
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material.icons.filled.CameraAlt
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.cybme.app.domain.guardian.FamilyGuardianProfile
import com.cybme.app.domain.model.QrPayloadKind
import com.cybme.app.domain.model.QrScanResult
import com.cybme.app.domain.model.RiskLevel
import com.cybme.app.ui.CybmeUiState
import com.cybme.app.ui.components.AdviceCard
import com.cybme.app.ui.components.FindingCard
import com.cybme.app.ui.components.SectionHeader
import com.cybme.app.ui.components.VerdictBanner
import com.cybme.app.ui.theme.RiskCriticalRed
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.common.InputImage
import java.util.concurrent.Executors

@kotlin.OptIn(ExperimentalLayoutApi::class)
@Composable
fun QrUpiScreen(
    uiState: CybmeUiState,
    guardianProfile: FamilyGuardianProfile,
    onInspectQrPayload: (String) -> Unit,
    onDecodeQrImage: (Uri) -> Unit,
    onClearResult: () -> Unit
) {
    val context = LocalContext.current
    var cameraEnabled by remember { mutableStateOf(false) }
    var manualQrInput by remember { mutableStateOf("") }
    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }

    val cameraPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasCameraPermission = granted
        if (granted) cameraEnabled = true
    }

    val galleryLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent()
    ) { uri ->
        if (uri != null) {
            cameraEnabled = false
            onDecodeQrImage(uri)
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            SectionHeader(
                title = "Safe QR & UPI Pre-Flight Inspector",
                subtitle = "Inspect any payment QR, AutoPay mandate, refund lure, APK link, or Wi-Fi QR BEFORE opening it."
            )
        }

        // Camera & Gallery Action Bar
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Button(
                    onClick = {
                        if (hasCameraPermission) {
                            cameraEnabled = !cameraEnabled
                        } else {
                            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Default.CameraAlt, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(if (cameraEnabled) "Stop Camera" else "Live QR Scan")
                }
                FilledTonalButton(
                    onClick = { galleryLauncher.launch("image/*") },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Default.Image, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Import QR Image")
                }
            }
        }

        // Live CameraX Preview with On-Device ML Kit QR Scanner
        if (cameraEnabled && hasCameraPermission) {
            item {
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(250.dp),
                    shape = RoundedCornerShape(18.dp)
                ) {
                    Box(modifier = Modifier.fillMaxSize()) {
                        LiveQrCameraPreview(
                            onQrDetected = { rawValue ->
                                cameraEnabled = false
                                manualQrInput = rawValue
                                onInspectQrPayload(rawValue)
                            }
                        )
                        Box(
                            modifier = Modifier
                                .align(Alignment.BottomCenter)
                                .fillMaxWidth()
                                .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.78f))
                                .padding(8.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "Point at any UPI or Web QR — Cybme inspects before paying",
                                style = MaterialTheme.typography.labelSmall
                            )
                        }
                    }
                }
            }
        }

        // Manual Paste / Quick Real-World Scam Test Demos
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = manualQrInput,
                        onValueChange = { manualQrInput = it },
                        label = { Text("Paste UPI / QR Link to Inspect") },
                        placeholder = { Text("upi://pay?pa=shop@okaxis&pn=... or https://...") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = false,
                        maxLines = 3
                    )
                    Button(
                        onClick = { onInspectQrPayload(manualQrInput) },
                        enabled = manualQrInput.isNotBlank() && !uiState.isLoading,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.QrCodeScanner, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Inspect Payload Safely")
                    }
                    Text(
                        text = "Try Realistic Indian Quishing Test Samples:",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        AssistChip(
                            onClick = {
                                val sample = "upi://pay?pa=cashback.refund99@ybl&pn=PhonePe%20Cashback%20Refund&am=4999&tn=Receive%20Cashback"
                                manualQrInput = sample
                                onInspectQrPayload(sample)
                            },
                            label = { Text("Refund Scam QR") }
                        )
                        AssistChip(
                            onClick = {
                                val sample = "upi://mandate?pa=fastloan@okaxis&pn=Quick%20Cash&am=15000&recur=MONTHLY&validityend=31122027"
                                manualQrInput = sample
                                onInspectQrPayload(sample)
                            },
                            label = { Text("AutoPay Mandate Trap") }
                        )
                        AssistChip(
                            onClick = {
                                val sample = "https://rto-challan-apk.online/download/eChallan_Pay.apk"
                                manualQrInput = sample
                                onInspectQrPayload(sample)
                            },
                            label = { Text("Direct APK QR") }
                        )
                        AssistChip(
                            onClick = {
                                val sample = "tel:*401*9876543210"
                                manualQrInput = sample
                                onInspectQrPayload(sample)
                            },
                            label = { Text("*401* Forward QR") }
                        )
                    }
                }
            }
        }

        // Inspection Result Card
        val result = uiState.qrResult
        if (result != null) {
            item {
                QrResultHeaderCard(
                    result = result,
                    guardianProfile = guardianProfile,
                    onSafeHandoff = {
                        when (result.kind) {
                            QrPayloadKind.UPI_PAY, QrPayloadKind.UPI_MANDATE, QrPayloadKind.PSP_DEEP_LINK -> {
                                val opened = runCatching {
                                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(result.rawPayload)))
                                    true
                                }.getOrDefault(false)
                                if (!opened) {
                                    Toast.makeText(context, "No UPI payment app found on this device.", Toast.LENGTH_SHORT).show()
                                }
                            }
                            QrPayloadKind.WEB_URL -> {
                                result.extractedUrl?.let { openBrowser(context, it) }
                            }
                            else -> Unit
                        }
                    },
                    onAlertGuardian = {
                        triggerGuardianOrShareAlert(
                            context = context,
                            profile = guardianProfile,
                            threatType = "Dangerous QR / UPI Scan",
                            threatSummary = result.headline
                        )
                    },
                    onClear = onClearResult
                )
            }

            items(result.findings) { finding ->
                FindingCard(finding = finding)
            }

            item {
                AdviceCard(steps = result.actionAdvice)
            }
        }
    }
}

@Composable
private fun QrResultHeaderCard(
    result: QrScanResult,
    guardianProfile: FamilyGuardianProfile,
    onSafeHandoff: () -> Unit,
    onAlertGuardian: () -> Unit,
    onClear: () -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        VerdictBanner(
            riskLevel = result.riskLevel,
            headline = result.headline,
            subtitle = "Risk Score: ${result.riskScore}/100 · Type: ${result.kind.name.replace('_', ' ')}"
        )

        if (result.payeeVpa != null || result.payeeName != null || result.amount != null) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "Decoded UPI Pre-Flight Details",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.primary
                    )
                    KeyValueRow("Payee Name (pn)", result.payeeName ?: "Not provided")
                    KeyValueRow("UPI VPA (pa)", result.payeeVpa ?: "Missing")
                    KeyValueRow(
                        "Pre-Filled Amount",
                        if (!result.amount.isNullOrBlank()) "₹${result.amount} (${result.currency ?: "INR"}) — DEBIT OUT" else "User enters manually"
                    )
                    if (!result.transactionNote.isNullOrBlank()) {
                        KeyValueRow("Note (tn)", result.transactionNote)
                    }
                    KeyValueRow(
                        "Merchant / Signed",
                        "MC: ${result.merchantCode ?: "Personal/None"} · Signed: ${if (result.isSignedQr) "Yes" else "No"}"
                    )
                    if (!result.mandateFrequency.isNullOrBlank()) {
                        KeyValueRow("AutoPay Frequency", "${result.mandateFrequency} (Valid till ${result.mandateValidity ?: "Unspecified"})")
                    }
                    HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                    Text(
                        text = "TAMPERED STICKER CHECK: Always verify '${result.payeeName ?: result.payeeVpa}' matches the real merchant name or payment soundbox.",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.secondary
                    )
                }
            }
        }

        if (result.wifiSsid != null) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    KeyValueRow("Wi-Fi SSID", result.wifiSsid)
                    KeyValueRow("Encryption", result.wifiEncryption ?: "Unknown")
                }
            }
        }

        val canProceed = result.riskLevel != RiskLevel.CRITICAL &&
            result.kind in setOf(QrPayloadKind.UPI_PAY, QrPayloadKind.PSP_DEEP_LINK, QrPayloadKind.WEB_URL)

        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            if (canProceed) {
                Button(onClick = onSafeHandoff, modifier = Modifier.weight(1f)) {
                    Icon(Icons.AutoMirrored.Filled.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(if (result.kind == QrPayloadKind.WEB_URL) "Open Website" else "Open in UPI App")
                }
            } else if (result.riskLevel == RiskLevel.CRITICAL) {
                Button(
                    onClick = onClear,
                    colors = ButtonDefaults.buttonColors(containerColor = RiskCriticalRed),
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Blocked — Stay Safe & Dismiss")
                }
            }
            OutlinedButton(onClick = onClear) {
                Text("Scan Another")
            }
        }
        if (result.riskLevel == RiskLevel.CRITICAL) {
            FilledTonalButton(onClick = onAlertGuardian, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(
                    if (guardianProfile.isConfigured) {
                        "Alert Guardian (${guardianProfile.guardianName}) on WhatsApp"
                    } else {
                        "Warn a Family Member About This Scam QR"
                    }
                )
            }
        }
    }
}

@Composable
private fun KeyValueRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(0.42f)
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.weight(0.58f)
        )
    }
}

@OptIn(ExperimentalGetImage::class)
@Composable
private fun LiveQrCameraPreview(
    onQrDetected: (String) -> Unit
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val executor = remember { Executors.newSingleThreadExecutor() }
    val barcodeScanner = remember { BarcodeScanning.getClient() }
    var delivered by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose {
            executor.shutdown()
            barcodeScanner.close()
        }
    }

    AndroidView(
        modifier = Modifier
            .fillMaxSize()
            .clip(RoundedCornerShape(18.dp)),
        factory = { ctx ->
            val previewView = PreviewView(ctx)
            val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
            cameraProviderFuture.addListener({
                val provider = cameraProviderFuture.get()
                val preview = Preview.Builder().build().also {
                    it.surfaceProvider = previewView.surfaceProvider
                }
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()

                analysis.setAnalyzer(executor) { imageProxy ->
                    val mediaImage = imageProxy.image
                    if (mediaImage != null && !delivered) {
                        val input = InputImage.fromMediaImage(mediaImage, imageProxy.imageInfo.rotationDegrees)
                        barcodeScanner.process(input)
                            .addOnSuccessListener { barcodes ->
                                val value = barcodes.firstOrNull { !it.rawValue.isNullOrBlank() }?.rawValue
                                if (value != null && !delivered) {
                                    delivered = true
                                    ContextCompat.getMainExecutor(ctx).execute {
                                        onQrDetected(value)
                                    }
                                }
                            }
                            .addOnCompleteListener { imageProxy.close() }
                    } else {
                        imageProxy.close()
                    }
                }

                runCatching {
                    provider.unbindAll()
                    provider.bindToLifecycle(
                        lifecycleOwner,
                        CameraSelector.DEFAULT_BACK_CAMERA,
                        preview,
                        analysis
                    )
                }
            }, ContextCompat.getMainExecutor(ctx))
            previewView
        }
    )
}
