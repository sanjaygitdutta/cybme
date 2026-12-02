package com.cybme.app.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.filled.AccountBalance
import androidx.compose.material.icons.filled.DocumentScanner
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.cybme.app.ui.CybmeUiState
import com.cybme.app.ui.components.AdviceCard
import com.cybme.app.ui.components.FindingCard
import com.cybme.app.ui.components.SectionHeader
import com.cybme.app.ui.components.VerdictBanner

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ScamFraudScreen(
    uiState: CybmeUiState,
    selectedSubTab: Int,
    onSelectSubTab: (Int) -> Unit,
    onUpdateMessageSender: (String) -> Unit,
    onUpdateMessageInput: (String) -> Unit,
    onInspectMessage: () -> Unit,
    onScanScreenshotOcr: (Uri) -> Unit,
    onUpdateUrlInput: (String) -> Unit,
    onInspectUrl: () -> Unit,
    onUpdateFinancialInput: (String) -> Unit,
    onInspectFinancialFraud: () -> Unit
) {
    val context = LocalContext.current
    val screenshotPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent()
    ) { uri ->
        if (uri != null) onScanScreenshotOcr(uri)
    }

    Column(modifier = Modifier.fillMaxSize()) {
        TabRow(selectedTabIndex = selectedSubTab) {
            Tab(
                selected = selectedSubTab == 0,
                onClick = { onSelectSubTab(0) },
                text = { Text("SMS / OCR", maxLines = 1) }
            )
            Tab(
                selected = selectedSubTab == 1,
                onClick = { onSelectSubTab(1) },
                text = { Text("Link / URL", maxLines = 1) }
            )
            Tab(
                selected = selectedSubTab == 2,
                onClick = { onSelectSubTab(2) },
                text = { Text("Invest / Loan", maxLines = 1) }
            )
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            when (selectedSubTab) {
                // --- Sub-tab 0: Phishing, Smishing, TRAI Header & Screenshot OCR ---
                0 -> {
                    item {
                        SectionHeader(
                            title = "Message, WhatsApp & Screenshot Scam Analyzer",
                            subtitle = "Detects Bank KYC, e-Challan, Delivery, Tax Refund, Digital Arrest & TRAI (-T/-S/-G/-P) across English, Hinglish, Hindi, Marathi, Tamil, Telugu, Bengali & Kannada (PII-Redacted AI Ready)."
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
                                    value = uiState.messageSenderInput,
                                    onValueChange = onUpdateMessageSender,
                                    label = { Text("SMS Sender Header / Phone (Optional)") },
                                    placeholder = { Text("e.g. VM-HDFCBN-T or +919876543210") },
                                    modifier = Modifier.fillMaxWidth(),
                                    singleLine = true
                                )
                                OutlinedTextField(
                                    value = uiState.messageInput,
                                    onValueChange = onUpdateMessageInput,
                                    label = { Text("Paste SMS / WhatsApp Message") },
                                    placeholder = { Text("Paste suspicious message or scan a screenshot below...") },
                                    modifier = Modifier.fillMaxWidth(),
                                    minLines = 3,
                                    maxLines = 6
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Button(
                                        onClick = onInspectMessage,
                                        enabled = uiState.messageInput.isNotBlank() && !uiState.isLoading,
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Icon(Icons.Default.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text("Analyze")
                                    }
                                    FilledTonalButton(
                                        onClick = { screenshotPicker.launch("image/*") },
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Icon(Icons.Default.DocumentScanner, contentDescription = null, modifier = Modifier.size(18.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text("Scan Screenshot")
                                    }
                                }
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    AssistChip(
                                        onClick = {
                                            onUpdateMessageSender("+919811223344")
                                            onUpdateMessageInput("Dear SBI user your KYC expired today. Your account will be blocked in 2 hours. Update PAN now: https://sbi-kyc-update.xyz/login")
                                            onInspectMessage()
                                        },
                                        label = { Text("Fake Bank KYC") }
                                    )
                                    AssistChip(
                                        onClick = {
                                            onUpdateMessageSender("+85598765432")
                                            onUpdateMessageInput("URGENT: Mumbai Police CBI Cyber Cell digital arrest warrant issued for illegal FedEx parcel. Stay on Skype video call and do not tell anyone.")
                                            onInspectMessage()
                                        },
                                        label = { Text("Digital Arrest") }
                                    )
                                    AssistChip(
                                        onClick = {
                                            onUpdateMessageSender("VM-HDFCBN-T")
                                            onUpdateMessageInput("Your OTP for HDFC NetBanking login is 482910. Valid for 5 mins. Do not share with anyone.")
                                            onInspectMessage()
                                        },
                                        label = { Text("Genuine -T OTP") }
                                    )
                                    AssistChip(
                                        onClick = {
                                            onUpdateMessageSender("+919822110099")
                                            onUpdateMessageInput("चेतावनी: आपका बैंक खाता बंद होने वाला है। केवाईसी तुरंत अपडेट करें वरना बिजली कट जाएगी।")
                                            onInspectMessage()
                                        },
                                        label = { Text("Hindi KYC Scam") }
                                    )
                                }
                            }
                        }
                    }

                    val msgRes = uiState.scamMessageResult
                    if (msgRes != null) {
                        item {
                            VerdictBanner(
                                riskLevel = msgRes.riskLevel,
                                headline = msgRes.headline,
                                subtitle = "Risk Score: ${msgRes.riskScore}/100 · Sender Class: ${msgRes.traiHeaderType.label}"
                            )
                        }
                        item {
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(14.dp),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                            ) {
                                Column(modifier = Modifier.padding(12.dp)) {
                                    Text(
                                        text = "TRAI Sender Header Check: ${msgRes.traiHeaderType.label}",
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.Bold,
                                        color = MaterialTheme.colorScheme.secondary
                                    )
                                    Spacer(Modifier.height(2.dp))
                                    Text(
                                        text = msgRes.traiHeaderType.description,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                        items(msgRes.findings) { finding ->
                            FindingCard(finding = finding)
                        }
                        item {
                            AdviceCard(steps = msgRes.actionAdvice)
                        }
                    }
                }

                // --- Sub-tab 1: Multi-Layer Phishing Link Inspector ---
                1 -> {
                    item {
                        SectionHeader(
                            title = "Phishing Link & Redirect Unshortener",
                            subtitle = "Unwraps shortened URLs safely without loading scripts, checks URLhaus/OpenPhish blocklists, RDAP domain age, homographs & Indian brand spoofing."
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
                                    value = uiState.urlInput,
                                    onValueChange = onUpdateUrlInput,
                                    label = { Text("Enter Suspicious Website or Short Link") },
                                    placeholder = { Text("e.g. https://indiapost-delivery-fee.top or bit.ly/...") },
                                    modifier = Modifier.fillMaxWidth(),
                                    singleLine = true
                                )
                                Button(
                                    onClick = onInspectUrl,
                                    enabled = uiState.urlInput.isNotBlank() && !uiState.isLoading,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Icon(Icons.Default.Link, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Inspect Link & Domain Age")
                                }
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    AssistChip(
                                        onClick = {
                                            onUpdateUrlInput("https://indiapost-delivery-fee.top/track/parcel")
                                            onInspectUrl()
                                        },
                                        label = { Text("Fake India Post") }
                                    )
                                    AssistChip(
                                        onClick = {
                                            onUpdateUrlInput("https://incometax-refund-in.click/claim-pan")
                                            onInspectUrl()
                                        },
                                        label = { Text("Tax Refund Phish") }
                                    )
                                    AssistChip(
                                        onClick = {
                                            onUpdateUrlInput("https://www.sbi.co.in")
                                            onInspectUrl()
                                        },
                                        label = { Text("Real SBI Official") }
                                    )
                                }
                            }
                        }
                    }

                    val urlRes = uiState.urlResult
                    if (urlRes != null) {
                        item {
                            VerdictBanner(
                                riskLevel = urlRes.riskLevel,
                                headline = urlRes.headline,
                                subtitle = buildString {
                                    append("Domain: ${urlRes.domain} · Score: ${urlRes.riskScore}/100")
                                    if (urlRes.domainAgeDays != null) append(" · Age: ${urlRes.domainAgeDays} days")
                                    append(if (urlRes.isHttps) " · HTTPS" else " · Plain HTTP")
                                }
                            )
                        }
                        if (urlRes.redirectChain.size > 1) {
                            item {
                                Card(
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(14.dp),
                                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                                ) {
                                    Column(modifier = Modifier.padding(12.dp)) {
                                        Text(
                                            text = "Expanded Redirect Chain (${urlRes.redirectChain.size} hops)",
                                            style = MaterialTheme.typography.labelMedium,
                                            fontWeight = FontWeight.Bold
                                        )
                                        urlRes.redirectChain.forEachIndexed { idx, hop ->
                                            Text(
                                                text = "${idx + 1}. $hop",
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                    }
                                }
                            }
                        }
                        items(urlRes.findings) { finding ->
                            FindingCard(finding = finding)
                        }
                        item {
                            AdviceCard(steps = urlRes.actionAdvice)
                        }
                    }
                }

                // --- Sub-tab 2: Threat #7 — Investment, Part-Time Job & Predatory Loan Fraud Detector ---
                else -> {
                    item {
                        SectionHeader(
                            title = "Investment, Part-Time Job & Loan Fraud Detector",
                            subtitle = "Catches Telegram YouTube-like/review task scams, fake VIP trading/crypto groups, and illegal 7-day extortion loan apps."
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
                                    value = uiState.financialInput,
                                    onValueChange = onUpdateFinancialInput,
                                    label = { Text("Paste Job Offer, Trading Tip, Crypto Group, or Loan Message") },
                                    placeholder = { Text("Paste Telegram/WhatsApp pitch, app name, or trading website...") },
                                    modifier = Modifier.fillMaxWidth(),
                                    minLines = 3,
                                    maxLines = 6
                                )
                                Button(
                                    onClick = onInspectFinancialFraud,
                                    enabled = uiState.financialInput.isNotBlank() && !uiState.isLoading,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Icon(Icons.Default.AccountBalance, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Check Financial Fraud Risk")
                                }
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    AssistChip(
                                        onClick = {
                                            onUpdateFinancialInput("Part-time job work from home: Like YouTube videos & earn ₹5000 daily. Join our Telegram mentor for prepaid merchant task.")
                                            onInspectFinancialFraud()
                                        },
                                        label = { Text("Task Job Scam") }
                                    )
                                    AssistChip(
                                        onClick = {
                                            onUpdateFinancialInput("Join VIP trading group for guaranteed profit 200% profit in upper circuit IPO allotment quota. Deposit to institutional account via Telegram.")
                                            onInspectFinancialFraud()
                                        },
                                        label = { Text("Fake Trading App") }
                                    )
                                    AssistChip(
                                        onClick = {
                                            onUpdateFinancialInput("7 day loan instant loan no cibil Aadhaar PAN instant cash! Pay 30% processing fee or morphed photo will be sent to your contacts.")
                                            onInspectFinancialFraud()
                                        },
                                        label = { Text("Extortion Loan") }
                                    )
                                }
                            }
                        }
                    }

                    val finRes = uiState.financialResult
                    if (finRes != null) {
                        item {
                            VerdictBanner(
                                riskLevel = finRes.riskLevel,
                                headline = finRes.headline,
                                subtitle = "Category: ${finRes.primaryFraudType.label} · Risk Score: ${finRes.riskScore}/100"
                            )
                        }
                        items(finRes.findings) { finding ->
                            FindingCard(finding = finding)
                        }
                        item {
                            AdviceCard(steps = finRes.actionAdvice)
                        }
                        item {
                            SectionHeader(
                                title = "Official Indian Verification Portals",
                                subtitle = "Verify brokers, forex platforms, and NBFC loan providers before depositing ₹1."
                            )
                        }
                        items(finRes.verificationLinks) { resource ->
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(14.dp),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(12.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = resource.title,
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.Bold
                                        )
                                        Text(
                                            text = resource.description,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    Spacer(Modifier.width(8.dp))
                                    OutlinedButton(onClick = { openBrowser(context, resource.url) }) {
                                        Icon(Icons.AutoMirrored.Filled.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
