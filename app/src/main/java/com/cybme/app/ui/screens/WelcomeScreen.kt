package com.cybme.app.ui.screens

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.FamilyRestroom
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.cybme.app.domain.guardian.FamilyGuardianProfile
import com.cybme.app.ui.theme.CyberBorder
import com.cybme.app.ui.theme.CyberSurface
import com.cybme.app.ui.theme.CybmeTheme
import com.cybme.app.ui.theme.ShieldCyan
import com.cybme.app.ui.theme.ShieldEmerald
import com.cybme.app.ui.theme.WelcomeBackdropGradient
import kotlinx.coroutines.launch

@Composable
fun WelcomeScreen(
    initialName: String = "",
    initialHindi: Boolean = false,
    initialGuardian: FamilyGuardianProfile = FamilyGuardianProfile(),
    onFinishOnboarding: (userName: String, preferHindi: Boolean, guardian: FamilyGuardianProfile) -> Unit
) {
    val pagerState = rememberPagerState(pageCount = { 3 })
    val scope = rememberCoroutineScope()

    var userName by remember { mutableStateOf(initialName) }
    var preferHindi by remember { mutableStateOf(initialHindi) }
    var guardianName by remember { mutableStateOf(initialGuardian.guardianName) }
    var guardianPhone by remember { mutableStateOf(initialGuardian.guardianPhone) }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(WelcomeBackdropGradient)
            .statusBarsPadding()
            .navigationBarsPadding()
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 20.dp, vertical = 14.dp)
        ) {
            // Top Brand & Language Bar
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(34.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(ShieldEmerald.copy(alpha = 0.16f))
                            .border(1.dp, ShieldEmerald.copy(alpha = 0.45f), RoundedCornerShape(10.dp)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Default.Shield,
                            contentDescription = "Cybme",
                            tint = ShieldEmerald,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = "Cybme",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.ExtraBold,
                        color = Color.White
                    )
                }

                Row(verticalAlignment = Alignment.CenterVertically) {
                    FilterChip(
                        selected = preferHindi,
                        onClick = { preferHindi = !preferHindi },
                        label = { Text(if (preferHindi) "हिन्दी" else "EN / हिं") }
                    )
                    if (pagerState.currentPage < 2) {
                        TextButton(
                            onClick = {
                                scope.launch { pagerState.animateScrollToPage(2) }
                            }
                        ) {
                            Text("Skip", color = Color(0xFF9EB0D2))
                        }
                    }
                }
            }

            // Interactive 3-Slide Pager
            HorizontalPager(
                state = pagerState,
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
            ) { page ->
                when (page) {
                    0 -> WelcomeSlideMeetCybme(preferHindi = preferHindi)
                    1 -> WelcomeSlidePersonalize(
                        preferHindi = preferHindi,
                        userName = userName,
                        onUserNameChange = { userName = it },
                        onSelectHindi = { preferHindi = it },
                        guardianName = guardianName,
                        onGuardianNameChange = { guardianName = it },
                        guardianPhone = guardianPhone,
                        onGuardianPhoneChange = { guardianPhone = it }
                    )
                    else -> WelcomeSlideDpdpPromise(preferHindi = preferHindi)
                }
            }

            // Bottom Progress Dots + CTA Controls
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    repeat(3) { index ->
                        val active = pagerState.currentPage == index
                        val dotWidth by animateDpAsState(
                            targetValue = if (active) 28.dp else 8.dp,
                            label = "pager_dot_w"
                        )
                        val dotColor by animateColorAsState(
                            targetValue = if (active) ShieldEmerald else Color(0xFF334978),
                            label = "pager_dot_c"
                        )
                        Box(
                            modifier = Modifier
                                .height(8.dp)
                                .width(dotWidth)
                                .clip(CircleShape)
                                .background(dotColor)
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    if (pagerState.currentPage > 0) {
                        OutlinedButton(
                            onClick = {
                                scope.launch { pagerState.animateScrollToPage(pagerState.currentPage - 1) }
                            },
                            modifier = Modifier.height(52.dp),
                            shape = RoundedCornerShape(14.dp)
                        ) {
                            Text("Back", color = Color.White)
                        }
                    }

                    Button(
                        onClick = {
                            if (pagerState.currentPage < 2) {
                                scope.launch { pagerState.animateScrollToPage(pagerState.currentPage + 1) }
                            } else {
                                onFinishOnboarding(
                                    userName,
                                    preferHindi,
                                    FamilyGuardianProfile(
                                        guardianName = guardianName,
                                        guardianPhone = guardianPhone,
                                        verbalSafeWord = initialGuardian.verbalSafeWord
                                    )
                                )
                            }
                        },
                        modifier = Modifier
                            .weight(1f)
                            .height(52.dp),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = ShieldEmerald,
                            contentColor = Color(0xFF002114)
                        )
                    ) {
                        Text(
                            text = when (pagerState.currentPage) {
                                0 -> if (preferHindi) "शुरू करें" else "Get Started"
                                1 -> if (preferHindi) "आगे बढ़ें" else "Continue"
                                else -> if (preferHindi) "मेरा Cybme शील्ड चालू करें" else "Activate My Cybme Shield"
                            },
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.ExtraBold
                        )
                        if (pagerState.currentPage < 2) {
                            Spacer(Modifier.width(6.dp))
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.ArrowForward,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun WelcomeSlideMeetCybme(preferHindi: Boolean) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(vertical = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        AnimatedShieldRadarHero()
        Spacer(Modifier.height(22.dp))
        Text(
            text = if (preferHindi) {
                "भारत के हर डिजिटल स्कैम से\nआपका स्मार्ट सुरक्षा कवच"
            } else {
                "Your Calm Shield Against\nEvery Modern Scam in India"
            },
            style = MaterialTheme.typography.headlineMedium,
            color = Color.White,
            textAlign = TextAlign.Center
        )
        Spacer(Modifier.height(10.dp))
        Text(
            text = if (preferHindi) {
                "UPI QR, फेक KYC लिंक, डिजिटल अरेस्ट कॉल, संदिग्ध APK और डेटा लीक को पैसे कटने से पहले पहचानें।"
            } else {
                "Inspect UPI QRs, stop Digital Arrest & fake KYC traps, scan WhatsApp APKs, audit public Wi-Fi, and watch breaches — all in one private app."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = Color(0xFFA7B8D9),
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(horizontal = 8.dp)
        )
        Spacer(Modifier.height(22.dp))

        val threatPills = listOf(
            "Digital Arrest & TRAI 1600",
            "Fake KYC & Links",
            "UPI QR & AutoPay Guard",
            "WhatsApp APK & RAT Scan",
            "Password & Breach Watch",
            "Public Wi-Fi MitM Audit",
            "Task, Trading & Loan Frauds"
        )
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
            verticalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            threatPills.forEach { pill ->
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = CyberSurface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, CyberBorder)
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Default.CheckCircle,
                            contentDescription = null,
                            tint = ShieldEmerald,
                            modifier = Modifier.size(14.dp)
                        )
                        Text(
                            text = pill,
                            style = MaterialTheme.typography.labelMedium,
                            color = Color(0xFFE6EEFC)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun WelcomeSlidePersonalize(
    preferHindi: Boolean,
    userName: String,
    onUserNameChange: (String) -> Unit,
    onSelectHindi: (Boolean) -> Unit,
    guardianName: String,
    onGuardianNameChange: (String) -> Unit,
    guardianPhone: String,
    onGuardianPhoneChange: (String) -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(vertical = 18.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text(
            text = if (preferHindi) "अपना सुरक्षा डैशबोर्ड सेट करें" else "Personalize Your Shield",
            style = MaterialTheme.typography.headlineMedium,
            color = Color.White
        )
        Text(
            text = if (preferHindi) {
                "सभी जानकारी पूरी तरह आपके फ़ोन में ही सुरक्षित रहती है (वैकल्पिक)।"
            } else {
                "Optional 15-second setup — everything stays strictly on your phone."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = Color(0xFFA7B8D9)
        )

        Surface(
            shape = RoundedCornerShape(18.dp),
            color = CyberSurface,
            border = androidx.compose.foundation.BorderStroke(1.dp, CyberBorder)
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                OutlinedTextField(
                    value = userName,
                    onValueChange = onUserNameChange,
                    label = { Text(if (preferHindi) "आपका नाम (वैकल्पिक)" else "Your First Name (Optional)") },
                    placeholder = { Text("e.g. Aarav or Maa") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )

                Text(
                    text = if (preferHindi) "चेतावनी की भाषा चुनें" else "Preferred Alert Language",
                    style = MaterialTheme.typography.labelLarge,
                    color = Color.White
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    LanguageOptionCard(
                        title = "English",
                        subtitle = "Clear everyday alerts",
                        selected = !preferHindi,
                        onClick = { onSelectHindi(false) },
                        modifier = Modifier.weight(1f)
                    )
                    LanguageOptionCard(
                        title = "हिन्दी (Hindi)",
                        subtitle = "सरल हिंदी सलाह",
                        selected = preferHindi,
                        onClick = { onSelectHindi(true) },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        Surface(
            shape = RoundedCornerShape(18.dp),
            color = CyberSurface,
            border = androidx.compose.foundation.BorderStroke(1.dp, CyberBorder)
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.FamilyRestroom, contentDescription = null, tint = ShieldCyan)
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (preferHindi) "फ़ैमिली गार्जियन जोड़ें (वैकल्पिक)" else "Trusted Family Guardian (Optional)",
                        style = MaterialTheme.typography.titleSmall,
                        color = Color.White
                    )
                }
                Text(
                    text = "If a critical Digital Arrest, fake UPI QR, or Trojan APK strikes, Cybme lets you alert them on WhatsApp in 1 tap.",
                    style = MaterialTheme.typography.bodySmall,
                    color = Color(0xFF9EB0D2)
                )
                OutlinedTextField(
                    value = guardianName,
                    onValueChange = onGuardianNameChange,
                    label = { Text("Guardian Name (e.g. Son / Daughter / Spouse)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )
                OutlinedTextField(
                    value = guardianPhone,
                    onValueChange = onGuardianPhoneChange,
                    label = { Text("Guardian 10-Digit Mobile Number") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )
            }
        }
    }
}

@Composable
private fun WelcomeSlideDpdpPromise(preferHindi: Boolean) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(vertical = 18.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = if (preferHindi) "100% प्राइवेसी-फर्स्ट वादा" else "Built Around Your Privacy",
            style = MaterialTheme.typography.headlineMedium,
            color = Color.White
        )
        Text(
            text = if (preferHindi) {
                "भारत के DPDP कानून के अनुरूप — न कोई छिपा डेटा संग्रह, न विज्ञापन।"
            } else {
                "DPDP-compliant by design. No bloated scareware, no hidden background spying."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = Color(0xFFA7B8D9)
        )
        Spacer(Modifier.height(4.dp))

        PrivacyPromiseCard(
            icon = Icons.Default.VerifiedUser,
            title = "Zero Contact-Book or SMS Inbox Harvesting",
            detail = "Cybme never asks for READ_CONTACTS, READ_SMS, READ_CALL_LOG, or QUERY_ALL_PACKAGES."
        )
        PrivacyPromiseCard(
            icon = Icons.Default.PhoneAndroid,
            title = "On-Device Inspection First",
            detail = "UPI QR parsing, TRAI 1600/-T/-P verification, Screenshot OCR, and 8-language Indian scam rules run locally."
        )
        PrivacyPromiseCard(
            icon = Icons.Default.Lock,
            title = "Zero-Knowledge Password Checks",
            detail = "Only the first 5 characters of a password's SHA-1 hash are queried via HIBP k-Anonymity — passwords never leave your device."
        )
        PrivacyPromiseCard(
            icon = Icons.Default.DeleteSweep,
            title = "1-Tap Full Right to Erasure",
            detail = "Wipe all local scan history, breach watchlists, blocked numbers, and preferences anytime from your Shield Dashboard."
        )
    }
}

@Composable
private fun AnimatedShieldRadarHero() {
    val infinite = rememberInfiniteTransition(label = "welcome_radar")
    val pulseRadius by infinite.animateFloat(
        initialValue = 0.55f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(2200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "radar_radius"
    )
    val pulseAlpha by infinite.animateFloat(
        initialValue = 0.55f,
        targetValue = 0.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(2200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "radar_alpha"
    )

    Box(
        modifier = Modifier.size(168.dp),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val maxR = size.minDimension / 2f
            drawCircle(
                color = ShieldEmerald.copy(alpha = pulseAlpha),
                radius = maxR * pulseRadius,
                style = Stroke(width = 3.dp.toPx())
            )
            drawCircle(
                color = ShieldCyan.copy(alpha = 0.18f),
                radius = maxR * 0.78f,
                style = Stroke(width = 1.5.dp.toPx())
            )
        }
        Box(
            modifier = Modifier
                .size(96.dp)
                .clip(CircleShape)
                .background(
                    Brush.radialGradient(
                        colors = listOf(
                            ShieldEmerald.copy(alpha = 0.30f),
                            CyberSurface
                        )
                    )
                )
                .border(1.5.dp, ShieldEmerald.copy(alpha = 0.7f), CircleShape),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = Icons.Default.Shield,
                contentDescription = "Cybme Shield",
                tint = ShieldEmerald,
                modifier = Modifier.size(48.dp)
            )
        }
    }
}

@Composable
private fun LanguageOptionCard(
    title: String,
    subtitle: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val border = if (selected) ShieldEmerald else CyberBorder
    val bg = if (selected) ShieldEmerald.copy(alpha = 0.14f) else Color(0xFF0C152B)
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(bg)
            .border(1.2.dp, border, RoundedCornerShape(14.dp))
            .clickable(onClick = onClick)
            .padding(12.dp)
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleSmall,
            color = if (selected) ShieldEmerald else Color.White,
            fontWeight = FontWeight.Bold
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = subtitle,
            style = MaterialTheme.typography.labelSmall,
            color = Color(0xFF9EB0D2)
        )
    }
}

@Composable
private fun PrivacyPromiseCard(
    icon: ImageVector,
    title: String,
    detail: String
) {
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = CyberSurface,
        border = androidx.compose.foundation.BorderStroke(1.dp, CyberBorder)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalAlignment = Alignment.Top
        ) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(RoundedCornerShape(11.dp))
                    .background(ShieldEmerald.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = ShieldEmerald,
                    modifier = Modifier.size(20.dp)
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    color = Color.White,
                    fontWeight = FontWeight.Bold
                )
                Spacer(Modifier.height(3.dp))
                Text(
                    text = detail,
                    style = MaterialTheme.typography.bodySmall,
                    color = Color(0xFFA7B8D9)
                )
            }
        }
    }
}

@Preview(showBackground = true)
@Composable
fun WelcomeScreenPreview() {
    CybmeTheme(darkTheme = true) {
        WelcomeScreen(onFinishOnboarding = { _, _, _ -> })
    }
}
