package com.cybme.app.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import com.cybme.app.domain.model.RiskLevel

val CyberObsidian = Color(0xFF060B18)
val CyberNavy = Color(0xFF0A1226)
val CyberSurface = Color(0xFF111C36)
val CyberSurfaceElevated = Color(0xFF182647)
val CyberSurfaceVariant = Color(0xFF1E2F56)
val CyberBorder = Color(0xFF283C6A)

val ShieldEmerald = Color(0xFF00E5A0)
val ShieldEmeraldDeep = Color(0xFF00A876)
val ShieldCyan = Color(0xFF38BDF8)
val ShieldIndigo = Color(0xFF6366F1)

val RiskSafeGreen = Color(0xFF10B981)
val RiskCautionAmber = Color(0xFFF59E0B)
val RiskHighOrange = Color(0xFFF97316)
val RiskCriticalRed = Color(0xFFEF4444)

val HeroDarkGradient = Brush.linearGradient(
    colors = listOf(
        Color(0xFF132245),
        Color(0xFF0D1833),
        Color(0xFF091225)
    )
)

val WelcomeBackdropGradient = Brush.verticalGradient(
    colors = listOf(
        Color(0xFF0B1733),
        Color(0xFF070E1F),
        Color(0xFF050914)
    )
)

private val CybmeDarkScheme = darkColorScheme(
    primary = ShieldEmerald,
    onPrimary = Color(0xFF002114),
    primaryContainer = Color(0xFF003B28),
    onPrimaryContainer = Color(0xFF7AFCD0),
    secondary = ShieldCyan,
    onSecondary = Color(0xFF002033),
    secondaryContainer = Color(0xFF0E3552),
    onSecondaryContainer = Color(0xFFBBE7FF),
    tertiary = ShieldIndigo,
    onTertiary = Color.White,
    background = CyberObsidian,
    onBackground = Color(0xFFEEF4FF),
    surface = CyberSurface,
    onSurface = Color(0xFFEEF4FF),
    surfaceVariant = CyberSurfaceElevated,
    onSurfaceVariant = Color(0xFF9EB0D2),
    error = RiskCriticalRed,
    onError = Color.White,
    outline = CyberBorder
)

private val CybmeLightScheme = lightColorScheme(
    primary = Color(0xFF007A55),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFCFFAEA),
    onPrimaryContainer = Color(0xFF002619),
    secondary = Color(0xFF026AA2),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFD6EEFF),
    onSecondaryContainer = Color(0xFF002338),
    tertiary = Color(0xFF4F46E5),
    onTertiary = Color.White,
    background = Color(0xFFF3F6FC),
    onBackground = Color(0xFF0B132B),
    surface = Color.White,
    onSurface = Color(0xFF0B132B),
    surfaceVariant = Color(0xFFE7EEF9),
    onSurfaceVariant = Color(0xFF475569),
    error = Color(0xFFDC2626),
    onError = Color.White,
    outline = Color(0xFFCBD5E1)
)

private val CybmeTypography = Typography(
    headlineLarge = TextStyle(
        fontSize = 30.sp,
        lineHeight = 36.sp,
        fontWeight = FontWeight.ExtraBold,
        letterSpacing = (-0.6).sp
    ),
    headlineMedium = TextStyle(
        fontSize = 24.sp,
        lineHeight = 30.sp,
        fontWeight = FontWeight.ExtraBold,
        letterSpacing = (-0.4).sp
    ),
    titleLarge = TextStyle(
        fontSize = 20.sp,
        lineHeight = 26.sp,
        fontWeight = FontWeight.Bold,
        letterSpacing = (-0.2).sp
    ),
    titleMedium = TextStyle(
        fontSize = 16.sp,
        lineHeight = 22.sp,
        fontWeight = FontWeight.Bold
    ),
    titleSmall = TextStyle(
        fontSize = 14.sp,
        lineHeight = 20.sp,
        fontWeight = FontWeight.SemiBold
    ),
    bodyMedium = TextStyle(
        fontSize = 14.sp,
        lineHeight = 20.sp,
        fontWeight = FontWeight.Normal
    ),
    bodySmall = TextStyle(
        fontSize = 12.5.sp,
        lineHeight = 18.sp,
        fontWeight = FontWeight.Normal
    ),
    labelLarge = TextStyle(
        fontSize = 13.sp,
        lineHeight = 18.sp,
        fontWeight = FontWeight.SemiBold
    ),
    labelMedium = TextStyle(
        fontSize = 12.sp,
        lineHeight = 16.sp,
        fontWeight = FontWeight.SemiBold
    ),
    labelSmall = TextStyle(
        fontSize = 11.sp,
        lineHeight = 14.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = 0.2.sp
    )
)

fun RiskLevel.accentColor(): Color = when (this) {
    RiskLevel.SAFE -> RiskSafeGreen
    RiskLevel.CAUTION -> RiskCautionAmber
    RiskLevel.HIGH_RISK -> RiskHighOrange
    RiskLevel.CRITICAL -> RiskCriticalRed
}

@Composable
fun CybmeTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) CybmeDarkScheme else CybmeLightScheme,
        typography = CybmeTypography,
        content = content
    )
}
