package com.titt.hub.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import com.titt.hub.R

// TITT colours (see branding): ink header and primary buttons, signal teal accent, paper background.
object Titt {
    val Ink = Color(0xFF101828)
    val Teal = Color(0xFF14B8A6)
    val TealText = Color(0xFF0F766E)
    val Paper = Color(0xFFF6F7F9)
    val Line = Color(0xFFE4E7EC)
    val Muted = Color(0xFF475467)
    // status colours stay separate from the brand
    val Ok = Color(0xFF067647); val OkBg = Color(0xFFDCFAE6)
    val Warn = Color(0xFFB54708); val WarnBg = Color(0xFFFEF0C7)
    val Bad = Color(0xFFB42318); val BadBg = Color(0xFFFEE4E2)
    val Fixed = Color(0xFF175CD3); val FixedBg = Color(0xFFD1E9FF)
}

@OptIn(androidx.compose.ui.text.ExperimentalTextApi::class)
private fun variable(res: Int, w: Int) =
    Font(res, FontWeight(w), variationSettings = FontVariation.Settings(FontVariation.weight(w)))

val Inter = FontFamily(variable(R.font.inter, 400), variable(R.font.inter, 500), variable(R.font.inter, 600), variable(R.font.inter, 700))
val Grotesk = FontFamily(variable(R.font.space_grotesk, 500), variable(R.font.space_grotesk, 600), variable(R.font.space_grotesk, 700))
val Mono = FontFamily(variable(R.font.jetbrains_mono, 400), variable(R.font.jetbrains_mono, 500))

private val type = Typography(
    headlineLarge = TextStyle(fontFamily = Grotesk, fontWeight = FontWeight.SemiBold, fontSize = 28.sp, lineHeight = 34.sp),
    headlineMedium = TextStyle(fontFamily = Grotesk, fontWeight = FontWeight.SemiBold, fontSize = 22.sp, lineHeight = 28.sp),
    titleLarge = TextStyle(fontFamily = Grotesk, fontWeight = FontWeight.SemiBold, fontSize = 18.sp, lineHeight = 24.sp),
    titleMedium = TextStyle(fontFamily = Inter, fontWeight = FontWeight.SemiBold, fontSize = 15.sp, lineHeight = 21.sp),
    titleSmall = TextStyle(fontFamily = Inter, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, lineHeight = 18.sp),
    bodyLarge = TextStyle(fontFamily = Inter, fontSize = 15.sp, lineHeight = 22.sp),
    bodyMedium = TextStyle(fontFamily = Inter, fontSize = 14.sp, lineHeight = 20.sp),
    bodySmall = TextStyle(fontFamily = Inter, fontSize = 12.sp, lineHeight = 17.sp),
    labelLarge = TextStyle(fontFamily = Inter, fontWeight = FontWeight.SemiBold, fontSize = 14.sp),
    labelMedium = TextStyle(fontFamily = Inter, fontWeight = FontWeight.Medium, fontSize = 12.sp),
    labelSmall = TextStyle(fontFamily = Inter, fontWeight = FontWeight.Medium, fontSize = 11.sp),
)

val MonoStyle = TextStyle(fontFamily = Mono, fontSize = 13.sp)

/** True when the dark colours are in use (phone in dark mode, or TV): status colours switch to their light shades. */
val LocalDark = androidx.compose.runtime.staticCompositionLocalOf { false }

/** True on Android TV: screens hide phone-only bits (notifications, battery) and show a strong focus highlight. */
val LocalTv = androidx.compose.runtime.staticCompositionLocalOf { false }

/** Bumped by the TV's Refresh button: every screen on show fetches its data again. */
val LocalRefresh = androidx.compose.runtime.compositionLocalOf { 0 }

@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
fun TittTheme(tv: Boolean = false, content: @Composable () -> Unit) {
    val dark = tv || isSystemInDarkTheme()
    val colors = if (dark) darkColorScheme(
        primary = Titt.Teal, onPrimary = Titt.Ink, secondary = Titt.Teal,
        background = Color(0xFF0B1220), surface = Color(0xFF131C2E), onSurface = Color(0xFFE6E9EF),
        onBackground = Color(0xFFE6E9EF), surfaceVariant = Color(0xFF1C2639), onSurfaceVariant = Color(0xFFA9B2C3),
        outline = Color(0xFF2A364D), outlineVariant = Color(0xFF2A364D)
    ) else lightColorScheme(
        primary = Titt.Ink, onPrimary = Color.White, secondary = Titt.TealText,
        background = Titt.Paper, surface = Color.White, onSurface = Titt.Ink, onBackground = Titt.Ink,
        surfaceVariant = Color(0xFFF2F4F7), onSurfaceVariant = Titt.Muted, outline = Color(0xFFD0D5DD), outlineVariant = Titt.Line
    )
    MaterialTheme(colorScheme = colors, typography = type) {
        // On TV the remote moves a focus highlight around: make it bright enough to see from the sofa.
        val ripple = if (tv) androidx.compose.material3.RippleConfiguration(Color.White,
            androidx.compose.material.ripple.RippleAlpha(draggedAlpha = 0.3f, focusedAlpha = 0.3f, hoveredAlpha = 0.2f, pressedAlpha = 0.4f))
        else androidx.compose.material3.RippleConfiguration()
        androidx.compose.runtime.CompositionLocalProvider(LocalTv provides tv, LocalDark provides dark, androidx.compose.material3.LocalRippleConfiguration provides ripple) {
            // Surface sets the text colour for everything inside, so text is light in dark mode
            androidx.compose.material3.Surface(color = colors.background, contentColor = colors.onBackground, content = content)
        }
    }
}
