package com.titt.hub.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.titt.hub.data.HubError
import kotlinx.serialization.json.JsonObject

/** Loads something from the hub; reload() fetches it again. */
class Loader(val data: JsonObject?, val error: String?, val loading: Boolean, val reload: () -> Unit)

@Composable
fun rememberLoader(vararg keys: Any?, fetch: suspend () -> JsonObject): Loader {
    var data by remember(*keys) { mutableStateOf<JsonObject?>(null) }
    var error by remember(*keys) { mutableStateOf<String?>(null) }
    var loading by remember(*keys) { mutableStateOf(true) }
    var tick by remember(*keys) { mutableIntStateOf(0) }
    val refresh = LocalRefresh.current
    LaunchedEffect(tick, refresh, *keys) {
        loading = true
        try {
            data = fetch(); error = null
        } catch (e: HubError) {
            error = e.message
        } catch (e: Exception) {
            error = e.message ?: "Something went wrong."
        }
        loading = false
    }
    return Loader(data, error, loading) { tick++ }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TittTopBar(title: String, subtitle: String? = null, onBack: (() -> Unit)? = null, actions: @Composable RowScope.() -> Unit = {}) {
    TopAppBar(
        title = {
            Column {
                Text(title, style = MaterialTheme.typography.titleLarge, color = Color.White, maxLines = 1, overflow = TextOverflow.Ellipsis)
                if (!subtitle.isNullOrEmpty()) Text(subtitle, style = MaterialTheme.typography.bodySmall, color = Color(0xFF98A2B3), maxLines = 1)
            }
        },
        navigationIcon = {
            if (onBack != null) IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = Color.White)
            } else Logo(Modifier.padding(start = 16.dp, end = 4.dp))
        },
        actions = actions,
        colors = TopAppBarDefaults.topAppBarColors(containerColor = Titt.Ink, titleContentColor = Color.White, actionIconContentColor = Color.White)
    )
}

@Composable
fun Logo(modifier: Modifier = Modifier) {
    androidx.compose.foundation.Image(androidx.compose.ui.res.painterResource(com.titt.hub.R.drawable.titt_logo), contentDescription = "TITT",
        modifier = modifier.size(32.dp))
}

@Composable
fun TittCard(modifier: Modifier = Modifier, title: String? = null, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier.fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface, RoundedCornerShape(16.dp))
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(16.dp))
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        if (title != null) Text(title, style = MaterialTheme.typography.titleLarge)
        content()
    }
}

enum class Tone { Ok, Warn, Bad, Fixed, Plain }

fun toneFor(severity: String) = when (severity) { "critical" -> Tone.Bad; "warning" -> Tone.Warn; else -> Tone.Plain }

@Composable
fun Badge(text: String, tone: Tone) {
    val (fg, bg) = when (tone) {
        Tone.Ok -> Titt.Ok to Titt.OkBg
        Tone.Warn -> Titt.Warn to Titt.WarnBg
        Tone.Bad -> Titt.Bad to Titt.BadBg
        Tone.Fixed -> Titt.Fixed to Titt.FixedBg
        Tone.Plain -> Titt.Muted to Color(0xFFF2F4F7)
    }
    Text(text, color = fg, style = MaterialTheme.typography.labelMedium,
        modifier = Modifier.background(bg, RoundedCornerShape(10.dp)).padding(horizontal = 8.dp, vertical = 3.dp))
}

@Composable
fun Dot(tone: Tone) {
    val c = when (tone) { Tone.Ok -> Titt.Ok; Tone.Warn -> Titt.Warn; Tone.Bad -> Titt.Bad; Tone.Fixed -> Titt.Fixed; Tone.Plain -> Titt.Muted }
    Box(Modifier.size(10.dp).background(c, CircleShape))
}

@Composable
fun Kpi(label: String, value: String, tone: Tone = Tone.Plain, sub: String = "", modifier: Modifier = Modifier) {
    val c = when (tone) { Tone.Ok -> Titt.Ok; Tone.Warn -> Titt.Warn; Tone.Bad -> Titt.Bad; Tone.Fixed -> Titt.Fixed; Tone.Plain -> MaterialTheme.colorScheme.onSurface }
    Column(
        modifier.background(MaterialTheme.colorScheme.surface, RoundedCornerShape(12.dp))
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(12.dp)).padding(12.dp)
    ) {
        Text(value, style = MaterialTheme.typography.headlineMedium, color = c)
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (sub.isNotEmpty()) Text(sub, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
fun Muted(text: String, modifier: Modifier = Modifier) =
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = modifier)

@Composable
fun MachineName(text: String) = Text(text, style = MonoStyle, color = MaterialTheme.colorScheme.onSurfaceVariant)

@Composable
fun Empty(text: String) = Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
    modifier = Modifier.padding(vertical = 6.dp))

@Composable
fun ErrorBox(text: String, onRetry: (() -> Unit)? = null) {
    Column(
        Modifier.fillMaxWidth().background(Titt.BadBg, RoundedCornerShape(12.dp)).padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Text(text, color = Titt.Bad, style = MaterialTheme.typography.bodyMedium)
        if (onRetry != null) TextButton(onClick = onRetry) { Text("Try again") }
    }
}

@Composable
fun Notice(text: String, tone: Tone = Tone.Ok, onDismiss: () -> Unit) {
    val (fg, bg) = if (tone == Tone.Bad) Titt.Bad to Titt.BadBg else Titt.Ok to Titt.OkBg
    Row(
        Modifier.fillMaxWidth().background(bg, RoundedCornerShape(12.dp)).clickable { onDismiss() }.padding(14.dp),
        verticalAlignment = Alignment.CenterVertically
    ) { Text(text, color = fg, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f)) }
}

@Composable
fun Loading() = Box(Modifier.fillMaxSize().padding(40.dp), contentAlignment = Alignment.TopCenter) {
    CircularProgressIndicator(color = Titt.Teal)
}

@Composable
fun ListRow(onClick: (() -> Unit)? = null, content: @Composable RowScope.() -> Unit) {
    Row(
        Modifier.fillMaxWidth().then(if (onClick != null) Modifier.clickable { onClick() } else Modifier).padding(vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp), content = content
    )
}

fun ago(iso: String): String {
    // The hub sends UTC with a Z, but some times carry an offset (+00:00, +01:00 in summer), which Instant.parse
    // refuses on older Android: read both, so no age silently goes missing.
    val t = try { java.time.Instant.parse(iso).epochSecond } catch (e: Exception) {
        try { java.time.OffsetDateTime.parse(iso).toEpochSecond() } catch (e2: Exception) { return "" }
    }
    return agoSecs(System.currentTimeMillis() / 1000 - t)
}

fun agoSecs(s: Long): String = when {
    s < 60 -> "just now"
    s < 3600 -> "${s / 60}m ago"
    s < 86400 -> "${s / 3600}h ago"
    else -> "${s / 86400}d ago"
}

fun hm(unix: Double?): String {
    if (unix == null) return ""
    val z = java.time.Instant.ofEpochSecond(unix.toLong()).atZone(java.time.ZoneId.systemDefault())
    return "%02d:%02d".format(z.hour, z.minute)
}

fun hostOf(instance: String) = instance.substringBefore(":")
