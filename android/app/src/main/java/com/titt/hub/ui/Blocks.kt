package com.titt.hub.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.ui.draw.clip
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLinkStyles
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.withLink
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import com.titt.hub.data.arr
import com.titt.hub.data.bool
import com.titt.hub.data.num
import com.titt.hub.data.obj
import com.titt.hub.data.str
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject

/** Submits a form: (action, method, fields incl. the pressed button). */
typealias Submit = (String, String, Map<String, String>) -> Unit

private fun toneColor(t: String) = when (t) { "bad" -> Titt.Bad; "warn" -> Titt.Warn; "ok" -> Titt.Ok; else -> Titt.Muted }
private fun toneBg(t: String) = when (t) { "bad" -> Titt.BadBg; "warn" -> Titt.WarnBg; "ok" -> Titt.OkBg; else -> Color(0xFFF2F4F7) }

/** Draws the blocks of a hub page. */
@Composable
fun HubBlocks(blocks: List<JsonObject>, submit: Submit, busy: Boolean) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) { blocks.forEach { HubBlock(it, submit, busy) } }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HubBlock(b: JsonObject, submit: Submit, busy: Boolean) {
    val router = LocalRouter.current
    when (b.str("t")) {
        "h" -> Text(b.str("text"), style = if ((b.num("level") ?: 2.0) <= 2.0) MaterialTheme.typography.titleLarge else MaterialTheme.typography.titleMedium)
        "p" -> {
            val spans = b.arr("spans")
            val links = spans.filter { it.str("href").let { h -> h.isNotEmpty() && !h.startsWith("#") && !h.startsWith("javascript") } }
            val onlyLinks = links.isNotEmpty() && spans.all { it in links || it.str("text").all { ch -> ch.isWhitespace() || ch == '·' } }
            val tv = LocalTv.current
            if (onlyLinks) {
                // a line of links (Fix / Ignore / Open ...) works better as buttons, and the TV remote can reach them
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    links.forEach { l ->
                        val t = l.str("text").trim()
                        if (t.startsWith("Fix")) Button(onClick = { router.go(l.str("href")) }) { Text(t, maxLines = 2) }
                        else OutlinedButton(onClick = { router.go(l.str("href")) }) { Text(t, maxLines = 2) }
                    }
                }
            } else {
                Row {
                    if (b.str("bullet").isNotEmpty()) Text(b.str("bullet") + "  ", style = MaterialTheme.typography.bodyMedium)
                    Spans(spans)
                }
                // links inside text can't be reached with a TV remote: repeat them as buttons underneath
                if (tv && links.isNotEmpty()) FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    links.forEach { l -> TextButton(onClick = { router.go(l.str("href")) }) { Text(l.str("text").trim(), maxLines = 1) } }
                }
            }
        }
        "notice" -> Column(Modifier.fillMaxWidth().background(toneBg(b.str("tone")), RoundedCornerShape(12.dp)).padding(12.dp)) {
            Spans(b.arr("spans"), color = toneColor(b.str("tone")))
        }
        "kpis" -> FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalArrangement = Arrangement.spacedBy(10.dp), maxItemsInEachRow = 2) {
            b.arr("items").forEach { k ->
                val tone = when (k.str("tone")) { "bad" -> Tone.Bad; "warn" -> Tone.Warn; "ok" -> Tone.Ok; else -> Tone.Plain }
                Kpi(k.str("label"), k.str("value"), tone, k.str("sub"), Modifier.weight(1f))
            }
        }
        "tabs" -> Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            b.arr("items").forEach { t -> FilterChip(selected = t.bool("on"), onClick = { router.go(t.str("href")) }, label = { Text(t.str("label")) }) }
        }
        "card" -> {
            val href = b.str("href")
            val shape = RoundedCornerShape(16.dp)
            val open = if (href.isEmpty()) Modifier else if (LocalTv.current) Modifier.tvTile(shape, { router.go(href) })
                else Modifier.clip(shape).clickable { router.go(href) }
            // a card that is one link (Overview's customer tiles): the whole card opens it, so its own links aren't repeated
            val inner = if (href.isEmpty()) b.arr("blocks") else b.arr("blocks").filterNot { x ->
                x.str("t") == "p" && x.arr("spans").let { sp -> sp.isNotEmpty() && sp.all { it.str("href") == href } } }
            TittCard(open, title = b.str("title").ifEmpty { null }) { inner.forEach { HubBlock(it, submit, busy) } }
        }
        "row" -> Column(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            b.arr("blocks").forEach { HubBlock(it, submit, busy) }
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        }
        "details" -> {
            var open by rememberSaveable { mutableStateOf(b.bool("open")) }
            val inner = @Composable {
                Row(Modifier.fillMaxWidth().clickable { open = !open }.padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(b.str("title"), style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.secondary, modifier = Modifier.weight(1f))
                    Icon(if (open) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore, contentDescription = if (open) "Hide" else "Show")
                }
                AnimatedVisibility(open) { Column(verticalArrangement = Arrangement.spacedBy(10.dp)) { b.arr("blocks").forEach { HubBlock(it, submit, busy) } } }
            }
            if (b.bool("card")) TittCard { inner() } else Column { inner() }
        }
        "table" -> HubTable(b, submit, busy)
        "pre" -> Text(b.str("text"), style = MonoStyle, modifier = Modifier.fillMaxWidth().heightIn(max = 320.dp)
            .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(8.dp)).padding(10.dp)
            .verticalScroll(rememberScrollState()).horizontalScroll(rememberScrollState()))
        "hr" -> HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        "form" -> HubForm(b, submit, busy)
    }
}

@Composable
fun Spans(spans: List<JsonObject>, color: Color = Color.Unspecified) {
    val router = LocalRouter.current
    val link = MaterialTheme.colorScheme.secondary
    val muted = MaterialTheme.colorScheme.onSurfaceVariant
    val text: AnnotatedString = buildAnnotatedString {
        spans.forEach { s ->
            val badge = s.str("badge")
            if (badge.isNotEmpty()) {
                withStyle(SpanStyle(color = toneColor(badge), background = toneBg(badge), fontWeight = FontWeight.SemiBold)) { append(" ${s.str("text")} ") }
                append(" ")
                return@forEach
            }
            var st = SpanStyle()
            if (s.bool("bold")) st = st.merge(SpanStyle(fontWeight = FontWeight.SemiBold))
            if (s.bool("code")) st = st.merge(SpanStyle(fontFamily = Mono))
            if (s.bool("muted")) st = st.merge(SpanStyle(color = muted))
            if (s.str("tone") == "bad") st = st.merge(SpanStyle(color = Titt.Bad))
            val href = s.str("href")
            if (href.isNotEmpty() && !href.startsWith("#") && !href.startsWith("javascript")) {
                val ls = SpanStyle(color = link, fontWeight = if (s.bool("button")) FontWeight.SemiBold else null, textDecoration = if (s.bool("button")) null else TextDecoration.Underline)
                withLink(LinkAnnotation.Clickable(href, TextLinkStyles(ls)) { router.go(href) }) { withStyle(st) { append(s.str("text")) } }
            } else withStyle(st) { append(s.str("text")) }
        }
    }
    Text(text, style = MaterialTheme.typography.bodyMedium, color = color)
}

@Composable
private fun HubTable(b: JsonObject, submit: Submit, busy: Boolean) {
    val head = (b["head"] as? JsonArray)?.map { it.toString().trim('"') } ?: emptyList()
    val rows = (b["rows"] as? JsonArray)?.mapNotNull { it as? JsonArray } ?: emptyList()
    var showAll by remember { mutableStateOf(false) }
    val shown = if (showAll) rows else rows.take(40)
    Column(Modifier.fillMaxWidth().border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(12.dp))) {
        shown.forEachIndexed { i, cells ->
            if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                cells.forEachIndexed { ci, cell ->
                    val blocks = (cell as? JsonArray)?.mapNotNull { it as? JsonObject } ?: emptyList()
                    if (blocks.isEmpty()) return@forEachIndexed
                    val h = head.getOrNull(ci).orEmpty()
                    if (ci > 0 && h.isNotEmpty()) Muted(h)
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) { blocks.forEach { HubBlock(it, submit, busy) } }
                }
            }
        }
        if (rows.size > shown.size) TextButton(onClick = { showAll = true }) { Text("Show all ${rows.size}") }
        if (rows.isEmpty()) Empty("Nothing here.")
    }
}

/** A hub form with native controls. Hidden values go along; the pressed button adds its name and value. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HubForm(f: JsonObject, submit: Submit, busy: Boolean) {
    val fields = f.arr("fields")
    val values = remember(f) {
        mutableStateMapOf<String, String>().apply {
            fields.forEach { x ->
                val n = x.str("name"); if (n.isEmpty()) return@forEach
                when (x.str("type")) {
                    "checkbox" -> if (x.bool("checked")) put(n, x.str("on"))
                    "info", "file" -> {}
                    else -> put(n, x.str("value"))
                }
            }
        }
    }
    var confirm by remember { mutableStateOf<JsonObject?>(null) }
    val upload = f.bool("upload")
    fun send(btn: JsonObject) {
        val all = mutableMapOf<String, String>()
        f.obj("hidden").forEach { (k, v) -> all[k] = (v as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "" }
        all.putAll(values)
        if (btn.str("name").isNotEmpty()) all[btn.str("name")] = btn.str("value")
        submit(f.str("action"), f.str("method"), all)
    }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
        fields.forEach { x ->
            val n = x.str("name")
            val label = x.str("label").ifEmpty { x.str("placeholder") }.ifEmpty { n }
            when (x.str("type")) {
                "info" -> Spans(x.arr("spans"))
                "hidden" -> {}
                "checkbox" -> Row(Modifier.fillMaxWidth().clickable { if (values.containsKey(n)) { values.remove(n) } else { values[n] = x.str("on") } },
                    verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = values.containsKey(n), onCheckedChange = { if (it) { values[n] = x.str("on") } else { values.remove(n) } })
                    Text(label, style = MaterialTheme.typography.bodyMedium)
                }
                "select" -> Select(label, x.arr("options"), values[n] ?: "") { values[n] = it }
                "radio" -> Column {
                    if (label.isNotEmpty() && label != n) Muted(label)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        x.arr("options").forEach { o -> FilterChip(selected = values[n] == o.str("value"), onClick = { values[n] = o.str("value") }, label = { Text(o.str("label").ifEmpty { o.str("value") }) }) }
                    }
                }
                "textarea" -> TittTextField(values[n] ?: "", { values[n] = it }, label = { Text(label) }, minLines = 3, modifier = Modifier.fillMaxWidth())
                "file" -> Muted("Choosing a file to upload works on the web page only.")
                else -> {
                    val kb = when (x.str("type")) { "number" -> KeyboardType.Number; "password" -> KeyboardType.Password; "email" -> KeyboardType.Email; "url" -> KeyboardType.Uri; else -> KeyboardType.Text }
                    TittTextField(values[n] ?: "", { values[n] = it }, label = { Text(label) }, singleLine = true,
                        placeholder = if (x.str("placeholder").isNotEmpty() && x.str("placeholder") != label) ({ Text(x.str("placeholder")) }) else null,
                        visualTransformation = if (x.str("type") == "password") PasswordVisualTransformation() else androidx.compose.ui.text.input.VisualTransformation.None,
                        keyboardOptions = KeyboardOptions(keyboardType = kb), modifier = Modifier.fillMaxWidth())
                }
            }
        }
        if (!upload) FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            f.arr("buttons").forEach { btn ->
                val go: () -> Unit = { if (btn.str("confirm").isNotEmpty() || f.str("confirm").isNotEmpty()) { confirm = btn } else { send(btn) } }
                when {
                    btn.bool("danger") -> Button(enabled = !busy, onClick = go, colors = ButtonDefaults.buttonColors(containerColor = Titt.Bad)) { Text(btn.str("label")) }
                    btn.bool("secondary") -> OutlinedButton(enabled = !busy, onClick = go) { Text(btn.str("label")) }
                    else -> Button(enabled = !busy, onClick = go) { Text(btn.str("label")) }
                }
            }
        }
    }
    confirm?.let { btn ->
        AlertDialog(onDismissRequest = { confirm = null },
            title = { Text(btn.str("label")) },
            text = { Text(btn.str("confirm").ifEmpty { f.str("confirm") }) },
            confirmButton = { Button(onClick = { confirm = null; send(btn) }, colors = if (btn.bool("danger")) ButtonDefaults.buttonColors(containerColor = Titt.Bad) else ButtonDefaults.buttonColors()) { Text("Yes, go ahead") } },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancel") } })
    }
}

@Composable
private fun Select(label: String, options: List<JsonObject>, value: String, onPick: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    val current = options.firstOrNull { it.str("value") == value }?.str("label") ?: value
    Column {
        if (label.isNotEmpty()) Muted(label)
        OutlinedButton(onClick = { open = true }, modifier = Modifier.fillMaxWidth()) {
            Text(current.ifEmpty { "Choose…" }, modifier = Modifier.weight(1f), maxLines = 2)
            Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            options.forEach { o ->
                DropdownMenuItem(text = { Text(o.str("label").ifEmpty { o.str("value") }) }, onClick = { onPick(o.str("value")); open = false })
            }
        }
    }
}
