package com.titt.hub.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Search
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
import androidx.compose.material3.RadioButton
import androidx.compose.material3.IconButton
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
import com.titt.hub.data.strs
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject

/** Submits a form: (action, method, fields incl. the pressed button). */
typealias Submit = (String, String, Map<String, String>) -> Unit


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
            val links = spans.filter { it.str("badge").isEmpty() && it.str("href").let { h -> h.isNotEmpty() && !h.startsWith("#") && !h.startsWith("javascript") } }
            val onlyLinks = links.isNotEmpty() && spans.all { it in links || it.str("text").all { ch -> ch.isWhitespace() || ch == '·' } }
            val tv = LocalTv.current
            val onlyBadges = spans.isNotEmpty() && spans.all { it.str("badge").isNotEmpty() || it.str("text").isBlank() }
            if (onlyLinks) {
                // a line of links (Fix / Ignore / Open ...) works better as buttons, and the TV remote can reach them.
                // Small buttons, so a machine's Remote / Live check / Fix it / Activity fit on one line on a phone.
                val pad = androidx.compose.foundation.layout.PaddingValues(horizontal = 14.dp, vertical = 6.dp)
                val small = Modifier.heightIn(min = 36.dp)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    links.forEach { l ->
                        val t = l.str("text").trim()
                        if (t.startsWith("Fix")) Button(onClick = { router.go(l.str("href")) }, contentPadding = pad, modifier = small) {
                            Text(t, maxLines = 1, style = MaterialTheme.typography.labelLarge) }
                        else OutlinedButton(onClick = { router.go(l.str("href")) }, contentPadding = pad, modifier = small) {
                            Text(t, maxLines = 1, style = MaterialTheme.typography.labelLarge) }
                    }
                }
            } else if (onlyBadges) {
                // a row of tags (site, updates, uptime ...): rounded badges that wrap, as on the web page
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    spans.filter { it.str("badge").isNotEmpty() }.forEach { x ->
                        val href = x.str("href")
                        // a badge that is a link ("off on purpose?") opens it, like on the web page
                        if (href.isEmpty()) Badge(x.str("text"), toneOf(x.str("badge")))
                        else Box(Modifier.clip(RoundedCornerShape(50)).then(if (tv) Modifier.tvTile(RoundedCornerShape(50), { router.go(href) })
                            else Modifier.clickable { router.go(href) })) { Badge(x.str("text") + " \u203A", toneOf(x.str("badge"))) }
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
        "notice" -> {
            val (fg, bg) = toneColors(toneOf(b.str("tone")).let { if (it == Tone.Plain) Tone.Ok else it })
            Column(Modifier.fillMaxWidth().background(bg, RoundedCornerShape(12.dp)).padding(12.dp)) { Spans(b.arr("spans"), color = fg) }
        }
        "meters" -> Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            b.arr("items").forEach { m -> Meter(m.str("label"), m.str("value"), m.num("pct"), toneOf(m.str("tone"))) }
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
            TittCard(open, title = b.str("title").ifEmpty { null }, badge = b.str("badge"), badgeTone = toneOf(b.str("badgeTone"))) {
                inner.forEach { HubBlock(it, submit, busy) } }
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
        "bar" -> {
            val pct = ((b.num("pct") ?: 0.0) / 100.0).coerceIn(0.0, 1.0).toFloat()
            Box(Modifier.fillMaxWidth().height(10.dp).background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(5.dp))) {
                Box(Modifier.fillMaxWidth(pct.coerceAtLeast(0.02f)).height(10.dp).background(if (b.str("tone").isEmpty()) Titt.Teal else toneColors(toneOf(b.str("tone"))).first, RoundedCornerShape(5.dp)))
            }
        }
        "treemap" -> Treemap(b)
        "form" -> HubForm(b, submit, busy)
    }
}

@Composable
fun Spans(spans: List<JsonObject>, color: Color = Color.Unspecified) {
    val router = LocalRouter.current
    val link = MaterialTheme.colorScheme.secondary
    val muted = MaterialTheme.colorScheme.onSurfaceVariant
    val tones = Tone.entries.associateWith { toneColors(it) }
    val badText = tones.getValue(Tone.Bad).first
    val text: AnnotatedString = buildAnnotatedString {
        spans.forEach { s ->
            val badge = s.str("badge")
            if (badge.isNotEmpty()) {
                val (fg, bg) = tones.getValue(toneOf(badge))
                withStyle(SpanStyle(color = fg, background = bg, fontWeight = FontWeight.SemiBold)) { append("\u00A0${s.str("text")}\u00A0") }
                append(" ")
                return@forEach
            }
            var st = SpanStyle()
            if (s.bool("bold")) st = st.merge(SpanStyle(fontWeight = FontWeight.SemiBold))
            if (s.bool("code")) st = st.merge(SpanStyle(fontFamily = Mono))
            if (s.bool("muted")) st = st.merge(SpanStyle(color = muted))
            if (s.str("tone") == "bad") st = st.merge(SpanStyle(color = badText))
            hexColor(s.str("color"))?.let { st = st.merge(SpanStyle(color = it)) }
            val href = s.str("href")
            if (href.isNotEmpty() && !href.startsWith("#") && !href.startsWith("javascript")) {
                val ls = SpanStyle(color = link, fontWeight = if (s.bool("button")) FontWeight.SemiBold else null, textDecoration = if (s.bool("button")) null else TextDecoration.Underline)
                withLink(LinkAnnotation.Clickable(href, TextLinkStyles(ls)) { router.go(href) }) { withStyle(st) { append(s.str("text")) } }
            } else withStyle(st) { append(s.str("text")) }
        }
    }
    Text(text, style = MaterialTheme.typography.bodyMedium, color = color)
}

fun hexColor(h: String): Color? = try { if (h.startsWith("#")) Color(android.graphics.Color.parseColor(h)) else null } catch (_: Exception) { null }

/** Disk space's "what's using the space" boxes, drawn from the hub's own layout (percent of the box). */
@Composable
private fun Treemap(b: JsonObject) {
    val router = LocalRouter.current
    val tv = LocalTv.current
    androidx.compose.foundation.layout.BoxWithConstraints(Modifier.fillMaxWidth().aspectRatio(if (tv) 2.3f else 1.6f)
        .clip(RoundedCornerShape(8.dp))) {
        val bw = maxWidth; val bh = maxHeight
        b.arr("items").forEach { item ->
            val x = (item.num("x") ?: 0.0).toFloat() / 100f; val y = (item.num("y") ?: 0.0).toFloat() / 100f
            val w = (item.num("w") ?: 0.0).toFloat() / 100f; val h = (item.num("h") ?: 0.0).toFloat() / 100f
            val href = item.str("href")
            val shape = RoundedCornerShape(3.dp)
            var m = Modifier.offset(bw * x, bh * y).size(bw * w, bh * h).padding(1.dp)
            if (href.isNotEmpty()) m = if (tv) m.tvTile(shape, { router.go(href) }) else m.clickable { router.go(href) }
            Box(m.background(hexColor(item.str("color")) ?: Titt.Muted, shape)) {
                androidx.compose.foundation.layout.BoxWithConstraints(Modifier.fillMaxSize()) {
                    val iw = maxWidth; val ih = maxHeight
                    item.arr("kids").forEach { k ->
                        Box(Modifier.offset(iw * ((k.num("x") ?: 0.0).toFloat() / 100f), ih * ((k.num("y") ?: 0.0).toFloat() / 100f))
                            .size(iw * ((k.num("w") ?: 0.0).toFloat() / 100f), ih * ((k.num("h") ?: 0.0).toFloat() / 100f)).padding(1.dp)
                            .background((hexColor(k.str("color")) ?: Titt.Muted).copy(alpha = 0.85f)))
                    }
                    if (bw * w > 64.dp && bh * h > 30.dp && item.str("label").isNotEmpty())
                        Column(Modifier.background(Color(0x99000000)).padding(horizontal = 4.dp, vertical = 2.dp)) {
                            Text(item.str("label"), color = Color.White, style = MaterialTheme.typography.labelMedium, maxLines = 1)
                            if (item.str("size").isNotEmpty()) Text(item.str("size"), color = Color(0xFFE4E7EC), style = MaterialTheme.typography.labelSmall, maxLines = 1)
                        }
                }
            }
        }
    }
}

@Composable
private fun HubTable(b: JsonObject, submit: Submit, busy: Boolean) {
    val head = (b["head"] as? JsonArray)?.map { it.toString().trim('"') } ?: emptyList()
    val rows = (b["rows"] as? JsonArray)?.mapNotNull { it as? JsonArray } ?: emptyList()
    var showAll by remember { mutableStateOf(false) }
    // hub 2.79.0: the web page's "Filter by name" box over a long list (installed programs)
    var find by remember { mutableStateOf("") }
    val hasFilter = b.str("filter").isNotEmpty()
    val kept = if (!hasFilter || find.isBlank()) rows else rows.filter { r -> r.toString().contains(find.trim(), ignoreCase = true) }
    val shown = if (showAll || find.isNotBlank()) kept else kept.take(40)
    if (hasFilter) TittTextField(find, { find = it }, placeholder = { Text(b.str("filter")) }, singleLine = true,
        leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) }, modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp))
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
        if (kept.size > shown.size) TextButton(onClick = { showAll = true }) { Text("Show all ${kept.size}") }
        if (rows.isEmpty()) Empty("Nothing here.") else if (kept.isEmpty()) Empty("Nothing matches.")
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
        fields.forEach { x ->
            val sh = x.obj("show")
            if (sh.str("field").isNotEmpty() && (values[sh.str("field")] ?: "") !in sh.strs("values")) all.remove(x.str("name"))
        }
        if (btn.str("name").isNotEmpty()) all[btn.str("name")] = btn.str("value")
        submit(f.str("action"), f.str("method"), all)
    }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
        fields.forEach { x ->
            val n = x.str("name")
            val label = x.str("label").ifEmpty { x.str("placeholder") }.ifEmpty { n }
            // hub 2.79.0: a part the web page shows only for some choices (Firewall exceptions: a program's path only
            // for "A program"). Hidden parts keep their value out of the form, as a browser's hidden part would not.
            val show = x.obj("show")
            if (show.str("field").isNotEmpty() && (values[show.str("field")] ?: "") !in show.strs("values")) return@forEach
            when (x.str("type")) {
                "info" -> Spans(x.arr("spans"))
                "hidden" -> {}
                "checkbox" -> Row(Modifier.fillMaxWidth().clickable { if (values.containsKey(n)) { values.remove(n) } else { values[n] = x.str("on") } },
                    verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = values.containsKey(n), onCheckedChange = { if (it) { values[n] = x.str("on") } else { values.remove(n) } })
                    Text(label, style = MaterialTheme.typography.bodyMedium)
                }
                "select" -> Select(label, x.arr("options"), values[n] ?: "") {
                    values[n] = it
                    // a picker that sends its form as soon as it changes on the web page (customer pickers)
                    if (x.bool("autosubmit") && it != x.str("value")) send(f.arr("buttons").firstOrNull() ?: JsonObject(emptyMap()))
                }
                "radio" -> if (x.arr("options").any { it.str("sub").isNotEmpty() }) Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    // hub 2.79.0: choices drawn as cards on the web page (Add a customer: where the site box goes)
                    if (label.isNotEmpty() && label != n) Muted(label)
                    x.arr("options").forEach { o ->
                        val on = values[n] == o.str("value")
                        val off = o.bool("disabled")
                        Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
                            .border(if (on) 2.dp else 1.dp, if (on) Titt.Teal else MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(12.dp))
                            .clickable(enabled = !off) { values[n] = o.str("value") }.padding(10.dp),
                            verticalAlignment = Alignment.Top) {
                            RadioButton(selected = on, onClick = { values[n] = o.str("value") }, enabled = !off)
                            Column(Modifier.weight(1f).padding(top = 10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(o.str("label").ifEmpty { o.str("value") }, style = MaterialTheme.typography.titleSmall)
                                if (o.str("sub").isNotEmpty()) Muted(o.str("sub"))
                            }
                        }
                    }
                } else Column {
                    if (label.isNotEmpty() && label != n) Muted(label)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        x.arr("options").forEach { o -> FilterChip(selected = values[n] == o.str("value"), onClick = { values[n] = o.str("value") }, label = { Text(o.str("label").ifEmpty { o.str("value") }) }) }
                    }
                }
                "textarea" -> TittTextField(values[n] ?: "", { values[n] = it }, label = { Text(label) }, minLines = 3, modifier = Modifier.fillMaxWidth())
                "file" -> Muted("Choosing a file to upload works on the web page only.")
                else -> if (x.strs("suggest").isNotEmpty()) {
                    Suggest(label, x.strs("suggest"), values[n] ?: "") { values[n] = it }
                } else {
                    val kb = when (x.str("type")) { "number" -> KeyboardType.Number; "password" -> KeyboardType.Password; "email" -> KeyboardType.Email; "url" -> KeyboardType.Uri; else -> KeyboardType.Text }
                    TittTextField(values[n] ?: "", { values[n] = it }, label = { Text(label) }, singleLine = true,
                        placeholder = if (x.str("placeholder").isNotEmpty() && x.str("placeholder") != label) ({ Text(x.str("placeholder")) }) else null,
                        visualTransformation = if (x.str("type") == "password") PasswordVisualTransformation() else androidx.compose.ui.text.input.VisualTransformation.None,
                        keyboardOptions = KeyboardOptions(keyboardType = kb), modifier = Modifier.fillMaxWidth())
                }
            }
        }
        val auto = fields.any { it.bool("autosubmit") } && f.arr("buttons").let { b -> b.size == 1 && b[0].str("label") == "Submit" }
        if (!upload && !auto) FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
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

/** A text box with the hub's suggestions (a datalist on the web page): type, or pick one of the matches. */
@Composable
private fun Suggest(label: String, options: List<String>, value: String, onChange: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    val matches = options.filter { value.isBlank() || it.contains(value.trim(), ignoreCase = true) }.take(12)
    Column {
        TittTextField(value, { onChange(it); open = true }, label = { Text(label) }, singleLine = true,
            trailingIcon = { IconButton(onClick = { open = !open }) { Icon(Icons.Filled.ArrowDropDown, contentDescription = "Suggestions") } },
            modifier = Modifier.fillMaxWidth())
        DropdownMenu(expanded = open && matches.isNotEmpty() && !(matches.size == 1 && matches[0] == value), onDismissRequest = { open = false },
            properties = androidx.compose.ui.window.PopupProperties(focusable = false)) {
            matches.forEach { o -> DropdownMenuItem(text = { Text(o) }, onClick = { onChange(o); open = false }) }
        }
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
