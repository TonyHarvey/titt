package com.titt.hub.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.titt.hub.data.Hub
import com.titt.hub.data.HubError
import com.titt.hub.data.arr
import com.titt.hub.data.num
import com.titt.hub.data.obj
import com.titt.hub.data.str
import kotlinx.coroutines.delay
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

private val RANGES = listOf("live" to "Live", "1h" to "1 hour", "6h" to "6 hours", "24h" to "24 hours", "7d" to "7 days", "30d" to "30 days")
private val SERIES_COLOURS = listOf(Color(0xFF14B8A6), Color(0xFF6172F3))
private const val LIVE_WINDOW = 300.0
private const val LIVE_MAX_MS = 5 * 60 * 1000L

/** One line on a chart: name and (time, value) points. */
private data class Line(val name: String, val pts: List<Pair<Double, Double>>, val peak: Boolean = false)
private data class Chart(val key: String, val title: String, val unit: String, val top: Double?, val lines: List<Line>)

// live sample fields, in the order of the hub's CHARTS series
private val LIVE_FIELDS = mapOf("cpu" to listOf("cpu"), "mem" to listOf("mem"), "disk" to listOf("dr", "dw"),
    "busy" to listOf("busy"), "net" to listOf("nin", "nout"))

private fun pointsOf(a: JsonArray?): List<Pair<Double, Double>> = a?.mapNotNull { p ->
    val xy = p as? JsonArray ?: return@mapNotNull null
    val t = (xy.getOrNull(0) as? JsonPrimitive)?.content?.toDoubleOrNull() ?: return@mapNotNull null
    val v = (xy.getOrNull(1) as? JsonPrimitive)?.content?.toDoubleOrNull() ?: return@mapNotNull null
    t to v
} ?: emptyList()

private fun chartsOf(d: JsonObject): List<Chart> = d.arr("charts").map { c ->
    Chart(c.str("key"), c.str("title"), c.str("unit"), c.num("max"),
        c.arr("series").map { s -> Line(s.str("name"), pointsOf(s["pts"] as? JsonArray), s.str("peak") == "true") })
}

private fun fmt(v: Double, unit: String): String =
    (if (unit == "%" || unit == "°C" || v >= 100) "%.0f".format(v) else if (v >= 10) "%.1f".format(v) else "%.2f".format(v)) +
        (if (unit == "%") "%" else " $unit")

private fun hm(t: Double, withDay: Boolean): String =
    DateTimeFormatter.ofPattern(if (withDay) "d MMM HH:mm" else "HH:mm:ss").withZone(ZoneId.systemDefault()).format(Instant.ofEpochSecond(t.toLong()))

/**
 * Machine > Performance, native (hub 2.63.0 / app 1.4.0): graphs for CPU, memory, disk, network and temperature over
 * 1 hour to 30 days from the hub's history, or live (one-second samples from the machine for up to 5 minutes).
 * Tap a graph to read every graph at that moment. Saved recordings open as the web page's view.
 */
@Composable
fun PerfScreen(customer: String, machine: String, onBack: () -> Unit) {
    val router = LocalRouter.current
    var range by rememberSaveable { mutableStateOf("1h") }
    var data by remember { mutableStateOf<JsonObject?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    var loading by remember { mutableStateOf(true) }
    var tick by remember { mutableStateOf(0) }
    var pin by remember { mutableStateOf<Double?>(null) }
    val refresh = LocalRefresh.current
    // live mode
    val samples = remember { mutableStateListOf<JsonObject>() }
    var liveProcs by remember { mutableStateOf<List<JsonObject>>(emptyList()) }
    var liveMsg by remember { mutableStateOf("") }
    var liveOn by remember { mutableStateOf(true) }
    var liveTick by remember { mutableStateOf(0) }

    LaunchedEffect(range, tick, refresh) {
        loading = true; pin = null
        try {
            val d = Hub.get("/perf", mapOf("c" to customer, "i" to machine, "r" to range))
            if (d.str("error").isNotEmpty()) err = d.str("error") else { data = d; err = null }
        } catch (e: HubError) { err = e.message }
        loading = false
    }
    LaunchedEffect(range, liveOn) {
        if (range != "live" || !liveOn) return@LaunchedEffect
        samples.clear()
        val started = System.currentTimeMillis()
        liveMsg = "Starting…"
        while (System.currentTimeMillis() - started < LIVE_MAX_MS) {
            try {
                val r = Hub.post("/perf/live", JsonObject(mapOf("c" to JsonPrimitive(customer), "i" to JsonPrimitive(machine))))
                if (r.str("error").isNotEmpty()) { liveMsg = r.str("error"); delay(5000); continue }
                samples.addAll(r.arr("samples"))
                val cut = (samples.lastOrNull()?.num("t") ?: 0.0) - LIVE_WINDOW
                samples.removeAll { (it.num("t") ?: 0.0) < cut }
                liveProcs = r.arr("procs"); liveTick++
                liveMsg = "Live, every second, via ${r.str("via").ifEmpty { "the hub" }}"
            } catch (e: HubError) { liveMsg = e.message ?: "Couldn't sample the machine."; delay(5000) }
        }
        liveOn = false
        liveMsg = "Stopped after 5 minutes."
    }

    val d = data
    val charts: List<Chart> = remember(d, liveTick, range) {
        if (d == null) emptyList() else {
            val base = chartsOf(d)
            if (range != "live") base else base.map { c ->
                val fields = LIVE_FIELDS[c.key] ?: return@map c
                val lines = c.lines.filter { !it.peak }.mapIndexed { i, ln ->
                    val f = fields.getOrNull(i) ?: return@mapIndexed ln
                    val livePts = samples.mapNotNull { s -> s.num(f)?.let { v -> (s.num("t") ?: 0.0) to v } }
                    ln.copy(pts = ln.pts.filter { p -> livePts.isEmpty() || p.first < livePts.first().first } + livePts)
                }
                c.copy(lines = lines)
            }
        }
    }
    val restarts = (d?.get("restarts") as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.content?.toDoubleOrNull() } ?: emptyList()
    val tStart = charts.flatMap { c -> c.lines.flatMap { it.pts } }.minOfOrNull { it.first } ?: (d?.num("start") ?: 0.0)
    val tEnd = charts.flatMap { c -> c.lines.flatMap { it.pts } }.maxOfOrNull { it.first } ?: (d?.num("end") ?: 1.0)
    val span = if (range == "live") (tStart.coerceAtLeast(tEnd - LIVE_WINDOW)) to tEnd else (d?.num("start") ?: tStart) to (d?.num("end") ?: tEnd)

    Column(Modifier.fillMaxSize()) {
        TittTopBar("Performance", hostOf(machine), onBack)
        LazyColumn(contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp), modifier = Modifier.fillMaxSize()) {
            item {
                Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    RANGES.forEach { (k, label) -> FilterChip(selected = range == k, onClick = { range = k; liveOn = true }, label = { Text(label) }) }
                }
            }
            if (range == "live") item {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                    Dot(if (liveOn) Tone.Ok else Tone.Plain)
                    Text(liveMsg, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                    OutlinedButton(onClick = { liveOn = !liveOn }) { Text(if (liveOn) "Stop" else "Keep watching") }
                }
            }
            if (err != null) item { ErrorBox(err!!) { tick++ } }
            if (d == null && err == null) item { Loading() }
            pin?.let { t ->
                item {
                    TittCard {
                        Text("At " + hm(t, range != "live"), style = MaterialTheme.typography.titleMedium)
                        charts.forEach { c ->
                            val vals = c.lines.filter { !it.peak }.mapNotNull { ln -> ln.pts.minByOrNull { kotlin.math.abs(it.first - t) }?.let { ln.name to it.second } }
                            if (vals.isNotEmpty()) Muted(c.title + ": " + vals.joinToString(" · ") { (n, v) -> (if (vals.size > 1) "$n " else "") + fmt(v, c.unit) })
                        }
                        if (range != "live") OutlinedButton(onClick = { pin = null }) { Text("Clear") }
                    }
                }
            }
            charts.forEach { c ->
                item(key = "chart-" + c.key) { ChartCard(c, span, restarts, pin) { pin = it } }
            }
            if (d != null) item {
                val procs = d.obj("procs")
                TittCard(title = "Busiest programs") {
                    if (range == "live") {
                        if (liveProcs.isEmpty()) Empty("Waiting for the first samples…")
                        liveProcs.sortedByDescending { it.num("cpu") ?: 0.0 }.take(8).forEach { p ->
                            Row(Modifier.fillMaxWidth()) {
                                Text(p.str("n") + if ((p.num("k") ?: 1.0) > 1) " (${(p.num("k") ?: 1.0).toInt()})" else "", style = MonoStyle, modifier = Modifier.weight(1f))
                                Text("%.1f%%".format(p.num("cpu") ?: 0.0) + "  ·  " + "%.2f GB".format(p.num("mem") ?: 0.0), style = MaterialTheme.typography.bodyMedium)
                            }
                        }
                    } else {
                        val cpu = procs.arr("cpu"); val mem = procs.arr("mem")
                        if (cpu.isEmpty() && mem.isEmpty()) Empty("No program figures for this period.")
                        if (cpu.isNotEmpty()) {
                            Text("CPU", style = MaterialTheme.typography.titleSmall)
                            cpu.forEach { p -> ProcRow(p.str("n"), "%.1f%%".format(p.num("v") ?: 0.0)) }
                        }
                        if (mem.isNotEmpty()) {
                            Text("Memory", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = 6.dp))
                            mem.forEach { p -> ProcRow(p.str("n"), "%.2f GB".format(p.num("v") ?: 0.0)) }
                        }
                    }
                }
            }
            if (d != null && range != "live") item {
                val recs = d.arr("recordings")
                TittCard(title = "Saved recordings") {
                    if (recs.isEmpty()) Muted("None yet. Saving a recording is on the web page (Machine > Performance > Save).")
                    recs.forEach { r ->
                        NavRow(r.str("name").ifEmpty { "Recording" }, listOfNotNull(
                            r.num("start")?.let { s -> hm(s, true) + " to " + hm(r.num("end") ?: s, true) }, r.str("note").ifEmpty { null }).joinToString(" · ")) {
                            router.openPage("/machine?m=" + android.net.Uri.encode("$customer|$machine") + "&tab=perf&rec=" + r.str("id"))
                        }
                    }
                }
            }
            item {
                Muted(if (range == "live") "Live: the machine is sampled every second for up to 5 minutes. Earlier minutes come from the hub's history."
                    else "From the hub's history. Tap a graph to read every graph at that moment. Dotted lines are restarts.")
            }
        }
    }
}

@Composable
private fun ProcRow(name: String, value: String) = Row(Modifier.fillMaxWidth()) {
    Text(name, style = MonoStyle, modifier = Modifier.weight(1f))
    Text(value, style = MaterialTheme.typography.bodyMedium)
}

@Composable
private fun ChartCard(c: Chart, span: Pair<Double, Double>, restarts: List<Double>, pin: Double?, onPin: (Double) -> Unit) {
    val main = c.lines.filter { !it.peak }
    val first = main.firstOrNull()?.pts ?: emptyList()
    TittCard {
        Row(verticalAlignment = androidx.compose.ui.Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(c.title, style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
            first.lastOrNull()?.let { Text(fmt(it.second, c.unit), style = MaterialTheme.typography.headlineMedium.copy(fontWeight = FontWeight.Bold)) }
        }
        if (first.isNotEmpty()) Muted("Average " + fmt(first.map { it.second }.average(), c.unit) + " · highest " + fmt(first.maxOf { it.second }, c.unit)
            + if (main.size > 1) "   (" + main.mapIndexed { i, l -> l.name + (if (i == 0) " teal" else " blue") }.joinToString(", ") + ")" else "")
        if (main.all { it.pts.isEmpty() }) { Empty("No data for this period."); return@TittCard }
        val grid = MaterialTheme.colorScheme.outlineVariant
        val pinCol = MaterialTheme.colorScheme.onSurface
        val (t0, t1) = span
        val top = c.top ?: (c.lines.flatMap { it.pts }.maxOfOrNull { it.second } ?: 1.0).coerceAtLeast(0.1) * 1.1
        Canvas(Modifier.fillMaxWidth().height(130.dp).pointerInput(t0, t1) {
            detectTapGestures { o -> onPin(t0 + (t1 - t0) * (o.x / size.width).coerceIn(0f, 1f)) }
        }) {
            val w = size.width; val h = size.height
            fun x(t: Double) = ((t - t0) / (t1 - t0).coerceAtLeast(1.0) * w).toFloat()
            fun y(v: Double) = (h - (v / top).coerceIn(0.0, 1.0) * h).toFloat()
            for (k in 0..4) drawLine(grid, Offset(0f, h * k / 4), Offset(w, h * k / 4), strokeWidth = 1f)
            restarts.filter { it in t0..t1 }.forEach { r ->
                drawLine(Color(0xFF98A2B3), Offset(x(r), 0f), Offset(x(r), h), strokeWidth = 2f, pathEffect = PathEffect.dashPathEffect(floatArrayOf(6f, 6f)))
            }
            c.lines.filter { it.peak }.forEach { pk ->     // the highest value in each step, shaded behind
                if (pk.pts.size < 2) return@forEach
                val p = Path().apply { moveTo(x(pk.pts.first().first), h); pk.pts.forEach { lineTo(x(it.first), y(it.second)) }; lineTo(x(pk.pts.last().first), h); close() }
                drawPath(p, SERIES_COLOURS[0].copy(alpha = 0.15f))
            }
            main.forEachIndexed { i, ln ->
                if (ln.pts.isEmpty()) return@forEachIndexed
                val col = SERIES_COLOURS[i % SERIES_COLOURS.size]
                val p = Path()
                var prev: Double? = null
                ln.pts.forEach { (t, v) ->     // a gap of more than 3 steps (machine off) breaks the line
                    if (prev == null || t - prev!! > 3 * ((t1 - t0) / 200).coerceAtLeast(20.0)) p.moveTo(x(t), y(v)) else p.lineTo(x(t), y(v))
                    prev = t
                }
                if (i == 0) {
                    val fill = Path().apply { addPath(p); lineTo(x(ln.pts.last().first), h); lineTo(x(ln.pts.first().first), h); close() }
                    drawPath(fill, col.copy(alpha = 0.10f))
                }
                drawPath(p, col, style = Stroke(width = 3f))
            }
            pin?.let { t -> if (t in t0..t1) drawLine(pinCol, Offset(x(t), 0f), Offset(x(t), h), strokeWidth = 2f) }
        }
        Row(Modifier.fillMaxWidth()) {
            val longSpan = span.second - span.first > 86400 * 1.5
            Muted(hm(span.first, longSpan), Modifier.weight(1f))
            Muted("top " + fmt(top, c.unit))
            Muted("   " + hm(span.second, longSpan))
        }
    }
}
