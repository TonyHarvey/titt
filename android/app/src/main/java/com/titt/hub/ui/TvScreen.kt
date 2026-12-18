package com.titt.hub.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.ui.draw.scale
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import com.titt.hub.data.obj
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.titt.hub.data.Hub
import com.titt.hub.data.HubError
import com.titt.hub.data.arr
import com.titt.hub.data.num
import com.titt.hub.data.str
import kotlinx.coroutines.delay
import kotlinx.serialization.json.JsonObject
import java.time.LocalTime

private val TvBg = Color(0xFF0B1220)
private const val PAGE_ROW = "\u0000page"
private val TvCard = Color(0xFF131C2E)
private val TvLine = Color(0xFF2A364D)
private val TvText = Color(0xFFE6E9EF)
private val TvMuted = Color(0xFFA9B2C3)

/** A tile the remote can move to: a teal outline and a slight lift when it has focus, OK/centre opens it. */
@Composable
fun Modifier.tvTile(shape: androidx.compose.ui.graphics.Shape, onClick: () -> Unit, focus: FocusRequester? = null): Modifier {
    val src = remember { MutableInteractionSource() }
    val focused by src.collectIsFocusedAsState()
    return this
        .then(if (focus != null) Modifier.focusRequester(focus) else Modifier)
        .scale(if (focused) 1.03f else 1f)
        .border(if (focused) 3.dp else 0.dp, if (focused) Titt.Teal else Color.Transparent, shape)
        .clickable(interactionSource = src, indication = null, onClick = onClick)
}

/**
 * Android TV home: the wall dashboard. It refreshes itself every 30 seconds and keeps the screen on. Big numbers on
 * the left, what's firing on the right, what needs you along the bottom. Every tile and row opens with the remote.
 */
@Composable
fun TvScreen(openMachine: (String, String) -> Unit, openTab: (String) -> Unit) {
    val first = remember { FocusRequester() }
    var today by remember { mutableStateOf<JsonObject?>(null) }
    var alerts by remember { mutableStateOf<List<JsonObject>>(emptyList()) }
    var machines by remember { mutableStateOf<List<JsonObject>>(emptyList()) }
    var lost by remember { mutableStateOf<List<JsonObject>>(emptyList()) }
    val router = LocalRouter.current
    var err by remember { mutableStateOf<String?>(null) }
    var updated by remember { mutableLongStateOf(0L) }
    var clock by remember { mutableStateOf(LocalTime.now()) }
    LaunchedEffect(Unit) {
        while (true) {
            try {
                today = Hub.get("/today")
                alerts = Hub.get("/alerts").arr("alerts")
                val ms = Hub.get("/machines")
                machines = ms.arr("machines")
                lost = ms.arr("stopped")      // hub 2.68.0: machines the hub stopped checking
                err = null; updated = System.currentTimeMillis()
            } catch (e: HubError) { err = e.message }
            delay(30_000)
        }
    }
    LaunchedEffect(Unit) { while (true) { clock = LocalTime.now(); delay(10_000) } }
    LaunchedEffect(today != null) { if (today != null) try { first.requestFocus() } catch (_: Exception) { } }

    val needs = today?.arr("needs") ?: emptyList()
    val down = machines.filter { it.str("up") != "true" }
    val crit = alerts.count { it.str("severity") == "critical" }
    val fixed = today?.num("fixed_count")?.toInt() ?: today?.arr("autofixes")?.count { it.str("ok") == "true" } ?: 0
    // Never say "All clear" from old data: if the hub hasn't answered for 2 minutes, the screen says so instead.
    val stale = err != null && (updated == 0L || System.currentTimeMillis() - updated > 120_000)
    val allGood = alerts.isEmpty() && down.isEmpty() && needs.isEmpty() && lost.isEmpty() && !stale

    Column(Modifier.fillMaxSize().background(TvBg).padding(horizontal = 32.dp, vertical = 28.dp), verticalArrangement = Arrangement.spacedBy(24.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            Logo(Modifier.size(48.dp))
            Text("TITT", style = TextStyle(fontFamily = Grotesk, fontWeight = FontWeight.Bold, fontSize = 34.sp, color = TvText))
            Spacer(Modifier.weight(1f))
            if (err != null) Text(err!!, color = Color(0xFFFDA29B), style = TextStyle(fontFamily = Inter, fontSize = 18.sp), maxLines = 1)
            else if (updated > 0) Text("Updated " + agoSecs((System.currentTimeMillis() - updated) / 1000), color = TvMuted, style = TextStyle(fontFamily = Inter, fontSize = 18.sp))
            Text("%02d:%02d".format(clock.hour, clock.minute), style = TextStyle(fontFamily = Grotesk, fontWeight = FontWeight.SemiBold, fontSize = 40.sp, color = TvText))
        }
        Row(Modifier.weight(1f).fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(24.dp)) {
            Column(Modifier.width(360.dp).fillMaxHeight(), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                val k = RoundedCornerShape(20.dp)
                TvKpi("Needs you", needs.size, if (needs.any { (it.num("score") ?: 0.0) >= 80 }) toneColors(Tone.Bad).first else if (needs.isNotEmpty()) toneColors(Tone.Warn).first else toneColors(Tone.Ok).first,
                    Modifier.weight(1f).tvTile(k, { openTab("today") }, first))
                TvKpi("Alerts firing", alerts.size, if (crit > 0) toneColors(Tone.Bad).first else if (alerts.isNotEmpty()) toneColors(Tone.Warn).first else toneColors(Tone.Ok).first,
                    Modifier.weight(1f).tvTile(k, { openTab("alerts") }), if (crit > 0) "$crit critical" else "")
                TvKpi("Machines down", down.size, if (down.isNotEmpty()) toneColors(Tone.Bad).first else toneColors(Tone.Ok).first, Modifier.weight(1f).tvTile(k, { openTab("machines") }), "of ${machines.size}")
                TvKpi("Fixed by TITT", fixed, Color(0xFF53B1FD), Modifier.weight(1f).tvTile(k, { openTab("today") }), "since 6pm")
            }
            Column(Modifier.weight(1f).fillMaxHeight().background(TvCard, RoundedCornerShape(20.dp)).padding(28.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                if (allGood && today != null) {
                    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text("All clear", style = TextStyle(fontFamily = Grotesk, fontWeight = FontWeight.Bold, fontSize = 64.sp, color = Titt.Teal))
                            Text("${machines.size} machines healthy. Nothing needs you.", style = TextStyle(fontFamily = Inter, fontSize = 24.sp, color = TvMuted))
                        }
                    }
                } else {
                    // (severity, what, where, customer, machine)
                    // hub 2.79.0: an incident first (one line, its likely cause, opens the timeline), then the rest
                    val incs = alerts.map { it.obj("incident") }.filter { it.str("id").isNotEmpty() }.distinctBy { it.str("id") }
                    val rows = incs.map { listOf("critical", it.str("title") + ". Likely cause: " + it.str("cause"), "Open the timeline", PAGE_ROW, it.str("path")) } +
                        lost.map { listOf("warning", "The hub stopped checking " + it.str("name"), it.str("customer") + " · " + it.str("why"), it.str("customer"), it.str("machine")) } +
                        down.map { listOf("Down", it.str("name") + " is down", it.str("customer"), it.str("customer"), it.str("machine")) } +
                        alerts.filter { it.str("name") != "MachineDown" }.map {
                            val host = hostOf(it.str("machine"))
                            // the summary often starts with the machine name: drop it, the right-hand column shows it
                            val what = it.str("summary").removePrefix(it.str("machine")).removePrefix(host).trimStart(':', ' ').ifEmpty { it.str("name") }
                            listOf(it.str("severity"), what, listOf(it.str("customer"), host).filter { s -> s.isNotEmpty() }.joinToString(" · "), it.str("customer"), it.str("machine"))
                        }
                    if (stale) Text("Can't reach the hub" + (if (updated > 0) ", showing what it said " + agoSecs((System.currentTimeMillis() - updated) / 1000) else ""),
                        style = TextStyle(fontFamily = Inter, fontSize = 20.sp, color = Color(0xFFFDA29B)))
                    Text("What's wrong now" + if (rows.size > 0) " (${rows.size})" else "", style = TextStyle(fontFamily = Grotesk, fontWeight = FontWeight.SemiBold, fontSize = 22.sp, color = TvText))
                    androidx.compose.foundation.lazy.LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxSize()) {
                    items(rows.size) { idx ->
                        val (sev, what, where, c, m) = rows[idx]
                        val r = RoundedCornerShape(12.dp)
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp),
                            modifier = Modifier.fillMaxWidth().padding(3.dp).tvTile(r, { if (c == PAGE_ROW) router.go(m) else if (m.isNotEmpty()) openMachine(c, m) else openTab("alerts") })
                                .background(Color(0x14FFFFFF), r).padding(horizontal = 16.dp, vertical = 10.dp)) {
                            Box(Modifier.size(12.dp).background(if (sev == "critical" || sev == "Down") toneColors(Tone.Bad).first else toneColors(Tone.Warn).first, CircleShape))
                            Column(Modifier.weight(1f)) {
                                Text(what, style = TextStyle(fontFamily = Inter, fontWeight = FontWeight.SemiBold, fontSize = 17.sp, lineHeight = 22.sp, color = TvText),
                                    maxLines = 3, overflow = TextOverflow.Ellipsis)
                                Text(where, style = TextStyle(fontFamily = Mono, fontSize = 13.sp, color = TvMuted), maxLines = 1)
                            }
                        }
                    }
                    }
                }
            }
        }
        if (needs.isNotEmpty()) Row(horizontalArrangement = Arrangement.spacedBy(16.dp), modifier = Modifier.fillMaxWidth()) {
            needs.take(3).forEachIndexed { i, x ->
                val labels = x.obj("labels")
                val target = labels.str("customer").takeIf { it.isNotEmpty() && labels.str("instance").isNotEmpty() }?.let { it to labels.str("instance") }
                    ?: machineFromLink(x.str("link"))
                val r = RoundedCornerShape(16.dp)
                Row(Modifier.weight(1f).tvTile(r, { target?.let { (c, m) -> openMachine(c, m) }
                    ?: x.str("link").takeIf { it.startsWith("/") }?.let { router.go(it) } ?: openTab("today") }).background(TvCard, r).padding(18.dp),
                    horizontalArrangement = Arrangement.spacedBy(14.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    val bad = (x.num("score") ?: 0.0) >= 80
                    Box(Modifier.size(40.dp).background(if (bad) Titt.Bad else Titt.Warn, CircleShape), contentAlignment = Alignment.Center) {
                        Text("${i + 1}", style = TextStyle(fontFamily = Grotesk, fontWeight = FontWeight.Bold, fontSize = 22.sp, color = Color.White))
                    }
                    Column {
                        Text(x.str("title"), style = TextStyle(fontFamily = Inter, fontWeight = FontWeight.SemiBold, fontSize = 16.sp, lineHeight = 20.sp, color = TvText), maxLines = 2, overflow = TextOverflow.Ellipsis)
                        Text(x.str("why"), style = TextStyle(fontFamily = Inter, fontSize = 13.sp, lineHeight = 17.sp, color = TvMuted), maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
        }
    }
}

@Composable
private fun TvKpi(label: String, n: Int, color: Color, modifier: Modifier, sub: String = "") {
    Row(modifier.fillMaxWidth().background(TvCard, RoundedCornerShape(20.dp)).padding(horizontal = 24.dp), verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(18.dp)) {
        Text("$n", style = TextStyle(fontFamily = Grotesk, fontWeight = FontWeight.Bold, fontSize = 56.sp, color = color))
        Column {
            Text(label, style = TextStyle(fontFamily = Inter, fontWeight = FontWeight.SemiBold, fontSize = 22.sp, color = TvText))
            if (sub.isNotEmpty()) Text(sub, style = TextStyle(fontFamily = Inter, fontSize = 16.sp, color = TvMuted))
        }
    }
}
