package com.titt.hub.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.foundation.background
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.titt.hub.data.Hub
import com.titt.hub.data.arr
import com.titt.hub.data.num
import com.titt.hub.data.obj
import com.titt.hub.data.str
import com.titt.hub.data.strs
import com.titt.hub.data.toStringMap
import kotlinx.serialization.json.JsonObject
import java.time.LocalTime

/** Opens a machine from a hub web link such as /machine?m=cust|inst. */
fun machineFromLink(link: String): Pair<String, String>? {
    val m = Regex("[?&]m=([^&]+)").find(link)?.groupValues?.get(1) ?: return null
    val v = java.net.URLDecoder.decode(m, "UTF-8")
    val c = v.substringBefore("|", ""); val i = v.substringAfter("|", "")
    return if (c.isNotEmpty() && i.isNotEmpty()) c to i else null
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TodayScreen(openMachine: (String, String) -> Unit) {
    var window by remember { mutableStateOf("night") }
    val l = rememberLoader(window) { Hub.get("/today", mapOf("w" to window)) }
    var fix by remember { mutableStateOf<FixRequest?>(null) }
    var ignore by remember { mutableStateOf<Map<String, String>?>(null) }
    var notice by remember { mutableStateOf<Pair<String, Boolean>?>(null) }
    val hour = LocalTime.now().hour
    val greet = if (hour < 12) "Good morning" else if (hour < 18) "Good afternoon" else "Good evening"

    Column(Modifier.fillMaxSize()) {
        TittTopBar("TITT")
        PullToRefreshBox(isRefreshing = l.loading && l.data != null, onRefresh = l.reload, modifier = Modifier.fillMaxSize()) {
            LazyColumn(contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp), modifier = Modifier.fillMaxSize()) {
                item {
                    Text(greet, style = MaterialTheme.typography.headlineLarge)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 8.dp)) {
                        listOf("night" to "Since 6pm", "24" to "24 hours", "72" to "3 days").forEach { (k, n) ->
                            FilterChip(selected = window == k, onClick = { window = k }, label = { Text(n) })
                        }
                    }
                }
                notice?.let { (t, ok) -> item { Notice(t, if (ok) Tone.Ok else Tone.Bad) { notice = null } } }
                if (l.error != null) item { ErrorBox(l.error, l.reload) }
                val d = l.data
                if (d == null) { if (l.error == null) item { Loading() }; return@LazyColumn }
                d.strs("errors").forEach { e -> item { ErrorBox(e) } }
                val needs = d.arr("needs")
                val broke = d.arr("broke")
                val autos = d.arr("autofixes")
                item {
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Kpi("Needs you", needs.size.toString(), if (needs.any { (it.num("score") ?: 0.0) >= 80 }) Tone.Bad else if (needs.isNotEmpty()) Tone.Warn else Tone.Ok, modifier = Modifier.weight(1f))
                        Kpi("New problems", broke.size.toString(), if (broke.isNotEmpty()) Tone.Warn else Tone.Ok, modifier = Modifier.weight(1f))
                        Kpi("Fixed by TITT", (d.num("fixed_count") ?: autos.count { it.str("ok") == "true" }.toDouble()).toInt().toString(), Tone.Fixed, modifier = Modifier.weight(1f))
                    }
                }
                item {
                    TittCard(title = "Needs you") {
                        if (needs.isEmpty()) Empty("Nothing needs you. Everything is healthy or was fixed by TITT.")
                        needs.forEachIndexed { i, x -> NeedRow(i + 1, x, openMachine, { fix = it }, { ignore = it }) }
                    }
                }
                item {
                    TittCard(title = "What broke") {
                        // hub 2.67.1: alerts that started together at one office are one incident, with a timeline
                        val router = LocalRouter.current
                        d.arr("incidents").take(5).forEach { i ->
                            val open = i.str("end").isEmpty()
                            ListRow(onClick = { router.go("/incident?id=" + android.net.Uri.encode(i.str("id"))) }) {
                                Column(Modifier.weight(1f)) {
                                    Text("${i.str("site")}, ${hm(i.num("start"))}: ${(i.num("alerts") ?: 0.0).toInt()} alerts at once",
                                        style = MaterialTheme.typography.titleMedium)
                                    Muted("Likely " + i.str("cause"))
                                }
                                Badge(if (open) "incident, ongoing" else "incident", if (open) Tone.Bad else Tone.Plain)
                            }
                        }
                        if (broke.isEmpty()) Empty("Nothing broke.")
                        broke.take(30).forEach { r ->
                            val (word, tone) = when (r.str("state")) {
                                "open" -> "still open" to Tone.Bad; "fixed" -> "fixed by TITT" to Tone.Fixed
                                "silenced" -> "ignored" to Tone.Plain; else -> "cleared" to Tone.Ok
                            }
                            ListRow(onClick = if (r.str("instance").isNotEmpty()) ({ openMachine(r.str("customer"), r.str("instance")) }) else null) {
                                Column(Modifier.weight(1f)) {
                                    Text(r.str("alert"), style = MaterialTheme.typography.titleMedium)
                                    MachineName(r.str("machine").ifEmpty { r.str("customer") } + " · started " + hm(r.num("first")))
                                }
                                Badge(word, tone)
                            }
                        }
                    }
                }
                item {
                    TittCard(title = "What TITT did by itself") {
                        val acts = d.arr("auto_actions")
                        if (autos.isEmpty() && acts.isEmpty()) Empty("Nothing needed doing.")
                        autos.forEach { r ->
                            ListRow(onClick = { openMachine(r.str("customer"), r.str("machine")) }) {
                                Column(Modifier.weight(1f)) {
                                    Text(r.str("fix_title").ifEmpty { r.str("fix") }, style = MaterialTheme.typography.titleMedium)
                                    MachineName(hostOf(r.str("machine")) + " · " + hm(r.num("t")))
                                }
                                // "fixed" only when the alert has cleared too; a fix that ran but left it firing says so
                                when (r.str("outcome").ifEmpty { if (r.str("ok") == "true") "fixed" else "failed" }) {
                                    "fixed" -> Badge("fixed", Tone.Fixed)
                                    "still_open" -> Badge("ran, still open", Tone.Warn)
                                    else -> Badge("failed", Tone.Bad)
                                }
                            }
                        }
                        acts.forEach { e ->
                            // hub 2.64.1 sends one line per action (the same action on many machines grouped) with its
                            // title, outcome word and detail; older hubs send raw activity entries
                            val title = e.str("title").ifEmpty { e.str("action").replace('-', ' ').replaceFirstChar { it.uppercase() } }
                            ListRow {
                                Column(Modifier.weight(1f)) {
                                    Text(title, style = MaterialTheme.typography.titleMedium)
                                    Muted(e.str("who").ifEmpty { e.str("machine").ifEmpty { e.str("customer") } } + " · " +
                                        e.str("detail").ifEmpty { e.str("result") }.take(160))
                                }
                                val bad = e.str("stage") in setOf("failed", "error") || e.str("bad") == "true"
                                val word = e.str("word").ifEmpty { if (bad) "failed" else "done" }
                                Badge(word, if (bad) Tone.Bad else if (e.containsKey("bad") && e.str("bad").isEmpty()) Tone.Warn else Tone.Ok)
                            }
                        }
                        val rs = d.arr("restarts")
                        if (rs.isNotEmpty()) Muted("Restarted: " + rs.joinToString(", ") { it.str("machine") + " (" + hm(it.num("t")) + ")" })
                    }
                }
            }
        }
    }
    fix?.let { r -> FixDialog(r, { fix = null }) { msg, ok -> fix = null; notice = msg to ok; l.reload() } }
    ignore?.let { lab -> IgnoreDialog(lab, { ignore = null }) { msg, ok -> ignore = null; notice = msg to ok; l.reload() } }
}

@Composable
private fun NeedRow(n: Int, x: JsonObject, openMachine: (String, String) -> Unit, onFix: (FixRequest) -> Unit, onIgnore: (Map<String, String>) -> Unit) {
    val bad = (x.num("score") ?: 0.0) >= 80
    val labels = x.obj("labels").toStringMap()
    val target = labels["customer"]?.let { c -> labels["instance"]?.let { c to it } } ?: machineFromLink(x.str("link"))
    val router = LocalRouter.current
    // hub 2.67.1: an incident (or another item that isn't one machine) has its own link and button label
    val pageLink = x.str("link").takeIf { target == null && it.startsWith("/") }
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        val (fg, bg) = toneColors(if (bad) Tone.Bad else Tone.Warn)
        Box(Modifier.size(26.dp).background(bg, CircleShape), contentAlignment = Alignment.Center) {
            Text(n.toString(), color = fg, style = MaterialTheme.typography.titleSmall)
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(x.str("title"), style = MaterialTheme.typography.titleMedium)
            if (x.str("why").isNotEmpty()) Muted(x.str("why"))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 4.dp)) {
                val f = x.obj("fix")
                if (f.str("fix").isNotEmpty() && target != null) {
                    Button(onClick = { onFix(FixRequest(target.first, target.second, f.str("fix"), f.str("title"), f.obj("params").toStringMap())) }) {
                        Text(f.str("title"), maxLines = 1)
                    }
                } else if (target != null) {
                    Button(onClick = { openMachine(target.first, target.second) }) { Text("Open") }
                } else if (pageLink != null) {
                    Button(onClick = { router.go(pageLink) }) { Text(x.str("label").ifEmpty { "Open" }, maxLines = 1) }
                }
                if (labels["alertname"] != null) OutlinedButton(onClick = { onIgnore(labels) }) { Text("Ignore") }
            }
        }
    }
}
