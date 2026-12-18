package com.titt.hub.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.titt.hub.data.Hub
import com.titt.hub.data.arr
import com.titt.hub.data.obj
import com.titt.hub.data.str
import com.titt.hub.data.toStringMap
import kotlinx.serialization.json.JsonObject

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AlertsScreen(openMachine: (String, String) -> Unit) {
    val l = rememberLoader { Hub.get("/alerts") }
    var fix by remember { mutableStateOf<FixRequest?>(null) }
    var ignore by remember { mutableStateOf<Map<String, String>?>(null) }
    var notice by remember { mutableStateOf<Pair<String, Boolean>?>(null) }
    Column(Modifier.fillMaxSize()) {
        val n = l.data?.arr("alerts")?.size
        TittTopBar("Alerts", if (n == null) null else if (n == 0) "None firing" else "$n firing")
        PullToRefreshBox(isRefreshing = l.loading && l.data != null, onRefresh = l.reload, modifier = Modifier.fillMaxSize()) {
            LazyColumn(contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxSize()) {
                notice?.let { (t, ok) -> item { Notice(t, if (ok) Tone.Ok else Tone.Bad) { notice = null } } }
                if (l.error != null) item { ErrorBox(l.error, l.reload) }
                val list = l.data?.arr("alerts")
                if (list == null) { if (l.error == null) item { Loading() }; return@LazyColumn }
                if (list.isEmpty()) item { TittCard { Empty("No alerts firing. Offline PCs show on Machines.") } }
                // hub 2.79.0: alerts in an incident (several problems at one office at once) come first, under it,
                // the likely cause first and anything held back behind it last
                val byInc = list.filter { it.obj("incident").str("id").isNotEmpty() }.groupBy { it.obj("incident").str("id") }
                byInc.forEach { (id, members) ->
                    item(key = "inc-$id") { IncidentCard(members.first().obj("incident"), members.size) }
                    items(members.sortedBy { it.str("held").isNotEmpty() }, key = { "i-" + it.str("fp") + it.str("since") }) { a ->
                        AlertCard(a, openMachine, { fix = it }, { ignore = it })
                    }
                }
                items(list.filter { it.obj("incident").str("id").isEmpty() }, key = { it.str("fp") + it.str("since") }) { a ->
                    AlertCard(a, openMachine, { fix = it }, { ignore = it })
                }
            }
        }
    }
    fix?.let { r -> FixDialog(r, { fix = null }) { msg, ok -> fix = null; notice = msg to ok; l.reload() } }
    ignore?.let { lab -> IgnoreDialog(lab, { ignore = null }) { msg, ok -> ignore = null; notice = msg to ok; l.reload() } }
}

/** The head of an incident: what it is, the likely cause, and its timeline. */
@Composable
fun IncidentCard(inc: JsonObject, n: Int) {
    val router = LocalRouter.current
    val (fg, bg) = toneColors(Tone.Bad)
    Column(Modifier.fillMaxWidth().background(bg, RoundedCornerShape(16.dp)).padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(inc.str("title").ifEmpty { "Incident: $n problems at once" }, style = MaterialTheme.typography.titleMedium, color = fg)
        Text("Likely cause: " + inc.str("cause") + ". Fix that first; the rest are probably behind it.", style = MaterialTheme.typography.bodyMedium, color = fg)
        Button(onClick = { router.go(inc.str("path").ifEmpty { "/incident?id=" + android.net.Uri.encode(inc.str("id")) }) }) { Text("Open the timeline") }
    }
}

@Composable
fun AlertCard(a: JsonObject, openMachine: ((String, String) -> Unit)?, onFix: (FixRequest) -> Unit, onIgnore: (Map<String, String>) -> Unit) {
    val c = a.str("customer"); val m = a.str("machine")
    TittCard {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Badge(if (a.str("severity") == "critical") "critical" else a.str("severity"), toneFor(a.str("severity")))
            // hub 2.78.4: the fix ran, the machine hasn't reported since; 2.79.0: held back behind another problem
            if (a.str("fixed_minutes_ago").isNotEmpty()) Badge("fixed, waiting", Tone.Fixed)
            if (a.str("held").isNotEmpty()) Badge("held back", Tone.Plain)
            Muted(ago(a.str("since")))
        }
        Text(a.str("summary"), style = MaterialTheme.typography.titleMedium)
        MachineName(listOf(c, hostOf(m)).filter { it.isNotEmpty() }.joinToString(" · ") + " · " + a.str("name"))
        if (a.str("held").isNotEmpty()) Muted("Probably because " + a.str("held") + ". Not emailed on its own; it is if it's still down once that's fixed.")
        if (a.str("description").isNotEmpty()) Muted(a.str("description").take(400))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 4.dp)) {
            val f = a.obj("fix")
            if (f.str("fix").isNotEmpty() && m.isNotEmpty())
                Button(onClick = { onFix(FixRequest(c, m, f.str("fix"), f.str("title"), f.obj("params").toStringMap())) }) { Text(f.str("title"), maxLines = 1) }
            OutlinedButton(onClick = { onIgnore(a.obj("labels").toStringMap()) }) { Text("Ignore") }
            if (openMachine != null && m.isNotEmpty()) TextButton(onClick = { openMachine(c, m) }) { Text("Machine") }
        }
    }
}
