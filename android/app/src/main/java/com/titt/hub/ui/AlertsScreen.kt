package com.titt.hub.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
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
                items(list, key = { it.str("fp") + it.str("since") }) { a ->
                    AlertCard(a, openMachine, { fix = it }, { ignore = it })
                }
            }
        }
    }
    fix?.let { r -> FixDialog(r, { fix = null }) { msg, ok -> fix = null; notice = msg to ok; l.reload() } }
    ignore?.let { lab -> IgnoreDialog(lab, { ignore = null }) { msg, ok -> ignore = null; notice = msg to ok; l.reload() } }
}

@Composable
fun AlertCard(a: JsonObject, openMachine: ((String, String) -> Unit)?, onFix: (FixRequest) -> Unit, onIgnore: (Map<String, String>) -> Unit) {
    val c = a.str("customer"); val m = a.str("machine")
    TittCard {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Badge(if (a.str("severity") == "critical") "critical" else a.str("severity"), toneFor(a.str("severity")))
            Muted(ago(a.str("since")))
        }
        Text(a.str("summary"), style = MaterialTheme.typography.titleMedium)
        MachineName(listOf(c, hostOf(m)).filter { it.isNotEmpty() }.joinToString(" · ") + " · " + a.str("name"))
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
