package com.titt.hub.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.titt.hub.data.Hub
import com.titt.hub.data.arr
import com.titt.hub.data.num
import com.titt.hub.data.str

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MachinesScreen(openMachine: (String, String) -> Unit) {
    val l = rememberLoader { Hub.get("/machines") }
    var find by rememberSaveable { mutableStateOf("") }
    var cust by rememberSaveable { mutableStateOf("") }
    var onlyProblems by rememberSaveable { mutableStateOf(false) }
    Column(Modifier.fillMaxSize()) {
        TittTopBar("Machines")
        PullToRefreshBox(isRefreshing = l.loading && l.data != null, onRefresh = l.reload, modifier = Modifier.fillMaxSize()) {
            LazyColumn(contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxSize()) {
                item {
                    TittTextField(find, { find = it }, placeholder = { Text("Find a machine") }, singleLine = true,
                        leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) }, modifier = Modifier.fillMaxWidth())
                }
                if (l.error != null) item { ErrorBox(l.error, l.reload) }
                val d = l.data
                if (d == null) { if (l.error == null) item { Loading() }; return@LazyColumn }
                val custs = d.arr("customers")
                item {
                    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(selected = onlyProblems, onClick = { onlyProblems = !onlyProblems }, label = { Text("Problems only") })
                        if (custs.size > 1) {
                            FilterChip(selected = cust.isEmpty(), onClick = { cust = "" }, label = { Text("All customers") })
                            custs.forEach { c -> FilterChip(selected = cust == c.str("id"), onClick = { cust = c.str("id") }, label = { Text(c.str("label")) }) }
                        }
                    }
                }
                val list = d.arr("machines").filter {
                    (cust.isEmpty() || it.str("customer") == cust) &&
                        (find.isBlank() || it.str("name").contains(find.trim(), ignoreCase = true)) &&
                        (!onlyProblems || it.str("up") != "true" || (it.num("alerts") ?: 0.0) > 0)
                }
                val groups = list.groupBy { it.str("customer") }
                // hub 2.68.0: machines checked until recently that dropped off their site's list: they'd otherwise vanish
                val lost = d.arr("stopped").filter {
                    (cust.isEmpty() || it.str("customer") == cust) && (find.isBlank() || it.str("name").contains(find.trim(), ignoreCase = true))
                }
                if (lost.isNotEmpty()) item(key = "stopped") {
                    TittCard(title = "The hub stopped checking ${lost.size} machine${if (lost.size == 1) "" else "s"}") {
                        Muted("Checked until recently, then dropped off their site's list. They don't show as down and none of their problems can show until they're checked again.")
                        lost.forEachIndexed { i, m ->
                            if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            ListRow(onClick = if (m.str("job") == "windows") ({ openMachine(m.str("customer"), m.str("machine")) }) else null) {
                                Dot(Tone.Warn)
                                Column(Modifier.weight(1f)) {
                                    Text(m.str("name"), style = MonoStyle.copy(color = MaterialTheme.colorScheme.onSurface))
                                    Muted((custs.firstOrNull { it.str("id") == m.str("customer") }?.str("label") ?: m.str("customer")) +
                                        " · last checked " + dayHm(m.num("last")) + " · " + m.str("why"))
                                }
                            }
                        }
                    }
                }
                if (list.isEmpty() && lost.isEmpty()) item { TittCard { Empty("No machines match.") } }
                groups.forEach { (c, ms) ->
                    item(key = "c-$c") {
                        TittCard(title = custs.firstOrNull { it.str("id") == c }?.str("label") ?: c) {
                            ms.sortedWith(compareBy({ it.str("up") == "true" }, { -(it.num("alerts") ?: 0.0) }, { it.str("name") })).forEachIndexed { i, m ->
                                if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                val up = m.str("up") == "true"
                                val n = (m.num("alerts") ?: 0.0).toInt()
                                ListRow(onClick = { openMachine(c, m.str("machine")) }) {
                                    Dot(if (!up) Tone.Bad else if (n > 0) Tone.Warn else Tone.Ok)
                                    Column(Modifier.weight(1f)) {
                                        Text(m.str("name"), style = MonoStyle.copy(color = MaterialTheme.colorScheme.onSurface))
                                        Muted(listOf(roleName(m.str("role")), if (!up) "down" else if (n > 0) "$n alert${if (n == 1) "" else "s"}" else "healthy")
                                            .filter { it.isNotEmpty() }.joinToString(" · "))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fun roleName(r: String) = when (r) {
    "workstation" -> "PC"; "hyperv-host" -> "Hyper-V host"; "dc" -> "Domain controller"; "server" -> "Server"; "" -> ""
    else -> r.replace('-', ' ')
}
