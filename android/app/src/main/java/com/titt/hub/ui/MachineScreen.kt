package com.titt.hub.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.titt.hub.data.Hub
import com.titt.hub.data.HubError
import com.titt.hub.data.arr
import com.titt.hub.data.num
import com.titt.hub.data.obj
import com.titt.hub.data.str
import com.titt.hub.data.strs
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

// Fixes shown as one-tap buttons on every machine (the rest are under "All fixes").
private val COMMON = listOf("refresh-updates", "repair-windows-update", "install-updates", "disk-cleanup", "av-signatures",
    "resync-time", "gpupdate", "run-monitoring-tasks", "repair-system-files", "fresh-start")
// Fixes that need typed input the phone can't sensibly offer as a free text box are left to their alert's button.
private val ASK_PARAMS = setOf("service", "volume", "vm", "process", "member", "package", "account", "nic", "program", "profile", "checkpoint", "confirm")

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun MachineScreen(customer: String, machine: String, onBack: () -> Unit) {
    val l = rememberLoader(customer, machine) {
        coroutineScope {
            val m = async { Hub.get("/machine", mapOf("c" to customer, "i" to machine)) }
            val f = async { Hub.get("/fixes") }
            val a = async { try { Hub.get("/activity", mapOf("c" to customer, "i" to machine)) } catch (e: HubError) { JsonObject(emptyMap()) } }
            JsonObject(mapOf("m" to m.await(), "f" to f.await(), "a" to a.await()))
        }
    }
    var fix by remember { mutableStateOf<FixRequest?>(null) }
    var ignore by remember { mutableStateOf<Map<String, String>?>(null) }
    var notice by remember { mutableStateOf<Pair<String, Boolean>?>(null) }
    var showAll by remember { mutableStateOf(false) }
    val done: (String, Boolean) -> Unit = { msg, ok -> fix = null; ignore = null; notice = msg to ok; l.reload() }

    Column(Modifier.fillMaxSize()) {
        val m = l.data?.obj("m")
        TittTopBar(hostOf(machine), listOf(m?.str("customer_label") ?: customer, roleName(m?.str("role") ?: "")).filter { it.isNotEmpty() }.joinToString(" · "), onBack)
        PullToRefreshBox(isRefreshing = l.loading && l.data != null, onRefresh = l.reload, modifier = Modifier.fillMaxSize()) {
            LazyColumn(contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp), modifier = Modifier.fillMaxSize()) {
                notice?.let { (t, ok) -> item { Notice(t, if (ok) Tone.Ok else Tone.Bad) { notice = null } } }
                if (l.error != null) item { ErrorBox(l.error, l.reload) }
                if (m == null) { if (l.error == null) item { Loading() }; return@LazyColumn }
                val g = m.obj("glance")
                val up = g.str("up") == "true"
                item {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalArrangement = Arrangement.spacedBy(10.dp), maxItemsInEachRow = 2) {
                        val mod = Modifier.weight(1f)
                        if (m.obj("stopped").str("name").isNotEmpty()) Kpi("State", "Not checked", Tone.Warn, modifier = mod)
                        else if (!up) Kpi("State", "Down", Tone.Bad, modifier = mod)
                        g.num("cpu")?.let { Kpi("CPU", "${it.toInt()}%", tone(it, 90.0, 101.0), g.num("cpu_24h")?.let { a -> "24h average ${a.toInt()}%" } ?: "", mod) }
                        g.num("memory")?.let { m ->
                            // page file (agent 1.6.2): Windows' swap; staying over 90% means short of memory even if RAM looks fine
                            val pf = g.num("pagefile")
                            var t = tone(m, 90.0, 101.0)
                            if (pf != null && t == Tone.Ok) t = tone(pf, 90.0, 101.0)
                            val sub = listOfNotNull(g.num("memory_gb")?.let { gb -> "of ${gb.toInt()} GB" }, pf?.let { p -> "page file ${p.toInt()}%" }).joinToString(", ")
                            Kpi("Memory used", "${m.toInt()}%", t, sub, mod)
                        }
                        g.num("uptime_days")?.let { d ->
                            val rb = g.str("restart_pending") == "true"
                            Kpi("Up for", if (d >= 1) "${d.toInt()} days" else "${(d * 24).toInt()} h", if (rb || d > 30) Tone.Warn else Tone.Plain, if (rb) "restart needed" else "", mod)
                        }
                    }
                }
                val disks = g.arr("disks")
                if (disks.isNotEmpty()) item {
                    TittCard(title = "Disks") {
                        disks.forEach { d ->
                            val used = d.num("used") ?: 0.0
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Row { Text(d.str("volume"), style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                                    Muted("${used.toInt()}% used" + (d.num("free_gb")?.let { ", ${it.toInt()} GB free" } ?: "")) }
                                LinearProgressIndicator(progress = { (used / 100).toFloat().coerceIn(0f, 1f) }, modifier = Modifier.fillMaxWidth(),
                                    color = when (val t = tone(used, 90.0, 97.0)) { Tone.Bad, Tone.Warn -> toneColors(t).first; else -> Titt.Teal })
                            }
                        }
                    }
                }
                // hub 2.68.0: the hub stopped checking it (dropped off its site's list): why, and what to do
                val lost = m.obj("stopped")
                if (lost.str("name").isNotEmpty()) item {
                    NoticeBox("The hub stopped checking ${lost.str("name")} on ${dayHm(lost.num("last"))}. ${lost.str("why")} ${lost.str("fix")}")
                }
                val warn = m.str("fix_warning")
                if (warn.isNotEmpty()) item { Notice(warn, Tone.Bad) {} }
                // hub 2.67.0: where it's plugged in, and the last "Test the network from this PC"
                val net = m.obj("network")
                val nt = m.obj("nettest")
                if (m.containsKey("nettest")) item {
                    val router = LocalRouter.current
                    val mq = android.net.Uri.encode("$customer|$machine")
                    TittCard(title = "Network") {
                        if (net.str("switch").isNotEmpty()) {
                            Text("Plugged into ${net.str("switch")} port ${net.str("port")}" + (if (net.str("speed").isNotEmpty()) ", ${net.str("speed")}" else ""),
                                style = MaterialTheme.typography.bodyMedium)
                            if (net.str("moved_from").isNotEmpty()) Muted("Moved from ${net.str("moved_from")}")
                            net.arr("hints").forEach { h -> Text(h.str("text"), color = toneColors(if (h.str("tone") == "bad") Tone.Bad else Tone.Warn).first,
                                style = MaterialTheme.typography.bodyMedium) }
                        } else Muted("Not seen on a managed switch (Wi-Fi, or the office has no managed switches).")
                        when {
                            nt.str("running") == "true" -> Muted("Network test running: about a minute.")
                            nt.str("summary").isNotEmpty() -> Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                                val t = when (nt.str("tone")) { "ok" -> Tone.Ok; "bad" -> Tone.Bad; else -> Tone.Warn }
                                Badge(if (t == Tone.Ok) "healthy" else if (t == Tone.Bad) "problem" else "check", t)
                                Text(nt.str("summary"), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                            }
                        }
                        if (nt.num("at") != null) Muted("Last tested ${dayHm(nt.num("at"))}" + (if (nt.str("by").isNotEmpty()) " by ${nt.str("by")}" else ""))
                        NavRow("Test the network from this PC", "Wi-Fi or cable, router, internet, DNS, domain and speed, in about a minute") {
                            router.go("/machine?m=$mq&tab=health&full=1&nettest=1") }
                    }
                }
                m.num("fresh_since")?.let { t ->
                    val at = java.text.SimpleDateFormat("d MMM HH:mm", java.util.Locale.UK).format(java.util.Date((t * 1000).toLong()))
                    item { Muted("Started fresh $at: alerts from before it are left out. Undo under All fixes.") }
                }
                val alerts = m.arr("alerts")
                item { Text(if (alerts.isEmpty()) "No alerts" else "Alerts (${alerts.size})", style = MaterialTheme.typography.titleLarge) }
                items(alerts) { a -> AlertCard(a, null, { fix = it }, { ignore = it }) }

                val cat = l.data!!.obj("f").arr("fixes")
                val byId = cat.associateBy { it.str("id") }
                val vols = m.strs("volumes")
                fun req(id: String): FixRequest? {
                    val f = byId[id] ?: return null
                    val needs = f.strs("params").filter { it in ASK_PARAMS }
                    val pre = if ("volume" in needs) mapOf("volume" to (vols.firstOrNull() ?: "C:")) else emptyMap()
                    return FixRequest(customer, machine, id, f.str("title").replace(Regex("\\s*'?\\{\\w+\\}'?"), "").trim(), pre, needs)
                }
                item {
                    TittCard(title = "Fix it") {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (!up) Button(onClick = { req("wake")?.let { fix = it } }) { Text("Wake up") }
                            COMMON.mapNotNull { req(it) }.forEach { r -> OutlinedButton(onClick = { fix = r }) { Text(r.title, maxLines = 1) } }
                        }
                        TextButton(onClick = { showAll = !showAll }) { Text(if (showAll) "Hide all fixes" else "All fixes (${cat.size})") }
                        if (showAll) cat.sortedBy { it.str("title") }.forEachIndexed { i, f ->
                            if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            ListRow(onClick = { req(f.str("id"))?.let { fix = it } }) {
                                Column(Modifier.weight(1f)) {
                                    Text(f.str("title").replace(Regex("\\s*'?\\{\\w+\\}'?"), "").trim(), style = MaterialTheme.typography.titleMedium)
                                    Muted(f.str("description").take(140) + if (f.str("description").length > 140) "…" else "")
                                }
                            }
                        }
                    }
                }
                item { UpdatesCard(customer, machine, done) }
                item { RestartCard(customer, machine, m.strs("restart_blockers"), done) }
                item {
                    val router = LocalRouter.current
                    val mq = android.net.Uri.encode("$customer|$machine")
                    TittCard(title = "More on this machine") {
                        NavRow("Full health", "Crashes and blue screens, what changed, boot time, wear, drift, programs") { router.go("/machine?m=$mq&tab=health&full=1") }
                        NavRow("Performance", "CPU, memory, disk and network graphs, live view, busiest programs") { router.go("/machine?m=$mq&tab=perf") }
                        NavRow("Every fix", "All of the Fix it tab: services, programs, firewall, BitLocker, drivers") { router.go("/machine?m=$mq&tab=fix") }
                        NavRow("Firewall exceptions", "Read this PC's exceptions live, allow a program or port, see what Windows is blocking") { router.go("/machine?m=$mq&tab=fix&fw=1") }
                        NavRow("Disk space", "What's filling each drive, and what you can clear") { router.go("/machine?m=$mq&tab=space") }
                        NavRow("Logs", "Its event log warnings and errors, searchable") { router.go("/machine?m=$mq&tab=logs") }
                        NavRow("Users & access", "Local admins, accounts, remote access") { router.go("/machine?m=$mq&tab=access") }
                        NavRow("Activity", "Everything done to this machine") { router.go("/machine?m=$mq&tab=activity") }
                        val offSet = g.str("off_on_purpose") == "true"
                        NavRow("Switched off on purpose", if (offSet) "On: being off doesn't alert. Tap to change or switch it off"
                            else "Off. Mark it if this machine is turned off regularly, so being off doesn't alert") {
                            router.go("/machine?m=$mq&tab=fix&only=off") }
                    }
                }
                item { ActivityCard(l.data!!.obj("a")) }
            }
        }
    }
    fix?.let { r -> FixDialog(r, { fix = null }, done) }
    ignore?.let { lab -> IgnoreDialog(lab, { ignore = null }, done) }
}

fun tone(v: Double, warn: Double, bad: Double) = if (v >= bad) Tone.Bad else if (v >= warn) Tone.Warn else Tone.Ok

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun UpdatesCard(customer: String, machine: String, done: (String, Boolean) -> Unit) {
    val scope = rememberCoroutineScope()
    var mode by remember { mutableStateOf("Scan") }
    var scope_ by remember { mutableStateOf("Security") }
    var reboot by remember { mutableStateOf("Never") }
    var busy by remember { mutableStateOf(false) }
    TittCard(title = "Windows Update") {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(mode == "Scan", { mode = "Scan" }, { Text("Scan only") })
            FilterChip(mode == "Install", { mode = "Install" }, { Text("Install") })
        }
        if (mode == "Install") {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(scope_ == "Security", { scope_ = "Security" }, { Text("Security & critical") })
                FilterChip(scope_ == "All", { scope_ = "All" }, { Text("All (no drivers)") })
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(reboot == "Never", { reboot = "Never" }, { Text("Don't restart") })
                FilterChip(reboot == "IfRequired", { reboot = "IfRequired" }, { Text("Restart if required") })
            }
        }
        Button(enabled = !busy, onClick = {
            busy = true
            scope.launch {
                try {
                    val r = Hub.post("/update", JsonObject(mapOf("customer" to JsonPrimitive(customer), "machine" to JsonPrimitive(machine),
                        "mode" to JsonPrimitive(mode), "scope" to JsonPrimitive(if (mode == "Scan") "All" else scope_),
                        "reboot" to JsonPrimitive(if (mode == "Scan") "Never" else reboot))))
                    done(r.str("message"), true)
                } catch (e: HubError) { done(e.message ?: "Failed", false) }
                busy = false
            }
        }) { Text(if (busy) "Starting…" else "Start") }
        Muted("Progress shows under Activity below, and you get an email when it finishes.")
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RestartCard(customer: String, machine: String, blockers: List<String>, done: (String, Boolean) -> Unit) {
    val scope = rememberCoroutineScope()
    var whenAt by remember { mutableStateOf("03:00") }
    var confirm by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val name = hostOf(machine)
    TittCard(title = "Restart") {
        if (blockers.isNotEmpty()) NoticeBox("Restart currently blocked: " + blockers.joinToString("; "))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            listOf("now" to "Now (2-min warning)", "19:00" to "19:00", "22:00" to "22:00", "00:00" to "00:00", "03:00" to "03:00", "06:00" to "06:00")
                .forEach { (v, n) -> FilterChip(whenAt == v, { whenAt = v }, { Text(n) }) }
        }
        TittTextField(confirm, { confirm = it }, label = { Text("Type $name to confirm") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(enabled = !busy && confirm.trim().equals(name, ignoreCase = true),
                colors = ButtonDefaults.buttonColors(containerColor = Titt.Bad), onClick = {
                    busy = true
                    scope.launch {
                        try {
                            val r = Hub.post("/restart", JsonObject(mapOf("customer" to JsonPrimitive(customer), "machine" to JsonPrimitive(machine),
                                "when" to JsonPrimitive(whenAt), "confirm" to JsonPrimitive(confirm.trim()))))
                            confirm = ""; done(r.str("message"), true)
                        } catch (e: HubError) { done(e.message ?: "Failed", false) }
                        busy = false
                    }
                }) { Text("Restart") }
            OutlinedButton(enabled = !busy, onClick = {
                scope.launch {
                    try {
                        val r = Hub.post("/cancel-restart", JsonObject(mapOf("customer" to JsonPrimitive(customer), "machine" to JsonPrimitive(machine))))
                        done(r.str("message"), true)
                    } catch (e: HubError) { done(e.message ?: "Failed", false) }
                }
            }) { Text("Cancel pending restart") }
        }
    }
}

@Composable
private fun ActivityCard(a: JsonObject) {
    TittCard(title = "Activity") {
        val jobs = a.arr("jobs")
        jobs.forEach { j ->
            ListRow {
                Column(Modifier.weight(1f)) {
                    Text("${j.str("mode")} ${j.str("scope")}", style = MaterialTheme.typography.titleMedium)
                    Muted(j.str("step") + if (j.str("error").isNotEmpty()) " · " + j.str("error") else "")
                }
                Badge(j.str("state"), when (j.str("state")) { "done" -> Tone.Ok; "failed" -> Tone.Bad; else -> Tone.Plain })
            }
        }
        val log = a.arr("log")
        if (jobs.isEmpty() && log.isEmpty()) Empty("Nothing yet.")
        log.take(25).forEach { e ->
            Column(Modifier.padding(vertical = 4.dp)) {
                Text("${e.str("action")} ${e.str("stage")}".trim(), style = MaterialTheme.typography.titleSmall)
                Muted(listOf(e.str("time"), e.str("user"), (e.str("result").ifEmpty { e.str("step") }).take(160)).filter { it.isNotEmpty() }.joinToString(" · "))
            }
        }
    }
}
