package com.titt.hub.ui

import android.annotation.SuppressLint
import android.content.Intent
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.titt.hub.data.Hub
import com.titt.hub.data.HubError
import com.titt.hub.data.Store
import com.titt.hub.data.arr
import com.titt.hub.data.obj
import com.titt.hub.data.str
import com.titt.hub.push.AlertService
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

@SuppressLint("BatteryLife")
@Composable
fun MoreScreen(onSignedOut: () -> Unit) {
    val ctx = LocalContext.current
    val router = LocalRouter.current
    val scope = rememberCoroutineScope()
    val me = rememberLoader { Hub.get("/me") }
    val ign = rememberLoader { Hub.get("/ignored") }
    var notify by remember { mutableStateOf(Store.notifyOn) }
    var warn by remember { mutableStateOf(Store.notifyWarnings) }
    var resolved by remember { mutableStateOf(Store.notifyResolved) }
    var notice by remember { mutableStateOf<Pair<String, Boolean>?>(null) }
    val pm = ctx.getSystemService(PowerManager::class.java)
    var unrestricted by remember { mutableStateOf(pm.isIgnoringBatteryOptimizations(ctx.packageName)) }

    val tv = LocalTv.current
    Column(Modifier.fillMaxSize()) {
        TittTopBar("More")
        LazyColumn(contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp), modifier = Modifier.fillMaxSize()) {
            notice?.let { (t, ok) -> item { Notice(t, if (ok) Tone.Ok else Tone.Bad) { notice = null } } }
            item {
                TittCard(title = "Everything in the hub") {
                    NavRow("Ask the hub", "Questions about your networks, and basic tasks") { router.go("/chat") }
                    NavRow("Overview", "Every machine, grouped by customer") { router.go("/") }
                    NavRow("Settings", "Auto-heal, ignored alerts, customers, hub health, upkeep") { router.go("/settings") }
                    NavRow("Add a customer", "Name and where the site box goes: Proxmox, Hyper-V, Windows, NAS, or no site box") { router.go("/settings?tab=customers") }
                }
            }
            item {
                TittCard(title = "Customers") {
                    val cs = me.data?.arr("customers")
                    if (cs == null && me.error == null) Loading()
                    cs?.forEach { c ->
                        // hub 2.52.1: "domain" is false at a workgroup (home), which has no Active Directory
                        val ad = if (c.str("domain") != "false") "AD, " else ""
                        NavRow(c.str("label"), "Network map, patch nights, security, PCs, firewall, remote access, agents, ${ad}reports") { router.go("/customer?c=" + android.net.Uri.encode(c.str("id"))) }
                    }
                }
            }
            if (!tv) item {
                TittCard(title = "Notifications") {
                    SwitchRow("Alerts on this phone", "TITT keeps a connection to the hub open and shows alerts as notifications.", notify) {
                        notify = it; Store.notifyOn = it
                        if (it) AlertService.start(ctx) else AlertService.stop(ctx)
                    }
                    if (notify) {
                        SwitchRow("Warnings too", "Off: only critical alerts. On: warnings as well, quietly.", warn) { warn = it; Store.notifyWarnings = it }
                        SwitchRow("When an alert clears", "A quiet notification when a problem goes away.", resolved) { resolved = it; Store.notifyResolved = it }
                        if (!unrestricted) {
                            Muted("Android may pause the connection to save battery, so alerts arrive late. Let TITT run in the background:")
                            OutlinedButton(onClick = {
                                ctx.startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:" + ctx.packageName)))
                                unrestricted = true
                            }) { Text("Allow background use") }
                        }
                        val last = Store.lastContact
                        Muted(if (last == 0L) "Not connected to the hub yet." else "Last heard from the hub " + agoSecs(System.currentTimeMillis() / 1000 - last / 1000) + ".")
                        Muted("Away from the office or home the phone needs WireGuard connected to reach the hub.")
                    }
                }
            }
            item {
                TittCard(title = "Ignored alerts") {
                    if (ign.error != null) ErrorBox(ign.error, ign.reload)
                    val list = ign.data?.arr("ignored")
                    if (list == null && ign.error == null) Loading()
                    if (list != null && list.isEmpty()) Empty("Nothing is being ignored.")
                    list?.forEachIndexed { i, s ->
                        if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        val m = s.obj("matchers")
                        ListRow {
                            Column(Modifier.weight(1f)) {
                                Text(m.str("alertname").ifEmpty { "Alert" }, style = MaterialTheme.typography.titleMedium)
                                MachineName(hostOf(m.str("instance")).ifEmpty { m.str("customer").ifEmpty { "all machines" } })
                                Muted("until " + s.str("ends_uk").ifEmpty { s.str("ends").take(16).replace('T', ' ') + " UTC" } + (if (s.str("comment").isNotEmpty()) " · " + s.str("comment") else ""))
                            }
                            TextButton(onClick = {
                                scope.launch {
                                    try {
                                        val r = Hub.post("/unignore", JsonObject(mapOf("id" to JsonPrimitive(s.str("id")))))
                                        notice = r.str("message") to true; ign.reload()
                                    } catch (e: HubError) { notice = (e.message ?: "Failed") to false }
                                }
                            }) { Text("Stop ignoring") }
                        }
                    }
                }
            }
            item {
                TittCard(title = "Hub") {
                    MachineName(Store.hubUrl)
                    val d = me.data
                    if (d != null) Muted("Hub ${d.str("hub_version")} · agent ${d.str("agent_version")} · signed in as ${d.str("user")}")
                    if (me.error != null) ErrorBox(me.error, me.reload)
                    Muted("TITT for Android " + ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName)
                    OutlinedButton(onClick = {
                        scope.launch {
                            try { Hub.post("/logout") } catch (_: HubError) { }
                            AlertService.stop(ctx)
                            Store.signOut()
                            onSignedOut()
                        }
                    }) { Text("Sign out") }
                }
            }
        }
    }
}

@Composable
private fun SwitchRow(title: String, sub: String, on: Boolean, onChange: (Boolean) -> Unit) {
    ListRow(onClick = { onChange(!on) }) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Muted(sub)
        }
        Switch(checked = on, onCheckedChange = onChange, colors = SwitchDefaults.colors(checkedTrackColor = Titt.Teal))
    }
}

@Composable
fun NavRow(title: String, sub: String, onClick: () -> Unit) {
    ListRow(onClick = onClick) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            if (sub.isNotEmpty()) Muted(sub)
        }
        androidx.compose.material3.Icon(androidx.compose.material.icons.Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
