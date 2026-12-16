package com.titt.hub.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import com.titt.hub.data.Hub
import com.titt.hub.data.HubError
import com.titt.hub.data.str
import com.titt.hub.data.toJson
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** A fix to run on a machine. params holds what's already known (e.g. the volume from the alert). */
data class FixRequest(val customer: String, val machine: String, val fix: String, val title: String,
                      val params: Map<String, String> = emptyMap(), val needs: List<String> = emptyList())

private val PARAM_LABELS = mapOf(
    "service" to "Service name", "volume" to "Drive (e.g. C:)", "vm" to "VM name", "process" to "Program (exe name)",
    "member" to "Account", "package" to "Program to install", "account" to "User name", "nic" to "Network adapter",
    "program" to "Program", "profile" to "Firewall profile (Domain, Private or Public)", "checkpoint" to "Checkpoint",
    "confirm" to "Type the machine name to confirm"
)

/** Confirm sheet for a fix: what it does, the script it runs (on request), then Run. onDone gets the hub's answer. */
@Composable
fun FixDialog(req: FixRequest, onDismiss: () -> Unit, onDone: (String, Boolean) -> Unit) {
    val scope = rememberCoroutineScope()
    val values = remember(req) { mutableStateMapOf<String, String>().apply { putAll(req.params) } }
    var desc by remember(req) { mutableStateOf("") }
    var script by remember(req) { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var err by remember { mutableStateOf<String?>(null) }
    val missing = req.needs.filter { values[it].isNullOrBlank() }
    LaunchedEffect(req) {
        try {
            desc = Hub.get("/fix/preview", mapOf("fix" to req.fix, "params" to values.toMap().toJson().toString())).str("description")
        } catch (_: Exception) { }
    }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(req.title, style = MaterialTheme.typography.titleLarge) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                MachineName(hostOf(req.machine) + " · " + req.customer)
                if (desc.isNotEmpty()) Text(desc, style = MaterialTheme.typography.bodyMedium)
                for (k in req.needs) {
                    TittTextField(values[k] ?: "", { values[k] = it }, label = { Text(PARAM_LABELS[k] ?: k) }, singleLine = true,
                        keyboardOptions = KeyboardOptions(capitalization = if (k == "confirm") KeyboardCapitalization.Characters else KeyboardCapitalization.None),
                        modifier = Modifier.fillMaxWidth())
                }
                if (script == null) TextButton(onClick = {
                    scope.launch {
                        script = try {
                            Hub.get("/fix/preview", mapOf("fix" to req.fix, "params" to values.toMap().toJson().toString())).str("script")
                        } catch (e: HubError) { "Couldn't load it: ${e.message}" }
                    }
                }) { Text("Show what it runs") }
                else Text(script!!, style = MonoStyle, modifier = Modifier.heightIn(max = 220.dp).verticalScroll(rememberScrollState())
                    .horizontalScroll(rememberScrollState()))
                if (err != null) Text(err!!, color = toneColors(Tone.Bad).first, style = MaterialTheme.typography.bodyMedium)
            }
        },
        confirmButton = {
            Button(enabled = !busy && missing.isEmpty(), onClick = {
                busy = true; err = null
                scope.launch {
                    try {
                        val body = JsonObject(mapOf("customer" to JsonPrimitive(req.customer), "machine" to JsonPrimitive(req.machine),
                            "fix" to JsonPrimitive(req.fix), "params" to values.toMap().toJson()))
                        val r = Hub.post("/fix", body)
                        onDone(r.str("message"), true)
                    } catch (e: HubError) {
                        err = e.message; busy = false
                    }
                }
            }, colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary)) { Text(if (busy) "Running…" else "Run fix") }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text("Cancel") } }
    )
}

private val DURATIONS = listOf(1 to "1 hour", 4 to "4 hours", 24 to "1 day", 72 to "3 days", 168 to "1 week", 720 to "30 days")

/** Ignore (silence) an alert for a while. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun IgnoreDialog(labels: Map<String, String>, onDismiss: () -> Unit, onDone: (String, Boolean) -> Unit) {
    val scope = rememberCoroutineScope()
    var hours by remember { mutableIntStateOf(24) }
    var comment by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var err by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text("Ignore ${labels["alertname"] ?: "alert"}", style = MaterialTheme.typography.titleLarge) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                MachineName(hostOf(labels["instance"] ?: "all machines"))
                Muted("No alerts, emails or notifications for it until then. It comes back by itself.")
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    DURATIONS.forEach { (h, name) -> FilterChip(selected = hours == h, onClick = { hours = h }, label = { Text(name) }) }
                }
                TittTextField(comment, { comment = it }, label = { Text("Why (optional)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                if (err != null) Text(err!!, color = toneColors(Tone.Bad).first)
            }
        },
        confirmButton = {
            Button(enabled = !busy, onClick = {
                busy = true
                scope.launch {
                    try {
                        val r = Hub.post("/ignore", JsonObject(mapOf("labels" to labels.toJson(), "hours" to JsonPrimitive(hours),
                            "comment" to JsonPrimitive(comment))))
                        onDone(r.str("message"), true)
                    } catch (e: HubError) { err = e.message; busy = false }
                }
            }) { Text("Ignore") }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text("Cancel") } }
    )
}
