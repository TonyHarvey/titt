package com.titt.hub.ui

import android.os.Build
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.titt.hub.data.Hub
import com.titt.hub.data.HubError
import com.titt.hub.data.Store
import com.titt.hub.data.str
import kotlinx.coroutines.launch

/** First run: hub address, check its certificate, then sign in with password and 2FA code. */
@Composable
fun SetupScreen(onSignedIn: () -> Unit) {
    val scope = rememberCoroutineScope()
    var step by remember { mutableStateOf(if (Store.hubUrl.isNotEmpty()) 2 else 0) }
    var url by remember { mutableStateOf(Store.hubUrl.ifEmpty { "https://" }) }
    var fp by remember { mutableStateOf<String?>(null) }
    var user by remember { mutableStateOf(Store.user) }
    var pw by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var err by remember { mutableStateOf<String?>(null) }

    Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        Column(Modifier.fillMaxWidth().background(Titt.Ink).statusBarsPadding().padding(24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Logo(); Text("TITT", color = Color.White, style = MaterialTheme.typography.headlineMedium)
            }
            Text("TITT - Tony's IT Tool. Sign in to your hub.", color = Color(0xFFCBD2DC), style = MaterialTheme.typography.bodyMedium)
        }
        Column(
            Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).imePadding().padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            when (step) {
                0 -> {
                    Text("Hub address", style = MaterialTheme.typography.titleLarge)
                    Muted("The address you use for the hub in a browser, for example https://10.0.80.115:8443. Away from the office or home, connect WireGuard first.")
                    TittTextField(url, { url = it }, label = { Text("Hub address") }, singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri), modifier = Modifier.fillMaxWidth())
                    Button(enabled = !busy, modifier = Modifier.fillMaxWidth().height(50.dp), onClick = {
                        busy = true; err = null
                        scope.launch {
                            try {
                                val base = Hub.normalise(url)
                                url = base
                                fp = Hub.probeCertificate(base)
                                if (fp == null) {   // plain http: nothing to pin
                                    Hub.ping(base)
                                    Store.hubUrl = base; Store.certPin = ""; Hub.rebuild(); step = 2
                                } else step = 1
                            } catch (e: HubError) { err = e.message } catch (e: Exception) { err = e.message ?: "Can't reach the hub." }
                            busy = false
                        }
                    }) { Text(if (busy) "Checking…" else "Next") }
                }
                1 -> {
                    Text("Check the hub's certificate", style = MaterialTheme.typography.titleLarge)
                    Muted("Your hub uses its own certificate. Compare this fingerprint with the one on the hub's Settings > Hub upkeep page (HTTPS card). TITT will only ever talk to this exact certificate.")
                    Box(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceVariant, MaterialTheme.shapes.medium).padding(12.dp)) {
                        Text(fp ?: "", style = MonoStyle)
                    }
                    Button(enabled = !busy, modifier = Modifier.fillMaxWidth().height(50.dp), onClick = {
                        busy = true; err = null
                        scope.launch {
                            try {
                                Store.certPin = fp ?: ""; Hub.rebuild()
                                Hub.ping(url)
                                Store.hubUrl = url; step = 2
                            } catch (e: HubError) { Store.certPin = ""; Hub.rebuild(); err = e.message }
                            busy = false
                        }
                    }) { Text("It matches, trust it") }
                    TextButton(onClick = { step = 0 }) { Text("Back") }
                }
                else -> {
                    Text("Sign in", style = MaterialTheme.typography.titleLarge)
                    MachineName(Store.hubUrl)
                    TittTextField(user, { user = it }, label = { Text("User name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    TittTextField(pw, { pw = it }, label = { Text("Password") }, singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password), modifier = Modifier.fillMaxWidth())
                    TittTextField(code, { code = it }, label = { Text("6-digit code (if two-factor is on)") }, singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.fillMaxWidth())
                    Muted("A recovery code works too. The phone stays signed in for 30 days while you use it; you can sign it out from the hub's Signed-in devices list.")
                    Button(enabled = !busy && user.isNotBlank() && pw.isNotEmpty(), modifier = Modifier.fillMaxWidth().height(50.dp), onClick = {
                        busy = true; err = null
                        scope.launch {
                            try {
                                val r = Hub.login(Store.hubUrl, user.trim(), pw, code.trim(), "${Build.MANUFACTURER} ${Build.MODEL}")
                                Store.token = r.str("token"); Store.user = r.str("user")
                                pw = ""; code = ""
                                onSignedIn()
                            } catch (e: HubError) { err = e.message }
                            busy = false
                        }
                    }) { Text(if (busy) "Signing in…" else "Sign in") }
                    TextButton(onClick = { step = 0; Store.hubUrl = ""; Store.certPin = ""; Hub.rebuild() }) { Text("Use a different hub") }
                }
            }
            if (err != null) ErrorBox(err!!)
        }
    }
}
