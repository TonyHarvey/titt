package com.titt.hub.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.titt.hub.data.Hub
import com.titt.hub.data.HubError
import com.titt.hub.data.arr
import com.titt.hub.data.str
import com.titt.hub.data.toJson
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** Any hub page, drawn natively from the blocks the hub sends. Tabs and form results stay on this screen. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PageScreen(startPath: String, onBack: (() -> Unit)?, fallbackTitle: String = "") {
    var path by rememberSaveable(startPath) { mutableStateOf(startPath) }
    var page by remember(startPath) { mutableStateOf<JsonObject?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    var msg by remember { mutableStateOf<String?>(null) }
    var loading by remember { mutableStateOf(true) }
    var busy by remember { mutableStateOf(false) }
    var tick by remember { mutableIntStateOf(0) }
    val scope = rememberCoroutineScope()
    val list = rememberLazyListState()
    val router = LocalRouter.current

    val refresh = LocalRefresh.current
    LaunchedEffect(path, tick, refresh) {
        loading = true
        try {
            val p = Hub.get("/page", mapOf("path" to path))
            when {
                p.str("error").isNotEmpty() -> err = p.str("error")
                // a link that turned out to be a file (a set-up .cmd, a script): download it rather than show an empty page
                p.str("file") == "true" -> { router.download(path); err = null; if (page == null) onBack?.invoke() }
                else -> {
                    page = p; err = null
                    // hub 2.79.0: a page that moved on (Live check's running job) is reloaded at its new address, so a
                    // reload doesn't start the same check again
                    val moved = p.str("path")
                    if (moved.isNotEmpty() && moved != path && p.str("refresh").isNotEmpty()) path = moved
                }
            }
        } catch (e: HubError) { err = e.message }
        loading = false
    }
    // A page with something running (a disk scan, a network test, Live check, Add a customer's steps) asks to be
    // reloaded until it's done, like the web page does; "next" is where it goes once the wait is over (health test).
    val again = (page?.get("refresh") as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull() ?: 0L
    LaunchedEffect(page, again) {
        if (again > 0) {
            kotlinx.coroutines.delay(again * 1000)
            if (!busy) {
                val next = page?.str("next").orEmpty()
                if (next.startsWith("/")) path = next.substringBefore("#") else tick++
            }
        }
    }
    // Tabs and links to another tab of the same page swap in place; anything else opens a new screen.
    val local = Router(
        openPage = { h -> if (h.substringBefore("?") == path.substringBefore("?")) { msg = null; path = h } else router.openPage(h) },
        openMachine = router.openMachine, openTab = router.openTab, download = router.download, external = router.external,
        openPerf = router.openPerf)
    val submit: Submit = { action, method, fields ->
        busy = true; msg = null
        scope.launch {
            try {
                val r = Hub.post("/form", JsonObject(mapOf("action" to JsonPrimitive(action), "method" to JsonPrimitive(method), "fields" to fields.toJson())))
                if (r.str("error").isNotEmpty()) { msg = r.str("error"); err = null }
                else {
                    if (r.arr("blocks").isNotEmpty()) { page = r }
                    else if (r.str("message").isNotEmpty()) msg = r.str("message")
                    list.scrollToItem(0)
                }
            } catch (e: HubError) { msg = e.message }
            busy = false
        }
    }
    val blocks = page?.arr("blocks") ?: emptyList()
    // The page's own h1 becomes the title bar.
    val title = page?.str("title")?.ifEmpty { null } ?: fallbackTitle
    val body = blocks.filterIndexed { i, b -> !(b.str("t") == "h" && b.str("text") == title && i < 2) }

    androidx.compose.runtime.CompositionLocalProvider(LocalRouter provides local) {
        Column(Modifier.fillMaxSize()) {
            TittTopBar(title, null, onBack)
            if (busy) {
                LinearProgressIndicator(Modifier.fillMaxWidth(), color = Titt.Teal)
                Text("Working on it. Jobs on several PCs can take a few minutes; keep this screen open.",
                    style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp))
            }
            PullToRefreshBox(isRefreshing = loading && page != null, onRefresh = { tick++ }, modifier = Modifier.fillMaxSize()) {
                LazyColumn(state = list, contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxSize()) {
                    msg?.let { m -> item { Notice(m, if (m.startsWith("Failed") || m.contains("error", true) || m.contains("n't")) Tone.Bad else Tone.Ok) { msg = null } } }
                    if (err != null) item { ErrorBox(err!!) { tick++ } }
                    if (page == null && err == null) item { Loading() }
                    itemsIndexed(body) { _, b -> HubBlock(b, submit, busy) }
                }
            }
        }
    }
}
