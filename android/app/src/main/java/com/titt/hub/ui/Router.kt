package com.titt.hub.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.ContentValues
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.MediaStore
import android.widget.Toast
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.core.content.FileProvider
import com.titt.hub.data.Hub
import com.titt.hub.data.HubError
import java.io.File

/** Where a link on a hub page goes: a native screen, another hub page, a download or the browser. */
class Router(
    val openPage: (String) -> Unit,
    val openMachine: (String, String) -> Unit,
    val openTab: (String) -> Unit,
    val download: (String) -> Unit,
    val external: (String) -> Unit,
    val openPerf: ((String, String) -> Unit)? = null,
) {
    fun go(href: String) {
        val h = href.substringBefore("#")
        if (h.isEmpty()) return
        if (h.startsWith("http://") || h.startsWith("https://") || h.startsWith("mailto:")) return external(h)
        if (!h.startsWith("/")) return
        val path = h.substringBefore("?")
        val q = queryOf(h)
        when {
            path == "/today" -> openTab("today")
            // Grafana (hub 2.62.0) is a web app of its own: open it in the browser, where the hub signs you in
            path.startsWith("/grafana") -> external(com.titt.hub.data.Store.hubUrl + h)
            path == "/machine" && q["tab"] == "perf" && q["rec"] == null && q["m"]?.contains("|") == true && openPerf != null ->
                q["m"]!!.let { openPerf.invoke(it.substringBefore("|"), it.substringAfter("|")) }
            path == "/machine" && q["m"]?.contains("|") == true && (q["tab"] ?: "health") == "health" && q["live"] == null && q["w"] == null && q["full"] == null ->
                q["m"]!!.let { openMachine(it.substringBefore("|"), it.substringAfter("|")) }
            FILES.any { h.startsWith(it) } -> download(h)
            else -> openPage(h)
        }
    }

    companion object {
        val FILES = listOf("/reports/file", "/docs.md", "/docs.html", "/hub.crt", "/github/agent.zip", "/onboard/", "/phone-vpn/",
            // hub 2.74-2.75: set-up files for a PC or a site; 2.66: test snapshots; 2.60: saved recording CSV
            "/site-join/", "/pc-setup/", "/snapshots/", "/wifi-gpo.ps1", "/perf-rec.csv")

        fun queryOf(h: String): Map<String, String> = h.substringAfter("?", "").split("&").filter { it.contains("=") }.associate {
            Uri.decode(it.substringBefore("=")) to Uri.decode(it.substringAfter("=").replace("+", " "))
        }

        /** Download through the API and open it in whatever app handles the file type. */
        suspend fun downloadAndOpen(ctx: Context, hubPath: String) {
            try {
                val (name, type, bytes) = Hub.download(hubPath)
                if (name.endsWith(".conf") && Build.VERSION.SDK_INT >= 29) return saveTunnel(ctx, name, bytes)
                val dir = File(ctx.cacheDir, "downloads").apply { mkdirs() }
                val f = File(dir, name.replace(Regex("[^A-Za-z0-9._-]"), "_"))
                f.writeBytes(bytes)
                val uri = FileProvider.getUriForFile(ctx, ctx.packageName + ".files", f)
                val i = Intent(Intent.ACTION_VIEW).setDataAndType(uri, type.substringBefore(";"))
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                try { ctx.startActivity(Intent.createChooser(i, name).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                catch (e: ActivityNotFoundException) { Toast.makeText(ctx, "No app on this phone opens $name", Toast.LENGTH_LONG).show() }
            } catch (e: HubError) {
                Toast.makeText(ctx, e.message, Toast.LENGTH_LONG).show()
            }
        }

        /** A WireGuard tunnel file: save it to Downloads and open the WireGuard app, where + > Import from file picks it up. */
        private fun saveTunnel(ctx: Context, name: String, bytes: ByteArray) {
            if (Build.VERSION.SDK_INT < 29) return
            val v = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, name)
                put(MediaStore.Downloads.MIME_TYPE, "application/octet-stream")
            }
            val uri = ctx.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v)
            if (uri == null) { Toast.makeText(ctx, "Couldn't save $name to Downloads", Toast.LENGTH_LONG).show(); return }
            ctx.contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
            val wg = ctx.packageManager.getLaunchIntentForPackage("com.wireguard.android")
            if (wg == null) {
                Toast.makeText(ctx, "Saved $name to Downloads. Install the WireGuard app, then tap + > Import from file.", Toast.LENGTH_LONG).show()
                external("https://play.google.com/store/apps/details?id=com.wireguard.android", ctx)
            } else {
                Toast.makeText(ctx, "Saved $name to Downloads. In WireGuard tap + > Import from file and pick it.", Toast.LENGTH_LONG).show()
                ctx.startActivity(wg.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }
        }

        private fun external(url: String, ctx: Context) {
            try { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
            catch (e: ActivityNotFoundException) { }
        }
    }
}

val LocalRouter = staticCompositionLocalOf<Router> { error("no router") }
