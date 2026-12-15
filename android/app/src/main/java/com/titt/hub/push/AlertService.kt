package com.titt.hub.push

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.ServiceCompat
import com.titt.hub.MainActivity
import com.titt.hub.R
import com.titt.hub.TittApp
import com.titt.hub.data.Hub
import com.titt.hub.data.HubError
import com.titt.hub.data.Store
import com.titt.hub.data.arr
import com.titt.hub.data.obj
import com.titt.hub.data.str
import com.titt.hub.data.toStringMap
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonObject

/**
 * Keeps a long-poll connection to the hub (/api/v1/events) and turns new alerts into Android notifications.
 * The hub holds each request for up to 50 seconds and answers as soon as the firing alerts change, so alerts
 * arrive within a few seconds while the phone can reach the hub, without any Google push service.
 */
class AlertService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var loop: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!Store.signedIn || !Store.notifyOn) { stopSelf(); return START_NOT_STICKY }
        val n = status("Watching your hub for alerts")
        if (Build.VERSION.SDK_INT >= 34) {
            ServiceCompat.startForeground(this, ID_SERVICE, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else startForeground(ID_SERVICE, n)
        if (loop?.isActive != true) loop = scope.launch { run() }
        return START_STICKY
    }

    override fun onDestroy() {
        scope.coroutineContext[Job]?.cancel()
        super.onDestroy()
    }

    private suspend fun run() {
        var backoff = 5_000L
        var offline = false
        while (scope.isActive && Store.signedIn && Store.notifyOn) {
            try {
                val r = Hub.get("/events", mapOf("fp" to Store.lastFp), long = true)
                Store.lastContact = System.currentTimeMillis()
                if (offline) { offline = false; update("Watching your hub for alerts") }
                handle(r)
                Store.lastFp = r.str("fp")
                backoff = 5_000L
            } catch (e: HubError) {
                if (e.code == 401) { update("Signed out of the hub. Open TITT to sign in again."); stopSelf(); return }
                if (!offline) { offline = true; update("Can't reach the hub right now. Retrying.") }
                delay(backoff)
                backoff = (backoff * 2).coerceAtMost(5 * 60_000L)
            }
        }
    }

    private fun handle(r: JsonObject) {
        val alerts = r.arr("alerts")
        val now = alerts.associateBy { it.str("fp") }
        val known = Store.knownAlerts
        val first = known.isEmpty() && Store.lastFp.isEmpty()
        if (!first) {
            for ((fp, a) in now) if (fp !in known) notifyAlert(a)
            if (Store.notifyResolved) for (fp in known) if (fp !in now) notifyResolved(fp)
        }
        Store.knownAlerts = now.keys
        // remember names so a "resolved" notification can say what cleared
        val p = getSharedPreferences("names", MODE_PRIVATE).edit()
        now.forEach { (fp, a) -> p.putString(fp, a.str("summary") + "|" + a.str("customer") + "|" + a.str("machine")) }
        p.apply()
    }

    private fun canPost() = NotificationManagerCompat.from(this).areNotificationsEnabled()

    private fun open(c: String, m: String, req: Int): PendingIntent {
        val i = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        if (m.isNotEmpty()) i.putExtra(MainActivity.EXTRA_CUSTOMER, c).putExtra(MainActivity.EXTRA_MACHINE, m)
        return PendingIntent.getActivity(this, req, i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    private fun notifyAlert(a: JsonObject) {
        val sev = a.str("severity")
        if (sev != "critical" && !Store.notifyWarnings) return
        if (!canPost()) return
        val fp = a.str("fp")
        val c = a.str("customer"); val m = a.str("machine")
        val where = listOf(c, m.substringBefore(":")).filter { it.isNotEmpty() }.joinToString(" · ")
        val id = fp.hashCode()
        val b = NotificationCompat.Builder(this, if (sev == "critical") TittApp.CH_CRITICAL else TittApp.CH_WARNING)
            .setSmallIcon(R.drawable.ic_notification)
            .setColor(0xFF14B8A6.toInt())
            .setContentTitle(a.str("summary").ifEmpty { a.str("name") })
            .setContentText("$where · ${a.str("name")}")
            .setStyle(NotificationCompat.BigTextStyle().bigText("$where · ${a.str("name")}\n${a.str("description")}".trim()))
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setPriority(if (sev == "critical") NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
            .setContentIntent(open(c, m, id))
            .setAutoCancel(true)
        val fix = a.obj("fix")
        if (fix.str("fix").isNotEmpty() && m.isNotEmpty())
            b.addAction(0, "Fix", open(c, m, id + 1))     // opens the machine, where the fix is confirmed
        b.addAction(0, "Ignore 1 day", ActionReceiver.ignoreIntent(this, a.obj("labels").toStringMap(), id))
        try { NotificationManagerCompat.from(this).notify(id, b.build()) } catch (_: SecurityException) { }
    }

    private fun notifyResolved(fp: String) {
        if (!canPost()) return
        val name = getSharedPreferences("names", MODE_PRIVATE).getString(fp, null) ?: return
        val (summary, c, m) = (name.split("|") + listOf("", "", "")).take(3)
        NotificationManagerCompat.from(this).cancel(fp.hashCode())
        val b = NotificationCompat.Builder(this, TittApp.CH_RESOLVED)
            .setSmallIcon(R.drawable.ic_notification).setColor(0xFF14B8A6.toInt())
            .setContentTitle("Cleared: $summary")
            .setContentText(listOf(c, m.substringBefore(":")).filter { it.isNotEmpty() }.joinToString(" · "))
            .setContentIntent(open(c, m, fp.hashCode() + 2)).setAutoCancel(true)
        try { NotificationManagerCompat.from(this).notify(fp.hashCode() + 2, b.build()) } catch (_: SecurityException) { }
    }

    private fun status(text: String): Notification =
        NotificationCompat.Builder(this, TittApp.CH_SERVICE)
            .setSmallIcon(R.drawable.ic_notification).setColor(0xFF14B8A6.toInt())
            .setContentTitle("TITT").setContentText(text).setOngoing(true).setSilent(true)
            .setContentIntent(open("", "", 0)).build()

    private fun update(text: String) {
        try { getSystemService(NotificationManager::class.java).notify(ID_SERVICE, status(text)) } catch (_: SecurityException) { }
    }

    companion object {
        private const val ID_SERVICE = 1

        fun start(ctx: Context) {
            if (!Store.signedIn || !Store.notifyOn) return
            try {
                androidx.core.content.ContextCompat.startForegroundService(ctx, Intent(ctx, AlertService::class.java))
            } catch (_: Exception) { }   // Android may refuse a start from the background; the next app open retries
        }

        fun stop(ctx: Context) {
            ctx.stopService(Intent(ctx, AlertService::class.java))
        }
    }
}
