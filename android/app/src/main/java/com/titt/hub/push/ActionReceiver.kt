package com.titt.hub.push

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.widget.Toast
import androidx.core.app.NotificationManagerCompat
import com.titt.hub.data.Hub
import com.titt.hub.data.HubError
import com.titt.hub.data.toJson
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.json.JSONObject

/** "Ignore 1 day" on an alert notification. */
class ActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val labels = try {
            val j = JSONObject(intent.getStringExtra(EXTRA_LABELS) ?: "{}")
            j.keys().asSequence().associateWith { j.getString(it) }
        } catch (e: Exception) { emptyMap() }
        val id = intent.getIntExtra(EXTRA_ID, 0)
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            val msg = try {
                Hub.post("/ignore", JsonObject(mapOf("labels" to labels.toJson(), "hours" to JsonPrimitive(24),
                    "comment" to JsonPrimitive("Ignored from the phone notification"))))
                NotificationManagerCompat.from(context).cancel(id)
                "Ignoring it for a day."
            } catch (e: HubError) { "Couldn't ignore it: ${e.message}" }
            withContext(Dispatchers.Main) { Toast.makeText(context, msg, Toast.LENGTH_SHORT).show() }
            pending.finish()
        }
    }

    companion object {
        private const val EXTRA_LABELS = "labels"
        private const val EXTRA_ID = "id"

        fun ignoreIntent(ctx: Context, labels: Map<String, String>, id: Int): PendingIntent {
            val i = Intent(ctx, ActionReceiver::class.java).putExtra(EXTRA_LABELS, JSONObject(labels).toString()).putExtra(EXTRA_ID, id)
            return PendingIntent.getBroadcast(ctx, id + 3, i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        }
    }
}
