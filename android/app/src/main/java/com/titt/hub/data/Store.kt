package com.titt.hub.data

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKeys

/** Settings and the device token, kept in Android's encrypted storage (key in the Android Keystore). */
object Store {
    private lateinit var p: SharedPreferences

    fun init(ctx: Context) {
        val key = MasterKeys.getOrCreate(MasterKeys.AES256_GCM_SPEC)
        p = EncryptedSharedPreferences.create(
            "titt", key, ctx,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    var hubUrl: String
        get() = p.getString("hub", "") ?: ""
        set(v) = p.edit().putString("hub", v).apply()
    var token: String
        get() = p.getString("token", "") ?: ""
        set(v) = p.edit().putString("token", v).apply()
    var user: String
        get() = p.getString("user", "") ?: ""
        set(v) = p.edit().putString("user", v).apply()
    /** SHA-256 of the hub's https certificate, pinned on first connect (hex, upper case, colon separated). */
    var certPin: String
        get() = p.getString("pin", "") ?: ""
        set(v) = p.edit().putString("pin", v).apply()
    var notifyOn: Boolean
        get() = p.getBoolean("notify", true)
        set(v) = p.edit().putBoolean("notify", v).apply()
    var notifyWarnings: Boolean
        get() = p.getBoolean("warn", false)
        set(v) = p.edit().putBoolean("warn", v).apply()
    var notifyResolved: Boolean
        get() = p.getBoolean("resolved", false)
        set(v) = p.edit().putBoolean("resolved", v).apply()
    /** Alerts already known to the background connection, so each one notifies once. */
    var knownAlerts: Set<String>
        get() = p.getStringSet("known", emptySet()) ?: emptySet()
        set(v) = p.edit().putStringSet("known", v).apply()
    var lastFp: String
        get() = p.getString("fp", "") ?: ""
        set(v) = p.edit().putString("fp", v).apply()
    var lastContact: Long
        get() = p.getLong("contact", 0)
        set(v) = p.edit().putLong("contact", v).apply()

    val signedIn get() = hubUrl.isNotEmpty() && token.isNotEmpty()

    fun signOut() {
        p.edit().remove("token").remove("known").remove("fp").apply()
    }
}
