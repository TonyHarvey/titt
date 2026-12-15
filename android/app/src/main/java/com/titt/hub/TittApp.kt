package com.titt.hub

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import com.titt.hub.data.Hub
import com.titt.hub.data.Store

class TittApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Store.init(this)
        Hub.init()
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH_CRITICAL, "Critical alerts", NotificationManager.IMPORTANCE_HIGH).apply {
            description = "Machines down, disks full and other critical problems"
        })
        nm.createNotificationChannel(NotificationChannel(CH_WARNING, "Warnings", NotificationManager.IMPORTANCE_DEFAULT).apply {
            description = "Problems that need a look but aren't urgent"
        })
        nm.createNotificationChannel(NotificationChannel(CH_RESOLVED, "Resolved", NotificationManager.IMPORTANCE_LOW).apply {
            description = "An alert that cleared"
        })
        nm.createNotificationChannel(NotificationChannel(CH_SERVICE, "Connection to the hub", NotificationManager.IMPORTANCE_MIN).apply {
            description = "Shown while TITT keeps its connection to the hub open for alerts"
        })
    }

    companion object {
        const val CH_CRITICAL = "critical"
        const val CH_WARNING = "warning"
        const val CH_RESOLVED = "resolved"
        const val CH_SERVICE = "service"
    }
}
