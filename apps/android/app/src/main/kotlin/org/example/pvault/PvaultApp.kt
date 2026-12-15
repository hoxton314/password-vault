package org.example.pvault

import android.app.Activity
import android.app.Application
import android.os.Bundle
import org.example.pvault.platform.StateStore
import org.example.pvault.session.VaultSession
import java.io.File
import java.lang.ref.WeakReference

/**
 * Process-wide state: the [VaultSession], and which activity is in front (the biometric prompt and
 * the WebAuthn handoff need one). Foreground/background for D22 is counted from started activities.
 */
class PvaultApp : Application() {
    lateinit var session: VaultSession
        private set

    private var started = 0
    private var current: WeakReference<Activity>? = null

    override fun onCreate() {
        super.onCreate()
        instance = this
        session = VaultSession(this, StateStore(File(noBackupFilesDir, "pvault")))
        registerActivityLifecycleCallbacks(object : ActivityLifecycleCallbacks {
            override fun onActivityStarted(activity: Activity) {
                if (started++ == 0) session.onForeground()
            }

            override fun onActivityStopped(activity: Activity) {
                if (--started == 0 && !activity.isChangingConfigurations) session.onBackground()
            }

            override fun onActivityResumed(activity: Activity) {
                current = WeakReference(activity)
            }

            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) {
                if (current?.get() === activity) current = null
            }
        })
    }

    /** The resumed activity, for prompts. */
    fun currentActivity(): Activity? = current?.get()

    companion object {
        lateinit var instance: PvaultApp
            private set
    }
}
