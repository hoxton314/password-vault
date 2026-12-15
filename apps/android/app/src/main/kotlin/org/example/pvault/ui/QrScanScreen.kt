package org.example.pvault.ui

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.SurfaceTexture
import android.net.Uri
import android.provider.Settings
import android.view.TextureView
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import org.example.pvault.platform.QrCamera
import org.example.pvault.session.CameraAccess
import org.example.pvault.session.OtpQr

/** The scanner's way out to the editor's own field (coordinator 2026-11-18: same label as iOS). */
const val TYPE_OTP_INSTEAD = "Type the otpauth:// link instead"

/**
 * "Scan one-time code QR" (M-Android Item editor; PLAN §4 "QR scan on mobile"). Asks for the camera
 * only here, with a rationale; denied → how to allow it in Settings. A usable code ([OtpQr.classify],
 * the core's otpauth parsing) goes to [onScanned] once, and the camera is already released then;
 * anything else shows why, never the content. The window keeps `FLAG_SECURE` (MainActivity) and
 * the D22 lock (locking replaces the vault screens, which closes the camera).
 */
@Composable
fun QrScanScreen(runner: UiRunner, onClose: () -> Unit, onTypeInstead: () -> Unit, onScanned: (String) -> Unit) {
    val context = LocalContext.current
    val activity = remember(context) { context.findActivity() }
    fun granted() = context.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
    var isGranted by remember { mutableStateOf(granted()) }
    var askedAndDenied by remember { mutableStateOf(false) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        isGranted = ok
        askedAndDenied = !ok
    }
    // Back from the system settings: the permission may have changed.
    OnResume { isGranted = granted() }
    BackHandler(onBack = onClose)

    val access = CameraAccess.of(
        isGranted, askedAndDenied,
        activity?.shouldShowRequestPermissionRationale(Manifest.permission.CAMERA) == true,
    )
    Screen(
        "Scan one-time code QR", runner, onBack = onClose, backIcon = PvIcon.Close, backLabel = "Close",
        scroll = access != CameraAccess.GRANTED,
    ) {
        when (access) {
            CameraAccess.GRANTED -> {
                Viewfinder(onScanned, Modifier.weight(1f, fill = false))
                Muted("Point the camera at the setup QR code. It fills the one-time code field; nothing is saved until you tap Save.")
                TextAction(TYPE_OTP_INSTEAD, onTypeInstead)
            }
            CameraAccess.ASK -> {
                Lead("Password Vault needs the camera to read a one-time-code QR code. Nothing is saved or sent.")
                BottomActions {
                    PrimaryButton("Allow camera", { launcher.launch(Manifest.permission.CAMERA) }, Modifier.fillMaxWidth())
                    TextAction(TYPE_OTP_INSTEAD, onTypeInstead, Modifier.fillMaxWidth())
                }
            }
            CameraAccess.BLOCKED -> {
                Lead("Camera access is off for Password Vault, so it can't scan. To allow it:")
                NumberedSteps(listOf("Open the app's settings", "Permissions → Camera", "Allow only while using the app"))
                BottomActions {
                    PrimaryButton("Open app settings", {
                        runCatching {
                            context.startActivity(
                                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", context.packageName, null)),
                            )
                        }
                    }, Modifier.fillMaxWidth())
                    // Dismissing Android's prompt also reads as "blocked": asking again stays possible.
                    SecondaryButton("Ask again", { launcher.launch(Manifest.permission.CAMERA) }, Modifier.fillMaxWidth())
                    TextAction(TYPE_OTP_INSTEAD, onTypeInstead, Modifier.fillMaxWidth())
                }
            }
        }
    }
}

/** The camera preview with a frame; the camera runs while this is shown and the app is in the foreground. */
@Composable
private fun Viewfinder(onScanned: (String) -> Unit, modifier: Modifier) {
    val context = LocalContext.current
    val owner = LocalLifecycleOwner.current
    val scanned by rememberUpdatedState(onScanned)
    var message by remember { mutableStateOf<String?>(null) }
    val camera = remember {
        QrCamera(
            context.applicationContext,
            onOutcome = { o ->
                when (o) {
                    is OtpQr.Outcome.Accept -> scanned(o.uri)
                    is OtpQr.Outcome.Reject -> message = o.message
                }
            },
            onError = { message = CAMERA_FAILED },
        )
    }
    val choice = remember { camera.choose() }
    // Plain holders, not state: the lifecycle observer acts on the camera directly, because Compose
    // doesn't recompose while the app is stopped (an effect keyed on "foreground" would never run).
    val texture = remember { arrayOfNulls<SurfaceTexture>(1) }
    fun sync() {
        val t = texture[0]
        if (t != null && choice != null && owner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) camera.start(t, choice)
        else camera.stop()
    }
    // Background (ON_STOP) closes the camera; back in the foreground it opens again. Leaving closes it.
    DisposableEffect(owner) {
        val o = LifecycleEventObserver { _, e ->
            when (e) {
                Lifecycle.Event.ON_START -> sync()
                Lifecycle.Event.ON_STOP -> camera.stop()
                else -> {}
            }
        }
        owner.lifecycle.addObserver(o)
        onDispose {
            owner.lifecycle.removeObserver(o)
            camera.stop()
        }
    }

    if (choice == null) {
        Banner(Glyph.Attention, "This device has no camera that can scan.")
        return
    }
    // Keyed on the configuration so a rotation re-measures (the activity handles orientation changes itself).
    val view = LocalView.current
    val rotation = remember(LocalConfiguration.current) { view.display?.rotation ?: 0 }
    Box(
        modifier.aspectRatio(QrCamera.aspect(choice, rotation)).clip(RoundedCornerShape(16.dp)).background(Tokens.sunken)
            .semantics { contentDescription = "Camera preview" },
        contentAlignment = Alignment.Center,
    ) {
        AndroidView(
            factory = { ctx ->
                TextureView(ctx).apply {
                    surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                        override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) {
                            QrCamera.applyTransform(this@apply, choice)
                            texture[0] = st
                            sync()
                        }
                        override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) =
                            QrCamera.applyTransform(this@apply, choice)
                        override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
                            texture[0] = null
                            camera.stop() // closes the camera before the surface goes
                            return true
                        }
                        override fun onSurfaceTextureUpdated(st: SurfaceTexture) {}
                    }
                    addOnLayoutChangeListener { v, _, _, _, _, _, _, _, _ -> QrCamera.applyTransform(v as TextureView, choice) }
                }
            },
            modifier = Modifier.fillMaxSize(),
        )
        Box(Modifier.fillMaxWidth(0.62f).aspectRatio(1f).border(2.dp, Tokens.accent, RoundedCornerShape(12.dp)))
    }
    message?.let { Banner(Glyph.Attention, it) }
}

private const val CAMERA_FAILED = "The camera couldn't start or was taken by another app. Close this screen and try again, or type the link."

private tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}
