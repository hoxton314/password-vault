package org.example.pvault.platform

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.graphics.Matrix
import android.graphics.RectF
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CameraMetadata
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.SystemClock
import android.view.Surface
import android.view.TextureView
import org.example.pvault.session.OtpQr
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import kotlin.math.abs
import kotlin.math.max

/**
 * The one-time-code QR scanner's camera, on the platform Camera2 API (no CameraX, no ML Kit / Play
 * services: CameraX would add ~20 artifacts, ZXing core decodes). A preview on a [TextureView] plus
 * a small YUV [ImageReader] whose Y plane goes to [OtpQr.decode].
 *
 * The decoded text is a secret: it is never logged, stored or shown; only [OtpQr.classify]'s
 * outcome leaves this class. No frame is kept: each frame's Y plane is copied into one reused buffer
 * that is zeroed after every decode and on release, and the [ImageReader]'s own buffers go with it.
 * Everything (session, device, reader, preview surface, thread) is released as soon as one usable
 * code is read, on [stop] (leaving the screen, the app going to the background) and on any error.
 */
class QrCamera(
    private val context: Context,
    /** Main thread: a usable code ([OtpQr.Outcome.Accept], the camera is already released) or a rejection. */
    private val onOutcome: (OtpQr.Outcome) -> Unit,
    /** Main thread: the camera failed or was taken away; it is released. */
    private val onError: () -> Unit,
) {
    /** The camera and stream size this scanner uses. */
    data class Choice(val cameraId: String, val width: Int, val height: Int, val sensorOrientation: Int, val afMode: Int?)

    private val main = Handler(Looper.getMainLooper())
    private var run: Run? = null

    /** Main thread. Set once a usable code was delivered: the scanner never starts again (its screen closes). */
    private var done = false

    /** The back camera (else any) and a YUV/preview size near 1280×720, or `null` if there is none. */
    fun choose(): Choice? = try {
        val m = context.getSystemService(CameraManager::class.java) ?: return null
        val ids = m.cameraIdList.map { it to m.getCameraCharacteristics(it) }
        val rank = { c: CameraCharacteristics ->
            when (c.get(CameraCharacteristics.LENS_FACING)) {
                CameraMetadata.LENS_FACING_BACK -> 0
                CameraMetadata.LENS_FACING_EXTERNAL -> 1
                else -> 2
            }
        }
        ids.sortedBy { rank(it.second) }.firstNotNullOfOrNull { (id, c) ->
            val map = c.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP) ?: return@firstNotNullOfOrNull null
            val yuv = map.getOutputSizes(ImageFormat.YUV_420_888)?.map { it.width to it.height }.orEmpty()
            val preview = map.getOutputSizes(SurfaceTexture::class.java)?.map { it.width to it.height }.orEmpty().toSet()
            val size = pickSize(yuv.filter { it in preview }) ?: return@firstNotNullOfOrNull null
            val af = c.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES)?.toList().orEmpty()
            val afMode = listOf(
                CameraMetadata.CONTROL_AF_MODE_CONTINUOUS_PICTURE,
                CameraMetadata.CONTROL_AF_MODE_CONTINUOUS_VIDEO,
            ).firstOrNull { it in af }
            Choice(id, size.first, size.second, c.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90, afMode)
        }
    } catch (_: Exception) {
        null // CameraAccessException, a camera in use by policy, …
    }

    /** Starts the preview on [texture] and the decoding. Main thread; no-op while running or after a read. */
    fun start(texture: SurfaceTexture, choice: Choice) {
        if (run != null || done) return
        if (context.checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            main.post(onError)
            return
        }
        run = Run(texture, choice).also { it.open() }
    }

    /** Releases everything (waits up to 1 s for the camera thread). Main thread; idempotent. */
    fun stop() {
        val r = run ?: return
        run = null
        r.shutdown()
    }

    /** One camera session: its own thread, so a stop and a later start never share state. */
    private inner class Run(texture: SurfaceTexture, private val choice: Choice) {
        private val thread = HandlerThread("pvault-qr").apply { start() }
        private val handler = Handler(thread.looper)
        private val executor = Executor { handler.post(it) }
        private val preview: Surface
        private val reader = ImageReader.newInstance(choice.width, choice.height, ImageFormat.YUV_420_888, 2)
        private var luma: ByteArray? = ByteArray(choice.width * choice.height)
        private var device: CameraDevice? = null
        private var session: CameraCaptureSession? = null
        private var pauseUntil = 0L
        private var released = false

        /** `openCamera` was called and its callback hasn't come yet: the thread must stay until it does. */
        private var opening = false

        @Volatile var live = true

        init {
            texture.setDefaultBufferSize(choice.width, choice.height)
            preview = Surface(texture)
            reader.setOnImageAvailableListener({ frame(it) }, handler)
        }

        fun open() = handler.post {
            if (!live || released) { release(); return@post }
            try {
                val m = context.getSystemService(CameraManager::class.java)
                if (context.checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
                    fail(); return@post
                }
                opening = true
                m.openCamera(choice.cameraId, executor, object : CameraDevice.StateCallback() {
                    override fun onOpened(camera: CameraDevice) {
                        if (opened(camera)) {
                            try { configure(camera) } catch (_: Exception) { fail() } // CameraAccessException, …
                        }
                    }
                    override fun onDisconnected(camera: CameraDevice) { if (opened(camera)) fail() }
                    override fun onError(camera: CameraDevice, error: Int) { if (opened(camera)) fail() }
                })
            } catch (_: Exception) {
                opening = false
                fail()
            }
        }

        /**
         * The open's callback arrived. A stop that came while the camera was opening closes the
         * device now (and lets the thread end); `true` = still live, go on.
         */
        private fun opened(camera: CameraDevice): Boolean {
            opening = false
            device = camera
            if (released) {
                runCatching { camera.close() }
                device = null
                thread.quitSafely()
                return false
            }
            if (!live) { release(); return false }
            return true
        }

        private fun configure(camera: CameraDevice) {
            val outputs = listOf(OutputConfiguration(preview), OutputConfiguration(reader.surface))
            camera.createCaptureSession(SessionConfiguration(SessionConfiguration.SESSION_REGULAR, outputs, executor,
                object : CameraCaptureSession.StateCallback() {
                    override fun onConfigured(s: CameraCaptureSession) {
                        if (released || !live) { runCatching { s.close() }; release(); return }
                        session = s
                        try {
                            val req = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                                addTarget(preview)
                                addTarget(reader.surface)
                                choice.afMode?.let { set(CaptureRequest.CONTROL_AF_MODE, it) }
                            }
                            s.setRepeatingRequest(req.build(), null, handler)
                        } catch (_: Exception) {
                            fail()
                        }
                    }
                    override fun onConfigureFailed(s: CameraCaptureSession) { runCatching { s.close() }; fail() }
                }))
        }

        /** Camera thread: copy the Y plane, give the frame back at once, decode, decide. */
        private fun frame(r: ImageReader) {
            val img = (try { r.acquireLatestImage() } catch (_: Exception) { null }) ?: return
            val buf = luma
            val w = choice.width
            val h = choice.height
            try {
                if (!live || buf == null || SystemClock.elapsedRealtime() < pauseUntil) return
                if (img.width != w || img.height != h) return
                val plane = img.planes[0] // Y: pixel stride 1 in YUV_420_888
                val src = plane.buffer
                val stride = plane.rowStride
                if (stride == w) {
                    src.get(buf, 0, w * h)
                } else {
                    for (row in 0 until h) { src.position(row * stride); src.get(buf, row * w, w) }
                }
            } finally {
                img.close()
            }
            val outcome = try {
                OtpQr.decode(buf, w, h)?.let { if (live) OtpQr.classify(it) else null }
            } catch (_: Exception) {
                buf.fill(0)
                fail() // a decoder bug on an odd frame: stop cleanly rather than crash the thread
                return
            }
            buf.fill(0)
            when (outcome) {
                null -> {}
                is OtpQr.Outcome.Accept -> {
                    live = false
                    release()
                    toMain { done = true; onOutcome(outcome) }
                }
                is OtpQr.Outcome.Reject -> {
                    // The same bad code would be read again every frame: wait before the next try.
                    pauseUntil = SystemClock.elapsedRealtime() + REJECT_PAUSE_MS
                    toMain { onOutcome(outcome) }
                }
            }
        }

        /** Runs [block] on the main thread unless this run was stopped meanwhile (Close, background). */
        private fun toMain(block: () -> Unit) {
            main.post { if (this@QrCamera.run === this@Run) block() }
        }

        private fun fail() {
            val wasLive = live
            live = false
            release()
            if (wasLive) toMain(onError)
        }

        /** Camera thread. Idempotent. */
        fun release() {
            if (released) return
            released = true
            runCatching { session?.close() }
            runCatching { device?.close() }
            runCatching { reader.close() }
            runCatching { preview.release() }
            luma?.fill(0)
            luma = null
            session = null
            device = null
            if (!opening) thread.quitSafely() // else the open's callback closes the device, then quits
        }

        /** Main thread: stop and wait (briefly) until the camera is closed. */
        fun shutdown() {
            live = false
            val latch = CountDownLatch(1)
            if (!handler.post { release(); latch.countDown() }) return // thread already gone = released
            latch.await(1, TimeUnit.SECONDS)
        }
    }

    companion object {
        private const val REJECT_PAUSE_MS = 2_000L

        /**
         * The stream size: at most 1920×1080 (the PREVIEW size class, so PRIV + YUV at this size is
         * a guaranteed stream combination on every camera level), nearest to 1280×720 by area,
         * wider first. Sizes are (width, height) as the camera lists them (landscape).
         */
        fun pickSize(sizes: List<Pair<Int, Int>>): Pair<Int, Int>? {
            val fit = sizes.filter { (w, h) -> w <= 1920 && h <= 1080 && w > 0 && h > 0 }
            val target = 1280 * 720
            return fit.minWithOrNull(
                compareBy<Pair<Int, Int>> { (w, h) -> abs(w * h - target) }.thenByDescending { (w, h) -> w.toDouble() / h },
            )
        }

        /**
         * Whether the preview shows the stream turned by 90° (portrait display, landscape sensor):
         * the view's width : height is then height : width of the stream.
         */
        fun swapped(displayRotation: Int, sensorOrientation: Int): Boolean =
            (displayRotation * 90 + sensorOrientation) / 90 % 2 == 1

        /** The view's width / height for [choice] at [displayRotation] (`Surface.ROTATION_*`). */
        fun aspect(choice: Choice, displayRotation: Int): Float =
            if (swapped(displayRotation, choice.sensorOrientation)) choice.height.toFloat() / choice.width
            else choice.width.toFloat() / choice.height

        /**
         * The [TextureView] transform for a landscape or upside-down display (Camera2 rotates a
         * SurfaceTexture stream to the display's natural orientation only; the AOSP Camera2Basic
         * sample's `configureTransform`).
         */
        fun applyTransform(view: TextureView, choice: Choice) {
            val rotation = view.display?.rotation ?: Surface.ROTATION_0
            val vw = view.width.toFloat()
            val vh = view.height.toFloat()
            if (vw <= 0f || vh <= 0f) return
            val matrix = Matrix()
            val viewRect = RectF(0f, 0f, vw, vh)
            val bufferRect = RectF(0f, 0f, choice.height.toFloat(), choice.width.toFloat())
            val cx = viewRect.centerX()
            val cy = viewRect.centerY()
            if (rotation == Surface.ROTATION_90 || rotation == Surface.ROTATION_270) {
                bufferRect.offset(cx - bufferRect.centerX(), cy - bufferRect.centerY())
                matrix.setRectToRect(viewRect, bufferRect, Matrix.ScaleToFit.FILL)
                val scale = max(vh / choice.height, vw / choice.width)
                matrix.postScale(scale, scale, cx, cy)
                matrix.postRotate(90f * (rotation - 2), cx, cy)
            } else if (rotation == Surface.ROTATION_180) {
                matrix.postRotate(180f, cx, cy)
            }
            view.setTransform(matrix)
        }
    }
}
