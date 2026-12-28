package com.iplay.androidtvaudio

import android.graphics.SurfaceTexture
import android.opengl.EGL14
import android.opengl.EGLConfig
import android.opengl.EGLContext
import android.opengl.EGLDisplay
import android.opengl.EGLExt
import android.opengl.EGLSurface
import android.opengl.GLES11Ext
import android.opengl.GLES30
import android.os.Handler
import android.os.HandlerThread
import android.os.Process
import android.util.Log
import android.view.Surface
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit

/**
 * Sits between [VideoDecoder] and the display surface and does the YCbCr → RGB conversion.
 *
 * iPhones and Macs mirror in *full* range (black = 0). Some TV chipsets (seen on the
 * Fire TV Stick 4K Max, MT8696) report that range correctly on the decoder output but still
 * convert the overlay as limited range (black = 16), which turns every shadow pure black.
 * Reading the raw YCbCr samples through GL_EXT_YUV_target and converting them here
 * takes the platform's conversion out of the path.
 *
 * All GL work runs on one thread owned by this class.
 */
class YuvSurfaceRenderer private constructor(private val output: Surface) {

    private val thread = HandlerThread("YuvRenderer", Process.THREAD_PRIORITY_URGENT_DISPLAY)
    private lateinit var handler: Handler

    private var display: EGLDisplay = EGL14.EGL_NO_DISPLAY
    private var context: EGLContext = EGL14.EGL_NO_CONTEXT
    private var window: EGLSurface = EGL14.EGL_NO_SURFACE
    /** 1×1 stand-in that keeps the context current while there is no display surface. */
    private var offscreen: EGLSurface = EGL14.EGL_NO_SURFACE
    private var config: EGLConfig? = null

    private var texture: SurfaceTexture? = null
    private var program = 0
    private var uTexMatrix = 0
    private var uYuvToRgb = 0
    private var uOffset = 0
    private val texMatrix = FloatArray(16)
    private var released = false

    /** Holds a permit while no submitted frame is waiting to be picked up. */
    private val consumed = Semaphore(1)
    @Volatile private var conversion = YuvToRgb.of(YuvToRgb.RANGE_FULL, YuvToRgb.STANDARD_BT709)

    /** Give this to MediaCodec instead of the display surface. */
    lateinit var inputSurface: Surface
        private set

    /** Applies the colour description MediaCodec reports on its output format. */
    fun setColorInfo(range: Int, standard: Int) {
        conversion = YuvToRgb.of(range, standard)
    }

    /**
     * Waits until the GL thread has taken the previous frame, then runs [releaseFrame], which
     * queues one decoded frame to [inputSurface]. A SurfaceTexture drops a frame that is still
     * waiting when the next one arrives, and decoders often release two back to back.
     *
     * The wait is shorter than a 60 fps frame: if drawing can't keep up, a frame is skipped
     * rather than the stream falling behind the sender (and its audio).
     */
    fun submit(releaseFrame: () -> Unit) {
        consumed.tryAcquire(FRAME_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        consumed.drainPermits()
        releaseFrame()
    }

    /** Frees GL and detaches from the display surface. Call after the codec is released. */
    fun release() {
        if (!thread.isAlive) return
        val done = CountDownLatch(1)
        handler.post { releaseGl(); done.countDown() }
        // The display surface accepts one producer at a time, so wait until it is detached.
        if (!done.await(1, TimeUnit.SECONDS)) Log.w(TAG, "release timed out")
        thread.quitSafely()
    }

    // ── GL thread ─────────────────────────────────────────────────────────────

    private fun start(): Boolean {
        thread.start()
        handler = Handler(thread.looper)
        var error: String? = "timed out"
        val ready = CountDownLatch(1)
        handler.post {
            error = try { initGl(); null } catch (e: Exception) { e.message ?: e.toString() }
            if (error != null) releaseGl()
            ready.countDown()
        }
        ready.await(2, TimeUnit.SECONDS)
        error?.let {
            AirPlayDebugLog.log(TAG, "Not used, decoder renders directly: $it")
            release()
            return false
        }
        return true
    }

    private fun initGl() {
        display = EGL14.eglGetDisplay(EGL14.EGL_DEFAULT_DISPLAY)
        val version = IntArray(2)
        check(EGL14.eglInitialize(display, version, 0, version, 1)) { "eglInitialize failed" }

        val configs = arrayOfNulls<EGLConfig>(1)
        val count = IntArray(1)
        EGL14.eglChooseConfig(
            display,
            intArrayOf(
                EGL14.EGL_RED_SIZE, 8, EGL14.EGL_GREEN_SIZE, 8, EGL14.EGL_BLUE_SIZE, 8, EGL14.EGL_ALPHA_SIZE, 8,
                EGL14.EGL_RENDERABLE_TYPE, EGLExt.EGL_OPENGL_ES3_BIT_KHR,
                EGL14.EGL_SURFACE_TYPE, EGL14.EGL_WINDOW_BIT or EGL14.EGL_PBUFFER_BIT,
                EGL14.EGL_NONE
            ), 0, configs, 0, 1, count, 0
        )
        config = checkNotNull(configs[0]) { "no EGL config" }
        context = EGL14.eglCreateContext(
            display, config, EGL14.EGL_NO_CONTEXT, intArrayOf(EGL14.EGL_CONTEXT_CLIENT_VERSION, 3, EGL14.EGL_NONE), 0
        )
        check(context != EGL14.EGL_NO_CONTEXT) { "no OpenGL ES 3 context" }
        offscreen = EGL14.eglCreatePbufferSurface(
            display, config, intArrayOf(EGL14.EGL_WIDTH, 1, EGL14.EGL_HEIGHT, 1, EGL14.EGL_NONE), 0
        )
        check(attachWindow()) { "cannot draw to the display surface (EGL 0x${Integer.toHexString(EGL14.eglGetError())})" }

        val extensions = GLES30.glGetString(GLES30.GL_EXTENSIONS).orEmpty().split(' ')
        check("GL_EXT_YUV_target" in extensions) { "GL_EXT_YUV_target not supported" }

        program = buildProgram()
        uTexMatrix = GLES30.glGetUniformLocation(program, "uTexMatrix")
        uYuvToRgb = GLES30.glGetUniformLocation(program, "uYuvToRgb")
        uOffset = GLES30.glGetUniformLocation(program, "uOffset")

        val ids = IntArray(1)
        GLES30.glGenTextures(1, ids, 0)
        GLES30.glBindTexture(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, ids[0])
        for ((key, value) in listOf(
            GLES30.GL_TEXTURE_MIN_FILTER to GLES30.GL_LINEAR,
            GLES30.GL_TEXTURE_MAG_FILTER to GLES30.GL_LINEAR,
            GLES30.GL_TEXTURE_WRAP_S to GLES30.GL_CLAMP_TO_EDGE,
            GLES30.GL_TEXTURE_WRAP_T to GLES30.GL_CLAMP_TO_EDGE
        )) GLES30.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, key, value)

        texture = SurfaceTexture(ids[0]).also { st ->
            st.setOnFrameAvailableListener(::drawFrame, handler)
            inputSurface = Surface(st)
        }
    }

    /** (Re)connects to the display surface; on failure the context stays current offscreen. */
    private fun attachWindow(): Boolean {
        EGL14.eglMakeCurrent(display, offscreen, offscreen, context)
        if (window != EGL14.EGL_NO_SURFACE) EGL14.eglDestroySurface(display, window)
        window = EGL14.EGL_NO_SURFACE
        if (!output.isValid) return false
        val created = try {
            EGL14.eglCreateWindowSurface(display, config, output, intArrayOf(EGL14.EGL_NONE), 0)
        } catch (e: IllegalArgumentException) {
            EGL14.EGL_NO_SURFACE
        }
        if (created == EGL14.EGL_NO_SURFACE) return false
        if (!EGL14.eglMakeCurrent(display, created, created, context)) {
            EGL14.eglDestroySurface(display, created)
            return false
        }
        window = created
        // One frame per vsync, in order, as when the decoder renders to the display itself.
        EGL14.eglSwapInterval(display, 1)
        return true
    }

    private fun drawFrame(st: SurfaceTexture) {
        if (released) return
        try {
            st.updateTexImage()
        } catch (e: RuntimeException) {
            Log.w(TAG, "updateTexImage: ${e.message}")
            return
        }
        consumed.release()
        if (window == EGL14.EGL_NO_SURFACE && !attachWindow()) return

        val size = IntArray(2)
        EGL14.eglQuerySurface(display, window, EGL14.EGL_WIDTH, size, 0)
        EGL14.eglQuerySurface(display, window, EGL14.EGL_HEIGHT, size, 1)
        GLES30.glViewport(0, 0, size[0], size[1])
        st.getTransformMatrix(texMatrix)
        val c = conversion
        GLES30.glUseProgram(program)
        GLES30.glUniformMatrix4fv(uTexMatrix, 1, false, texMatrix, 0)
        GLES30.glUniformMatrix3fv(uYuvToRgb, 1, false, c.matrix, 0)
        GLES30.glUniform3fv(uOffset, 1, c.offset, 0)
        GLES30.glDrawArrays(GLES30.GL_TRIANGLES, 0, 3)
        if (!EGL14.eglSwapBuffers(display, window)) {
            // The display surface went away (user left the app); reattach on a later frame.
            Log.w(TAG, "swap failed: 0x${Integer.toHexString(EGL14.eglGetError())}")
            attachWindow()
        }
    }

    private fun releaseGl() {
        if (released) return
        released = true
        texture?.let {
            it.setOnFrameAvailableListener(null)
            inputSurface.release()
            it.release()
        }
        texture = null
        if (display != EGL14.EGL_NO_DISPLAY) {
            EGL14.eglMakeCurrent(display, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_CONTEXT)
            if (window != EGL14.EGL_NO_SURFACE) EGL14.eglDestroySurface(display, window)
            if (offscreen != EGL14.EGL_NO_SURFACE) EGL14.eglDestroySurface(display, offscreen)
            if (context != EGL14.EGL_NO_CONTEXT) EGL14.eglDestroyContext(display, context)
            EGL14.eglReleaseThread()
        }
        window = EGL14.EGL_NO_SURFACE
        offscreen = EGL14.EGL_NO_SURFACE
        context = EGL14.EGL_NO_CONTEXT
        // The default display is shared with the UI's renderer, so it is not terminated.
        display = EGL14.EGL_NO_DISPLAY
    }

    private fun buildProgram(): Int {
        fun compile(type: Int, src: String): Int {
            val s = GLES30.glCreateShader(type)
            GLES30.glShaderSource(s, src)
            GLES30.glCompileShader(s)
            val ok = IntArray(1)
            GLES30.glGetShaderiv(s, GLES30.GL_COMPILE_STATUS, ok, 0)
            check(ok[0] != 0) { "shader: ${GLES30.glGetShaderInfoLog(s)}" }
            return s
        }
        val p = GLES30.glCreateProgram()
        GLES30.glAttachShader(p, compile(GLES30.GL_VERTEX_SHADER, VERTEX))
        GLES30.glAttachShader(p, compile(GLES30.GL_FRAGMENT_SHADER, FRAGMENT))
        GLES30.glLinkProgram(p)
        val ok = IntArray(1)
        GLES30.glGetProgramiv(p, GLES30.GL_LINK_STATUS, ok, 0)
        check(ok[0] != 0) { "program: ${GLES30.glGetProgramInfoLog(p)}" }
        return p
    }

    companion object {
        private const val TAG = "YuvSurfaceRenderer"
        private const val FRAME_TIMEOUT_MS = 10L

        /** Returns null when this device can't sample raw YCbCr; decode straight to [output] then. */
        fun create(output: Surface): YuvSurfaceRenderer? =
            YuvSurfaceRenderer(output).takeIf { it.start() }

        private const val VERTEX = """#version 300 es
            uniform mat4 uTexMatrix;
            out vec2 vUv;
            void main() {
                // One triangle that covers the whole screen, so no vertex buffer is needed.
                vec2 uv = vec2(gl_VertexID & 1, gl_VertexID >> 1) * 2.0;
                gl_Position = vec4(uv * 2.0 - 1.0, 0.0, 1.0);
                vUv = (uTexMatrix * vec4(uv, 0.0, 1.0)).xy;
            }"""

        private const val FRAGMENT = """#version 300 es
            #extension GL_OES_EGL_image_external_essl3 : require
            #extension GL_EXT_YUV_target : require
            precision highp float;
            uniform mediump __samplerExternal2DY2YEXT uTex;
            uniform mediump mat3 uYuvToRgb;
            uniform mediump vec3 uOffset;
            in vec2 vUv;
            out mediump vec4 color;
            void main() {
                mediump vec3 yuv = texture(uTex, vUv).xyz;
                color = vec4(clamp(uYuvToRgb * (yuv - uOffset), 0.0, 1.0), 1.0);
            }"""
    }
}
