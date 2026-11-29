package com.iplay.androidtvaudio

import android.annotation.SuppressLint
import android.app.Activity
import android.os.Bundle
import android.util.Log
import android.view.KeyEvent
import android.view.View
import android.view.WindowManager
import android.webkit.ConsoleMessage
import android.webkit.CookieManager
import android.webkit.PermissionRequest
import android.webkit.WebChromeClient
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout

/**
 * Full-screen WebView for web streams that only play under DRM (Widevine) on this device.
 *
 * Opened with an `url` extra. Widevine needs [PermissionRequest.RESOURCE_PROTECTED_MEDIA_ID],
 * which is granted here; the WebView's own CDM decrypts, nothing is bypassed.
 */
class WebPlayerActivity : Activity() {
    private val TAG = "WebPlayer"
    private lateinit var web: WebView
    private var fullscreenView: View? = null
    private lateinit var root: FrameLayout
    private val tvModeJs by lazy { assets.open("tvmode.js").bufferedReader().use { it.readText() } }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        // Debug builds: inspectable from chrome://inspect over adb.
        if (applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0) {
            WebView.setWebContentsDebuggingEnabled(true)
        }
        root = FrameLayout(this)
        web = WebView(this)
        root.addView(web, FrameLayout.LayoutParams(-1, -1))
        setContentView(root)

        CookieManager.getInstance().setAcceptCookie(true)
        CookieManager.getInstance().setAcceptThirdPartyCookies(web, true)
        web.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            databaseEnabled = true
            mediaPlaybackRequiresUserGesture = false
            loadWithOverviewMode = true
            useWideViewPort = true
        }
        web.webViewClient = object : WebViewClient() {
            override fun onPageFinished(view: WebView, url: String) {
                if (url.startsWith("http")) view.evaluateJavascript(tvModeJs, null)
            }
        }
        web.webChromeClient = object : WebChromeClient() {
            override fun onPermissionRequest(request: PermissionRequest) {
                val wanted = request.resources.filter { it == PermissionRequest.RESOURCE_PROTECTED_MEDIA_ID }
                log("permission request ${request.resources.joinToString()} → grant ${wanted.joinToString()}")
                if (wanted.isNotEmpty()) request.grant(wanted.toTypedArray()) else request.deny()
            }
            override fun onConsoleMessage(m: ConsoleMessage): Boolean {
                log("console: ${m.message()}")
                return true
            }
            override fun onShowCustomView(view: View, callback: CustomViewCallback) {
                fullscreenView = view
                root.addView(view, FrameLayout.LayoutParams(-1, -1))
                web.visibility = View.GONE
            }
            override fun onHideCustomView() {
                fullscreenView?.let { root.removeView(it) }
                fullscreenView = null
                web.visibility = View.VISIBLE
            }
        }
        WebOpen.take()?.let { open(it) }
    }

    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        WebOpen.take()?.let { open(it) }
    }

    /**
     * Applies the sender's session and loads its page:
     * cookies go into the WebView cookie jar (HttpOnly included), the user agent is
     * copied so the site sees the same browser, and localStorage is written from a
     * blank page on the same origin before navigating to the real URL.
     */
    private fun open(json: String) {
        val p = try { org.json.JSONObject(json) } catch (e: Exception) { log("bad payload: ${e.message}"); return }
        val url = p.optString("url")
        if (!url.startsWith("http")) { log("bad url"); return }
        p.optString("userAgent").takeIf { it.isNotBlank() }?.let { web.settings.userAgentString = it }

        val cm = CookieManager.getInstance()
        val cookies = p.optJSONArray("cookies")
        var n = 0
        for (i in 0 until (cookies?.length() ?: 0)) {
            val c = cookies!!.optJSONObject(i) ?: continue
            val domain = c.optString("domain")
            if (domain.isEmpty()) continue
            val host = domain.trimStart('.')
            val path = c.optString("path", "/")
            val sb = StringBuilder("${c.optString("name")}=${c.optString("value")}; Path=$path")
            if (domain.startsWith(".")) sb.append("; Domain=$domain")
            if (c.optBoolean("secure")) sb.append("; Secure")
            if (c.optBoolean("httpOnly")) sb.append("; HttpOnly")
            c.optString("sameSite").takeIf { it.isNotEmpty() && it != "unspecified" }?.let {
                sb.append("; SameSite=").append(if (it == "no_restriction") "None" else it.replaceFirstChar(Char::uppercase))
            }
            if (c.has("expirationDate")) {
                val maxAge = (c.optDouble("expirationDate") - System.currentTimeMillis() / 1000.0).toLong()
                if (maxAge > 0) sb.append("; Max-Age=$maxAge")
            }
            val scheme = if (c.optBoolean("secure")) "https" else "http"
            cm.setCookie("$scheme://$host$path", sb.toString())
            n++
        }
        cm.flush()

        val local = p.optJSONObject("localStorage")
        val session = p.optJSONObject("sessionStorage")
        val origin = p.optString("origin").ifEmpty { android.net.Uri.parse(url).let { "${it.scheme}://${it.host}" } }
        log("open $origin… cookies=$n localStorage=${local?.length() ?: 0} sessionStorage=${session?.length() ?: 0} ua=${p.optString("userAgent").isNotBlank()}")
        if ((local?.length() ?: 0) == 0 && (session?.length() ?: 0) == 0) { web.loadUrl(url); return }

        // Blank page on the site's origin: writes web storage there, then goes to the real URL.
        val q = org.json.JSONObject::quote
        val script = StringBuilder("<script>try{")
        for ((name, store) in listOf("localStorage" to local, "sessionStorage" to session)) {
            store ?: continue
            for (k in store.keys()) script.append(name).append(".setItem(").append(q(k)).append(',')
                .append(q(store.optString(k))).append(");")
        }
        script.append("}catch(e){console.log('storage: '+e)}location.replace(").append(q(url)).append(");</script>")
        web.loadDataWithBaseURL("$origin/", script.toString(), "text/html", "utf-8", null)
    }

    /**
     * Remote: OK / play-pause toggles playback, left/right seek 10 s, Menu switches
     * between TV mode (video only) and the full page, Back closes.
     */
    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        val action = when (event.keyCode) {
            KeyEvent.KEYCODE_DPAD_CENTER, KeyEvent.KEYCODE_ENTER,
            KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE -> "play"
            KeyEvent.KEYCODE_DPAD_LEFT, KeyEvent.KEYCODE_MEDIA_REWIND -> "back10"
            KeyEvent.KEYCODE_DPAD_RIGHT, KeyEvent.KEYCODE_MEDIA_FAST_FORWARD -> "fwd10"
            KeyEvent.KEYCODE_MENU -> "toggle"
            KeyEvent.KEYCODE_BACK -> "back"
            else -> null
        } ?: return super.dispatchKeyEvent(event)
        if (event.action != KeyEvent.ACTION_DOWN) return true
        when {
            action == "back" && fullscreenView != null -> web.webChromeClient?.onHideCustomView()
            action == "back" -> finish()
            // Outside TV mode the page gets the D-pad, so its own focus navigation works.
            action != "toggle" && !tvModeOn -> return super.dispatchKeyEvent(event)
            else -> {
                if (action == "toggle") tvModeOn = !tvModeOn
                web.evaluateJavascript("window.__ftv && window.__ftv.key('$action')", null)
            }
        }
        return true
    }

    private var tvModeOn = true

    override fun onDestroy() {
        web.destroy()
        super.onDestroy()
    }

    private fun log(msg: String) {
        Log.i(TAG, msg)
        AirPlayDebugLog.log(TAG, msg)
    }
}
