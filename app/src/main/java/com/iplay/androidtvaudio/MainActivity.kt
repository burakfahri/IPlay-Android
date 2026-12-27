package com.iplay.androidtvaudio

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.KeyEvent
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.media3.ui.AspectRatioFrameLayout
import androidx.media3.ui.PlayerView
import kotlinx.coroutines.delay

class MainActivity : ComponentActivity() {

    private val connectionStatus = mutableStateOf("Initializing…")
    private val connectedDevice  = mutableStateOf<String?>(null)
    private val isStreaming      = mutableStateOf(false)
    private val videoAspectRatio = mutableStateOf(16f / 9f)
    private val videoModeActive  = mutableStateOf(AirPlayVideo.isActive())
    @Volatile private var surfaceViewRef: SurfaceView? = null

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)

        // Subscribe to status updates broadcast from the foreground service
        AirPlayService.statusCallback = { status, device ->
            runOnUiThread {
                connectionStatus.value = status
                if (device != null) connectedDevice.value = device
                if (status.startsWith("▶")) {
                    isStreaming.value = true
                } else if (
                    status == "Session ended" ||
                    status == "Ready for AirPlay" ||
                    status.startsWith("Error") ||
                    status.startsWith("Advertising")
                ) {
                    isStreaming.value = false
                    videoAspectRatio.value = 16f / 9f
                }
            }
        }
        connectionStatus.value = AirPlayService.lastStatus
        AirPlayService.onVideoSizeChanged = { width, height ->
            if (width > 0 && height > 0) {
                runOnUiThread {
                    videoAspectRatio.value = width.toFloat() / height.toFloat()
                    isStreaming.value = true
                }
            }
        }

        AirPlayService.onVideoActiveChanged = { active ->
            runOnUiThread { videoModeActive.value = active }
        }

        // Launch the foreground service (idempotent — safe to call multiple times)
        startForegroundService(Intent(this, AirPlayService::class.java))

        setContent {
            FireTVAirPlayTheme {
                AirPlayReceiverUI(
                    status             = connectionStatus.value,
                    connectedFrom      = connectedDevice.value,
                    isStreaming        = isStreaming.value,
                    videoAspectRatio   = videoAspectRatio.value,
                    onSurfaceViewReady = { sv -> surfaceViewRef = sv }
                )
                if (videoModeActive.value) {
                    AndroidView(
                        factory = { ctx ->
                            PlayerView(ctx).apply {
                                useController = false
                                resizeMode = AspectRatioFrameLayout.RESIZE_MODE_FIT
                                setBackgroundColor(android.graphics.Color.BLACK)
                                setShutterBackgroundColor(android.graphics.Color.BLACK)
                                // The mirror SurfaceView stays mounted underneath and keeps its
                                // last frame; sibling SurfaceViews have no defined Z order, so
                                // put the player's surface in the media-overlay layer above it.
                                (videoSurfaceView as? SurfaceView)?.setZOrderMediaOverlay(true)
                                AirPlayService.videoPlayer?.attachView(this)
                            }
                        },
                        onRelease = { AirPlayService.videoPlayer?.attachView(null) },
                        modifier = Modifier.fillMaxSize()
                    )
                }
            }
        }
    }

    /** Remote: Back ends AirPlay video, play/pause and center toggle it. */
    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        if (videoModeActive.value && event.action == KeyEvent.ACTION_DOWN) {
            when (event.keyCode) {
                KeyEvent.KEYCODE_BACK -> { AirPlayVideo.stop("remote back"); return true }
                KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE, KeyEvent.KEYCODE_DPAD_CENTER, KeyEvent.KEYCODE_ENTER -> {
                    val playing = (AirPlayVideo.snapshot()?.rate ?: 0.0) > 0.0
                    AirPlayVideo.rate(if (playing) 0.0 else 1.0)
                    return true
                }
            }
        }
        return super.dispatchKeyEvent(event)
    }

    override fun onDestroy() {
        AirPlayService.onVideoActiveChanged = null
        AirPlayService.statusCallback     = null
        AirPlayService.onVideoSizeChanged = null
        AirPlayService.videoSurface       = null
        surfaceViewRef                    = null
        super.onDestroy()
    }
}

// ── Theme ─────────────────────────────────────────────────────────────────────

@Composable
fun FireTVAirPlayTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = darkColorScheme(), content = content)
}

// ── Main UI ───────────────────────────────────────────────────────────────────

@Composable
fun AirPlayReceiverUI(
    status: String,
    connectedFrom: String?,
    isStreaming: Boolean = false,
    videoAspectRatio: Float = 16f / 9f,
    onSurfaceViewReady: (SurfaceView?) -> Unit = {}
) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val deviceName = remember {
        AirPlayUtils.pickReceiverName(
            try { android.provider.Settings.Global.getString(context.contentResolver, "device_name") } catch (_: Exception) { null },
            Build.MODEL
        )
    }

    var showOsd by remember { mutableStateOf(false) }
    LaunchedEffect(isStreaming, connectedFrom) {
        if (isStreaming) {
            showOsd = true
            delay(5000)
            showOsd = false
        } else {
            showOsd = false
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        // ── Bottom Layer: Video Surface (always mounted so Surface is ready before RECORD) ──
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black),
            contentAlignment = Alignment.Center
        ) {
            val containerRatio = if (maxHeight > 0.dp) maxWidth / maxHeight else (16f / 9f)
            val surfaceModifier = if (videoAspectRatio >= containerRatio) {
                Modifier.fillMaxWidth().aspectRatio(videoAspectRatio)
            } else {
                Modifier.fillMaxHeight().aspectRatio(videoAspectRatio)
            }
            AndroidView(
                factory = { ctx ->
                    SurfaceView(ctx).also { sv ->
                        onSurfaceViewReady(sv)
                        sv.holder.addCallback(object : SurfaceHolder.Callback {
                            override fun surfaceCreated(holder: SurfaceHolder) {
                                AirPlayService.videoSurface = holder.surface
                                AirPlayService.onSurfaceAvailable?.invoke(holder.surface)
                            }

                            override fun surfaceChanged(
                                holder: SurfaceHolder,
                                format: Int,
                                width: Int,
                                height: Int
                            ) {}

                            override fun surfaceDestroyed(holder: SurfaceHolder) {
                                AirPlayService.videoSurface = null
                            }
                        })
                    }
                },
                modifier = surfaceModifier
            )
        }

        // ── Concept A ("Cinema Lounge") Idle / Handshake Overlay ────────────
        if (!isStreaming) {
            val loungeGradient = Brush.linearGradient(
                colors = listOf(
                    Color(0xFF080D1A),
                    Color(0xFF0F172A),
                    Color(0xFF091322)
                )
            )

            val isError = status.contains("Error", ignoreCase = true) ||
                status.contains("Hata", ignoreCase = true)
            val isHandshake = status.contains("Pairing", ignoreCase = true) ||
                status.contains("Handshake", ignoreCase = true) ||
                status.contains("SETUP", ignoreCase = true) ||
                status.contains("Reading", ignoreCase = true)

            val pillColor = when {
                isError -> Color(0xFFF87171)
                isHandshake -> Color(0xFFFBBF24)
                else -> Color(0xFF38BDF8)
            }
            val pillText = when {
                isError -> status
                isHandshake -> stringResource(R.string.badge_connecting)
                else -> stringResource(R.string.badge_ready)
            }

            val heroTitle = if (status == "Ready for AirPlay") {
                stringResource(R.string.title_ready)
            } else if (
                status.startsWith("Waiting", ignoreCase = true) ||
                status.startsWith("Advertising", ignoreCase = true) ||
                status.startsWith("Initializing", ignoreCase = true)
            ) {
                stringResource(R.string.title_starting)
            } else {
                status
            }

            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .background(loungeGradient)
                    .padding(horizontal = 48.dp, vertical = 32.dp),
                verticalArrangement = Arrangement.SpaceBetween
            ) {
                // ── Top Bar ─────────────────────────────────────────────────
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(14.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(40.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(
                                    Brush.radialGradient(
                                        colors = listOf(
                                            Color(0xFF38BDF8),
                                            Color(0xFF0284C7)
                                        )
                                    )
                                )
                                .border(
                                    width = 1.dp,
                                    color = Color(0xFF7DD3FC).copy(alpha = 0.5f),
                                    shape = RoundedCornerShape(12.dp)
                                ),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "▶",
                                color = Color.White,
                                fontSize = 16.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }

                        Text(
                            text = "FireTV AirPlay",
                            color = Color.White,
                            fontSize = 22.sp,
                            fontWeight = FontWeight.SemiBold,
                            letterSpacing = 0.3.sp
                        )
                    }

                    // Live Status Pill Badge
                    Surface(
                        color = pillColor.copy(alpha = 0.14f),
                        shape = CircleShape,
                        border = BorderStroke(1.dp, pillColor.copy(alpha = 0.45f))
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .clip(CircleShape)
                                    .background(pillColor)
                            )
                            Text(
                                text = pillText,
                                color = pillColor,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }

                // ── Center 2-Column Split (7f / 5f) ─────────────────────────
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f)
                        .padding(vertical = 28.dp),
                    horizontalArrangement = Arrangement.spacedBy(36.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    // Left Column (7f): Hero Status + 3 Numbered Instructions
                    Column(
                        modifier = Modifier.weight(7f),
                        verticalArrangement = Arrangement.Center
                    ) {
                        Text(
                            text = heroTitle,
                            color = Color.White,
                            fontSize = 38.sp,
                            fontWeight = FontWeight.Bold,
                            lineHeight = 44.sp
                        )
                        Spacer(Modifier.height(10.dp))
                        Text(
                            text = stringResource(R.string.subtitle_connect),
                            color = Color(0xFF94A3B8),
                            fontSize = 16.sp
                        )

                        Spacer(Modifier.height(32.dp))

                        Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                            InstructionStepRow(
                                stepNumber = "1",
                                text = stringResource(R.string.step_open_control_center)
                            )
                            InstructionStepRow(
                                stepNumber = "2",
                                text = stringResource(R.string.step_tap_screen_mirroring)
                            )
                            InstructionStepRow(
                                stepNumber = "3",
                                text = stringResource(R.string.step_choose_device, deviceName)
                            )
                        }
                    }

                    // Right Column (5f): Technical Details Card
                    Surface(
                        modifier = Modifier.weight(5f),
                        color = Color(0xFF111827),
                        shape = RoundedCornerShape(18.dp),
                        border = BorderStroke(1.dp, Color(0xFF1E293B))
                    ) {
                        Column(
                            modifier = Modifier.padding(24.dp),
                            verticalArrangement = Arrangement.spacedBy(14.dp)
                        ) {
                            Text(
                                text = stringResource(R.string.info_heading),
                                color = Color(0xFF64748B),
                                fontSize = 11.sp,
                                fontWeight = FontWeight.SemiBold,
                                letterSpacing = 1.6.sp
                            )
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(1.dp)
                                    .background(Color(0xFF1E293B))
                            )

                            InfoRow(stringResource(R.string.info_name), deviceName, Color(0xFF94A3B8))
                            InfoRow(stringResource(R.string.info_web_code), WebOpen.pairCode.ifEmpty { "—" }, Color(0xFF94A3B8))
                            InfoRow(stringResource(R.string.info_protocol), "AirPlay 2 • H.264", Color(0xFF94A3B8))
                            InfoRow(
                                stringResource(R.string.info_control_video),
                                "${Constants.HTTP_PORT} / ${Constants.VIDEO_PORT}",
                                Color(0xFF94A3B8)
                            )
                            InfoRow(
                                stringResource(R.string.info_side_channels),
                                "${Constants.EVENT_PORT} / ${Constants.TIMING_PORT}",
                                Color(0xFF94A3B8)
                            )
                            InfoRow(
                                stringResource(R.string.info_client),
                                connectedFrom ?: stringResource(R.string.info_client_waiting),
                                Color(0xFF94A3B8),
                                valueColor = if (connectedFrom != null) Color(0xFF4ADE80) else Color(0xFFCBD5E1)
                            )
                            InfoRow(stringResource(R.string.info_model), Constants.AIRPLAY_MODEL, Color(0xFF94A3B8))
                        }
                    }
                }

                // ── Bottom Footer ───────────────────────────────────────────
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = stringResource(R.string.footer_receiver, Constants.AIRPLAY_SRCVERS),
                        color = Color(0xFF64748B),
                        fontSize = 12.sp
                    )
                    Text(
                        text = stringResource(R.string.footer_exit),
                        color = Color(0xFF64748B),
                        fontSize = 12.sp
                    )
                }
            }
        }

        // ── Top-Right Floating TV OSD Pill (auto-hides after 5s) ────────────
        AnimatedVisibility(
            visible = isStreaming && showOsd,
            enter = fadeIn(),
            exit = fadeOut(),
            modifier = Modifier
                .align(Alignment.TopEnd)
                .padding(top = 24.dp, end = 32.dp)
        ) {
            Surface(
                color = Color(0xFF0F172A).copy(alpha = 0.85f),
                shape = CircleShape,
                border = BorderStroke(1.dp, Color(0xFF4ADE80).copy(alpha = 0.45f))
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 9.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(8.dp)
                            .clip(CircleShape)
                            .background(Color(0xFF4ADE80))
                    )
                    Text(
                        text = stringResource(R.string.badge_live, connectedFrom ?: "iPhone"),
                        color = Color.White,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium
                    )
                }
            }
        }
    }
}

// ── Reusable Components ───────────────────────────────────────────────────────

@Composable
private fun InstructionStepRow(stepNumber: String, text: String) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Box(
            modifier = Modifier
                .size(28.dp)
                .clip(CircleShape)
                .background(Color(0xFF1E293B))
                .border(1.dp, Color(0xFF334155), CircleShape),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = stepNumber,
                color = Color(0xFF38BDF8),
                fontSize = 13.sp,
                fontWeight = FontWeight.Bold
            )
        }
        Text(
            text = text,
            color = Color(0xFFE2E8F0),
            fontSize = 16.sp,
            fontWeight = FontWeight.Medium
        )
    }
}

@Composable
fun InfoRow(
    label: String,
    value: String,
    labelColor: Color,
    valueColor: Color = Color.White
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, fontSize = 13.sp, color = labelColor)
        Text(
            text = value,
            fontSize = 13.sp,
            color = valueColor,
            fontWeight = FontWeight.Medium
        )
    }
}
