package com.iplay.androidtvaudio

import android.content.Context
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Instrumented tests — run on a real Fire Stick or Android TV emulator.
 * Run with: ./gradlew :app:connectedAndroidTest
 *
 * NOTE: AirPlayService is a STARTED/FOREGROUND service — onBind() returns null.
 * ServiceTestRule only works with BOUND services (non-null IBinder), so we start
 * and stop the service manually instead.
 */
@RunWith(AndroidJUnit4::class)
class AirPlayServiceInstrumentedTest {

    private val context: Context get() = ApplicationProvider.getApplicationContext()

    @After
    fun stopService() {
        AirPlayService.statusCallback = null
        context.stopService(Intent(context, AirPlayService::class.java))
        Thread.sleep(300) // give the service time to tear down before the next test
    }

    private fun startService() {
        context.startForegroundService(Intent(context, AirPlayService::class.java))
    }

    // ── Service lifecycle ─────────────────────────────────────────────────────

    @Test
    fun serviceStartsWithoutCrash() {
        // Just start it and wait briefly — if it crashes the process dies and the test fails
        startService()
        Thread.sleep(1000)
        assertTrue("Service started without crashing", true)
    }

    @Test
    fun serviceFiresStatusCallbackAfterStart() {
        val latch    = CountDownLatch(1)
        val statuses = mutableListOf<String>()

        AirPlayService.statusCallback = { status, _ ->
            statuses.add(status)
            latch.countDown()
        }

        startService()

        // Wait up to 5 seconds for the first status callback
        val received = latch.await(5, TimeUnit.SECONDS)

        assertTrue("Service must fire a status callback within 5 seconds", received)
        assertTrue("At least one status must be non-blank", statuses.any { it.isNotBlank() })
    }

    @Test
    fun serviceReachesAdvertisingOrWaitingState() {
        val latch    = CountDownLatch(1)
        val statuses = mutableListOf<String>()

        AirPlayService.statusCallback = { status, _ ->
            statuses.add(status)
            if (status.contains("Advertising") || status.contains("Waiting")) {
                latch.countDown()
            }
        }

        startService()

        val reached = latch.await(10, TimeUnit.SECONDS)

        assertTrue(
            "Service must reach Advertising or Waiting state within 10s. Got: $statuses",
            reached
        )
    }

    // ── Network availability ──────────────────────────────────────────────────

    @Test
    fun deviceHasValidIPAddress() {
        val mDNS = mDNSService(context)
        val ip   = mDNS.getLocalIPAddress()
        assertNotEquals("Device must have a non-loopback IP", "0.0.0.0", ip)
        assertNotEquals("127.0.0.1", ip)
        assertTrue("IP must contain dots", ip.contains("."))
    }

    @Test
    fun deviceIdIsValidMac() {
        val mDNS     = mDNSService(context)
        val deviceId = mDNS.generateDeviceId()
        assertTrue(
            "Device ID must be valid MAC address, got: $deviceId",
            AirPlayUtils.isValidMacAddress(deviceId)
        )
    }
}
