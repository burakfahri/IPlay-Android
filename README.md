# Fire TV AirPlay Receiver — Phase 1

Makes your Fire Stick appear in **macOS Control Center → Screen Mirroring**.

## What Phase 1 does
- Advertises `_airplay._tcp` via mDNS with all 6 Apple-required TXT fields
- HTTP server on port 7000 responds to macOS `/info` requests with a device plist
- Status UI (Jetpack Compose, dark theme) shows live state
- Foreground service keeps it running when you switch away

## Open in Android Studio / IntelliJ
1. **File → Open** → select this `FireTVAirPlayReceiver` folder
2. Let Gradle sync finish (downloads Gradle 8.2 + dependencies on first open)
3. Connect your Fire Stick via ADB (see below)
4. **Run → Select Fire Stick as target**

## Connect Fire Stick via Wi-Fi ADB
```bash
# 1. Enable Developer Options: Settings → My Fire TV → About → click Build Number 7×
# 2. Enable ADB: Settings → My Fire TV → Developer Options → ADB Debugging ON
# 3. Enable Network ADB: Developer Options → Network ADB ON
# 4. Note the IP shown, then:
adb connect <FireStick-IP>:5555
adb devices   # should show the Fire Stick
```

## Expected result after Phase 1
| What you see | Meaning |
|---|---|
| "FireTV-[Model]" in macOS Screen Mirroring list | Phase 1 working |
| macOS shows "Connecting…" then stops | Normal — Phase 2 (RTSP) not wired yet |
| Status screen updates to "Mac is reading device info…" | HTTP /info request received |

## Troubleshooting
| Symptom | Fix |
|---|---|
| Not in Screen Mirroring list | Both devices must be on the same Wi-Fi network |
| mDNS registration failed | Check Wi-Fi on Fire Stick; restart the app |
| HTTP server error on port 7000 | Change `HTTP_PORT` in `Constants.kt` |
| App not starting | Check ADB logcat: `adb logcat -s AirPlayService mDNSService` |

## Project structure
```
app/src/main/java/com/example/firetvaudio/
├── Constants.kt          — all config (ports, AirPlay flags)
├── mDNSService.kt        — mDNS advertisement with correct TXT records
├── AirPlayHTTPServer.kt  — NanoHTTPD server, /info endpoint
├── AirPlayReceiver.kt    — orchestrator
├── AirPlayService.kt     — foreground service
└── MainActivity.kt       — Compose UI
```
