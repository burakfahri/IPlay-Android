# FireTV AirPlay Receiver — Change Log

This file is maintained by the AI assistant so that each new session can read it and immediately understand the current state without re-analysing the whole codebase.

---

## Session 5 — Real-device stability: drops, freezes, video handoff (2026-11-26, current)

Tested on a real **Fire TV Stick 4K Max (AFTKA, MediaTek MT8696)** at `192.168.50.209:5555` with an iPhone 16 Pro and a MacBook Air.
Starting symptom: *"mirroring works, then drops after a while"*, plus stutters, and the device sometimes not connectable.

### Root causes found and fixed

| # | Symptom | Root cause (evidence) | Fix |
|---|---------|-----------------------|-----|
| 1 | Session drops ~1–2 min in, YouTube/Chrome video stuck at 0:00, "Connected to AirPlay" on TV | We advertised `features` bit 0 (Video) and bit 4 (VideoHTTPLiveStreams). When a video starts, iOS leaves mirroring and hands playback to the **AirPlay video protocol**: it opens side connections every ~30 s doing `pair-verify → /server-info → /fp-setup ×2 → /fp-setup2` (logs 12:14:30, 13:08:07/37, 13:09:07, 13:16:14). We don't implement `/fp-setup2` or `/play`, so playback never starts and iOS finally drops the control connection. | `features` → `0x5A7FFFE6,0x41E` (bits 0 and 4 cleared, same as UxPlay; bit 8 ScreenRotate kept). Changed in `Constants.AIRPLAY_FEATURES`, `BinaryPlist` `/info` (`0x41E5A7FFFE6`), XML plist (`1518338022`) and CLAUDE.md. Video now plays inside the mirror. |
| 2 | Lag, "feels like 30 fps", then hundreds of `VideoDecoder decode error: null` | `AudioReceiver.stop()` sets `isRunning=false` and closes the socket, but `start()` flips `isRunning` back to `true` immediately. The **old receive thread** never notices, spins on its closed socket: 25,110 × `Audio receive error: Socket closed` between 12:57:24 and 13:03 — a CPU busy-loop triggered on every audio re-SETUP. | Per-start `generation` counter; receive/playback loops exit when their generation is stale or their socket is closed. Verified: 0 occurrences in later sessions. |
| 3 | TV stays frozen on the last frame after the phone stops mirroring | iOS usually ends mirroring by **closing the control connection without a full TEARDOWN** (only audio `type=96` TEARDOWNs arrive). `onSessionEnded` was only called on a full TEARDOWN. | `RtspHandler.connectionClosed()` called from `AirPlayControlServer` when a connection closes with a live session; `AirPlayReceiver.onSessionEnded` ignores stale session IDs so an old connection closing can't kill a newer session. |
| 4 | Device visible but `EADDRINUSE`, re-advertised identity, receiver orphaned | `MainActivity` calls `startForegroundService` on every launch and `AirPlayService.onStartCommand` built a **second** `AirPlayReceiver` each time (log: `Control server failed to start: bind failed: EADDRINUSE`, 12:03, 12:11, 13:03). | `onStartCommand` is idempotent (returns early if `receiver` is initialized). |
| 5 | Disconnect reasons invisible | Fire OS drops `Log.d` from logcat; connection close / mirroring-stream end were only `Log.d`. | Connection close logs duration, request count, last request and reason (`Log.i` + `AirPlayDebugLog`); mirroring stream end logs packet count. |

Also included in this commit: previously uncommitted work from earlier sessions (HEVC/4K mirroring, `MirroringVideoReceiver`/`VideoDecoder` rework, audio AES-CBC key caching, UI), which is what was running on the device during these tests.

### Findings that are NOT bugs (don't re-investigate)

- **Netflix (and Disney+, Prime, Apple TV+) show black video while mirroring.** iOS strips FairPlay-protected video layers from the mirror stream (UI like the ✕ button and spinner still arrive). Same on a real Apple TV; no receiver-side fix exists. Use the native Fire TV Netflix app.
- **Mac mirroring arrives as H.264 1920×1080** even though the header says 3840×2160 — macOS chooses this when mirroring the built-in display. For 4K, use "Use as separate display" and pick 4K in Displays settings.
- **iPhone uses HEVC**: 994×2160 portrait, 3840×1766 landscape. Measured **59.9 fps** on the SurfaceView (frame intervals 16.3–17.1 ms).
- **4K60 is within hardware limits**: `OMX.MTK.VIDEO.DECODER.HEVC` max 4096×2304, 2,211,840 blocks/s ≈ 68 fps at 4K. Panel runs 3840×2160 @ 59.94 Hz (UI is 1920×1080).
- **"Connecting…" forever / never reaching the TV** (12:36–12:49) was a network problem: zero packets from the iPhone reached the Fire TV (`/proc/net/tcp*` + `PassiveOpens` stayed flat) while Mac↔Fire TV and Mac↔iPhone TCP worked. Fixed by restarting the iPhone (it came back with a new IPv6 link-local address). Not caused by the app.
- An ANR at 12:49 was a slow cold start while Netflix and Amazon services loaded the CPU (load 10.5), not a code hang.

### Debugging recipe that worked

```bash
ADB=~/Library/Android/sdk/platform-tools/adb
$ADB connect 192.168.50.209:5555
curl http://192.168.50.209:7000/debug-log      # in-memory app log (last 500 lines) — best source
$ADB -s 192.168.50.209:5555 logcat -v time AirPlayControlServer:V MirroringVideoReceiver:V VideoDecoder:V AudioReceiver:V RtspHandler:V '*:S'
$ADB -s 192.168.50.209:5555 exec-out screencap -p > tv.png      # what the TV shows
# real rendered fps:
$ADB -s 192.168.50.209:5555 shell dumpsys SurfaceFlinger --latency 'SurfaceView - com.iplay.androidtvaudio/com.iplay.androidtvaudio.MainActivity#0'
```

Gradle on this machine: `~/.gradle/wrapper/dists/gradle-8.14-bin/38aieal9i53h9rfe7vjup95b9/gradle-8.14/bin/gradle` (the 8.2 path in CLAUDE.md does not exist here).

### Verification

- `gradle test`: 812 tests, 0 failures. `python3 run_tests.py`: 243/243.
- On device: iPhone connects, YouTube/Chrome video plays inside the mirror without dropping, TV returns to "Ready for AirPlay" when mirroring stops.

### What still needs to be done

1. **AirPlay video mode ("instant fullscreen" like Apple TV)** — implement the `/play` handoff: `/fp-setup2`, `/play` (Content-Location URL), `/scrub`, `/rate`, `/playback-info`, `/stop`, and play the URL with ExoPlayer on the Fire TV. Only works for non-DRM content (YouTube, Safari/Chrome). Requires re-enabling features bits 0/4 once it works. Tracked as a GitHub issue.
2. **Persist the Ed25519 key** across reinstalls if not already (check `HapPairing` key storage) so iOS doesn't re-pair.
3. **fps/resolution stats log** in `MirroringVideoReceiver` (every 5 s) — today fps can only be measured via `dumpsys SurfaceFlinger --latency`.
4. **Confirm the 4K video plane** is composited at 3840×2160 and not scaled through the 1080p UI layer.
5. **`fp-setup unknown body size 120`** warning will disappear once (1) is done; harmless with bits 0/4 cleared.
6. Update the Gradle path in CLAUDE.md for this machine.

---

## Session 4 — Protocol bug fixes

### Bugs fixed

| # | File | Bug | Fix |
|---|------|-----|-----|
| 1 | `RtspMessage.kt:75` | TLV8 responses sent `Content-Type: application/octet-stream` — HAP spec requires `application/pairing+tlv8`; iOS/macOS rejects wrong type, silently aborting pair-setup/pair-verify | Changed to `application/pairing+tlv8` |
| 2 | `RtspHandler.kt:59` | `GET /info` handler constructed `RtspResponse(...)` directly, bypassing `ok()` — so the response had no `CSeq` header. AirPlay clients send CSeq on HTTP requests and expect it echoed | Changed to `RtspResponse.ok(req.protocol, req.cseq, ...)` |
| 3 | `HapPairing.kt:299` | Dead branch: `if (bytes.size >= 8) bytes.copyOf(8) else bytes.copyOf(8)` — both identical | Simplified to `bytes.copyOf(8)` |

### Known remaining issues

- `HapPairing` instance state (`srp`, `serverEphemeralPrivate`, `verifySessionKey`) is shared across all connections with no synchronisation — concurrent pair-setup/verify from two clients would corrupt state. Not an issue in practice (one AirPlay client at a time).

---

## Session 3 — HAP pairing + macOS visibility

### Problems solved

| # | Symptom | Root cause | Fix |
|---|---------|------------|-----|
| 1 | Device visible on iPhone but NOT on Mac Screen Mirroring | macOS Ventura/Sonoma requires `pk` (Ed25519 public key, 64-char hex) in the mDNS TXT record. iOS uses an older AirPlay 1 path that doesn't need it. | Added `pk` to mDNS advertisement and to the `/info` plist response |
| 2 | "Connection failed" when iPhone tries to connect | `AirPlayControlServer` read binary TLV8 POST bodies with a UTF-8 reader (corrupting them), and `handlePost` returned an empty 200 OK instead of TLV8. | Rewrote binary I/O; implemented full HAP pair-setup + pair-verify |
| 3 | `HorizontalDivider` unresolved reference | `material3` version resolved by BOM was < 1.1.0 | Pinned `material3:1.1.2` explicitly; replaced with `Box` divider as belt-and-suspenders |

### New files

| File | Purpose |
|------|---------|
| `Tlv8.kt` | TLV8 binary encoder/decoder (type-length-value format used by HAP) |
| `SrpServer.kt` | SRP-6a server (RFC 5054 3072-bit group, SHA-512) — pair-setup M1-M4 |
| `HapPairing.kt` | Full HAP pair-setup (SRP + ChaCha20 identity exchange) + pair-verify (X25519 + Ed25519) |
| `CHANGES.md` | This file |

### Modified files

| File | Change summary |
|------|----------------|
| `app/build.gradle.kts` | Added `org.bouncycastle:bcprov-jdk15on:1.70` for Ed25519, X25519, HKDF, SRP-6a |
| `RtspMessage.kt` | Added `bodyBytes: ByteArray` to `RtspRequest`; added `bodyBytes: ByteArray?` + `toWireBytes()` to `RtspResponse`; kept `toWireFormat()` as string wrapper for test compat |
| `AirPlayControlServer.kt` | Switched from `BufferedReader`/`OutputStreamWriter` to raw `InputStream`/`OutputStream` byte I/O to avoid TLV8 corruption; accepts `HapPairing` parameter |
| `RtspHandler.kt` | Added `HapPairing` parameter; routes `POST /pair-setup` and `POST /pair-verify` to `HapPairing`; routes `POST /fp-setup` as legacy stub |
| `AirPlayReceiver.kt` | Creates shared `HapPairing` instance; passes `publicKeyHex` to mDNS and `HapPairing` to `AirPlayControlServer`; syncs `deviceId` |
| `mDNSService.kt` | Added `pkHex` parameter to `startAdvertising()`; advertises `pk` attribute |
| `AirPlayUtils.kt` | Added `pkHex` parameter to `buildInfoPlist()`; includes `<key>pk</key>` in response plist |
| `MainActivity.kt` | Replaced deprecated `Divider` with `Box(height=1.dp)` — no Material3 version dependency |

### Architecture (after this session)

```
AirPlayService
  └── AirPlayReceiver
        ├── HapPairing          ← shared singleton, owns Ed25519 keypair
        ├── mDNSService         ← advertises pk from HapPairing
        ├── AirPlayControlServer (port 7000, raw byte I/O)
        │     └── RtspHandler (per connection)
        │           ├── GET /info          → AirPlayUtils.buildInfoPlist(pk=…)
        │           ├── POST /pair-setup   → HapPairing.handlePairSetup(bodyBytes)
        │           ├── POST /pair-verify  → HapPairing.handlePairVerify(bodyBytes)
        │           ├── ANNOUNCE           → SdpParser → RtspSessionState
        │           ├── SETUP              → port negotiation
        │           └── RECORD             → triggers RtpReceiver + VideoDecoder
        └── RtpReceiver (UDP port 5000)
              └── VideoDecoder (H.264 MediaCodec → Surface)
```

### HAP pairing protocol (what the code implements)

**pair-setup** (`POST /pair-setup`, 3 round-trips):
- M1 → client: state=1, method=0
- M2 ← server: state=2, salt (16 bytes), publicKey B (SRP server credential)
- M3 → client: state=3, publicKey A, proof M1
- M4 ← server: state=4, proof M2 (SRP verified)
- M5 → client: state=5, encryptedData (ChaCha20-Poly1305, HKDF key from SRP session)
- M6 ← server: state=6, encryptedData (server Ed25519 pubkey + signature)

**pair-verify** (`POST /pair-verify`, 2 round-trips):
- M1 → client: state=1, publicKey (X25519 ephemeral)
- M2 ← server: state=2, publicKey (server X25519 ephemeral), encryptedData (signed challenge)
- M3 → client: state=3, encryptedData (client signature)
- M4 ← server: state=4 (session established)

**Crypto stack**:
- SRP-6a: BouncyCastle `SRP6Server` / `SRP6StandardGroups.rfc5054_3072`
- Ed25519: BouncyCastle `Ed25519KeyPairGenerator` / `Ed25519Signer`
- X25519: BouncyCastle `X25519Agreement`
- HKDF: BouncyCastle `HKDFBytesGenerator(SHA512Digest)`
- ChaCha20-Poly1305: `javax.crypto.Cipher("ChaCha20-Poly1305")` (API 28+ or BouncyCastle JCE)

### Known open issues / next steps

1. **BouncyCastle JCE provider conflict** — Android ships a stripped BouncyCastle as `"BC"` provider. If `Cipher.getInstance("ChaCha20-Poly1305")` fails, call `Security.insertProviderAt(org.bouncycastle.jce.provider.BouncyCastleProvider(), 0)` once at app startup (in `AirPlayService.onCreate()` or `Application.onCreate()`).

2. **ChaCha20-Poly1305 API level** — `javax.crypto.Cipher("ChaCha20-Poly1305")` requires API 28+. On API 21-27, the BouncyCastle JCE provider (see above) provides it.

3. **Pair-verify not encrypted after session** — After pair-verify M4, the subsequent RTSP commands should ideally be encrypted with the session key. Currently we complete the handshake but don't encrypt the RTSP stream. This is still enough for screen mirroring with most clients (some clients don't enforce post-verify encryption for RTSP).

4. **test_airplay_emulator.sh** — TCP bridge script for emulator testing. Works with `PROXY_PORT=17000` (external) → `EMULATOR_PORT=7000` (adb forward). Run after disabling macOS AirPlay Receiver in System Settings → General → AirDrop & Handoff.

---

## Session 2 — Build fixes

| Fix | Detail |
|-----|--------|
| Replaced NanoHTTPD with `AirPlayControlServer` | NanoHTTPD rejects RTSP methods; raw TCP handles both HTTP and RTSP |
| Fixed OOM Gradle build | Added `-Xmx2048m` to `gradle.properties` |
| Fixed `ic_launcher.xml` AAPT error | Removed invalid `android:cx` attribute from `<circle>` element |
| Rewrote test script | Added pre-flight checks, TCP proxy, UDP relay, Bonjour via `dns-sd` |

## Session 1 — Initial project setup

- Android project scaffolded for FireTV AirPlay receiver
- Phase 1: mDNS via `NsdManager` (`_airplay._tcp`)
- Phase 2: RTSP control channel (ANNOUNCE / SETUP / RECORD / TEARDOWN)
- Phase 3: RTP H.264 via `RtpReceiver` → `NaluAssembler` → `VideoDecoder` (MediaCodec)
- AES-128 CBC decryption stub (`AesDecryptor`)
- Unit test suite covering all major components
