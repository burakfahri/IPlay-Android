# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Project Is

A Fire TV (Android) app that impersonates an AirPlay 2 receiver so macOS/iOS devices see it in Screen Mirroring. Pipeline: mDNS advertisement → HAP pairing over RTSP control channel → H.264 video via RTP UDP. Active development — the pairing handshake is the current focus.

## How Claude Should Behave

- When debugging pairing failures, always compare against the Python reference: https://github.com/openairplay/airplay2-receiver (`ap2/pairing/hap.py`)
- Crypto constants are protocol-level and must match exactly — never "simplify" or rename them
- Read the proxy logs carefully before suggesting fixes; the hex bytes tell you which step failed
- Prefer fixing the root cause over adding workarounds (e.g. don't add retry logic if the real problem is a wrong HKDF string)

## What Claude Must Never Do

- Re-derive `deviceId` independently anywhere — always use `hapPairing.deviceId` which is set once in `AirPlayReceiver.startMdnsAdvertisement()`
- Use `deviceId` (MAC address) as the identifier in pair-verify signatures or pair-setup M6 IDENTIFIER — use `hapPairing.pairingId` (the `pi` UUID) everywhere an "Accessory Pairing Identifier" is needed
- Use UTF-8 to read or write the control-channel body — binary TLV8 payloads will be corrupted; always use ISO-8859-1 or raw `ByteArray`
- Use spaces in HKDF salt/info strings — all HAP strings use hyphens (e.g. `Pair-Setup-Encrypt-Salt`, not `Pair-Setup Encrypt-Salt`)
- Enable `HapSocket` encryption after the **transient/screen-mirroring** pair-verify path — RTSP stays plaintext there; only the TLV8 HAP path upgrades the socket

## Codebase Architecture

Connection lifecycle:
```
mDNSService → MdnsResponder (own responder on 5353, _airplay._tcp, port 7000)
  → AirPlayControlServer  (one thread per client, raw byte I/O)
    → RtspHandler         (pure request/response, no I/O — unit-testable)
      → HapPairing        (SRP-6a, X25519, Ed25519, HKDF, ChaCha20-Poly1305)
      → SdpParser / RtspSessionState
  → MirroringVideoReceiver (TCP stream) → VideoDecoder (MediaCodec → Surface)
```

**Fire TV Wi-Fi quirk — why the network code looks unusual:** when idle, this Fire TV's Wi-Fi drops inbound broadcast/multicast while unicast still arrives (Android 9, no low-latency Wi-Fi lock).
- `MdnsResponder` replaces NsdManager: it re-announces every 15 s on an IPv4 `DatagramChannel` (a default Java socket binds `[::]` and gets no IPv4 multicast), and announces AAAA (fe80) too.
- `NeighborKeeper` sends 1-byte datagrams to recent senders every 30 s so their ARP entry for us stays fresh; otherwise the TV is listed but connections never arrive ("Host is down").
- `AirPlayService` keeps the CPU awake (partial wake lock) while the screen is off (HDMI-CEC standby puts the Fire TV to sleep) and wakes the screen when a sender starts a session.

**Two pairing paths — do not conflate them:**

| | Transient (screen mirroring) | Standard HAP |
|---|---|---|
| pair-setup body | 32 raw bytes (Ed25519 pub) | TLV8 SRP-6a M1→M6 |
| pair-verify body | 68 raw bytes, octet-stream | TLV8 M1→M4 |
| After pair-verify | RTSP stays **plaintext** | Socket upgraded to **HapSocket** |

**HAP HKDF constants** (must be exact):
- Pair-setup encryption: salt `Pair-Setup-Encrypt-Salt`, info `Pair-Setup-Encrypt-Info`
- Pair-setup accessory sign: salt `Pair-Setup-Accessory-Sign-Salt`, info `Pair-Setup-Accessory-Sign-Info`
- Pair-verify encryption: salt `Pair-Verify-Encrypt-Salt`, info `Pair-Verify-Encrypt-Info`
- HAP session keys: salt `Control-Salt`, info `Control-Read-Encryption-Key` / `Control-Write-Encryption-Key`

ChaCha20-Poly1305 nonces: fixed 8-byte ASCII padded to 12 bytes — `PS-Msg05`, `PS-Msg06`, `PV-Msg02`, `PV-Msg03`.

**mDNS TXT record** — all required for macOS to show the device: `deviceid`, `features=0x5A7FFEF7,0x400` (`Constants.AIRPLAY_FEATURES`; bits 0/4 = AirPlay video set: iOS hands video to `/play`, served by `AirPlayVideo` + `ExoVideoPlayer`; clear them → `0x5A7FFEE6` to fall back to video inside the mirror), `flags=0x4`, `model=AppleTV6,2`, `srcvers=366.0`, `vv=2`, `pk=<64 hex chars Ed25519 pub>`.

**BouncyCastle**: Android's built-in BC is stripped. `AirPlayService.installBouncyCastle()` replaces it with `bcprov-jdk15on:1.70` at startup — must run before any `HapPairing` instantiation.

## Build & Test Commands

No `gradlew` — use the installed Gradle binary:
```bash
GRADLE=/Users/burak/.gradle/wrapper/dists/gradle-8.2-bin/bbg7u40eoinfdyxsxr3z4i7ta/gradle-8.2/bin/gradle

$GRADLE assembleDebug                                              # build APK
$GRADLE test                                                       # all JVM unit tests
$GRADLE test --tests "com.example.firetvaudio.RtspHandlerTest"    # single class
python3 run_tests.py                                               # integration checks (no device)
```

To test with a real iOS/macOS client against the Android emulator:
```bash
bash tools/test_airplay_emulator.sh   # ADB forward + mDNS + proxy
bash run_bridge_debug.command         # same + full hex-dump log
bash capture_airplay_mac.command      # proxy through Mac's built-in AirPlay Receiver
```


IMPORTANT: When applicable, prefer using android-studio-index MCP tools for code navigation and refactoring.