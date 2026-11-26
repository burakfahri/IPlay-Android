# progress.md

Live project tracker — update this file at the end of every session.

---

## Goal

Turn a Fire TV Stick into a full AirPlay 2 screen mirroring receiver.
Target: iPhone/Mac sees "FireTV-[Model]" in Screen Mirroring, connects, and the video plays on the TV.

---

## Phases & Scope

| Phase | Description | Status |
|-------|-------------|--------|
| 1 | mDNS advertisement (`_airplay._tcp`) | ✅ Done |
| 2 | AirPlay control channel: `/info`, HAP pair-setup, pair-verify, RTSP SETUP/RECORD | ✅ Done (iPhone + Mac) |
| 3 | Mirroring video: TCP 7100 → AES-CTR → H.264/HEVC → MediaCodec → Surface | ✅ Done — 4K HEVC, ~60 fps measured on real Fire TV |
| 4 | Audio (AAC-ELD/ALAC over UDP, AES-CBC) | ✅ Works |
| 5 | AirPlay **video** mode (`/play` URL handoff, "instant fullscreen") | ⬜ Not started — see CHANGES.md Session 5 "What still needs to be done" |

---

## Current State (last updated: 2026-11-26)

Tested on a real Fire TV Stick 4K Max (AFTKA) with iPhone 16 Pro and MacBook Air. Full details: `CHANGES.md` → Session 5.

### What works (verified on device)

- Device visible and connectable from iOS and macOS Screen Mirroring ✅
- Mirroring stays up; YouTube/Chrome video plays inside the mirror (features bits 0/4 cleared) ✅
- TV returns to "Ready for AirPlay" when the sender stops mirroring ✅
- Audio re-SETUP no longer leaves a busy-looping thread ✅

### Known limitations

- DRM apps (Netflix, Disney+, …) show black video while mirroring — iOS behaviour, not fixable on the receiver.
- No AirPlay video mode: video plays at mirror quality instead of switching to fullscreen source playback.

---

## Active Debugging Setup

The Mac-side proxy (`run_bridge_debug.command`) logs every byte between the iPhone and the Android emulator. To test:

1. Start emulator in Android Studio, open the app
2. Run `bash run_bridge_debug.command` in Terminal
3. On iPhone: Control Center → Screen Mirroring → "FireTV-Emulator"
4. Watch the log — look for connection closes after pair-verify M2

---

## Things to Remember

### Protocol-level facts (learned from real captures)

- iPhone always tries pair-verify **first** (uses cached key from a prior session), then pair-setup, then pair-verify again with the fresh key
- The AirPlay transient pair-verify is a **one-shot** exchange — no M3 from iPhone, and **RTSP stays plaintext** afterward (no HAPSocket)
- The TLV8 (HomeKit/AirPlay 2 proper) path **does** upgrade the socket to HAPSocket after pair-verify M4
- `GET /info` body from iPhone contains a binary plist `{'qualifier': ['txtAirPlay']}` — the proxy converts our XML plist response to binary plist on the fly (the app should do this natively eventually)
- The **Accessory Pairing Identifier** used in pair-verify signatures is the `pi` UUID (36 chars, e.g. `aa5cb8df-7f14-4249-901a-5e748ce57a93`), NOT the MAC address `deviceid`. Using MAC here silently fails signature verification on the iPhone side.
- pair-verify raw M1: `[01 00 00 00][X25519_eph:32][ed25519_lt_pub:32]` = 68 bytes; last 32 bytes are always the same per device (the persistent Ed25519 public key)
- pair-verify raw M2: `[X25519_eph:32][chacha20_poly1305(lt_pub + sig):112]` = 144 bytes
- Signature message: `server_X25519_eph + device_id_bytes + client_X25519_eph` (NOT just eph + eph)

### HKDF strings (hyphens, not spaces — verified against reference)

```
Pair-Setup-Encrypt-Salt          / Pair-Setup-Encrypt-Info
Pair-Setup-Accessory-Sign-Salt   / Pair-Setup-Accessory-Sign-Info
Pair-Verify-Encrypt-Salt         / Pair-Verify-Encrypt-Info
Control-Salt / Control-Read-Encryption-Key
Control-Salt / Control-Write-Encryption-Key
```

### mDNS TXT record (all required, verified)

```
deviceid=AA:BB:CC:DD:EE:FF   (must match /info and pair-verify signature)
features=0x5A7FFFE6,0x41E    (bits 0/4 AirPlay-video cleared on purpose)
flags=0x4
model=AppleTV6,2
srcvers=366.0                 (was 220.68 — caused failures, fixed)
vv=2
pk=<64 hex chars>             (required by macOS Ventura+, not required by iOS)
```

### BouncyCastle

Android's built-in BC is stripped (no ChaCha20-Poly1305, no Ed25519, no X25519).
`AirPlayService.installBouncyCastle()` replaces it with `bcprov-jdk15on:1.70` at startup.
**This must run before any `HapPairing` instantiation.**

---

## Decisions Made

| Decision | Rationale |
|----------|-----------|
| Raw byte I/O in `AirPlayControlServer` (not BufferedReader) | TLV8 pair-setup/verify bodies are binary — UTF-8/text readers corrupt them |
| Single `HapPairing` instance shared across connections | Ed25519 key pair must be stable for the lifetime of the service; the mDNS `pk` field would change if we created a new instance per connection |
| No HAPSocket for transient AirPlay path | Verified by capture: RTSP stays plaintext; AES-128 from SDP ANNOUNCE handles video encryption |
| `deviceId` set once in `AirPlayReceiver.startMdnsAdvertisement()` | Ensures mDNS TXT, `/info` plist, and pair-verify signature all use the same value |
| BouncyCastle JCE replaces Android's stripped provider | Only way to get ChaCha20-Poly1305 + Ed25519 + X25519 on API 21+ |
| Reference: `openairplay/airplay2-receiver` `ap2/pairing/hap.py` | Authoritative source for HAP crypto constants and protocol flow |

---

## Next Steps (priority order)

1. **AirPlay video mode** (`/fp-setup2`, `/play`, `/scrub`, `/rate`, `/playback-info`, `/stop` → ExoPlayer) — GitHub issue
2. fps/resolution stats log in `MirroringVideoReceiver`
3. Verify the 4K video plane is not scaled through the 1080p UI layer
4. Persist the Ed25519 key across reinstalls (verify current behaviour first)
