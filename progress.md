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
| 2 | AirPlay control channel: `/info`, HAP pair-setup, pair-verify, RTSP ANNOUNCE/SETUP/RECORD | 🔄 In progress |
| 3 | RTP video pipeline: UDP receive → H.264 NALU → MediaCodec → Surface | 🟡 Scaffolded, not tested end-to-end |

---

## Current State (last updated: 2026-04-24)

### What works (verified via proxy logs)

- Device appears in macOS and iOS Screen Mirroring list ✅
- `GET /info` → correct binary plist with `pk`, `features`, `deviceid` ✅
- `POST /pair-setup` transient (32-byte Ed25519 key exchange) → correct 32-byte response ✅
- `POST /pair-verify` raw M1 → M2 (144-byte signed X25519 response) ✅ — iPhone accepts it and proceeds
- `POST /pair-setup` → `POST /pair-verify` → second `POST /pair-verify` sequence flows through ✅

### What's broken / under investigation

- **Second pair-verify closes without ANNOUNCE** — after the full sequence (pair-verify → pair-setup → pair-verify), connection closes. Root cause being diagnosed. Leading hypothesis: the Ed25519 signature in pair-verify M2 is not being accepted by the iPhone because `deviceId` in the signature still doesn't match what was advertised (e.g. `RtspHandler` was re-deriving it — fixed last session, needs re-test).
- **RTSP ANNOUNCE / SETUP / RECORD** — not yet reached in any captured session
- **RTP/video pipeline** — untested end-to-end

### Last bug fixed

All pair-verify signatures used `deviceId` (MAC address, e.g. `AA:BB:CC:DD:EE:FF`) as the "Accessory Pairing Identifier" in the Ed25519 signature message. The reference implementation (`ap2/pairing/hap.py`) uses `pairing_id` which is the `pi` UUID field (e.g. `aa5cb8df-7f14-4249-901a-5e748ce57a93`). Fixed — `HapPairing.pairingId` now returns `AirPlayUtils.generatePairingId(deviceId)` (the pi UUID) and all three signature sites use it. The `pi` field was also missing from the mDNS TXT record — added.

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
features=0x5A7FFFF7,0x1E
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

1. **Re-test after `deviceId` consistency fix** — redeploy to emulator, run bridge, check if ANNOUNCE arrives after the second pair-verify
2. **Handle binary plist `/info` response natively** — the proxy currently converts our XML plist to binary plist on the fly; the app should serve binary plist directly (use a plist library or hand-craft the binary format)
3. **Test RTSP ANNOUNCE/SETUP/RECORD flow** — once pairing is accepted, verify SDP parsing, port negotiation, and session state
4. **End-to-end video** — connect `RtpReceiver` → `NaluAssembler` → `VideoDecoder` with a real stream; verify AES-128 decryption from SDP key/IV
5. **Test on real Fire Stick** (not just emulator) — ADB over Wi-Fi, check mDNS works over the LAN
6. **Persistent key pair** — currently `HapPairing` generates a new Ed25519 key on every app start; iOS will show a "trust" prompt every time; persist the key to `SharedPreferences` or a keystore
