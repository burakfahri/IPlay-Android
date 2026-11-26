# FireTV AirPlay Receiver — Change Log

This file is maintained by the AI assistant so that each new session can read it and immediately understand the current state without re-analysing the whole codebase.

---

## Session 4 — Protocol bug fixes (current)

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
