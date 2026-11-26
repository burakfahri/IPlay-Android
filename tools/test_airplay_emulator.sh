#!/usr/bin/env bash
# =============================================================================
# test_airplay_emulator.sh
#
# Makes the Android emulator reachable from macOS Screen Mirroring.
#
# HOW IT WORKS
# ============
# The Android emulator lives at 10.0.2.15 — a private virtual network that
# macOS cannot reach.  This script builds a bridge:
#
#   TCP control channel:
#     adb forward → Mac localhost:7000 → emulator:7000
#     Python proxy → Mac 0.0.0.0:17000 → Mac localhost:7000
#     (macOS Screen Mirroring connects to LAN IP:17000)
#
#   UDP video (port 5000 — RTP):
#     Python relay → Mac 0.0.0.0:5000 UDP → adb shell nc -u → emulator:5000
#
#   Bonjour advertisement:
#     dns-sd registers "FireTV-Emulator" on the Mac's real LAN IP:17000
#
# WHY TWO PORTS FOR TCP?
# ======================
# adb forward tcp:7000 tcp:7000 only binds 127.0.0.1:7000 (localhost only).
# macOS Screen Mirroring must connect from the LAN, so we add a Python proxy
# that listens on 0.0.0.0:17000 and relays to localhost:7000.
# Bonjour tells macOS to connect on port 17000.
#
# COMMON BLOCKERS
# ===============
# 1. macOS AirPlay Receiver also uses port 7000 → must be turned OFF:
#       System Settings → General → AirDrop & Handoff → AirPlay Receiver → OFF
#
# 2. Emulator must be running with the AirPlay app launched:
#       Android Studio → Run → Run 'app'
#
# USAGE
# =====
#   chmod +x tools/test_airplay_emulator.sh
#   ./tools/test_airplay_emulator.sh
#
#   Then: Control Center → Screen Mirroring → "FireTV-Emulator"
#   Press Ctrl-C to stop.
# =============================================================================

set -euo pipefail

SERVICE_PORT=7000    # Standard AirPlay port; proxy listens here; Bonjour advertises this
ADB_PORT=9999        # Internal port adb forward binds on localhost → emulator:7000
VIDEO_PORT=5000      # AirPlay RTP video (UDP)

# Backward-compat aliases used in the rest of the script
EMULATOR_PORT=$ADB_PORT
PROXY_PORT=$SERVICE_PORT

ADB="${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb"
if [[ ! -x "$ADB" ]]; then
  echo "❌  adb not found at $ADB"
  echo "    Set ANDROID_HOME or install Android SDK platform-tools."
  exit 1
fi

# ── Helpers ───────────────────────────────────────────────────────────────────
port_in_use_tcp() {
  lsof -nP -iTCP:"$1" -sTCP:LISTEN 2>/dev/null | grep -q "."
}

# ── Pre-flight ────────────────────────────────────────────────────────────────
echo "🔍  Pre-flight checks"

EMULATOR_SERIAL=$("$ADB" devices 2>/dev/null \
  | grep -E "emulator-[0-9]+" | awk '{print $1}' | head -1 || true)
if [[ -z "$EMULATOR_SERIAL" ]]; then
  echo "    ✗  No emulator connected."
  echo "       Device Manager → ▶ on your AVD, then re-run this script."
  exit 1
fi
echo "    ✓  Emulator: $EMULATOR_SERIAL"

# Port 7000 conflict check — macOS built-in AirPlay Receiver also uses 7000
if port_in_use_tcp "$SERVICE_PORT"; then
  echo ""
  echo "    ✗  Port $SERVICE_PORT is already in use on this Mac."
  echo ""
  echo "    This is almost always macOS's built-in AirPlay Receiver."
  echo "    Fix:"
  echo "      System Settings → General → AirDrop & Handoff"
  echo "      → \"AirPlay Receiver\"  → turn it  OFF"
  echo "    Then re-run this script."
  exit 1
fi
echo "    ✓  TCP port $SERVICE_PORT is free (standard AirPlay port)"

if port_in_use_tcp "$ADB_PORT"; then
  echo ""
  echo "    ✗  Internal ADB port $ADB_PORT is already in use."
  echo "    Kill whatever is using it, then re-run."
  echo "       lsof -nP -iTCP:$ADB_PORT -sTCP:LISTEN"
  exit 1
fi
echo "    ✓  TCP port $ADB_PORT is free (internal adb tunnel)"

# ── Write Python scripts ──────────────────────────────────────────────────────

# TCP proxy (control channel): listens on PROXY_PORT (all interfaces),
# forwards to EMULATOR_PORT (localhost only, via adb forward)
TCP_PROXY=$(mktemp /tmp/airplay_tcp_proxy_XXXXXX.py)
cat > "$TCP_PROXY" <<'PYEOF'
#!/usr/bin/env python3
"""TCP proxy: 0.0.0.0:LISTEN_PORT → 127.0.0.1:TARGET_PORT"""
import sys, socket, threading

LISTEN_PORT = int(sys.argv[1])
TARGET_PORT = int(sys.argv[2])

def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data: break
            dst.sendall(data)
    except: pass
    finally:
        for s in (src, dst):
            try: s.close()
            except: pass

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('', LISTEN_PORT))
srv.listen(10)
print(f"[TCP proxy] 0.0.0.0:{LISTEN_PORT} → 127.0.0.1:{TARGET_PORT}", flush=True)
while True:
    try:
        client, _ = srv.accept()
        upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        upstream.connect(('127.0.0.1', TARGET_PORT))
        threading.Thread(target=pipe, args=(client, upstream), daemon=True).start()
        threading.Thread(target=pipe, args=(upstream, client), daemon=True).start()
    except Exception as e:
        print(f"[TCP proxy] error: {e}", flush=True)
PYEOF

# UDP proxy (RTP video via adb-shell nc -u tunnel)
UDP_PROXY=$(mktemp /tmp/airplay_udp_proxy_XXXXXX.py)
cat > "$UDP_PROXY" <<'PYEOF'
#!/usr/bin/env python3
"""
UDP relay: macOS sends RTP video to Mac:5000 UDP.
We forward each datagram to emulator:5000 UDP via adb shell nc -u.
"""
import sys, socket, subprocess, threading, struct, queue, time

ADB          = sys.argv[1]
LISTEN_PORT  = int(sys.argv[2])
EMU_PORT     = int(sys.argv[3])

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(('', LISTEN_PORT))
print(f"[UDP relay] 0.0.0.0:{LISTEN_PORT} (UDP) → emulator:{EMU_PORT} (UDP)", flush=True)

q = queue.Queue(maxsize=500)

def sender():
    """Opens an adb shell pipeline to nc -u inside the emulator."""
    while True:
        try:
            proc = subprocess.Popen(
                [ADB, 'shell', f'nc -u 127.0.0.1 {EMU_PORT}'],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            while True:
                pkt = q.get()
                if pkt is None: break
                # prefix each datagram with a 2-byte big-endian length
                proc.stdin.write(struct.pack('>H', len(pkt)) + pkt)
                proc.stdin.flush()
        except Exception as e:
            print(f"[UDP relay] sender error: {e}", flush=True)
            time.sleep(1)

threading.Thread(target=sender, daemon=True).start()

print(f"[UDP relay] Ready", flush=True)
while True:
    try:
        data, _ = sock.recvfrom(65536)
        if not q.full():
            q.put(data)
    except Exception as e:
        print(f"[UDP relay] recv error: {e}", flush=True)
PYEOF

# ── Cleanup ───────────────────────────────────────────────────────────────────
TCP_PROXY_PID=""
UDP_PROXY_PID=""
DNS_PID=""
PLIST_FILE=""
CHECK_FILE=""

cleanup() {
  echo ""
  echo "🛑  Stopping…"
  [[ -n "$TCP_PROXY_PID" ]] && kill "$TCP_PROXY_PID" 2>/dev/null || true
  [[ -n "$UDP_PROXY_PID" ]] && kill "$UDP_PROXY_PID" 2>/dev/null || true
  [[ -n "$DNS_PID"       ]] && kill "$DNS_PID"       2>/dev/null || true
  "$ADB" forward --remove tcp:$EMULATOR_PORT 2>/dev/null || true
  rm -f "$TCP_PROXY" "$UDP_PROXY" "${PLIST_FILE:-}" "${CHECK_FILE:-}"
  echo "✓  Cleaned up."
}
trap cleanup EXIT INT TERM

# ── Step 1: adb forward (TCP control) ────────────────────────────────────────
echo ""
echo "🔌  Step 1: ADB port forward (TCP control channel)"
# Forward ADB_PORT on localhost → emulator port 7000 (AirPlay standard port)
"$ADB" forward tcp:$ADB_PORT tcp:7000
echo "    ✓  localhost:$ADB_PORT  →  emulator:7000"

# ── Step 2: Verify server is responding ──────────────────────────────────────
PLIST_FILE=$(mktemp /tmp/airplay_info_XXXXXX.xml)
echo ""
echo "🌐  Step 2: Checking AirPlay server on emulator (via adb tunnel)"

HTTP_CODE=$(curl -s --max-time 5 -w "%{http_code}" \
              "http://localhost:$ADB_PORT/info" \
              -o "$PLIST_FILE" 2>/dev/null || echo "000")
HTTP_CODE="${HTTP_CODE: -3}"   # keep only last 3 chars

if [[ "$HTTP_CODE" == "200" ]] && grep -q "<plist" "$PLIST_FILE" 2>/dev/null; then
  echo "    ✓  Server responding (HTTP 200)"
  DEVICE_ID=$(grep -A1 "deviceID" "$PLIST_FILE" \
              | grep "<string>" \
              | sed 's|.*<string>\(.*\)</string>.*|\1|' || echo "")
  echo "    deviceID = ${DEVICE_ID:-<not found>}"
  # Extract Ed25519 public key — macOS Ventura/Sonoma REQUIRES this in the
  # mDNS TXT record to show the device in Screen Mirroring.
  PK_HEX=$(grep -A1 "<key>pk</key>" "$PLIST_FILE" \
           | grep "<string>" \
           | sed 's|.*<string>\(.*\)</string>.*|\1|' || echo "")
  echo "    pk       = ${PK_HEX:-<not found — device will NOT appear on macOS Screen Mirroring>}"
else
  BODY_SIZE=$(wc -c < "$PLIST_FILE" 2>/dev/null | tr -d ' ' || echo "0")
  echo "    ✗  AirPlay server not responding correctly (HTTP ${HTTP_CODE})"
  echo ""
  if [[ "$BODY_SIZE" -gt 0 ]]; then
    echo "    ── Body received (${BODY_SIZE} bytes), first 80 chars:"
    head -c 80 "$PLIST_FILE" | cat -v | sed 's/^/       /'
    echo ""
    echo "    This is NOT our plist — macOS's own AirPlay Receiver may still be active."
    echo "    → System Settings → General → AirDrop & Handoff → AirPlay Receiver → OFF"
  else
    echo "    ── Empty response / connection refused"
    echo "    1. Make sure the AirPlay app is running in the emulator."
    echo "       Android Studio → Run → Run 'app'"
    echo "    2. Check Logcat for 'Address already in use' on port $EMULATOR_PORT."
  fi
  exit 1
fi

# ── Step 3: TCP proxy for control channel ────────────────────────────────────
echo ""
echo "🔀  Step 3: TCP proxy  (0.0.0.0:$PROXY_PORT → localhost:$EMULATOR_PORT)"
python3 "$TCP_PROXY" "$PROXY_PORT" "$EMULATOR_PORT" &
TCP_PROXY_PID=$!
sleep 1

CHECK_FILE=$(mktemp /tmp/airplay_check_XXXXXX.xml)
CHECK_CODE=$(curl -s --max-time 5 -w "%{http_code}" \
               "http://localhost:$PROXY_PORT/info" \
               -o "$CHECK_FILE" 2>/dev/null || echo "000")
CHECK_CODE="${CHECK_CODE: -3}"
if [[ "$CHECK_CODE" == "200" ]] && grep -q "<plist" "$CHECK_FILE" 2>/dev/null; then
  echo "    ✓  Proxy working (localhost:$PROXY_PORT → emulator:$EMULATOR_PORT)"
  rm -f "$CHECK_FILE"
else
  echo "    ✗  Proxy check failed (HTTP ${CHECK_CODE})"
  echo "       Is Python 3 installed?  brew install python3"
  exit 1
fi

# ── Step 4: UDP proxy for video stream ───────────────────────────────────────
echo ""
echo "🎥  Step 4: UDP relay  (0.0.0.0:$VIDEO_PORT → emulator:$VIDEO_PORT)"
python3 "$UDP_PROXY" "$ADB" "$VIDEO_PORT" "$VIDEO_PORT" &
UDP_PROXY_PID=$!
sleep 1
echo "    ✓  UDP relay started (PID $UDP_PROXY_PID)"

# ── Step 5: Bonjour advertisement ────────────────────────────────────────────
echo ""
echo "📣  Step 5: Registering Bonjour service (FireTV-Emulator on port $PROXY_PORT)"
DNSSD_DEVICE_ID="${DEVICE_ID:-00:11:22:33:44:55}"

# Derive a stable pairing-identity UUID from the device MAC address.
# macOS Screen Mirroring requires the `pi` TXT record (in addition to `pk`)
# to show an AirPlay 2 receiver; iOS does not require it, which is why the
# device appears on iPhone but not on Mac without this field.
MAC_HEX=$(echo "${DNSSD_DEVICE_ID}" | tr -d ':' | tr '[:upper:]' '[:lower:]')
_SRC="${MAC_HEX}${MAC_HEX}${MAC_HEX}"   # 36 hex chars
PI_UUID="${_SRC:0:8}-${_SRC:8:4}-4${_SRC:13:3}-a${_SRC:17:3}-${_SRC:20:12}"
echo "    pi       = ${PI_UUID}"

# Build TXT record array — pk + pi + AppleTV6,2 model required by macOS Ventura/Sonoma
DNS_TXT_ARGS=(
  "deviceid=${DNSSD_DEVICE_ID}"
  "features=0x5A7FFFF7,0x1E"
  "flags=0x4"
  "model=AppleTV6,2"
  "pi=${PI_UUID}"
  "srcvers=220.68"
  "vv=2"
)
if [[ -n "${PK_HEX:-}" ]]; then
  DNS_TXT_ARGS+=("pk=$PK_HEX")
  echo "    ✓  pk + pi TXT records included (required by macOS Ventura/Sonoma)"
else
  echo "    ⚠  pk NOT found in /info — device may not appear in Screen Mirroring on macOS"
fi

# Resolve Mac LAN IP before dns-sd so we can pass it to -P (proxy mode).
# dns-sd -P registers the service as if it originates from a DIFFERENT host,
# preventing macOS from filtering it out as "self" in Screen Mirroring.
MAC_IP=$(ipconfig getifaddr en0 2>/dev/null \
         || ipconfig getifaddr en1 2>/dev/null \
         || echo "127.0.0.1")

# Use -P (proxy) instead of -R (register) so macOS does not recognise the
# service as coming from the same machine and hide it in Screen Mirroring.
#   dns-sd -P Name Type Domain Port Host IP [key=value …]
dns-sd -P "FireTV-Emulator" _airplay._tcp local $PROXY_PORT \
  "firetv-emulator.local." "$MAC_IP" \
  "${DNS_TXT_ARGS[@]}" \
  &
DNS_PID=$!
sleep 1

echo ""
echo "══════════════════════════════════════════════════════════════"
echo "✅  Ready!  Mac LAN IP = $MAC_IP"
echo ""
echo "   On your Mac:"
echo "   Control Center → Screen Mirroring"
echo "   → Select  'FireTV-Emulator'"
echo "═══════════════════════════════════════════════════════════════"
echo ""
echo "   TCP control : 0.0.0.0:$PROXY_PORT → localhost:$EMULATOR_PORT → emulator:$EMULATOR_PORT"
echo "   UDP video   : 0.0.0.0:$VIDEO_PORT   → emulator:$VIDEO_PORT"
echo "   Bonjour     : FireTV-Emulator @ $MAC_IP:$PROXY_PORT"
echo ""
echo "Watch Logcat for:"
echo "   'Client connected:'  — macOS opened the control channel"
echo "   '▶ Streaming'        — RTSP handshake complete, video flowing"
echo ""
echo "Press Ctrl-C to stop."

wait $TCP_PROXY_PID
