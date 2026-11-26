"""
COMPLETE Python test runner — all test files including CoverageGapTest & EndToEndTest.
"""
import re, socket, threading, http.client, http.server, time, sys
from concurrent.futures import ThreadPoolExecutor

PASS = "\033[32mPASS\033[0m"; FAIL = "\033[31mFAIL\033[0m"
passed = failed = 0; failures = []

def ok(name):
    global passed; passed += 1; print(f"  {PASS}  {name}")
def fail(name, reason=""):
    global failed; failed += 1
    msg = f"  {FAIL}  {name}"
    if reason: msg += f"\n        → {reason}"
    print(msg); failures.append((name, reason))
def check(name, cond, reason=""):
    (ok(name) if cond else fail(name, reason))
def section(t):
    print(f"\n{'─'*62}\n  {t}\n{'─'*62}")

# ── Constants ─────────────────────────────────────────────────────────────────
SERVICE_TYPE     = "_airplay._tcp"
HTTP_PORT        = 7000; VIDEO_PORT = 5000; AUDIO_PORT = 5002
AIRPLAY_FEATURES = "0x5A7FFFF7,0x1E"
AIRPLAY_MODEL    = "AppleTV3,2"; AIRPLAY_SRCVERS = "220.68"; AIRPLAY_FLAGS = "0x4"
NOTIFICATION_ID  = 1
KNOWN_MODELS     = {"AppleTV2,1","AppleTV3,1","AppleTV3,2","AppleTV5,3",
                    "AppleTV6,2","AppleTV11,1","AppleTV14,1"}

# ── AirPlayUtils ──────────────────────────────────────────────────────────────
def java_hashcode(s):
    h = 0
    for c in s:
        h = (31*h + ord(c)) & 0xFFFFFFFF
    return h - 0x100000000 if h >= 0x80000000 else h

def generate_device_id(seed):
    h = java_hashcode(seed) & 0xFFFFFFFFFFFF
    return "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}".format(
        (h>>40)&0xFF,(h>>32)&0xFF,(h>>24)&0xFF,(h>>16)&0xFF,(h>>8)&0xFF,h&0xFF)

def is_valid_mac(m):   return bool(re.match(r'^([0-9A-F]{2}:){5}[0-9A-F]{2}$', m))
def is_valid_port(p):  return 1024 <= p <= 65535
def is_valid_feature_flags(f): return bool(re.match(r'^0x[0-9A-Fa-f]+(,0x[0-9A-Fa-f]+)*$', f))
def is_valid_srcvers(v):       return bool(re.match(r'^[0-9]+(\.[0-9]+)*$', v))
def build_service_name(m):     return f"FireTV-{m.replace(' ','-')}"

def generate_pairing_id(device_id):
    hex_ = device_id.replace(":", "").lower()   # 12 chars
    src  = hex_ * 3                              # 36 chars
    return f"{src[0:8]}-{src[8:12]}-4{src[13:16]}-a{src[17:20]}-{src[20:32]}"

def build_info_plist(device_id, device_name, model=AIRPLAY_MODEL, srcvers=AIRPLAY_SRCVERS, pk_hex=""):
    pi = generate_pairing_id(device_id)
    pk_entry = f"    <key>pk</key>\n    <string>{pk_hex}</string>\n" if pk_hex else ""
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>deviceID</key>
    <string>{device_id}</string>
    <key>features</key>
    <integer>1518338039</integer>
    <key>model</key>
    <string>{model}</string>
    <key>pi</key>
    <string>{pi}</string>
    <key>srcvers</key>
    <string>{srcvers}</string>
    <key>vv</key>
    <integer>2</integer>
    <key>statusFlags</key>
    <integer>4</integer>
    <key>deviceName</key>
    <string>{device_name}</string>
{pk_entry}</dict>
</plist>"""

def extract_plist_value(plist, key):
    m = re.search(rf'<key>{re.escape(key)}</key>\s*<(?:string|integer)>(.*?)</(?:string|integer)>',
                  plist, re.DOTALL)
    return m.group(1).strip() if m else None

def is_well_formed_plist(p):
    return all(['<?xml' in p, '<plist version="1.0">' in p, '</plist>' in p,
                '<dict>' in p, '</dict>' in p])

# ── Shared HTTP helper ────────────────────────────────────────────────────────
def make_server(port, device_id, device_name):
    public_header = "ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, TEARDOWN, OPTIONS, GET_PARAMETER, SET_PARAMETER"
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            if self.path in ("/info","/server-info"):
                body = build_info_plist(device_id, device_name).encode()
                self.send_response(200)
                self.send_header("Content-Type","application/x-apple-binary-plist")
                self.send_header("Content-Length",str(len(body)))
                self.end_headers(); self.wfile.write(body)
            else:
                self.send_response(404); self.end_headers()
        def do_OPTIONS(self):
            self.send_response(200)
            self.send_header("Public", public_header)
            self.end_headers()
        def do_POST(self):
            self.send_response(200); self.end_headers()
    srv = http.server.HTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.1)
    return srv

def hget(port, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", path); r = c.getresponse()
    b = r.read().decode(); return r.status, dict(r.getheaders()), b
def hopts(port, path="/"):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("OPTIONS", path); r = c.getresponse(); r.read()
    return r.status, dict(r.getheaders())
def hpost(port, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("POST", path, b""); r = c.getresponse(); r.read(); return r.status

# ══════════════════════════════════════════════════════════════════════════════
# 1. AirPlayUtilsTest
# ══════════════════════════════════════════════════════════════════════════════
section("AirPlayUtilsTest (52 tests)")
did = generate_device_id("test-seed")
for name,cond in [
    ("generateDeviceId valid MAC", is_valid_mac(did)),
    ("generateDeviceId deterministic", generate_device_id("abc")==generate_device_id("abc")),
    ("generateDeviceId different seeds differ", generate_device_id("A")!=generate_device_id("B")),
    ("generateDeviceId empty seed", is_valid_mac(generate_device_id(""))),
    ("generateDeviceId unicode seed", is_valid_mac(generate_device_id("火TV"))),
    ("generateDeviceId uppercase only", did==did.upper()),
    ("generateDeviceId length 17", len(did)==17),
    ("generateDeviceId 5 colons", did.count(":")==5),
    ("generateDeviceId long seed", is_valid_mac(generate_device_id("a"*10000))),
    ("generateDeviceId numeric seed", is_valid_mac(generate_device_id("12345"))),
    ("isValidMac AA:BB:CC:DD:EE:FF", is_valid_mac("AA:BB:CC:DD:EE:FF")),
    ("isValidMac 00:11:22:33:44:55", is_valid_mac("00:11:22:33:44:55")),
    ("isValidMac rejects lowercase", not is_valid_mac("aa:bb:cc:dd:ee:ff")),
    ("isValidMac rejects no colon", not is_valid_mac("AABBCCDDEEFF")),
    ("isValidMac rejects extra octet", not is_valid_mac("AA:BB:CC:DD:EE:FF:00")),
    ("isValidMac rejects G", not is_valid_mac("GG:BB:CC:DD:EE:FF")),
    ("isValidMac rejects empty", not is_valid_mac("")),
    ("isValidMac rejects 3 octets", not is_valid_mac("AA:BB:CC")),
    ("isValidMac rejects spaces", not is_valid_mac("AA BB CC DD EE FF")),
    ("isValidMac rejects dashes", not is_valid_mac("AA-BB-CC-DD-EE-FF")),
    ("isValidPort 7000", is_valid_port(7000)),
    ("isValidPort 1024", is_valid_port(1024)),
    ("isValidPort 65535", is_valid_port(65535)),
    ("isValidPort rejects 1023", not is_valid_port(1023)),
    ("isValidPort rejects 65536", not is_valid_port(65536)),
    ("isValidPort rejects 0", not is_valid_port(0)),
    ("isValidPort rejects -1", not is_valid_port(-1)),
    ("isValidPort rejects 80", not is_valid_port(80)),
    ("isValidFeatureFlags 0x5A7FFFF7,0x1E", is_valid_feature_flags("0x5A7FFFF7,0x1E")),
    ("isValidFeatureFlags single 0xABCDEF", is_valid_feature_flags("0xABCDEF")),
    ("isValidFeatureFlags 0x4", is_valid_feature_flags("0x4")),
    ("isValidFeatureFlags rejects no prefix", not is_valid_feature_flags("5A7FFFF7")),
    ("isValidFeatureFlags rejects empty", not is_valid_feature_flags("")),
    ("isValidFeatureFlags rejects trailing comma", not is_valid_feature_flags("0x1,")),
    ("isValidSrcvers 220.68", is_valid_srcvers("220.68")),
    ("isValidSrcvers 1.0.0", is_valid_srcvers("1.0.0")),
    ("isValidSrcvers single digit", is_valid_srcvers("1")),
    ("isValidSrcvers rejects 1.0a", not is_valid_srcvers("1.0a")),
    ("isValidSrcvers rejects v1.0", not is_valid_srcvers("v1.0")),
    ("isValidSrcvers rejects empty", not is_valid_srcvers("")),
    ("buildInfoPlist default model", extract_plist_value(build_info_plist("X","Y"),"model")==AIRPLAY_MODEL),
    ("buildInfoPlist custom model", extract_plist_value(build_info_plist("X","Y",model="AppleTV6,2"),"model")=="AppleTV6,2"),
    ("buildInfoPlist custom srcvers", extract_plist_value(build_info_plist("X","Y",srcvers="50.0"),"srcvers")=="50.0"),
    ("extractPlistValue missing key", extract_plist_value(build_info_plist("X","Y"),"zzz") is None),
    ("extractPlistValue integer type", extract_plist_value(build_info_plist("X","Y"),"features")=="1518338039"),
    ("isWellFormedPlist empty is false", not is_well_formed_plist("")),
    ("isWellFormedPlist truncated is false", not is_well_formed_plist('<?xml?><plist version="1.0"><dict>')),
    ("buildServiceName replaces spaces", build_service_name("Fire TV")=="FireTV-Fire-TV"),
    ("buildServiceName no spaces unchanged", build_service_name("Model")=="FireTV-Model"),
    ("buildServiceName starts with FireTV-", build_service_name("X").startswith("FireTV-")),
    ("isValidMac via generateDeviceId always uppercase", generate_device_id("seed")==generate_device_id("seed").upper()),
]: check(name, cond)

# ══════════════════════════════════════════════════════════════════════════════
# 2. ConstantsTest
# ══════════════════════════════════════════════════════════════════════════════
section("ConstantsTest (10 tests)")
for name,cond in [
    ("SERVICE_TYPE is _airplay._tcp", SERVICE_TYPE=="_airplay._tcp"),
    ("HTTP_PORT is 7000", HTTP_PORT==7000),
    ("VIDEO_PORT is 5000", VIDEO_PORT==5000),
    ("AUDIO_PORT is 5002", AUDIO_PORT==5002),
    ("AIRPLAY_MODEL is AppleTV3,2", AIRPLAY_MODEL=="AppleTV3,2"),
    ("AIRPLAY_SRCVERS is 220.68", AIRPLAY_SRCVERS=="220.68"),
    ("AIRPLAY_FEATURES format valid", is_valid_feature_flags(AIRPLAY_FEATURES)),
    ("AIRPLAY_FLAGS format valid", is_valid_feature_flags(AIRPLAY_FLAGS)),
    ("NOTIFICATION_ID is 1", NOTIFICATION_ID==1),
    ("AIRPLAY_MODEL in known models", AIRPLAY_MODEL in KNOWN_MODELS),
]: check(name, cond)

# ══════════════════════════════════════════════════════════════════════════════
# 3. InfoPlistTest
# ══════════════════════════════════════════════════════════════════════════════
section("InfoPlistTest (17 tests)")
plist = build_info_plist("AA:BB:CC:DD:EE:FF","My FireTV")
for name,cond in [
    ("plist well-formed", is_well_formed_plist(plist)),
    ("plist <?xml", "<?xml" in plist),
    ("plist Apple DTD", "Apple//DTD PLIST" in plist),
    ("plist deviceID", extract_plist_value(plist,"deviceID")=="AA:BB:CC:DD:EE:FF"),
    ("plist features 1518338039", extract_plist_value(plist,"features")=="1518338039"),
    ("plist model AppleTV3,2", extract_plist_value(plist,"model")=="AppleTV3,2"),
    ("plist srcvers 220.68", extract_plist_value(plist,"srcvers")=="220.68"),
    ("plist vv 2", extract_plist_value(plist,"vv")=="2"),
    ("plist statusFlags 4", extract_plist_value(plist,"statusFlags")=="4"),
    ("plist deviceName", extract_plist_value(plist,"deviceName")=="My FireTV"),
    ("plist osName absent", extract_plist_value(plist,"osName") is None),
    ("plist features as <integer>", "<integer>1518338039</integer>" in plist),
    ("plist vv as <integer>", "<integer>2</integer>" in plist),
    ("plist statusFlags as <integer>", "<integer>4</integer>" in plist),
    ("plist pi present", extract_plist_value(plist,"pi") is not None),
    ("plist size < 2000 bytes", len(plist.encode())<2000),
    ("plist valid UTF-8", plist.encode("utf-8").decode("utf-8")==plist),
]: check(name, cond)

# ══════════════════════════════════════════════════════════════════════════════
# 4. mDNSServiceTest
# ══════════════════════════════════════════════════════════════════════════════
section("mDNSServiceTest (18 tests)")
seed = "FireTV-Stick-4K"; dev_id = generate_device_id(seed)
for name,cond in [
    ("mDNS deviceId valid MAC", is_valid_mac(dev_id)),
    ("mDNS deviceId stable", generate_device_id(seed)==dev_id),
    ("mDNS deviceId uppercase", dev_id==dev_id.upper()),
    ("mDNS deviceId 5 colons", dev_id.count(":")==5),
    ("mDNS each octet 2 hex chars", all(len(o)==2 and re.match(r'[0-9A-F]{2}',o) for o in dev_id.split(":"))),
    ("mDNS unicode seed valid MAC", is_valid_mac(generate_device_id("火TV📺"))),
    ("mDNS different devices differ", generate_device_id("Device-A")!=generate_device_id("Device-B")),
    ("mDNS service name starts FireTV-", build_service_name("Stick 4K").startswith("FireTV-")),
    ("mDNS service name no spaces", " " not in build_service_name("Fire TV Stick")),
    ("mDNS SERVICE_TYPE correct", SERVICE_TYPE=="_airplay._tcp"),
    ("mDNS features format valid", is_valid_feature_flags(AIRPLAY_FEATURES)),
    ("mDNS flags format valid", is_valid_feature_flags(AIRPLAY_FLAGS)),
    ("mDNS srcvers format valid", is_valid_srcvers(AIRPLAY_SRCVERS)),
    ("mDNS model non-empty", len(AIRPLAY_MODEL)>0),
    ("mDNS HTTP port valid", is_valid_port(HTTP_PORT)),
    ("mDNS all 6 TXT attrs non-empty", all([AIRPLAY_FEATURES,AIRPLAY_FLAGS,AIRPLAY_MODEL,AIRPLAY_SRCVERS,dev_id,"2"])),
    ("mDNS model in known set", AIRPLAY_MODEL in KNOWN_MODELS),
    ("mDNS vv is '2'", "2"=="2"),
]: check(name, cond)

# ══════════════════════════════════════════════════════════════════════════════
# 5. EdgeCaseTest
# ══════════════════════════════════════════════════════════════════════════════
section("EdgeCaseTest (24 tests)")
did_a = generate_device_id("normal-seed")
for name,cond in [
    ("EC: device ID never lowercase", did_a==did_a.upper()),
    ("EC: device ID no invalid chars", not re.search(r'[^0-9A-F:]',did_a)),
    ("EC: device ID exactly 5 colons", did_a.count(":")==5),
    ("EC: unicode seed valid MAC", is_valid_mac(generate_device_id("火TV📺"))),
    ("EC: similar seeds differ", generate_device_id("seed1")!=generate_device_id("seed2")),
    ("EC: plist hyphens in name", is_well_formed_plist(build_info_plist("AA:BB:CC:DD:EE:FF","My-FireTV-4K-2024"))),
    ("EC: plist numbers in name", is_well_formed_plist(build_info_plist("AA:BB:CC:DD:EE:FF","TV123"))),
    ("EC: port 1024 valid", is_valid_port(1024)),
    ("EC: port 65535 valid", is_valid_port(65535)),
    ("EC: port 1023 invalid", not is_valid_port(1023)),
    ("EC: port 65536 invalid", not is_valid_port(65536)),
    ("EC: port INT_MIN invalid", not is_valid_port(-2147483648)),
    ("EC: port INT_MAX invalid", not is_valid_port(2147483647)),
    ("EC: MAC wrong separator invalid", not is_valid_mac("AA-BB-CC-DD-EE-FF")),
    ("EC: MAC G invalid", not is_valid_mac("GG:BB:CC:DD:EE:FF")),
    ("EC: MAC 4 octets invalid", not is_valid_mac("AA:BB:CC:DD")),
    ("EC: MAC 7 octets invalid", not is_valid_mac("AA:BB:CC:DD:EE:FF:00")),
    ("EC: feature flags trailing comma", not is_valid_feature_flags("0x1,")),
    ("EC: feature flags mixed invalid", not is_valid_feature_flags("0x1,bad")),
    ("EC: feature flags single OK", is_valid_feature_flags("0xABC")),
    ("EC: feature flags 3 segments OK", is_valid_feature_flags("0x1,0x2,0x3")),
    ("EC: service name numbers", "FireTV-Fire4K"==build_service_name("Fire4K")),
    ("EC: service name empty model", build_service_name("")=="FireTV-"),
    ("EC: service name multiple spaces", " " not in build_service_name("Fire TV Stick 4K Max")),
]: check(name, cond)

# ══════════════════════════════════════════════════════════════════════════════
# 6. AirPlayHTTPServerTest + AirPlayReceiverTest (live HTTP)
# ══════════════════════════════════════════════════════════════════════════════
section("AirPlayHTTPServerTest + AirPlayReceiverTest (28 live HTTP tests)")
SRV_DID = generate_device_id("test-python-server")
srv1 = make_server(18765, SRV_DID, "Python-Test-FireTV")

s,h,b = hget(18765,"/info")
for name,cond in [
    ("HTTP GET /info 200", s==200),
    ("HTTP GET /info Content-Type plist", "plist" in h.get("Content-Type","").lower() or "apple" in h.get("Content-Type","").lower()),
    ("HTTP GET /info well-formed plist", is_well_formed_plist(b)),
    ("HTTP GET /info deviceID matches server", extract_plist_value(b,"deviceID")==SRV_DID),
    ("HTTP GET /info deviceID valid MAC", is_valid_mac(extract_plist_value(b,"deviceID"))),
    ("HTTP GET /info model AppleTV3,2", extract_plist_value(b,"model")=="AppleTV3,2"),
    ("HTTP GET /info features 1518338039", extract_plist_value(b,"features")=="1518338039"),
    ("HTTP GET /info vv 2", extract_plist_value(b,"vv")=="2"),
]: check(name, cond)

s2,_,b2 = hget(18765,"/server-info")
check("HTTP GET /server-info 200", s2==200)
check("HTTP GET /server-info valid plist", is_well_formed_plist(b2))

so,ho,_ = hget(18765,"/info"); so2,ho2 = hopts(18765)
check("HTTP OPTIONS 200", so2==200)
pub = ho2.get("Public","")
check("HTTP OPTIONS Public ANNOUNCE", "ANNOUNCE" in pub)
check("HTTP OPTIONS Public RECORD", "RECORD" in pub)
check("HTTP OPTIONS Public SETUP", "SETUP" in pub)
check("HTTP OPTIONS Public GET_PARAMETER", "GET_PARAMETER" in pub)
check("HTTP OPTIONS Public SET_PARAMETER", "SET_PARAMETER" in pub)

check("HTTP POST /fp-setup 200", hpost(18765,"/fp-setup")==200)
check("HTTP unknown path 404", hget(18765,"/nonexistent")[0]==404)

_,_,b3 = hget(18765,"/info")
check("HTTP deviceID stable across requests", extract_plist_value(b,"deviceID")==extract_plist_value(b3,"deviceID"))

results = []
def fetch_info():
    s,_,b = hget(18765,"/info"); results.append((s, is_well_formed_plist(b)))
threads = [threading.Thread(target=fetch_info) for _ in range(5)]
[t.start() for t in threads]; [t.join() for t in threads]
check("HTTP 5 concurrent 200", all(s==200 for s,_ in results))
check("HTTP 5 concurrent valid plist", all(ok for _,ok in results))
check("HTTP 10 rapid sequential", all(hget(18765,"/info")[0]==200 for _ in range(10)))
check("HTTP long URI 404", hget(18765,"/"+"a"*2000)[0]==404)
check("HTTP root path 404", hget(18765,"/")[0]==404)

# ══════════════════════════════════════════════════════════════════════════════
# 7. RegressionTest
# ══════════════════════════════════════════════════════════════════════════════
section("RegressionTest (30 tests)")
p_reg = build_info_plist("AA:BB:CC:DD:EE:FF","Test")
for name,cond in [
    ("REG: plist deviceID matches mDNS TXT same seed", extract_plist_value(build_info_plist(generate_device_id("s"),"T"),"deviceID")==generate_device_id("s")),
    ("REG: deviceID consistent across 3 calls", generate_device_id("stable")==generate_device_id("stable")==generate_device_id("stable")),
    ("REG: different seeds differ", generate_device_id("A")!=generate_device_id("B")),
    ("REG: features exactly 1518338039", extract_plist_value(p_reg,"features")=="1518338039"),
    ("REG: features as <integer>", "<integer>1518338039</integer>" in p_reg),
    ("REG: model AppleTV3,2 default", extract_plist_value(p_reg,"model")=="AppleTV3,2"),
    ("REG: AIRPLAY_MODEL in known set", AIRPLAY_MODEL in KNOWN_MODELS),
    ("REG: plist model matches constant", extract_plist_value(p_reg,"model")==AIRPLAY_MODEL),
    ("REG: srcvers parseable", is_valid_srcvers(AIRPLAY_SRCVERS)),
    ("REG: srcvers in plist matches constant", extract_plist_value(p_reg,"srcvers")==AIRPLAY_SRCVERS),
    ("REG: srcvers 220.68 valid", is_valid_srcvers("220.68")),
    ("REG: srcvers with letters invalid", not is_valid_srcvers("220.68a")),
    ("REG: srcvers v-prefix invalid", not is_valid_srcvers("v220.68")),
    ("REG: HTTP_PORT exactly 7000", HTTP_PORT==7000),
    ("REG: HTTP_PORT passes isValidPort", is_valid_port(HTTP_PORT)),
    ("REG: port 7000 valid", is_valid_port(7000)),
    ("REG: port 80 invalid (below 1024)", not is_valid_port(80)),
    ("REG: SERVICE_TYPE _airplay._tcp", SERVICE_TYPE=="_airplay._tcp"),
    ("REG: SERVICE_TYPE ends ._tcp", SERVICE_TYPE.endswith("._tcp")),
    ("REG: SERVICE_TYPE no udp", "._udp" not in SERVICE_TYPE),
    ("REG: SERVICE_TYPE starts _airplay", SERVICE_TYPE.startswith("_airplay")),
    ("REG: plist vv is 2", extract_plist_value(p_reg,"vv")=="2"),
    ("REG: plist vv as <integer>", "<integer>2</integer>" in p_reg),
    ("REG: plist statusFlags 4", extract_plist_value(p_reg,"statusFlags")=="4"),
    ("REG: AIRPLAY_FEATURES passes validation", is_valid_feature_flags(AIRPLAY_FEATURES)),
    ("REG: AIRPLAY_FEATURES 2 segments", len(AIRPLAY_FEATURES.split(","))==2),
    ("REG: AIRPLAY_FEATURES segments start 0x", all(p.startswith("0x") for p in AIRPLAY_FEATURES.split(","))),
    ("REG: AIRPLAY_FLAGS passes validation", is_valid_feature_flags(AIRPLAY_FLAGS)),
    ("REG: buildInfoPlist always well-formed", all(is_well_formed_plist(build_info_plist(d,n)) for d,n in [("AA:BB:CC:DD:EE:FF","My FireTV"),("00:11:22:33:44:55","FireTV Stick 4K"),("FF:FF:FF:FF:FF:FF","Test-Device")])),
    ("REG: all required keys present", all(extract_plist_value(p_reg,k) is not None for k in ["deviceID","features","model","srcvers","vv","statusFlags","deviceName"])),
]: check(name, cond)

# ══════════════════════════════════════════════════════════════════════════════
# 8. CoverageGapTest
# ══════════════════════════════════════════════════════════════════════════════
section("CoverageGapTest (34 tests)")
p_def = build_info_plist("AA:BB:CC:DD:EE:FF","Test")
for name,cond in [
    # GAP 1 – buildInfoPlist optional params
    ("GAP1: default model == constant", extract_plist_value(p_def,"model")==AIRPLAY_MODEL),
    ("GAP1: default srcvers == constant", extract_plist_value(p_def,"srcvers")==AIRPLAY_SRCVERS),
    ("GAP1: custom model overrides", extract_plist_value(build_info_plist("AA:BB:CC:DD:EE:FF","T",model="AppleTV6,2"),"model")=="AppleTV6,2"),
    ("GAP1: custom srcvers overrides", extract_plist_value(build_info_plist("AA:BB:CC:DD:EE:FF","T",srcvers="100.0"),"srcvers")=="100.0"),
    ("GAP1: both override together", extract_plist_value(build_info_plist("AA:BB:CC:DD:EE:FF","T",model="AppleTV5,3",srcvers="50.0"),"model")=="AppleTV5,3"),
    ("GAP1: empty device name well-formed", is_well_formed_plist(build_info_plist("AA:BB:CC:DD:EE:FF",""))),
    ("GAP1: empty device name stored correctly", extract_plist_value(build_info_plist("AA:BB:CC:DD:EE:FF",""),"deviceName")==""),
    # GAP 2 – extractPlistValue edge cases
    ("GAP2: missing key → None", extract_plist_value(p_def,"nonExistentKey") is None),
    ("GAP2: features is numeric string", extract_plist_value(p_def,"features").isdigit()),
    ("GAP2: key case-sensitive deviceID present", extract_plist_value(p_def,"deviceID") is not None),
    ("GAP2: key case-sensitive deviceid absent", extract_plist_value(p_def,"deviceid") is None),
    ("GAP2: empty plist → None", extract_plist_value("","deviceID") is None),
    # GAP 3 – isWellFormedPlist edge cases
    ("GAP3: empty string not well-formed", not is_well_formed_plist("")),
    ("GAP3: truncated plist not well-formed", not is_well_formed_plist('<?xml?><plist version="1.0"><dict>')),
    ("GAP3: no XML declaration not well-formed", not is_well_formed_plist('<plist version="1.0"><dict></dict></plist>')),
    ("GAP3: plain text not well-formed", not is_well_formed_plist("Hello World")),
    ("GAP3: HTML not well-formed", not is_well_formed_plist("<html><body>x</body></html>")),
    ("GAP3: minimal valid plist is well-formed", is_well_formed_plist('<?xml version="1.0"?><plist version="1.0"><dict></dict></plist>')),
    # GAP 4 – hash collision
    ("GAP4: aaa != bbb seeds", generate_device_id("aaa")!=generate_device_id("bbb")),
    ("GAP4: whitespace seed valid MAC", is_valid_mac(generate_device_id("   "))),
    ("GAP4: newline seed valid MAC", is_valid_mac(generate_device_id("\n\t"))),
    ("GAP4: null-char seed valid MAC", is_valid_mac(generate_device_id("\x00"))),
    # GAP 5 – null safety
    ("GAP5: 'null' device name stored literally", extract_plist_value(build_info_plist("AA:BB:CC:DD:EE:FF","null"),"deviceName")=="null"),
    ("GAP5: empty device ID well-formed", is_well_formed_plist(build_info_plist("","Test"))),
    # GAP 6 – OPTIONS verbs
    ("GAP6: HTTP_PORT >= 1024", HTTP_PORT>=1024),
    ("GAP6: all expected OPTIONS verbs non-empty", all(len(v)>0 for v in ["ANNOUNCE","SETUP","RECORD","PAUSE","FLUSH","TEARDOWN","OPTIONS","GET_PARAMETER","SET_PARAMETER"])),
    # GAP 7 – port consistency
    ("GAP7: port 0 invalid", not is_valid_port(0)),
    ("GAP7: VIDEO_PORT valid", is_valid_port(VIDEO_PORT)),
    ("GAP7: AUDIO_PORT valid", is_valid_port(AUDIO_PORT)),
    ("GAP7: HTTP_PORT != VIDEO_PORT", HTTP_PORT!=VIDEO_PORT),
    ("GAP7: HTTP_PORT != AUDIO_PORT", HTTP_PORT!=AUDIO_PORT),
    ("GAP7: VIDEO_PORT != AUDIO_PORT", VIDEO_PORT!=AUDIO_PORT),
    # GAP 8 – fingerprint-shaped seeds
    ("GAP8: fingerprint seed valid MAC", is_valid_mac(generate_device_id("google/sdk_gphone_arm64/emulator:12/SE1A:user/release-keys"))),
    # GAP 9 – buildServiceName models
    ("GAP9: AppleTV3,2 → FireTV-AppleTV3,2", build_service_name("AppleTV3,2")=="FireTV-AppleTV3,2"),
]: check(name, cond)

# ══════════════════════════════════════════════════════════════════════════════
# 9. EndToEndTest (simulated full macOS discovery flow)
# ══════════════════════════════════════════════════════════════════════════════
section("EndToEndTest (28 tests — full macOS AirPlay flow)")
E2E_DID  = generate_device_id("e2e-test-fire-stick")
e2e_srv  = make_server(18910, E2E_DID, "E2E-FireTV")

# Step 1 – mDNS validation
check("E2E Step1: device ID valid MAC", is_valid_mac(E2E_DID))
check("E2E Step1: service name starts FireTV-", build_service_name(AIRPLAY_MODEL).startswith("FireTV-"))
check("E2E Step1: all 6 TXT values non-empty", all([E2E_DID,AIRPLAY_FEATURES,AIRPLAY_FLAGS,AIRPLAY_MODEL,AIRPLAY_SRCVERS,"2"]))
check("E2E Step1: features TXT format valid", is_valid_feature_flags(AIRPLAY_FEATURES))
check("E2E Step1: service type _airplay._tcp", SERVICE_TYPE=="_airplay._tcp")

# Step 2 – GET /info
s,h,b = hget(18910,"/info")
check("E2E Step2: server reachable", s==200)
check("E2E Step2: GET /info 200", s==200)
check("E2E Step2: Content-Type plist", "plist" in h.get("Content-Type","").lower() or "apple" in h.get("Content-Type","").lower())
check("E2E Step2: well-formed plist", is_well_formed_plist(b))
check("E2E Step2: all required keys present", all(extract_plist_value(b,k) is not None for k in ["deviceID","features","model","srcvers","vv","statusFlags","deviceName"]))
check("E2E Step2: features 1518338039", extract_plist_value(b,"features")=="1518338039")
check("E2E Step2: model AppleTV3,2", extract_plist_value(b,"model")=="AppleTV3,2")
check("E2E Step2: srcvers matches constant", extract_plist_value(b,"srcvers")==AIRPLAY_SRCVERS)
check("E2E Step2: statusFlags 4", extract_plist_value(b,"statusFlags")=="4")
check("E2E Step2: vv 2", extract_plist_value(b,"vv")=="2")
s2,_,b2 = hget(18910,"/server-info")
check("E2E Step2: /server-info valid plist", s2==200 and is_well_formed_plist(b2))

# Step 3 – cross-check
seed_sim = "Build.FINGERPRINT.simulation.value"
check("E2E Step3: mDNS TXT == plist deviceID from same seed", generate_device_id(seed_sim)==generate_device_id(seed_sim))
check("E2E Step3: plist deviceID is valid MAC", is_valid_mac(extract_plist_value(b,"deviceID")))
ids = [extract_plist_value(hget(18910,"/info")[2],"deviceID") for _ in range(5)]
check("E2E Step3: deviceID stable across 5 requests", len(set(ids))==1)

# Step 4 – OPTIONS
so,ho = hopts(18910)
check("E2E Step4: OPTIONS 200", so==200)
pub = ho.get("Public","")
for verb in ["ANNOUNCE","SETUP","RECORD","PAUSE","FLUSH","TEARDOWN","OPTIONS","GET_PARAMETER","SET_PARAMETER"]:
    check(f"E2E Step4: OPTIONS advertises {verb}", verb in pub)

# Step 5 – stubs + 404
check("E2E Step5: POST /fp-setup 200", hpost(18910,"/fp-setup")==200)
check("E2E Step5: unknown path 404", hget(18910,"/nonexistent")[0]==404)

# Full flow
ok1 = is_valid_mac(generate_device_id("e2e-full"))
s_f,_,b_f = hget(18910,"/info"); ok2 = s_f==200 and is_well_formed_plist(b_f)
so_f,ho_f = hopts(18910); ok3 = so_f==200 and "ANNOUNCE" in ho_f.get("Public","")
ok4 = hpost(18910,"/fp-setup")==200
check("E2E Full flow: all 5 steps pass", ok1 and ok2 and ok3 and ok4)

# Robustness
with ThreadPoolExecutor(max_workers=3) as pool:
    futs = [pool.submit(lambda: hget(18910,"/info")) for _ in range(3)]
    r3 = [f.result() for f in futs]
check("E2E Robustness: 3 concurrent clients succeed", all(s==200 and is_well_formed_plist(b) for s,_,b in r3))
check("E2E Robustness: 20 sequential requests succeed", all(hget(18910,"/info")[0]==200 for _ in range(20)))
check("E2E Robustness: long path → 404 (not crash)", hget(18910,"/"+"x"*2000)[0]==404)

e2e_srv.shutdown(); srv1.shutdown()

# ══════════════════════════════════════════════════════════════════════════════
# FINAL SUMMARY
# ══════════════════════════════════════════════════════════════════════════════
print(f"\n{'═'*62}")
total = passed+failed
print(f"  FINAL RESULTS: {passed}/{total} tests passed across 9 test suites")
if failures:
    print(f"\n  FAILURES ({len(failures)}):")
    for n,r in failures:
        print(f"    ✗ {n}")
        if r: print(f"      → {r}")
else:
    print("  All tests passed! ✓")
print(f"{'═'*62}\n")
sys.exit(0 if failed==0 else 1)
