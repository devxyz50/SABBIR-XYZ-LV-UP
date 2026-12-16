import asyncio, sys, time, secrets, socket, json, os, argparse
from pathlib import Path
from collections import deque

from RishuxImp import (
    MATCH_START_DECRYPTED_HEX, HANDSHAKE_STEP_DELAY,
    TCP_HEARTBEAT_INTERVAL, PING_ENABLED, PING_INTERVAL, PING_TICK_BASE,
    UDP_CLIENT_VERSION, UDP_WAIT_JOIN, CLIENT_VERSION, RELEASE_VERSION, REGION,
)
from RishuXMaJor import (
    hdr, ok, info, warn, err, read_varint, decode_header, cmd_name,
    pkt_hello, pkt_ack, pkt_auth447, pkt_auth448, pkt_ping,
    udp_decrypt_body, _udp_unpad, resolve_host_cloudflare,
    tcp_open_and_auth, tcp_heartbeat_loop, tcp_wait_for_0300,
    oauth, major_login, get_login_data, patch_account_id,
    aes_encrypt, serialize, parse_proto, first, to_int, to_str,
)

try:
    from RishuxImp import PRESET_73
except ImportError:
    PRESET_73 = {}


# ══════════════════════════════════════════════════════════════════
# Constants
# ══════════════════════════════════════════════════════════════════
MATCH_CYCLE_INTERVAL  = 3.0
MATCH_IDLE_TIMEOUT    = 15.0
MAX_PARALLEL_MATCHES  = 100
ACCOUNT_START_STAGGER = 1.5
DEFAULT_ACCOUNTS_FILE = "accounts.json"
DEFAULT_WEB_PORT      = 43630
PERSONAL_SHOW_HOST    = "client.ind.freefiremobile.com"
PROFILE_REFRESH_EVERY = 300.0


# ══════════════════════════════════════════════════════════════════
# Level / Exp tables
# ══════════════════════════════════════════════════════════════════
LEVEL_EXP_TABLE = {
    1:0, 2:48, 3:202, 4:544, 5:1012, 6:1844, 7:2792, 8:3800, 9:4870,
    10:6004, 11:7192, 12:8448, 13:9776, 14:11140, 15:12566, 16:14060,
    17:15610, 18:17224, 19:18902, 20:20632, 21:22424, 22:24728, 23:26192,
    24:28166, 25:30200, 26:32294, 27:34448, 28:37804, 29:41174, 30:44870,
    31:48852, 32:53334, 33:58566, 34:64096, 35:69994, 36:76460, 37:83108,
    38:91128, 39:99322, 40:108092, 41:120144, 42:133266, 43:147472,
    44:162760, 45:179126, 46:196572, 47:215368, 48:235516, 49:257010,
    50:279860, 51:304056, 52:348318, 53:394982, 54:444044, 55:495508,
    56:549364, 57:633756, 58:721744, 59:813336, 60:908522, 61:1041438,
    62:1180352, 63:1325256, 64:1476184, 65:1634300, 66:1840946, 67:2056594,
    68:2281242, 69:2514880, 70:2757530, 71:3059506, 72:3372284, 73:3699456,
    74:4041030, 75:4397020, 76:4829104, 77:5282204, 78:5756304, 79:6251404,
    80:6767504, 81:7381324, 82:8043154, 83:8752952, 84:9510808, 85:10316638,
    86:11277190, 87:12360748, 88:13360304, 89:14482858, 90:15659418,
    91:17026708, 92:18453688, 93:19941280, 94:21488570, 95:23095858,
    96:24763138, 97:26490138, 98:28277708, 99:30124996, 100:32032284,
}

def level_from_exp(exp):
    if exp is None or exp < 0: return 0
    lvl = 1
    for n in range(1, 101):
        if exp >= LEVEL_EXP_TABLE[n]: lvl = n
        else: break
    return lvl

def exp_progress(raw_exp):
    if raw_exp is None or raw_exp < 0:
        return 0, 0, 0, 0.0
    lvl = level_from_exp(raw_exp)
    if lvl >= 100:
        return 100, raw_exp - LEVEL_EXP_TABLE[100], 0, 100.0
    base = LEVEL_EXP_TABLE[lvl]
    nxt  = LEVEL_EXP_TABLE[lvl + 1]
    cur  = raw_exp - base
    need = nxt - base
    pct  = (cur / need * 100.0) if need > 0 else 100.0
    return lvl, cur, need, min(100.0, max(0.0, pct))


# ══════════════════════════════════════════════════════════════════
# Log buffer
# ══════════════════════════════════════════════════════════════════
class LogBuffer:
    def __init__(self, maxlen=1500):
        self.lines = deque(maxlen=maxlen); self.seq = 0
    def log(self, level, msg, uid=None):
        self.seq += 1
        self.lines.append({"seq": self.seq, "ts": time.time(),
                           "level": level, "msg": str(msg), "uid": uid})
        prefix = {"ok":"[+]","info":"[i]","warn":"[!]","err":"[-]",
                  "match":"[M]","sys":"[S]"}.get(level, "[?]")
        tag = f"[{str(uid)[-6:]}] " if uid else "[SYS] "
        print(f"{prefix} {tag}{msg}", flush=True)
    def since(self, seq):
        return [e for e in self.lines if e["seq"] > seq]

LOG = LogBuffer()


# ══════════════════════════════════════════════════════════════════
# Account stats
# ══════════════════════════════════════════════════════════════════
class AccountStats:
    def __init__(self, uid, name="", account_id=0, region="IND"):
        self.uid          = str(uid)
        self.name         = name or f"UID_{uid}"
        self.account_id   = int(account_id or 0)
        self.region       = region or "IND"
        self.level        = 0
        self.exp_raw      = -1                 # lifetime exp from API
        self.baseline_exp = -1                 # exp at session start
        self.login_ok     = False
        self.login_failed = False
        self.matches_started   = 0
        self.matches_completed = 0
        self.status       = "queued"
        self.error        = ""
        self.last_update  = time.time()
        self.session_start = time.time()
        self.exp_samples  = []                 # [(ts, gained_session)]

    def set_status(self, s):
        self.status = s; self.last_update = time.time()

    def on_match_start(self):
        self.matches_started += 1

    def on_match_complete(self):
        self.matches_completed += 1

    def exp_gained_session(self):
        if self.exp_raw < 0 or self.baseline_exp < 0: return 0
        return max(0, self.exp_raw - self.baseline_exp)

    def update_exp(self, new_exp, new_level=None):
        if new_level is not None and 1 <= int(new_level) <= 100:
            self.level = int(new_level)
        if new_exp is not None and new_exp >= 0:
            self.exp_raw = int(new_exp)
        if self.exp_raw >= 0:
            self.level = level_from_exp(self.exp_raw)
            # Set baseline on very first profile fetch after session start
            if self.baseline_exp < 0:
                self.baseline_exp = self.exp_raw
        now = time.time()
        self.exp_samples.append((now, self.exp_gained_session()))
        cutoff = now - 900
        self.exp_samples = [s for s in self.exp_samples if s[0] >= cutoff]
        self.last_update = now

    def exp_per_minute(self):
        if len(self.exp_samples) < 2: return 0.0
        now = time.time()
        recent = [s for s in self.exp_samples if s[0] >= now - 300]
        if len(recent) < 2: return 0.0
        dt = recent[-1][0] - recent[0][0]
        if dt <= 0: return 0.0
        return max(0.0, (recent[-1][1] - recent[0][1]) / dt * 60.0)

    def to_dict(self):
        if self.exp_raw < 0:
            lvl, cur, need, pct = self.level, 0, 0, 0.0
        else:
            lvl, cur, need, pct = exp_progress(self.exp_raw)
        return {
            "uid": self.uid, "name": self.name,
            "account_id": self.account_id, "region": self.region,
            "level": lvl,
            "exp_current": cur,       # within current level
            "exp_needed":  need,      # to reach next level
            "exp_gained":  self.exp_gained_session(),
            "level_pct":   round(pct, 1),
            "exp_per_min": round(self.exp_per_minute(), 1),
            "matches_started":   self.matches_started,
            "matches_completed": self.matches_completed,
            "status": self.status, "error": self.error,
            "login_ok": self.login_ok,
            "login_failed": self.login_failed,
            "last_update": self.last_update,
        }


class DashboardState:
    def __init__(self):
        self.accounts       = {}
        self.accounts_list  = []
        self.start_time     = time.time()
        self.global_samples = deque(maxlen=180)

    def get_or_create(self, uid, name="", account_id=0, region="IND"):
        uid = str(uid)
        if uid not in self.accounts:
            self.accounts[uid] = AccountStats(uid, name, account_id, region)
        return self.accounts[uid]

    def sample_global(self):
        now = time.time()
        total_gained = sum(a.exp_gained_session() for a in self.accounts.values())
        rate = self.global_exp_per_minute()
        self.global_samples.append({"t": now, "exp": total_gained, "rate": rate})

    def global_exp_per_minute(self):
        if len(self.global_samples) < 2: return 0.0
        now = time.time()
        recent = [s for s in self.global_samples if s["t"] >= now - 300]
        if len(recent) < 2: return 0.0
        dt = recent[-1]["t"] - recent[0]["t"]
        if dt <= 0: return 0.0
        return max(0.0, (recent[-1]["exp"] - recent[0]["exp"]) / dt * 60.0)

    def snapshot(self):
        accs = [a.to_dict() for a in self.accounts.values()]
        success = sum(1 for a in accs if a["login_ok"])
        failed  = sum(1 for a in accs if a["login_failed"])
        playing = sum(1 for a in accs if a["status"] == "playing")
        pending = len(accs) - success - failed
        return {
            "uptime": time.time() - self.start_time,
            "total_ids": len(accs),
            "success_ids": success,
            "failed_ids": failed,
            "pending_ids": pending,
            "playing_ids": playing,
            "total_exp_gained": sum(a["exp_gained"] for a in accs),
            "exp_per_minute": round(self.global_exp_per_minute(), 1),
            "accounts": accs,
            "samples": list(self.global_samples),
        }


STATE: DashboardState = None
RUNNERS = {}
ACCOUNTS_FILE = DEFAULT_ACCOUNTS_FILE
CURRENT_OPTS = {}


# ══════════════════════════════════════════════════════════════════
# Small helpers (unchanged)
# ══════════════════════════════════════════════════════════════════
def parse_addr(s):
    if not s: return None, None
    s = str(s).strip()
    if ":" in s:
        h, p = s.rsplit(":", 1)
        try: return h, int(p)
        except ValueError: return h, None
    return s, None

def is_placeholder_host(h):
    if not h or h in ("localhost", "0.0.0.0", "::1", ""): return True
    for pref in ("127.", "10.", "192.168.", "169.254."):
        if h.startswith(pref): return True
    if h.startswith("172."):
        try:
            if 16 <= int(h.split(".")[1]) <= 31: return True
        except Exception: pass
    return False

def _parse_server_pos(h, pkt, key):
    if h["cmd"] != 2001: return None
    off  = h["header_len"] + h.get("extra", 0)
    body = pkt[off:off + h["length"]]
    if h["flags"] & 1:
        if key is None: return None
        body = _udp_unpad(udp_decrypt_body(body, key)) or b""
    if len(body) < 9 or body[0] != 0 or not 1 <= body[1] <= 8 or not 1 <= body[2] <= 32:
        return None
    try:
        x, i = read_varint(body, 3)
        y, i = read_varint(body, i)
        z, i = read_varint(body, i)
    except IndexError: return None
    zz = lambda v: (v >> 1) ^ -(v & 1)
    return {"x": zz(x), "y": zz(y), "z": zz(z), "slot": body[2], "team": body[1]}


# ══════════════════════════════════════════════════════════════════
# GetPlayerPersonalShow
# ══════════════════════════════════════════════════════════════════
def fetch_personal_show(jwt, open_id, account_id, region="IND"):
    try:
        body = aes_encrypt(serialize({
            1: int(account_id),
            3: time.strftime("%Y-%m-%d %H:%M:%S"),
            4: "free fire", 5: 1, 7: CLIENT_VERSION,
            8: "Android OS 15 / API-35", 9: "Handheld",
            10: "airtel", 11: "CarrierDataNetwork",
            12: 2400, 13: 1080, 14: "400",
            15: "ARM64 FP ASIMD AES | 4800 | 8", 16: 7461,
            17: "Adreno (TM) 710", 18: "OpenGL ES 3.2",
            19: "Google|0ea5b865-94e6-42dd-9f40-f52a63378bc7",
            20: "27.59.76.15", 21: "en",
            22: open_id, 23: "4", 24: "Handheld",
            25: "motorola moto g96 5G", 26: region,
            29: jwt, 30: 1, 41: "airtel", 42: "4G",
            57: "1ac4b80ecf0478a44203bf8fac6120f5",
            60: 111316, 61: 73226, 62: 690, 64: 73354,
            65: 111316, 66: 73354, 67: 111316, 73: 3,
            74: "/data/app/arm64", 76: 2, 77: "apk", 78: 2, 79: 2,
            81: "64", 83: "2019118527", 85: 3, 86: "OpenGLES3",
            87: 4095, 88: 4, 90: "New Delhi", 91: "DL", 92: 12573,
            93: "android_max",
            94: ("KqsHT0wswggWbev04P17TGvl/w+c875HviaAj4qL+YhymI7Psonj/"
                 "aQgNTNLf+4nm1LzYE6DxxzpZH9FX0Kt119zYuGdivC/V7aWpj4/"
                 "HNhVAwJy"),
            95: 111107, 96: '{"cur_rate":[60,90,120,144],"support_etc2":true}',
            97: 1, 99: "0", 100: "4", 102: "",
            104: 95926, 105: 1,
            106: ("https://dl.cdn.freefiremobile.com/live/ABHotUpdates/"
                  "|https://dl-core.cdn.freefiremobile.com/live/ABHotUpdates/"
                  "|a4332cb1c1a84e51dd77441e4856ed5a"),
            107: "1.7a99d677ab872769",
        }))
        import requests
        r = requests.post(
            f"https://{PERSONAL_SHOW_HOST}/GetPlayerPersonalShow",
            data=body, headers={
                "Host": PERSONAL_SHOW_HOST,
                "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
                "Accept": "*/*", "X-GA-SV": str(int(time.time())),
                "Authorization": f"Bearer {jwt}", "X-GA": "v1 1",
                "ReleaseVersion": RELEASE_VERSION,
                "Content-Type": "application/x-www-form-urlencoded",
                "X-Unity-Version": "2018.4.12f1",
                "Content-Length": str(len(body)),
            }, timeout=20, verify=False)
        if r.status_code != 200: return None
        return _parse_personal_show(r.content)
    except Exception:
        return None


def _parse_personal_show(raw):
    if not raw: return None
    for off in (0, 64):
        if len(raw) <= off: continue
        root = parse_proto(raw[off:])
        if not root: continue
        for info_field in (1, 2, 3, 4, 5):
            info = first(root, info_field)
            if not isinstance(info, dict): continue
            for lvl_f, exp_f in ((5, 6), (6, 7), (4, 5), (7, 8), (8, 9)):
                lvl = to_int(first(info, lvl_f), -1)
                exp = to_int(first(info, exp_f), -1)
                if 1 <= lvl <= 100 and 0 <= exp <= 40_000_000:
                    lo = LEVEL_EXP_TABLE.get(lvl, 0)
                    hi = LEVEL_EXP_TABLE.get(lvl + 1, lo + 500_000)
                    if lo * 0.8 <= exp <= hi * 1.2:
                        nick = to_str(first(info, 4)) or to_str(first(info, 2)) or ""
                        return {"level": lvl, "exp": exp, "name": nick or None}
        r = _find_level_exp(root, depth=0)
        if r:
            r["name"] = _walk_first_str(root,
                lambda s: isinstance(s, str) and 2 < len(s) < 40)
            return r
    return None


def _find_level_exp(d, depth=0):
    if not isinstance(d, dict) or depth > 4: return None
    ints = {}
    for k, v in d.items():
        iv = to_int(v, -1)
        if iv >= 0: ints[k] = iv
    for k_lvl, v_lvl in ints.items():
        if not (2 <= v_lvl <= 100): continue
        lo = LEVEL_EXP_TABLE.get(v_lvl, 0)
        hi = LEVEL_EXP_TABLE.get(v_lvl + 1, lo + 500_000)
        for k_exp, v_exp in ints.items():
            if k_exp == k_lvl: continue
            if lo <= v_exp < hi:
                return {"level": v_lvl, "exp": v_exp}
    for v in d.values():
        for it in (v if isinstance(v, list) else [v]):
            if isinstance(it, dict):
                r = _find_level_exp(it, depth + 1)
                if r: return r
    return None


def _walk_first_str(d, pred):
    if isinstance(d, dict):
        for v in d.values():
            r = _walk_first_str(v, pred)
            if r: return r
    elif isinstance(d, list):
        for v in d:
            r = _walk_first_str(v, pred)
            if r: return r
    elif pred(d): return d
    return None


# ══════════════════════════════════════════════════════════════════
# UDP session (unchanged)
# ══════════════════════════════════════════════════════════════════
async def udp_session(host, port, key_hex, token, player_id, match_id, mask, *,
                      extra448=None, mode_override=None,
                      on_join=None, duration=0.0, match_label="",
                      stats=None, uid=None):
    def _log(level, msg): LOG.log(level, f"[{match_label}] {msg}", uid)

    try: key = bytes.fromhex(key_hex)
    except Exception: _log("err", "bad udp key"); return {"joined": False, "reason": "error"}
    if len(key) != 16:  _log("err", "udp key must be 16 B"); return {"joined": False, "reason": "error"}
    if token.count(".") != 2: _log("err", "bad JWT"); return {"joined": False, "reason": "error"}

    resolved = await resolve_host_cloudflare(host)
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
    except OSError: pass
    sock.setblocking(False)
    try: sock.bind(("0.0.0.0", 0))
    except OSError as e: _log("warn", f"bind: {e}")
    try: sock.connect((resolved, port))
    except OSError as e: _log("err", f"connect: {e}"); return {"joined": False, "reason": "error"}

    st = {
        "recv_q": asyncio.Queue(maxsize=4000),
        "stop_recv": asyncio.Event(), "stop_bg": asyncio.Event(),
        "ack_next": 0, "ack_sent": 0, "recv_orders": set(),
        "t0": time.time(), "joined": asyncio.Event(),
        "n100": 0, "last_rx": time.time(), "t_join": 0.0,
    }

    suffix = str(10000 + secrets.randbelow(90000))
    hello = pkt_hello(str(player_id), suffix, key, mask)
    a447  = pkt_auth447(token, key, mask, order_id=0)
    kw    = dict(PRESET_73)
    kw.update({k: v for k, v in (extra448 or {}).items() if k != "hot_update_url"})
    if mode_override is not None: kw["mode_id"] = mode_override
    a448  = pkt_auth448(token, key, mask, player_id, match_id,
                        UDP_CLIENT_VERSION, order_id=1, **kw)

    async def _send(pkt):
        try: await loop.sock_sendall(sock, pkt); return True
        except OSError: return False

    def note_order(h):
        oid = h.get("orderId")
        if oid is None or h["cmd"] == 2: return
        st["recv_orders"].add(oid)
        while st["ack_next"] in st["recv_orders"]: st["ack_next"] += 1

    def _mark_joined():
        if st["joined"].is_set(): return
        st["joined"].set(); st["t_join"] = time.time()
        if on_join:
            try: on_join()
            except Exception: pass

    async def handle(pkt):
        h = decode_header(pkt, key, mask)
        if not h: return None
        cmd = h["cmd"]; oid = h.get("orderId")
        st["last_rx"] = time.time()
        dup = oid is not None and cmd != 2 and oid in st["recv_orders"]
        note_order(h)
        if oid is not None and cmd != 2 and (h.get("sendOption") == 2 or (h["flags"] & 1)):
            if st["ack_next"] > st["ack_sent"] or dup:
                st["ack_sent"] = st["ack_next"]
                await _send(pkt_ack(st["ack_next"], key, mask, "regular"))
        if cmd == 100:
            st["n100"] += 1
            if st["n100"] == 3: _log("warn", "server repeating cmd 100 → 448 rejected")
        elif cmd in (99, 176, 849): _mark_joined()
        elif cmd == 1: await _send(pkt_ack(1, key, mask, "short"))
        elif cmd == 2001:
            sp = _parse_server_pos(h, pkt, key)
            if sp: _mark_joined()
        return cmd

    async def recv_loop():
        while not st["stop_recv"].is_set():
            try:
                pkt, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 65536), timeout=0.5)
            except asyncio.TimeoutError: continue
            except OSError: break
            try: st["recv_q"].put_nowait(pkt)
            except asyncio.QueueFull: pass

    async def consume():
        while not st["stop_bg"].is_set():
            try: pkt = await asyncio.wait_for(st["recv_q"].get(), timeout=0.2)
            except asyncio.TimeoutError: continue
            try: await handle(pkt)
            except Exception: pass

    async def handshake(pkt, expect, name, timeout=HANDSHAKE_STEP_DELAY):
        start = time.time(); await _send(pkt)
        while True:
            rem = timeout - (time.time() - start)
            if rem <= 0: break
            try: got = await asyncio.wait_for(st["recv_q"].get(), timeout=min(0.3, rem))
            except asyncio.TimeoutError: continue
            cmd = await handle(got)
            if cmd in expect: return True
        _log("warn", f"{name}: no reply"); return False

    recv_task = asyncio.create_task(recv_loop())
    consume_task = ping_task = None
    reason = "error"

    try:
        if not await handshake(hello, {1, 2, 11}, "HELLO"):
            return {"joined": False, "reason": "hello_fail"}
        if not await handshake(a447, {2}, "447"):
            return {"joined": False, "reason": "447_fail"}
        if not await handshake(a448, {2, 99, 100, 176, 849, 2001}, "448"):
            _log("warn", "AUTH#2 no reply — continuing")

        consume_task = asyncio.create_task(consume())
        try:
            await asyncio.wait_for(st["joined"].wait(), timeout=15.0)
        except asyncio.TimeoutError:
            _log("warn", "no join within 15 s")

        async def ping_loop():
            ping_t0 = time.time()
            while not st["stop_bg"].is_set():
                el_ms = int((time.time() - ping_t0) * 1000)
                tick  = (PING_TICK_BASE - 2 * el_ms) & 0xFFFFFFFF
                try: await loop.sock_sendall(sock, pkt_ping(tick, key, mask))
                except OSError: break
                await asyncio.sleep(PING_INTERVAL)

        if PING_ENABLED:
            ping_task = asyncio.create_task(ping_loop())

        while not st["stop_bg"].is_set():
            await asyncio.sleep(0.5)
            if not st["joined"].is_set(): continue
            if duration > 0:
                if time.time() - st["t_join"] >= duration: reason = "duration"; break
            else:
                if time.time() - st["last_rx"] > MATCH_IDLE_TIMEOUT: reason = "idle"; break

        return {"joined": st["joined"].is_set(), "reason": reason,
                "elapsed": round(time.time() - st["t0"], 1)}
    finally:
        st["stop_bg"].set(); st["stop_recv"].set()
        for t in (recv_task, consume_task, ping_task):
            if t:
                try: t.cancel()
                except Exception: pass
        try: sock.close()
        except Exception: pass


# ══════════════════════════════════════════════════════════════════
# Account runner
# ══════════════════════════════════════════════════════════════════
class AccountRunner:
    def __init__(self, account, opts):
        self.account  = dict(account)
        self.opts     = opts
        self.uid      = str(account["uid"])
        self.stats    = STATE.get_or_create(self.uid,
                            name=account.get("name", ""),
                            account_id=account.get("account_id", 0),
                            region=account.get("region", "IND"))
        self.task     = None
        self.pause_ev = asyncio.Event(); self.pause_ev.set()
        self.stop_ev  = asyncio.Event()
        self.oid = self.at = self.jwt = self.sk = self.siv = self.acc_id = self.kts = None
        self.gld = None; self.ms_plain = None
        self.last_profile_refresh = 0.0

    async def start(self):
        self.task = asyncio.create_task(self._loop())

    async def stop(self):
        self.stop_ev.set(); self.pause_ev.set()
        if self.task:
            self.task.cancel()
            try: await self.task
            except Exception: pass
            self.task = None

    async def pause(self):
        self.pause_ev.clear()
        if self.stats.status != "playing":
            self.stats.set_status("paused")
        LOG.log("info", "paused", self.uid)

    async def resume(self):
        self.pause_ev.set()
        if self.stats.status == "paused":
            self.stats.set_status("online")
        LOG.log("info", "resumed", self.uid)

    async def restart(self):
        LOG.log("warn", "restarting…", self.uid)
        await self.stop()
        self.stop_ev.clear(); self.pause_ev.set()
        self.stats.error = ""
        self.stats.set_status("restarting")
        await self.start()

    async def refresh_profile(self):
        await self._refresh_profile(force=True)

    async def _loop(self):
        try:
            await self._login()
        except asyncio.CancelledError: raise
        except Exception as e:
            self.stats.login_ok = False
            self.stats.login_failed = True
            self.stats.error = f"{type(e).__name__}: {e}"
            self.stats.set_status("error")
            LOG.log("err", f"login failed: {e}", self.uid)
            return

        match_no = 0
        while not self.stop_ev.is_set():
            if self.opts["num_matches"] and match_no >= self.opts["num_matches"]:
                self.stats.set_status("done"); break
            if not self.pause_ev.is_set():
                if self.stats.status != "playing":
                    self.stats.set_status("paused")
                try: await self.pause_ev.wait()
                except asyncio.CancelledError: raise
                if self.stop_ev.is_set(): break
                if self.stats.status == "paused": self.stats.set_status("online")
            if self.stop_ev.is_set(): break

            match_no += 1
            self.stats.on_match_start()
            try:
                await self._one_match(match_no)
            except asyncio.CancelledError: raise
            except Exception as e:
                LOG.log("err", f"match #{match_no} error: {e}", self.uid)

            await self._refresh_profile()
            await asyncio.sleep(self.opts["cycle_interval"])

    async def _login(self):
        self.stats.set_status("logging_in")
        LOG.log("info", "logging in…", self.uid)
        loop = asyncio.get_running_loop()
        self.oid, self.at = await loop.run_in_executor(
            None, lambda: oauth(self.account["uid"], self.account["password"]))
        self.jwt, self.sk, self.siv, self.acc_id, self.kts = await loop.run_in_executor(
            None, lambda: major_login(self.oid, self.at, "4"))
        self.gld = await loop.run_in_executor(
            None, lambda: get_login_data(self.jwt, self.oid, "4"))
        self.stats.account_id = int(self.acc_id)
        self.stats.region     = (self.gld.get("region") or "IND").upper()
        if self.gld.get("nickname"): self.stats.name = self.gld["nickname"]
        self.ms_plain = patch_account_id(MATCH_START_DECRYPTED_HEX, str(self.acc_id))
        self.stats.login_ok = True
        self.stats.login_failed = False
        self.stats.set_status("online")
        LOG.log("ok", f"logged in · {self.stats.name} · acc={self.acc_id} · {self.stats.region}", self.uid)
        self._persist_account_meta()
        await self._refresh_profile()

    def _persist_account_meta(self):
        for a in STATE.accounts_list:
            if str(a.get("uid")) == self.uid:
                a["account_id"] = self.stats.account_id
                a["name"]       = self.stats.name
                a["region"]     = self.stats.region
                break
        try: save_accounts(ACCOUNTS_FILE, STATE.accounts_list)
        except Exception as e: LOG.log("warn", f"could not persist: {e}", self.uid)

    async def _refresh_profile(self, force=False):
        now = time.time()
        if not force and now - self.last_profile_refresh < PROFILE_REFRESH_EVERY:
            return False
        if not self.jwt: return False
        loop = asyncio.get_running_loop()
        try:
            data = await loop.run_in_executor(None, lambda: fetch_personal_show(
                self.jwt, self.oid, self.acc_id, self.stats.region))
        except Exception as e:
            LOG.log("warn", f"profile fetch: {e}", self.uid); return False
        self.last_profile_refresh = now
        if not data:
            LOG.log("warn", "profile fetch returned no data", self.uid); return False
        self.stats.update_exp(data.get("exp"), data.get("level"))
        if data.get("name") and (not self.stats.name or self.stats.name.startswith("UID_")):
            self.stats.name = data["name"]
        LOG.log("ok", f"profile · Lv{self.stats.level} · session +{self.stats.exp_gained_session():,} exp", self.uid)
        return True

    async def _one_match(self, match_no):
        label = f"M{match_no}"
        writer = fr = None
        stop_hb = asyncio.Event(); hb_task = None
        try:
            try:
                writer, fr = await tcp_open_and_auth(
                    self.gld["online"], self.sk, self.siv, self.jwt,
                    self.acc_id, self.kts, self.gld["region"], self.ms_plain)
            except Exception as e:
                LOG.log("err", f"{label} tcp auth: {e}", self.uid); return
            if writer is None:
                LOG.log("warn", f"{label} tcp auth failed", self.uid); return

            hb_task = asyncio.create_task(
                tcp_heartbeat_loop(writer, self.sk, self.siv, stop_hb, TCP_HEARTBEAT_INTERVAL))

            found = await tcp_wait_for_0300(writer, fr, self.sk, self.siv)
            if not found:
                LOG.log("warn", f"{label} no 0300", self.uid); return

            if self.opts["server_override"]: found["server"] = self.opts["server_override"]
            host, port = parse_addr(found["server"])
            if is_placeholder_host(host):
                if not self.opts["server_override"]:
                    LOG.log("err", f"{label} placeholder {host!r}", self.uid); return
                host, port = parse_addr(self.opts["server_override"])
            if not port: port = 10018

            def on_join(): stop_hb.set()

            self.stats.set_status("playing")
            LOG.log("match", f"{label} started · {host}:{port}", self.uid)

            result = await udp_session(
                host=host, port=port,
                key_hex=found["udp_key"], token=found["token"],
                player_id=int(self.acc_id), match_id=int(found["match_id"]),
                mask=found["mask"], extra448=found.get("extra448"),
                mode_override=self.opts["mode_override"],
                on_join=on_join, duration=self.opts["duration"],
                match_label=label, stats=self.stats, uid=self.uid)

            self.stats.set_status("online")

            if result.get("joined"):
                self.stats.on_match_complete()
                LOG.log("ok", f"{label} completed ({result.get('reason')}) · {result.get('elapsed',0)}s", self.uid)
            else:
                LOG.log("warn", f"{label} failed to join ({result.get('reason')})", self.uid)
        finally:
            stop_hb.set()
            if hb_task:
                try: await asyncio.wait_for(hb_task, timeout=2.0)
                except Exception: pass
            if writer:
                try: writer.close(); await writer.wait_closed()
                except Exception: pass


# ══════════════════════════════════════════════════════════════════
# Persistence
# ══════════════════════════════════════════════════════════════════
def load_accounts(path):
    p = Path(path)
    if not p.exists(): return None
    with open(p, "r", encoding="utf-8") as f: data = json.load(f)
    if not isinstance(data, list): raise ValueError("accounts.json must be a JSON array")
    return data

def save_accounts(path, accounts):
    tmp = str(path) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(accounts, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


async def exp_sampler():
    while True:
        try: STATE.sample_global()
        except Exception: pass
        await asyncio.sleep(5.0)


# ══════════════════════════════════════════════════════════════════
# Embedded UI
# ══════════════════════════════════════════════════════════════════
INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>SAGAR LEVEL UP</title>
<style>
:root {
  --bg: #07070f; --card: rgba(20,20,45,0.55);
  --border: rgba(0,255,255,0.15); --text: #e4e4ff; --muted: #6b6b8a;
  --cyan: #00ffff; --pink: #ff55ff; --green: #00ff88; --red: #ff4466;
  --yellow: #ffcc00; --purple: #a855f7;
  --nav-h: 68px;
}
* { box-sizing: border-box; margin: 0; padding: 0; -webkit-tap-highlight-color: transparent; }
html, body { overflow-x: hidden; }
body {
  font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
  background: radial-gradient(circle at 20% 0%, #1a0033 0%, var(--bg) 45%);
  color: var(--text); min-height: 100vh;
  padding-bottom: calc(var(--nav-h) + env(safe-area-inset-bottom, 0px));
}

/* ─── header ─────────────────────────────── */
.app-header {
  padding: 16px 16px 10px; text-align: center;
  border-bottom: 1px solid rgba(0,255,255,0.08);
  background: linear-gradient(180deg, rgba(0,255,255,0.04), transparent);
  position: sticky; top: 0; z-index: 50;
  backdrop-filter: blur(12px);
}
.app-header h1 {
  font-size: clamp(1.2rem, 5vw, 1.9rem); font-weight: 800;
  letter-spacing: 3px;
  background: linear-gradient(90deg, #00ffff, #ff55ff, #00ffff);
  background-size: 200% auto;
  -webkit-background-clip: text; -webkit-text-fill-color: transparent;
  animation: shine 5s linear infinite;
}
.app-header .sub {
  color: var(--muted); letter-spacing: 2px; font-size: 0.65rem;
  margin-top: 3px; text-transform: uppercase;
}
@keyframes shine { to { background-position: 200% center; } }

/* ─── main / pages ──────────────────────── */
main {
  padding: 16px 14px 24px;
  max-width: 1400px; margin: 0 auto;
}
.page { display: none; }
.page.active { display: block; animation: fade .25s ease; }
@keyframes fade { from { opacity: 0; transform: translateY(5px); } }

/* ─── stat cards ────────────────────────── */
.stats-row {
  display: grid;
  grid-template-columns: repeat(2, minmax(0,1fr));
  gap: 10px; margin-bottom: 18px;
}
@media (min-width: 600px) {
  .stats-row { grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); }
}
.stat {
  background: var(--card); border: 1px solid var(--border);
  border-radius: 12px; padding: 14px 12px;
  position: relative; overflow: hidden; backdrop-filter: blur(10px);
  transition: all .2s; min-width: 0;
}
.stat::before {
  content: ''; position: absolute; top: 0; left: 0; right: 0; height: 2px;
  background: linear-gradient(90deg, transparent, var(--cyan), transparent);
}
.stat.green::before { background: linear-gradient(90deg, transparent, var(--green), transparent); }
.stat.red::before   { background: linear-gradient(90deg, transparent, var(--red), transparent); }
.stat.pink::before  { background: linear-gradient(90deg, transparent, var(--pink), transparent); }
.stat.purple::before{ background: linear-gradient(90deg, transparent, var(--purple), transparent); }
.stat.yellow::before{ background: linear-gradient(90deg, transparent, var(--yellow), transparent); }
.stat .label {
  font-size: 0.62rem; color: var(--muted); letter-spacing: 1.4px;
  text-transform: uppercase; white-space: nowrap;
  overflow: hidden; text-overflow: ellipsis;
}
.stat .value {
  font-size: clamp(1.15rem, 4vw, 1.7rem); font-weight: 700;
  margin-top: 4px; color: var(--cyan); font-variant-numeric: tabular-nums;
  word-break: break-all; line-height: 1.1;
}
.stat.green .value { color: var(--green); }
.stat.red .value   { color: var(--red); }
.stat.pink .value  { color: var(--pink); }
.stat.purple .value{ color: var(--purple); }
.stat.yellow .value{ color: var(--yellow); }

/* ─── buttons ───────────────────────────── */
.btn {
  padding: 9px 14px; border: 1px solid rgba(0,255,255,0.3);
  background: rgba(0,255,255,0.06); color: var(--cyan);
  border-radius: 8px; cursor: pointer; font-size: 0.8rem;
  font-weight: 600; letter-spacing: .6px; transition: all .15s;
  font-family: inherit; white-space: nowrap;
}
.btn:hover  { background: rgba(0,255,255,0.14); box-shadow: 0 0 10px rgba(0,255,255,0.25); }
.btn:active { transform: scale(0.97); }
.btn.warn   { border-color: rgba(255,204,0,0.4); color: var(--yellow); background: rgba(255,204,0,0.06); }
.btn.warn:hover   { background: rgba(255,204,0,0.14); }
.btn.danger { border-color: rgba(255,68,102,0.4); color: var(--red); background: rgba(255,68,102,0.06); }
.btn.danger:hover { background: rgba(255,68,102,0.14); }
.btn.small  { padding: 6px 10px; font-size: 0.72rem; }

/* ─── global control bar ────────────────── */
.global-controls {
  display: flex; gap: 8px; flex-wrap: wrap;
  padding: 12px; margin-bottom: 18px;
  background: var(--card); border: 1px solid var(--border);
  border-radius: 12px;
}
.global-controls .btn { flex: 1; min-width: 100px; }

/* ─── charts ────────────────────────────── */
.charts { display: grid; grid-template-columns: 1fr; gap: 14px; margin-bottom: 18px; }
@media (min-width: 800px) { .charts { grid-template-columns: 1fr 1fr; } }
.chart-card {
  background: var(--card); border: 1px solid var(--border);
  border-radius: 12px; padding: 14px; backdrop-filter: blur(10px);
}
.chart-title {
  font-size: 0.68rem; color: var(--muted); letter-spacing: 1.6px;
  text-transform: uppercase; margin-bottom: 8px;
}
.chart-card canvas { width: 100%; height: 130px; display: block; }

/* ─── accounts grid ─────────────────────── */
.accounts-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(min(100%, 340px), 1fr));
  gap: 14px;
}
.acct-card {
  background: var(--card); border: 1px solid var(--border);
  border-radius: 14px; padding: 16px;
  backdrop-filter: blur(10px); transition: all .2s;
  position: relative; overflow: hidden;
  min-width: 0;
}
.acct-card:hover { border-color: rgba(255,85,255,0.35); }
.acct-head {
  display: flex; justify-content: space-between;
  align-items: flex-start; gap: 10px; margin-bottom: 12px;
  min-width: 0;
}
.acct-title { min-width: 0; flex: 1; }
.acct-name {
  font-size: 1.02rem; font-weight: 700; color: var(--pink);
  word-break: break-word; overflow-wrap: anywhere; line-height: 1.25;
}
.acct-meta {
  margin-top: 8px;
  display: flex; flex-direction: column; gap: 3px;
  font-family: 'Consolas', monospace; font-size: 0.7rem;
}
.meta-line {
  display: flex; gap: 6px; min-width: 0;
  color: var(--muted); word-break: break-all;
}
.meta-line .k {
  color: #55557a; min-width: 74px; flex-shrink: 0;
  text-transform: uppercase; letter-spacing: .6px; font-size: 0.62rem;
  padding-top: 2px;
}
.meta-line .v { color: var(--cyan); }

/* status badge */
.badge {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 4px 9px; border-radius: 20px;
  font-size: 0.62rem; font-weight: 700; letter-spacing: 1px;
  text-transform: uppercase; white-space: nowrap; flex-shrink: 0;
}
.badge::before {
  content: ''; width: 5px; height: 5px; border-radius: 50%;
  background: currentColor;
}
.badge.online   { background: rgba(0,255,136,0.12); color: var(--green); }
.badge.playing  { background: rgba(0,255,255,0.12); color: var(--cyan); animation: pulse 1.6s infinite; }
.badge.paused   { background: rgba(255,204,0,0.12); color: var(--yellow); }
.badge.error    { background: rgba(255,68,102,0.12); color: var(--red); }
.badge.logging_in, .badge.restarting, .badge.queued {
  background: rgba(255,204,0,0.12); color: var(--yellow); animation: pulse 1s infinite;
}
.badge.idle, .badge.done { background: rgba(120,120,150,0.12); color: var(--muted); }
@keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.55; } }

/* level block */
.lvl-block { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }
.lvl-badge {
  flex-shrink: 0;
  display: inline-flex; align-items: center; justify-content: center;
  min-width: 46px; height: 30px; padding: 0 8px; border-radius: 8px;
  background: linear-gradient(135deg, var(--purple), var(--pink));
  color: white; font-weight: 800; font-size: 0.85rem;
  box-shadow: 0 0 10px rgba(168,85,247,0.35);
}
.lvl-bar-wrap { flex: 1; min-width: 0; }
.progress-bar {
  width: 100%; height: 7px; background: rgba(255,255,255,0.06);
  border-radius: 5px; overflow: hidden; margin: 0 0 3px;
}
.progress-fill {
  height: 100%;
  background: linear-gradient(90deg, var(--cyan), var(--pink));
  border-radius: 5px; transition: width .6s ease;
  box-shadow: 0 0 8px rgba(0,255,255,0.5);
}
.progress-label {
  display: flex; justify-content: space-between;
  font-size: 0.62rem; color: var(--muted);
  font-family: 'Consolas', monospace;
}

/* mini stats grid */
.stats-mini {
  display: grid; grid-template-columns: 1fr 1fr; gap: 8px;
  margin: 12px 0;
}
.mini-stat {
  background: rgba(0,0,0,0.22);
  border: 1px solid rgba(255,255,255,0.04);
  border-radius: 8px; padding: 7px 9px;
  min-width: 0;
}
.mini-label {
  font-size: 0.58rem; color: var(--muted);
  letter-spacing: 1px; text-transform: uppercase;
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.mini-value {
  font-size: 0.95rem; font-weight: 700; color: var(--cyan);
  font-variant-numeric: tabular-nums; margin-top: 2px;
  word-break: break-all;
}
.mini-value.green { color: var(--green); }
.mini-value.pink  { color: var(--pink); }
.mini-value.yellow{ color: var(--yellow); }

/* meta row */
.meta-row {
  display: flex; justify-content: space-between;
  font-size: 0.72rem; color: var(--muted);
  padding: 8px 0; border-top: 1px solid rgba(255,255,255,0.05);
  border-bottom: 1px solid rgba(255,255,255,0.05);
  margin-bottom: 12px; flex-wrap: wrap; gap: 6px;
}
.meta-row span { min-width: 0; word-break: break-word; }
.meta-row b { color: var(--cyan); font-weight: 600; }

/* card actions */
.card-actions {
  display: grid; grid-template-columns: 1fr 1fr; gap: 6px;
}
.card-actions .btn { width: 100%; }

/* ─── terminal ──────────────────────────── */
.log-controls {
  display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap;
  align-items: center;
}
.log-controls select, .log-controls input {
  background: var(--card); border: 1px solid var(--border);
  color: var(--text); padding: 7px 10px; border-radius: 8px;
  font-size: 0.78rem; font-family: inherit;
  flex: 1; min-width: 120px;
}
.log-controls label {
  color: var(--muted); font-size: 0.78rem;
  display: flex; align-items: center; gap: 5px; cursor: pointer;
  white-space: nowrap;
}
.log-terminal {
  background: #050509; border: 1px solid var(--border); border-radius: 10px;
  padding: 12px; font-family: 'Consolas','Courier New',monospace;
  font-size: 0.76rem; line-height: 1.45; height: calc(100vh - 260px);
  min-height: 340px; overflow-y: auto; overflow-x: hidden;
  box-shadow: inset 0 0 25px rgba(0,255,255,0.03);
  word-break: break-word;
}
.log-line {
  padding: 1px 0 1px 7px; border-left: 2px solid transparent;
  white-space: pre-wrap; word-break: break-word; overflow-wrap: anywhere;
}
.log-line .ts { color: #444466; margin-right: 6px; font-size: 0.68rem; }
.log-line .tag {
  display: inline-block; min-width: 52px; font-weight: 700;
  margin-right: 5px; font-size: 0.7rem;
}
.log-line.info  { border-color: rgba(0,180,255,0.5); }
.log-line.info  .tag  { color: #4ad0ff; }
.log-line.ok    { border-color: rgba(0,255,136,0.5); }
.log-line.ok    .tag  { color: var(--green); }
.log-line.warn  { border-color: rgba(255,204,0,0.5); }
.log-line.warn  .tag  { color: var(--yellow); }
.log-line.err   { border-color: rgba(255,68,102,0.6); }
.log-line.err   .tag  { color: var(--red); }
.log-line.match { border-color: rgba(0,255,255,0.5); }
.log-line.match .tag  { color: var(--cyan); }
.log-line.sys   { border-color: rgba(168,85,247,0.5); }
.log-line.sys   .tag  { color: var(--purple); }

/* ─── manage ────────────────────────────── */
.card {
  background: var(--card); border: 1px solid var(--border);
  border-radius: 12px; padding: 16px; backdrop-filter: blur(10px);
  margin-bottom: 14px;
}
.card h3 {
  color: var(--cyan); margin-bottom: 12px;
  letter-spacing: 1.5px; font-size: 0.88rem; text-transform: uppercase;
}
.add-form { display: flex; flex-direction: column; gap: 10px; }
.add-form input {
  background: #0a0a18; border: 1px solid var(--border);
  color: var(--text); padding: 11px 13px; border-radius: 8px;
  font-size: 0.88rem; font-family: inherit; width: 100%;
}
.add-form input:focus { outline: none; border-color: var(--cyan);
  box-shadow: 0 0 8px rgba(0,255,255,0.2); }

.tbl-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.8rem; min-width: 560px; }
table th {
  text-align: left; padding: 9px 7px; color: var(--muted);
  font-size: 0.65rem; letter-spacing: 1.4px;
  text-transform: uppercase; border-bottom: 1px solid var(--border);
  white-space: nowrap;
}
table td { padding: 9px 7px; border-bottom: 1px solid rgba(255,255,255,0.04); }
table tr:hover { background: rgba(0,255,255,0.03); }
table td .btn { padding: 4px 8px; font-size: 0.65rem; }

/* ─── bottom nav ────────────────────────── */
.bottom-nav {
  position: fixed; bottom: 0; left: 0; right: 0;
  display: flex; z-index: 100;
  background: rgba(10,10,25,0.96);
  border-top: 1px solid rgba(0,255,255,0.15);
  padding: 6px 6px calc(6px + env(safe-area-inset-bottom, 0px));
  gap: 4px;
  backdrop-filter: blur(14px);
}
@media (min-width: 900px) {
  .bottom-nav {
    max-width: 720px; margin: 0 auto; left: 50%; transform: translateX(-50%);
    right: auto; border-radius: 14px 14px 0 0;
    border-left: 1px solid rgba(0,255,255,0.15);
    border-right: 1px solid rgba(0,255,255,0.15);
  }
}
.nav-btn {
  flex: 1; min-width: 0;
  display: flex; flex-direction: column; align-items: center; justify-content: center;
  gap: 2px; padding: 8px 4px;
  background: transparent; border: none; cursor: pointer;
  color: var(--muted); font-family: inherit;
  border-radius: 8px; transition: all .15s;
  font-size: 0.62rem; font-weight: 600; letter-spacing: .5px;
  text-transform: uppercase;
}
.nav-btn .icon { font-size: 1.25rem; line-height: 1; }
.nav-btn.active { color: var(--cyan); background: rgba(0,255,255,0.09); }
.nav-btn:active { transform: scale(0.96); }

/* ─── toast ─────────────────────────────── */
.toast {
  position: fixed; bottom: calc(var(--nav-h) + 16px); right: 12px; left: 12px;
  background: rgba(20,20,45,0.96); border: 1px solid var(--cyan);
  padding: 11px 16px; border-radius: 10px; color: var(--cyan);
  box-shadow: 0 0 20px rgba(0,255,255,0.35); z-index: 9999;
  animation: slideIn .28s; font-size: 0.85rem;
  max-width: 500px; margin: 0 auto;
}
@media (min-width: 600px) {
  .toast { left: auto; right: 20px; max-width: 360px; }
}
.toast.err { border-color: var(--red); color: var(--red);
  box-shadow: 0 0 20px rgba(255,68,102,0.4); }
@keyframes slideIn { from { transform: translateY(100%); opacity: 0; } }

.loading { text-align: center; color: var(--muted); padding: 40px 20px; }

::-webkit-scrollbar { width: 8px; height: 8px; }
::-webkit-scrollbar-track { background: #05050a; }
::-webkit-scrollbar-thumb { background: #222245; border-radius: 4px; }
</style>
</head>
<body>

<header class="app-header">
  <h1>SAGAR LEVEL UP</h1>
  <div class="sub">Live Multi-Account Dashboard</div>
</header>

<main>
  <!-- ═══ HOME ═══ -->
  <section class="page active" id="page-home">
    <div class="stats-row">
      <div class="stat"><div class="label">Total IDs</div><div class="value" id="h-total">—</div></div>
      <div class="stat green"><div class="label">✅ Success</div><div class="value" id="h-success">—</div></div>
      <div class="stat red"><div class="label">❌ Failed</div><div class="value" id="h-failed">—</div></div>
      <div class="stat pink"><div class="label">🎮 Playing</div><div class="value" id="h-playing">—</div></div>
      <div class="stat"><div class="label">💎 Exp Gained</div><div class="value" id="h-exp">—</div></div>
      <div class="stat yellow"><div class="label">⚡ Exp / Min</div><div class="value" id="h-rate">—</div></div>
      <div class="stat purple"><div class="label">⏱ Uptime</div><div class="value" id="h-uptime">—</div></div>
      <div class="stat"><div class="label">⏳ Pending</div><div class="value" id="h-pending">—</div></div>
    </div>

    <div class="global-controls">
      <button class="btn warn" onclick="act('all','pause')">⏸ Pause All</button>
      <button class="btn" onclick="act('all','resume')">▶ Resume All</button>
      <button class="btn" onclick="act('all','refresh')">🔄 Refresh All</button>
      <button class="btn danger" onclick="act('all','restart')">⟳ Restart All</button>
    </div>

    <div class="charts">
      <div class="chart-card">
        <div class="chart-title">Session Exp Gained</div>
        <canvas id="chart-exp" width="600" height="130"></canvas>
      </div>
      <div class="chart-card">
        <div class="chart-title">Exp / Minute</div>
        <canvas id="chart-rate" width="600" height="130"></canvas>
      </div>
    </div>
  </section>

  <!-- ═══ ACCOUNTS ═══ -->
  <section class="page" id="page-accounts">
    <div class="accounts-grid" id="grid">
      <div class="loading">Loading accounts…</div>
    </div>
  </section>

  <!-- ═══ TERMINAL ═══ -->
  <section class="page" id="page-terminal">
    <div class="log-controls">
      <select id="log-uid"><option value="">All Accounts</option></select>
      <select id="log-level">
        <option value="">All Levels</option>
        <option value="ok">✅ Success</option>
        <option value="match">🎮 Match</option>
        <option value="warn">⚠ Warning</option>
        <option value="err">❌ Error</option>
        <option value="info">ℹ Info</option>
        <option value="sys">⚙ System</option>
      </select>
      <button class="btn small" onclick="clearLogs()">Clear</button>
      <label><input type="checkbox" id="autoscroll" checked> Auto-scroll</label>
    </div>
    <div class="log-terminal" id="term"></div>
  </section>

  <!-- ═══ MANAGE ═══ -->
  <section class="page" id="page-manage">
    <div class="card">
      <h3>➕ Add New Account</h3>
      <form class="add-form" id="add-form">
        <input name="uid" placeholder="UID (login)" required autocomplete="off">
        <input name="password" placeholder="Password (hex)" required autocomplete="off">
        <input name="name" placeholder="Display name (optional)" autocomplete="off">
        <button class="btn" type="submit">Add Account</button>
      </form>
    </div>

    <div class="card">
      <h3>📋 All Accounts</h3>
      <div class="tbl-wrap">
        <table id="tbl">
          <thead><tr>
            <th>UID</th><th>Name</th><th>Acc ID</th>
            <th>Region</th><th>Status</th><th>Actions</th>
          </tr></thead>
          <tbody></tbody>
        </table>
      </div>
    </div>
  </section>
</main>

<nav class="bottom-nav">
  <button class="nav-btn active" data-page="home">
    <span class="icon">🏠</span><span>Home</span>
  </button>
  <button class="nav-btn" data-page="accounts">
    <span class="icon">👥</span><span>Accounts</span>
  </button>
  <button class="nav-btn" data-page="terminal">
    <span class="icon">📟</span><span>Terminal</span>
  </button>
  <button class="nav-btn" data-page="manage">
    <span class="icon">⚙</span><span>Manage</span>
  </button>
</nav>

<script>
let logSince = 0, logCache = [], lastData = { samples: [] };

// ── nav ─────────────────────────────────────────────
document.querySelectorAll('.nav-btn').forEach(b => {
  b.onclick = () => switchPage(b.dataset.page);
});
function switchPage(name) {
  document.querySelectorAll('.nav-btn').forEach(x => x.classList.toggle('active', x.dataset.page === name));
  document.querySelectorAll('.page').forEach(x => x.classList.toggle('active', x.id === 'page-' + name));
  if (name === 'terminal') renderLogs();
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

// ── helpers ─────────────────────────────────────────
function fmt(n) { return (n || 0).toLocaleString(); }
function fmtUptime(s) {
  s = Math.floor(s || 0);
  const d = Math.floor(s/86400), h = Math.floor((s%86400)/3600),
        m = Math.floor((s%3600)/60), sec = s%60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${sec}s`;
}
function fmtTime(ts) { return new Date(ts * 1000).toTimeString().slice(0, 8); }
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g,
    c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function toast(msg, isErr = false) {
  const el = document.createElement('div');
  el.className = 'toast' + (isErr ? ' err' : '');
  el.textContent = msg;
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 3200);
}
async function api(path, method = 'GET', body = null) {
  const opts = { method, headers: {} };
  if (body) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error(`${r.status}: ${await r.text()}`);
  return r.json();
}

// ── actions ─────────────────────────────────────────
async function act(uid, action) {
  try {
    await api('/api/control', 'POST', { uid, action });
    toast(`${action} → ${uid === 'all' ? 'ALL' : uid}`);
  } catch (e) { toast(`error: ${e.message}`, true); }
}
async function removeAcct(uid) {
  if (!confirm(`Remove account ${uid}?`)) return;
  try {
    await api(`/api/accounts/${uid}`, 'DELETE');
    toast(`removed ${uid}`);
    refresh();
  } catch (e) { toast(`error: ${e.message}`, true); }
}

document.getElementById('add-form').onsubmit = async e => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const body = {
    uid: (fd.get('uid') || '').trim(),
    password: (fd.get('password') || '').trim(),
    name: (fd.get('name') || '').trim(),
  };
  if (!body.uid || !body.password) return toast('uid and password required', true);
  try {
    await api('/api/accounts', 'POST', body);
    toast(`added ${body.uid}`);
    e.target.reset();
    refresh();
  } catch (err) { toast(`error: ${err.message}`, true); }
};

// ── refresh ─────────────────────────────────────────
async function refresh() {
  try {
    const d = await api('/api/stats');
    lastData = d;

    document.getElementById('h-total').textContent   = d.total_ids;
    document.getElementById('h-success').textContent = d.success_ids;
    document.getElementById('h-failed').textContent  = d.failed_ids;
    document.getElementById('h-playing').textContent = d.playing_ids;
    document.getElementById('h-exp').textContent     = fmt(d.total_exp_gained);
    document.getElementById('h-rate').textContent    = fmt(Math.round(d.exp_per_minute));
    document.getElementById('h-uptime').textContent  = fmtUptime(d.uptime);
    document.getElementById('h-pending').textContent = d.pending_ids;

    drawChart('chart-exp',  d.samples.map(s => ({ t: s.t, v: s.exp  })), '#00ffff');
    drawChart('chart-rate', d.samples.map(s => ({ t: s.t, v: s.rate })), '#00ff88');

    renderGrid(d.accounts);
    renderTable(d.accounts);
    updateUidFilter(d.accounts);
  } catch (e) { console.error(e); }
}

// ── grid ────────────────────────────────────────────
function renderGrid(accounts) {
  const grid = document.getElementById('grid');
  if (!accounts.length) {
    grid.innerHTML = '<div class="loading">No accounts loaded</div>';
    return;
  }
  grid.innerHTML = accounts.map(a => `
    <div class="acct-card">
      <div class="acct-head">
        <div class="acct-title">
          <div class="acct-name">${esc(a.name)}</div>
          <div class="acct-meta">
            <div class="meta-line">
              <span class="k">Login UID</span>
              <span class="v">${esc(a.uid)}</span>
            </div>
            <div class="meta-line">
              <span class="k">Account ID</span>
              <span class="v">${a.account_id ? esc(a.account_id) : '—'}</span>
            </div>
          </div>
        </div>
        <span class="badge ${esc(a.status)}">${esc(a.status)}</span>
      </div>

      <div class="lvl-block">
        <span class="lvl-badge">Lv ${a.level || '?'}</span>
        <div class="lvl-bar-wrap">
          <div class="progress-bar">
            <div class="progress-fill" style="width:${a.level_pct}%"></div>
          </div>
          <div class="progress-label">
            <span>${fmt(a.exp_current)} / ${fmt(a.exp_needed)}</span>
            <span>${a.level >= 100 ? 'MAX' : a.level_pct.toFixed(1) + '%'}</span>
          </div>
        </div>
      </div>

      <div class="stats-mini">
        <div class="mini-stat">
          <div class="mini-label">Current Exp</div>
          <div class="mini-value">${fmt(a.exp_current)}</div>
        </div>
        <div class="mini-stat">
          <div class="mini-label">Exp Needed</div>
          <div class="mini-value">${fmt(a.exp_needed)}</div>
        </div>
        <div class="mini-stat">
          <div class="mini-label">Exp Gained</div>
          <div class="mini-value green">+${fmt(a.exp_gained)}</div>
        </div>
        <div class="mini-stat">
          <div class="mini-label">Exp / Min</div>
          <div class="mini-value pink">+${fmt(Math.round(a.exp_per_min))}</div>
        </div>
      </div>

      <div class="meta-row">
        <span><b>Region:</b> ${esc(a.region)}</span>
        <span><b>Matches:</b> ${a.matches_completed} / ${a.matches_started}</span>
      </div>

      ${a.error ? `<div class="meta-row" style="border:none;padding:4px 0 10px;color:#ff4466"><b style="color:#ff4466">Error:</b> ${esc(a.error)}</div>` : ''}

      <div class="card-actions">
        <button class="btn small" onclick="act('${esc(a.uid)}','refresh')">🔄 Refresh</button>
        ${a.status === 'paused'
          ? `<button class="btn small warn" onclick="act('${esc(a.uid)}','resume')">▶ Resume</button>`
          : `<button class="btn small warn" onclick="act('${esc(a.uid)}','pause')">⏸ Pause</button>`}
        <button class="btn small" onclick="act('${esc(a.uid)}','restart')">⟳ Restart</button>
        <button class="btn small danger" onclick="removeAcct('${esc(a.uid)}')">✕ Remove</button>
      </div>
    </div>
  `).join('');
}

// ── table ───────────────────────────────────────────
function renderTable(accounts) {
  document.querySelector('#tbl tbody').innerHTML = accounts.map(a => `
    <tr>
      <td style="font-family:monospace">${esc(a.uid)}</td>
      <td>${esc(a.name)}</td>
      <td style="font-family:monospace">${a.account_id ? esc(a.account_id) : '—'}</td>
      <td>${esc(a.region)}</td>
      <td><span class="badge ${esc(a.status)}">${esc(a.status)}</span></td>
      <td style="white-space:nowrap">
        <button class="btn small" onclick="act('${esc(a.uid)}','refresh')">🔄</button>
        ${a.status === 'paused'
          ? `<button class="btn small warn" onclick="act('${esc(a.uid)}','resume')">▶</button>`
          : `<button class="btn small warn" onclick="act('${esc(a.uid)}','pause')">⏸</button>`}
        <button class="btn small" onclick="act('${esc(a.uid)}','restart')">⟳</button>
        <button class="btn small danger" onclick="removeAcct('${esc(a.uid)}')">✕</button>
      </td>
    </tr>
  `).join('');
}

// ── logs ────────────────────────────────────────────
async function refreshLogs() {
  try {
    const d = await api(`/api/logs?since=${logSince}`);
    if (d.lines.length) {
      logCache.push(...d.lines);
      if (logCache.length > 1200) logCache = logCache.slice(-1200);
      logSince = d.last_seq;
      if (document.getElementById('page-terminal').classList.contains('active')) renderLogs();
    }
  } catch (e) { console.error(e); }
}
function renderLogs() {
  const uidF = document.getElementById('log-uid').value;
  const lvlF = document.getElementById('log-level').value;
  const term = document.getElementById('term');
  const filtered = logCache.filter(l =>
    (!uidF || l.uid === uidF) && (!lvlF || l.level === lvlF));
  term.innerHTML = filtered.map(l => `
    <div class="log-line ${esc(l.level)}">
      <span class="ts">${fmtTime(l.ts)}</span>
      <span class="tag">${esc((l.uid || 'SYS').slice(-6).padStart(6))}</span>${esc(l.msg)}
    </div>
  `).join('');
  if (document.getElementById('autoscroll').checked) {
    term.scrollTop = term.scrollHeight;
  }
}
function updateUidFilter(accounts) {
  const sel = document.getElementById('log-uid');
  const cur = sel.value;
  sel.innerHTML = '<option value="">All Accounts</option>' +
    accounts.map(a => `<option value="${esc(a.uid)}">${esc(a.name)} (${esc(a.uid)})</option>`).join('');
  if (accounts.some(a => a.uid === cur)) sel.value = cur;
}
document.getElementById('log-uid').onchange = renderLogs;
document.getElementById('log-level').onchange = renderLogs;
function clearLogs() { logCache = []; renderLogs(); toast('logs cleared'); }

// ── chart ───────────────────────────────────────────
function drawChart(id, data, color) {
  const canvas = document.getElementById(id);
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  if (!rect.width) return;
  canvas.width  = rect.width * dpr;
  canvas.height = rect.height * dpr;
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.scale(dpr, dpr);
  const W = rect.width, H = rect.height;
  ctx.clearRect(0, 0, W, H);

  if (data.length < 2) {
    ctx.fillStyle = '#4a4a6a';
    ctx.font = '12px sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText('Collecting data…', W / 2, H / 2);
    return;
  }

  const vals = data.map(d => d.v);
  let minV = Math.min(...vals), maxV = Math.max(...vals);
  if (minV === maxV) maxV = minV + 1;
  const minT = data[0].t, maxT = data[data.length - 1].t;
  const rT = Math.max(1, maxT - minT);
  const rV = Math.max(1, maxV - minV);
  const PAD = 22;

  ctx.strokeStyle = 'rgba(255,255,255,0.04)';
  ctx.lineWidth = 1;
  for (let i = 1; i <= 3; i++) {
    const y = PAD + (H - PAD * 2) * i / 4;
    ctx.beginPath(); ctx.moveTo(PAD, y); ctx.lineTo(W - PAD, y); ctx.stroke();
  }

  ctx.beginPath();
  ctx.moveTo(PAD, H - PAD);
  data.forEach(d => {
    const x = PAD + (d.t - minT) / rT * (W - PAD * 2);
    const y = PAD + (1 - (d.v - minV) / rV) * (H - PAD * 2);
    ctx.lineTo(x, y);
  });
  ctx.lineTo(W - PAD, H - PAD);
  ctx.closePath();
  const grad = ctx.createLinearGradient(0, 0, 0, H);
  grad.addColorStop(0, color + '55');
  grad.addColorStop(1, color + '00');
  ctx.fillStyle = grad;
  ctx.fill();

  ctx.beginPath();
  data.forEach((d, i) => {
    const x = PAD + (d.t - minT) / rT * (W - PAD * 2);
    const y = PAD + (1 - (d.v - minV) / rV) * (H - PAD * 2);
    if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  });
  ctx.strokeStyle = color;
  ctx.lineWidth = 2;
  ctx.shadowColor = color;
  ctx.shadowBlur = 6;
  ctx.stroke();
  ctx.shadowBlur = 0;

  ctx.fillStyle = '#6b6b8a';
  ctx.font = '10px monospace';
  ctx.textAlign = 'left';
  ctx.fillText(fmt(Math.round(maxV)), PAD, PAD - 5);
  ctx.textAlign = 'right';
  ctx.fillText(fmt(Math.round(minV)), W - PAD, PAD - 5);
}

// ── loop ────────────────────────────────────────────
refresh();
refreshLogs();
setInterval(refresh, 2000);
setInterval(refreshLogs, 1500);
window.addEventListener('resize', () => {
  const s = lastData.samples || [];
  drawChart('chart-exp',  s.map(x => ({ t: x.t, v: x.exp  })), '#00ffff');
  drawChart('chart-rate', s.map(x => ({ t: x.t, v: x.rate })), '#00ff88');
});
</script>
</body>
</html>
"""


# ══════════════════════════════════════════════════════════════════
# HTTP server
# ══════════════════════════════════════════════════════════════════
async def _read_request(reader):
    line = await reader.readline()
    if not line: return None
    try: method, path, _ = line.decode().split(" ", 2)
    except Exception: return None
    headers = {}
    while True:
        h = await reader.readline()
        if h in (b"\r\n", b"\n", b""): break
        try:
            k, v = h.decode().split(":", 1)
            headers[k.strip().lower()] = v.strip()
        except Exception: pass
    body = b""
    if "content-length" in headers:
        try: body = await reader.readexactly(int(headers["content-length"]))
        except Exception: pass
    return method, path, headers, body


def _send(writer, status, ctype, body):
    if isinstance(body, str): body = body.encode()
    head = (
        f"HTTP/1.1 {status}\r\n"
        f"Content-Type: {ctype}\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Cache-Control: no-store\r\n"
        f"Access-Control-Allow-Origin: *\r\n"
        f"Connection: close\r\n\r\n"
    ).encode()
    writer.write(head + body)


async def _http_handler(reader, writer):
    try:
        req = await _read_request(reader)
        if not req: return
        method, full_path, headers, body = req
        path_only, _, query = full_path.partition("?")

        if method == "GET" and path_only in ("/", "/index.html"):
            _send(writer, "200 OK", "text/html; charset=utf-8", INDEX_HTML)
        elif method == "GET" and path_only == "/health":
            _send(writer, "200 OK", "text/plain", "ok")
        elif method == "GET" and path_only == "/api/stats":
            _send(writer, "200 OK", "application/json",
                  json.dumps(STATE.snapshot(), ensure_ascii=False))
        elif method == "GET" and path_only == "/api/logs":
            since = 0
            for kv in query.split("&"):
                if kv.startswith("since="):
                    try: since = int(kv.split("=", 1)[1])
                    except ValueError: pass
            lines = LOG.since(since)
            _send(writer, "200 OK", "application/json",
                  json.dumps({"lines": lines, "last_seq": LOG.seq},
                             ensure_ascii=False))
        elif method == "POST" and path_only == "/api/control":
            try: data = json.loads(body or b"{}")
            except Exception: data = {}
            await _handle_control(data)
            _send(writer, "200 OK", "application/json", '{"ok":true}')
        elif method == "POST" and path_only == "/api/accounts":
            try: data = json.loads(body or b"{}")
            except Exception: data = {}
            try:
                await _handle_add_account(data)
                _send(writer, "200 OK", "application/json", '{"ok":true}')
            except ValueError as e:
                _send(writer, "400 Bad Request", "application/json",
                      json.dumps({"error": str(e)}))
        elif method == "DELETE" and path_only.startswith("/api/accounts/"):
            uid = path_only.rsplit("/", 1)[-1]
            await _handle_remove_account(uid)
            _send(writer, "200 OK", "application/json", '{"ok":true}')
        else:
            _send(writer, "404 Not Found", "text/plain", "not found")
    except Exception as e:
        try: _send(writer, "500 Internal Server Error", "text/plain", str(e))
        except Exception: pass
    finally:
        try:
            writer.close(); await writer.wait_closed()
        except Exception: pass


async def _handle_control(data):
    action = str(data.get("action", "")).lower()
    uid    = str(data.get("uid", ""))
    if action not in ("pause", "resume", "restart", "refresh"):
        LOG.log("err", f"bad action: {action}", None); return
    targets = list(RUNNERS.values()) if uid == "all" else ([RUNNERS[uid]] if uid in RUNNERS else [])
    LOG.log("sys", f"{action} → {uid if uid != 'all' else 'ALL'}", None)
    for r in targets:
        try:
            if   action == "pause":   await r.pause()
            elif action == "resume":  await r.resume()
            elif action == "restart": await r.restart()
            elif action == "refresh": await r.refresh_profile()
        except Exception as e:
            LOG.log("err", f"{action} failed for {r.uid}: {e}", r.uid)


async def _handle_add_account(data):
    uid = str(data.get("uid", "")).strip()
    pw  = str(data.get("password", "")).strip()
    name = str(data.get("name", "")).strip()
    if not uid or not pw: raise ValueError("uid and password required")
    if uid in STATE.accounts: raise ValueError(f"account {uid} already exists")

    acc = {"uid": uid, "password": pw, "name": name,
           "account_id": 0, "region": "IND"}
    STATE.accounts_list.append(acc)
    try: save_accounts(ACCOUNTS_FILE, STATE.accounts_list)
    except Exception as e: LOG.log("warn", f"save failed: {e}", None)

    LOG.log("sys", f"account added via web: {uid}", uid)
    runner = AccountRunner(acc, CURRENT_OPTS)
    RUNNERS[uid] = runner
    await runner.start()


async def _handle_remove_account(uid):
    runner = RUNNERS.pop(uid, None)
    if runner:
        try: await runner.stop()
        except Exception: pass
    STATE.accounts.pop(uid, None)
    STATE.accounts_list = [a for a in STATE.accounts_list if str(a.get("uid")) != uid]
    try: save_accounts(ACCOUNTS_FILE, STATE.accounts_list)
    except Exception as e: LOG.log("warn", f"save failed: {e}", None)
    LOG.log("sys", f"account removed via web: {uid}", uid)


# ══════════════════════════════════════════════════════════════════
# Boot
# ══════════════════════════════════════════════════════════════════
async def amain(accounts, opts):
    global STATE, CURRENT_OPTS
    STATE = DashboardState()
    STATE.accounts_list = list(accounts)
    CURRENT_OPTS = opts

    for acc in accounts:
        STATE.get_or_create(str(acc["uid"]),
                            name=acc.get("name", ""),
                            account_id=acc.get("account_id", 0),
                            region=acc.get("region", "IND"))

    hdr("SAGAR LEVEL UP · booting")
    print(f"  accounts   : {len(accounts)}")
    print(f"  web        : http://{opts['web_host']}:{opts['web_port']}")
    print(f"  matches/id : {'∞' if not opts['num_matches'] else opts['num_matches']}")
    print(f"  per-match  : {'idle-timeout' if opts['duration']==0 else str(opts['duration'])+'s'}")
    print(f"  max/parallel: {opts['max_parallel']}")
    LOG.log("sys", f"server starting · {len(accounts)} accounts", None)

    server = await asyncio.start_server(_http_handler,
                                        opts["web_host"], opts["web_port"])
    LOG.log("sys", f"dashboard live on http://{opts['web_host']}:{opts['web_port']}", None)
    sampler = asyncio.create_task(exp_sampler())

    workers = []
    try:
        for i, acc in enumerate(accounts):
            if i > 0: await asyncio.sleep(ACCOUNT_START_STAGGER)
            uid = str(acc["uid"])
            if uid in RUNNERS: continue
            runner = AccountRunner(acc, opts)
            RUNNERS[uid] = runner
            await runner.start()
            workers.append(runner)
        if workers:
            await asyncio.gather(*(r.task for r in workers if r.task),
                                 return_exceptions=True)
    except (KeyboardInterrupt, asyncio.CancelledError):
        LOG.log("sys", "shutting down all accounts", None)
        for r in RUNNERS.values():
            try: await r.stop()
            except Exception: pass
        raise
    finally:
        sampler.cancel()
        server.close()
        try: await server.wait_closed()
        except Exception: pass
        LOG.log("sys", "shutdown complete", None)


# ══════════════════════════════════════════════════════════════════
# CLI
# ══════════════════════════════════════════════════════════════════
def _parse_args():
    ap = argparse.ArgumentParser(
        description="SAGAR LEVEL UP — multi-account Free Fire runner with dashboard")
    ap.add_argument("--accounts", default=DEFAULT_ACCOUNTS_FILE)
    ap.add_argument("--server", default="", help="force UDP ip:port")
    ap.add_argument("--matches", type=int, default=0, help="per-account (0=∞)")
    ap.add_argument("--cycle-interval", type=float, default=MATCH_CYCLE_INTERVAL)
    ap.add_argument("--duration", type=float, default=0.0)
    ap.add_argument("--max-parallel", type=int, default=MAX_PARALLEL_MATCHES)
    ap.add_argument("--mode", default=None)
    ap.add_argument("--web-host", default="0.0.0.0")
    ap.add_argument("--web-port", type=int, default=DEFAULT_WEB_PORT)
    return ap.parse_args()


def _prompt_single():
    print("\nNo accounts.json — enter one account")
    uid = input("UID      : ").strip().replace(" ", "")
    pw  = input("Password : ").strip().replace(" ", "")
    if not uid or not pw: sys.exit(1)
    return [{"uid": uid, "password": pw, "name": "",
             "account_id": 0, "region": "IND"}]


def main():
    global ACCOUNTS_FILE
    args = _parse_args()
    ACCOUNTS_FILE = args.accounts

    mode_override = None
    if args.mode:
        try: mode_override = int(args.mode, 0) & 0xFF
        except ValueError: pass

    try: accounts = load_accounts(ACCOUNTS_FILE)
    except Exception as e:
        err(f"failed to load {ACCOUNTS_FILE}: {e}"); sys.exit(1)

    if accounts is None:
        warn(f"{ACCOUNTS_FILE} not found → single-account prompt")
        accounts = _prompt_single()
        try: save_accounts(ACCOUNTS_FILE, accounts)
        except Exception: pass
    if not accounts:
        err("no accounts to run"); sys.exit(1)

    opts = dict(
        num_matches=args.matches,
        cycle_interval=args.cycle_interval,
        duration=args.duration,
        server_override=args.server.strip(),
        mode_override=mode_override,
        max_parallel=args.max_parallel,
        web_host=args.web_host,
        web_port=args.web_port,
    )
    try:
        asyncio.run(amain(accounts, opts))
    except KeyboardInterrupt:
        print("\nstopped (Ctrl-C)")


if __name__ == "__main__":
    main()