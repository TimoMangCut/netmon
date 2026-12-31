#!/usr/bin/env python3
"""netmon - giam sat, tu sua va doi uu tien duong truyen cho VM Ubuntu.

Duong truyen: iPhone (USB tethering) / TP-Link USB Wi-Fi / ens37 (bridged) + ens33 (SSH).
Chay:  netmon serve            (daemon + web http://127.0.0.1:666, can root)
       netmon check            (chay bo kiem tra 1 lan, KHONG sua gi)
       netmon status           (hoi daemon dang chay)
       netmon priority iphone,wifi,ens37
       netmon action fix_wifi
       netmon action toggle_host_off   (tu tat INT3 / cho bat lai)
       netmon action vpn_tailscale | vpn_nordvpn   (chuyen qua lai, hai ben khong chay cung luc)
       netmon action vpn_off           (tat ca hai, dung mang binh thuong)
Chi dung thu vien chuan cua Python 3.
"""
import fnmatch
import glob
import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONFIG_PATH = os.environ.get("NETMON_CONFIG", "/etc/netmon/config.json")
TSGUARD_TABLE = "netmon_tsguard"
TSGUARD_FILE = "/etc/netmon/tsguard.nft"  # cung duoc netmon-tsguard.service nap luc boot (truoc tailscaled)
# Khoa cung INT3: nam ngoai netmon, tu nap luc boot TRUOC khi co mang -> netmon chet thi van khoa
INT3_NFT = "/etc/netmon/int3.nft"
INT3_NFT_L2 = "/etc/netmon/int3-l2.nft"
INT3_NM = "/etc/NetworkManager/conf.d/95-netmon-int3.conf"
INT3_UNIT = "/etc/systemd/system/netmon-int3.service"
VPN_PAUSED_FILE = "/etc/netmon/vpn_paused.json"  # luu VPN bi netmon tu ngat de tu ket noi lai khi co Wi-Fi/iPhone

DEFAULT_CONFIG = {
    "interval": 15,
    "listen": "127.0.0.1",
    "port": 666,
    "autofix": True,
    "targets": ["1.1.1.1", "8.8.8.8"],
    "dns_test": "google.com",
    "regdom": "VN",
    "metrics": [50, 100, 500],
    "penalty": 1000,
    "priority": ["iphone", "wifi", "ens37"],
    "links": {
        "iphone": {"label": "iPhone 4G", "match": "enx*", "usb": "05ac:12a8",
                   "connections": ["Wired connection 1"],
                   "dns": ["1.1.1.1", "8.8.8.8"], "ignore_auto_dns": True},
        "wifi": {"label": "TP-Link Wi-Fi", "match": "wlx*", "usb": "2357:011e",
                 "driver": "rtl8821au", "connection_type": "802-11-wireless",
                 "mac": "", "grace": 60},
        "ens37": {"label": "Bridged ens37", "match": "ens37",
                  "connections": ["Wired connection 2"]},
    },
    "ssh": {"dev": "ens33", "ip": "192.168.187.128", "gateway": "192.168.187.1"},
    # Cach ly khoi host/internal: khi co duong ngoai (iPhone/TP-Link) thi ens37 khong lam
    # default route va khong lam DNS; Tailscale chi duoc di duong ngoai (bang route rieng).
    "isolation": {
        "enabled": True,
        "external": ["iphone", "wifi"],
        "internal": ["ens37"],
        "host_off": True,                 # tat han card noi bo (INT3, mang qua Host) tu luc mo may; khong lam du phong
        "fallback_internal": True,        # khong co duong ngoai -> luu luong thuong duoc di ens37
        "tailscale_external_only": True,  # Tailscale KHONG bao gio di ens37 (bi chan khi khong co duong ngoai)
        "ts_guard": "nft",                # "nft": luat tuong lua co dinh (ben); "table": bang route rieng (cu)
        "table": 100,
        "rule_pref": 5200,
        "ts_mark": "0x80000/0xff0000",
    },
    # Chi nhung dia chi nay duoc di qua tailscale0; moi luu luong khac khong qua Tailscale.
    # Thu tu uu tien theo vi tri: tu nhan dien Nha / Ngoai, hoac chon tay (location_override)
    "locations": {
        "auto": True,
        "default": "office",
        "home": {"label": "Nhà", "priority": ["wifi", "iphone", "ens37"],
                 "ssids": ["YourHomeWiFi_5G", "YourHomeWiFi"],
                 "gw_macs": []},
        "office": {"label": "Mạng ngoài", "priority": ["iphone", "wifi", "ens37"]},
    },
    "location_override": None,
    "tailscale_routes": {
        "enabled": True,
        "only": [],
        "mtu": 1200,
        "rule_pref": 5260,
        "probe_other": "100.100.100.100",  # dia chi Tailscale khac de kiem chung KHONG di qua tailscale0
    },
    # I15: IPv6 tren duong ngoai (iPhone doi dai IPv6 -> dai cu chet, ket noi HTTP/2 treo ~15 phut).
    # Thu TCP 443 qua tung dai /64; dai chet ma dai khac song -> go dia chi dai chet + cat ket noi treo.
    # Moi dai deu chet trong khi IPv4 van chay -> cat ket noi IPv6 treo, roi ket noi lai card (gioi han so lan).
    "ipv6_guard": {
        "enabled": True,
        "links": ["iphone", "wifi"],
        "targets": ["2001:4860:4860::8888", "2606:4700:4700::1111"],
        "fail_ticks": 2,          # so lan kiem tra lien tiep that bai truoc khi xu ly
        "reconnect": True,        # moi dai deu chet -> ket noi lai card
        "max_reconnects": 2,      # toi da moi lan IPv6 chet (reset khi IPv6 song lai)
        "cooldown": 600,          # giay giua 2 lan ket noi lai
    },
}

EVENTS = deque(maxlen=300)
TASKS = deque(maxlen=25)
TASK_LOCK = threading.Lock()
CUR = threading.local()  # tac vu dang chay trong thread hien tai
_task_seq = [0]


def event(msg, level="info"):
    EVENTS.appendleft({"t": time.strftime("%H:%M:%S"), "level": level, "msg": msg})
    task = getattr(CUR, "task", None)
    if task is not None:
        task["steps"].append({"t": time.strftime("%H:%M:%S"), "msg": msg})
    print(f"[{level}] {msg}", flush=True)


def task_start(name, source):
    with TASK_LOCK:
        _task_seq[0] += 1
        t = {"id": _task_seq[0], "name": name, "source": source, "status": "running",
             "start": time.strftime("%H:%M:%S"), "end": None, "steps": [], "result": None}
        TASKS.appendleft(t)
    CUR.task = t
    return t


def task_end(t, ok, result):
    t["status"] = "done" if ok else "failed"
    t["result"] = result
    t["end"] = time.strftime("%H:%M:%S")
    CUR.task = None
    print(f"[task] {t['name']}: {'XONG' if ok else 'CHƯA ĐƯỢC'} — {result}", flush=True)


def run_task(name, source, fn, on_done=None):
    """Chay fn() trong thread rieng, ghi lai tung buoc; fn tra ve (ok, ket_qua)."""
    def body():
        t = task_start(name, source)
        try:
            ok, res = fn()
        except Exception as e:
            ok, res = False, f"lỗi: {e}"
        task_end(t, ok, res)
        if on_done:
            on_done(ok)
    th = threading.Thread(target=body, daemon=True)
    th.start()
    return th


def load_config():
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    try:
        with open(CONFIG_PATH) as f:
            user = json.load(f)
        for k, v in user.items():
            if k == "links" and isinstance(v, dict):
                for lk, lv in v.items():
                    cfg["links"].setdefault(lk, {}).update(lv)
            elif k in ("isolation", "tailscale_routes", "ipv6_guard") and isinstance(v, dict):
                cfg[k].update(v)
            elif k == "locations" and isinstance(v, dict):
                for lk, lv in v.items():
                    if isinstance(lv, dict) and isinstance(cfg["locations"].get(lk), dict):
                        cfg["locations"][lk].update(lv)
                    else:
                        cfg["locations"][lk] = lv
            else:
                cfg[k] = v
    except FileNotFoundError:
        pass
    except Exception as e:  # cau hinh hong: chay voi mac dinh
        event(f"Không đọc được {CONFIG_PATH}: {e} — dùng cấu hình mặc định", "warn")
    cfg["priority"] = [k for k in cfg["priority"] if k in cfg["links"]] + \
        [k for k in cfg["links"] if k not in cfg["priority"]]
    return cfg


def save_config(cfg):
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    os.replace(tmp, CONFIG_PATH)


# ---------------------------------------------------------------- helpers
def run(cmd, timeout=8):
    """Chay lenh co timeout. Khong bao gio treo daemon: tien trinh ket (trang thai D)
    se bi bo lai thay vi cho vo han."""
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, start_new_session=True)
    except FileNotFoundError:
        return 127, ""
    try:
        out, _ = p.communicate(timeout=timeout)
        return p.returncode, out or ""
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except Exception:
            pass
        threading.Thread(target=p.wait, daemon=True).start()
        return 124, "TIMEOUT"


def sysfs_write(path, value, timeout=10):
    return run(["sh", "-c", 'printf %s "$1" > "$2"', "sh", str(value), path], timeout)


def read(path):
    with open(path) as f:
        return f.read().strip()


def find_dev(pattern):
    try:
        names = sorted(os.listdir("/sys/class/net"))
    except OSError:
        return None
    for n in names:
        if n.startswith("p2p-"):
            continue
        if fnmatch.fnmatch(n, pattern):
            return n
    return None


def usb_find(vidpid):
    if not vidpid or ":" not in vidpid:
        return None
    vid, pid = vidpid.lower().split(":", 1)
    for d in glob.glob("/sys/bus/usb/devices/*"):
        if ":" in os.path.basename(d):
            continue
        try:
            if read(d + "/idVendor") == vid and read(d + "/idProduct") == pid:
                return d
        except OSError:
            continue
    return None


def nm_devices():
    rc, out = run(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device"], 6)
    res = {}
    if rc != 0:
        return res
    for line in out.splitlines():
        parts = [p.replace("\\:", ":") for p in re.split(r"(?<!\\):", line)]
        if len(parts) >= 4:
            res[parts[0]] = {"type": parts[1], "state": parts[2], "connection": parts[3]}
    return res


def link_is_up(dev):
    """Card co dang duoc mo (IFF_UP) khong, ke ca khi khong co IP."""
    try:
        with open(f"/sys/class/net/{dev}/flags") as f:
            return bool(int(f.read(), 16) & 1)
    except (OSError, ValueError):
        return False


def int3_files(names):
    """Noi dung cac file khoa INT3: tuong lua 2 tang, NetworkManager bo qua card, dich vu nap luc boot."""
    devs = ", ".join(f'"{n}"' for n in names)
    chain = "\tchain {} {{\n\t\ttype filter hook {} priority -400; policy {};\n{}\t}}\n"
    out, inp = f"\t\toifname {{ {devs} }} counter drop\n", f"\t\tiifname {{ {devs} }} counter drop\n"
    head = "table {0} netmon_int3\ndelete table {0} netmon_int3\ntable {0} netmon_int3 {{\n"
    return {
        INT3_NFT: head.format("inet") + chain.format("gui", "output", "accept", out)
        + chain.format("chuyen", "forward", "accept", out + inp) + chain.format("nhan", "input", "accept", inp) + "}\n",
        # tang thap: chan ca ARP, DHCP va goi tho khong qua tang IP
        INT3_NFT_L2: head.format("netdev")
        + chain.format("gui", f"egress devices = {{ {devs} }}", "drop", "\t\tcounter\n")
        + chain.format("nhan", f"ingress devices = {{ {devs} }}", "drop", "\t\tcounter\n") + "}\n",
        INT3_NM: "# netmon: INT3 bi khoa\n[device-netmon-int3]\nmatch-device="
        + ",".join(f"interface-name:{n}" for n in names) + "\nmanaged=0\n",
        INT3_UNIT: "[Unit]\nDescription=netmon - khoa cung INT3 (mang qua Host), truoc khi co mang\n"
        "DefaultDependencies=no\nAfter=local-fs.target systemd-modules-load.service\n"
        "Wants=network-pre.target\nBefore=network-pre.target NetworkManager.service\n\n"
        f"[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/sbin/nft -f {INT3_NFT}\n"
        f"ExecStart=-/usr/sbin/nft -f {INT3_NFT_L2}\n"
        + "".join(f"ExecStart=-/usr/sbin/ip link set dev {n} down\n" for n in names)
        + "\n[Install]\nWantedBy=sysinit.target\n",
    }


def default_routes():
    rc, out = run(["ip", "-4", "route", "show", "default"], 4)
    res = {}
    for line in out.splitlines():
        m = re.search(r"dev (\S+)", line)
        if not m:
            continue
        mm = re.search(r"metric (\d+)", line)
        via = re.search(r"via (\S+)", line)
        res.setdefault(m.group(1), {"metric": int(mm.group(1)) if mm else 0,
                                    "via": via.group(1) if via else None})
    return res


def ip4(dev):
    if not dev:
        return None
    rc, out = run(["ip", "-4", "-o", "addr", "show", "dev", dev], 4)
    m = re.search(r"inet (\S+)", out)
    return m.group(1) if m else None


def ip4_all():
    """Mot lenh duy nhat cho moi card: {dev: 'a.b.c.d/nn'}"""
    rc, out = run(["ip", "-4", "-o", "addr", "show"], 4)
    res = {}
    for line in out.splitlines():
        m = re.match(r"\d+:\s+(\S+)\s+inet (\S+)", line)
        if m:
            res.setdefault(m.group(1), m.group(2))
    return res


# -- NordVPN: Kill Switch chan moi goi khong mang dau rieng cua NordVPN, ke ca ping kiem tra cua netmon
NORD_MARK = "57841"  # 0xe1f1, xem 'nordvpn settings' -> Firewall Mark
NORD_CONNS = ("nordlynx", "nordtun")
_nord_fw = {"t": -99.0, "on": False}


def nord_fw_active():
    """True khi tuong lua NordVPN (Kill Switch hoac dang ket noi) co mat trong kernel."""
    now = time.monotonic()
    if now - _nord_fw["t"] > 5:
        rc, _ = run(["nft", "list", "table", "inet", "nordvpn"], 5)
        _nord_fw.update(t=now, on=(rc == 0))
    return _nord_fw["on"]


def link_dns(dev):
    """DNS dang chay that tren card. None = khong doc duoc. ('resolvectl status' xuong dong khi danh sach dai)"""
    rc, out = run(["resolvectl", "dns", dev], 5)
    m = re.search(r"^Link \d+ \([^)]*\):(.*)$", out, re.M)
    if rc != 0 or not m:
        return None
    return [x.split("#")[0] for x in m.group(1).split()]


def dns_now(dev):
    """Nhu link_dns, nhung card du phong thi hoi NetworkManager: no chi day DNS xuong resolved cho duong chinh,
    nen card du phong de trong la binh thuong (DNS se co ngay khi card thanh duong chinh)."""
    live = link_dns(dev)
    if live != []:
        return live
    routes = default_routes()
    if not routes or min(routes, key=lambda d: routes[d]["metric"]) == dev:
        return live
    rc, out = run(["nmcli", "-g", "IP4.DNS,IP6.DNS", "device", "show", dev], 6)
    return [x for x in re.split(r"[\s|]+", out.replace("\\:", ":")) if x] if rc == 0 else None


def nord_cli(*args, timeout=8):
    return run(["env", "HOME=/root", "nordvpn", *args], timeout)


def nord_connected():
    rc, out = nord_cli("status")
    return rc == 0 and bool(re.search(r"Status:\s*Connected", out))


def nord_info():
    """Trang thai that cua NordVPN. ok=False: khong doc duoc (chua cai / nordvpnd khong chay)."""
    res = {"ok": False, "connected": False, "killswitch": False, "autoconnect": False, "where": ""}
    rc, out = nord_cli("settings")
    ks = re.search(r"Kill Switch:\s*(enabled|disabled)", out)
    ac = re.search(r"Auto-connect:\s*(enabled|disabled)", out)
    rc2, st = nord_cli("status")
    conn = re.search(r"Status:\s*(\w+)", st)
    if rc != 0 or rc2 != 0 or not (ks and ac and conn):
        return res
    place = [m.group(1).strip() for m in (re.search(rf"^{k}:\s*(.+)$", st, re.M) for k in ("City", "Country")) if m]
    res.update(ok=True, connected=conn.group(1) == "Connected", killswitch=ks.group(1) == "enabled",
               autoconnect=ac.group(1) == "enabled", where=", ".join(place))
    return res


def ping(dev, target):
    # do dung duong vat ly (Wi-Fi/iPhone), khong bi Kill Switch lam sai ket qua
    mark = ["-m", NORD_MARK] if nord_fw_active() else []
    rc, out = run(["ping", "-n", "-q", "-c", "1", "-W", "2", *mark, "-I", dev, target], 5)
    m = re.search(r"= [\d.]+/([\d.]+)/", out)
    return rc == 0, (float(m.group(1)) if m else None)


def v6_global(dev):
    """Dia chi IPv6 global tren card: [{'addr','plen','prefix','deprecated','temporary'}]"""
    rc, out = run(["ip", "-6", "-o", "addr", "show", "dev", dev, "scope", "global"], 4)
    res = []
    for line in out.splitlines():
        m = re.search(r"inet6 ([0-9a-fA-F:]+)/(\d+)(.*)", line)
        if not m:
            continue
        try:
            pfx = str(ipaddress.IPv6Network(f"{m.group(1)}/64", strict=False))
        except ValueError:
            continue
        rest = m.group(3)
        res.append({"addr": m.group(1), "plen": int(m.group(2)), "prefix": pfx,
                    "deprecated": "deprecated" in rest, "temporary": "temporary" in rest})
    return res


def tcp6_probe(dev, src, targets, timeout=3.0):
    """Mo ket noi TCP 443 tu dia chi src, ep di ra card dev. Tra ve (ok, ms)."""
    for t in targets:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            s.settimeout(timeout)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
            s.bind((src, 0))
            t0 = time.monotonic()
            s.connect((t, 443))
            return True, (time.monotonic() - t0) * 1000
        except OSError:
            continue
        finally:
            s.close()
    return False, None


def kill_tcp_from(addrs):
    """Cat ngay cac ket noi TCP dang dung dia chi nguon (ung dung nhan loi va ket noi lai thay vi treo)."""
    n = 0
    for a in addrs:
        rc, out = run(["ss", "-K", "-H", "-t", "-n", "src", f"[{a}]"], 6)
        n += sum(1 for line in out.splitlines() if line.strip() and "SOCK_DESTROY" not in line)
    return n


def iw_txpower(dev):
    rc, out = run(["iw", "dev", dev, "info"], 5)
    if rc == 124:
        return "TIMEOUT"
    m = re.search(r"txpower ([\-\d.]+)", out)
    return float(m.group(1)) if m else None


def dstate_procs():
    res = {}
    for d in glob.glob("/proc/[0-9]*/stat"):
        try:
            s = read(d)
        except OSError:
            continue
        r = s.rfind(")")
        if r == -1 or s[r + 2:r + 3] != "D":
            continue
        pid = d.split("/")[2]
        comm = s[s.find("(") + 1:r]
        vcs = nvcs = None
        try:
            for line in read(f"/proc/{pid}/status").splitlines():
                if line.startswith("voluntary_ctxt_switches:"):
                    vcs = line.split(":", 1)[1].strip()
                elif line.startswith("nonvoluntary_ctxt_switches:"):
                    nvcs = line.split(":", 1)[1].strip()
        except OSError:
            continue
        res[pid] = (comm, vcs, nvcs)
    return res


def modules_loaded():
    try:
        return {line.split()[0] for line in open("/proc/modules")}
    except OSError:
        return set()


# ---------------------------------------------------------------- monitor
class Monitor:
    def __init__(self, cfg, fixes=True):
        self.cfg = cfg
        self.fixes = fixes
        self.lock = threading.RLock()
        self.op_lock = threading.Lock()
        self.kick = threading.Event()
        self.snapshot = {}
        self.health = {k: {"ok": 0, "fail": 0, "penalized": False, "rtt": None, "last_ok": None}
                       for k in cfg["links"]}
        self.wifi_fix = {"first_bad": None, "attempts": 0, "last": 0.0}
        self.iphone_fix = {"first_seen": None, "attempts": 0, "last": 0.0}
        self.iphone_noip_since = None
        self.dstate_since = None
        self.dstate_track = {}
        self.clock_delta = time.time() - time.monotonic()
        self.resumed_at = None
        self.public = {"ip": None, "dev": None, "t": 0.0}
        self.cache = {}
        self.hist = {k: deque(maxlen=40) for k in cfg["links"]}
        self.iso_last = {}      # dev -> thoi diem thao tac cach ly/khoi phuc gan nhat
        self.iso_last_mode = {} # dev -> "iso" | "fb" de dao chieu ngay khong bi cho cooldown 30s
        self.int3_bad = []      # cho con ho cua khoa INT3
        self.dns_try = {}       # card -> {"n": so lan da dat DNS nhanh, "t": lan gan nhat}
        self.ts_sig = {}        # chu ky bang route Tailscale da dong bo
        self.loc = {"current": None, "detected": None, "candidate": None, "count": 0, "why": ""}
        self.allow_internal_vpn = False  # chi luu trong RAM -> tu reset ve TAT moi khi reboot VM
        self.vpn_want_resume = False
        self.vpn_last_up = 0.0
        self.vpn_lock = threading.Lock()  # chuyen VPN (nut bam) va tu ngat/tu noi lai (vong kiem tra) khong chen nhau
        self.vpn_switching = False
        self.host_lock = threading.Lock()
        self.host_err = 0.0     # lan bao loi tat INT3 gan nhat
        self.nord = {"ok": False}
        self.vpn_paused = self._load_vpn_paused()
        self.vpn_state = {"tailscale": "unknown", "auto_paused": bool(self.vpn_paused.get("tailscale")),
                          "allow_wired": False, "paused_vpns": []}
        self.in_tick = False
        self.last_tick_end = 0.0

    # -- small utils
    def autofix(self):
        return self.fixes and self.cfg.get("autofix", True)

    def iso_force(self):
        # Cho phep ap cach ly ens37 + route Tailscale ngay ca khi autofix TAT,
        # trong "cua so ep" ngan do nut "Ap lai cau hinh" (reapply) mo ra.
        # Chi anh huong cac buoc dinh tuyen/ip-rule/metric (an toan), KHONG dung USB/driver.
        return self.autofix() or time.monotonic() < getattr(self, "force_fix_until", 0.0)

    # -- Wi-Fi: 2 profile card (tu nhan card nao dang cam), netmon quan ly driver
    def active_card(self, l):
        """Tra ve profile card Wi-Fi dang dung (card co usb tren bus; neu khong thi theo MAC cua wlx; mac dinh card dau)."""
        cards = l.get("cards")
        if not cards:
            return l
        for c in cards:
            if c.get("usb") and usb_find(c["usb"]):
                return c
        dev = find_dev(l.get("match", ""))
        if dev:
            try:
                mac = read(f"/sys/class/net/{dev}/address").lower()
                for c in cards:
                    if (c.get("mac") or "").lower() == mac:
                        return c
            except OSError:
                pass
        return cards[0]

    def wifi_cfg(self):
        """Config Wi-Fi 'hieu luc': link merge voi card dang active (usb/driver/mac/ten)."""
        l = self.cfg["links"]["wifi"]
        c = self.active_card(l)
        if c is l:
            return l
        eff = dict(l)
        for k in ("usb", "driver", "mac"):
            if c.get(k) is not None:
                eff[k] = c[k]
        name = c.get("name", "")
        eff["card_name"] = name
        eff["label"] = f"{l.get('label', 'Wi-Fi')} ({name})" if name else l.get("label", "Wi-Fi")
        eff.pop("cards", None)
        return eff

    def manage_wifi_driver(self, hung):
        """Nap/go driver Wi-Fi CHU DONG (ngoai usb_hub_wq) khi config bat manage_driver.
        - Card co mat + chua co wlx + driver chua nap -> modprobe (nap).
        - Khong card Wi-Fi nao tren bus + driver con nap -> modprobe -r (de lan cam sau khong auto-probe tren hub_wq)."""
        l = self.cfg["links"]["wifi"]
        if not l.get("manage_driver") or hung:
            return
        cards = l.get("cards") or [l]
        dev = find_dev(l.get("match", ""))
        # Nudge khoi phuc off-ZTNA: card dang co default route nhung ens37 CHUA bi cach ly
        # -> mo lai force-window moi tick (khong bi cooldown chan) cho den khi cach ly xong.
        # Tranh phu thuoc timing cua 1 force-window don le (health wifi can vai tick moi "ok").
        if dev and self.cfg.get("isolation", {}).get("enabled"):
            rts = default_routes()
            if dev in rts and "ens37" in rts:
                self.force_fix_until = max(getattr(self, "force_fix_until", 0.0), time.monotonic() + 20)
                self.kick.set()
        now = time.time()
        if now - self.cache.get("drvmgr", (0,))[0] < 30 or self.wifi_fix.get("running"):
            return
        mods = modules_loaded()
        present = next((c for c in cards if c.get("usb") and usb_find(c["usb"])), None)
        if present and not dev and present.get("driver") and present["driver"] not in mods:
            drv, nm = present["driver"], present.get("name", "card")
            self.cache["drvmgr"] = (now,)

            def job(drv=drv, nm=nm):
                event(f"[driver] Nạp {drv} cho {nm} (chủ động, ngoài hub_wq)", "warn")
                run(["modprobe", drv], 40)
                time.sleep(8)
                d2 = find_dev(l.get("match", ""))
                if d2:
                    # card da ve -> mo force-window de khoi phuc cach ly ens37 + Tailscale (off-ZTNA)
                    self.force_fix_until = time.monotonic() + 30
                    self.kick.set()
                return bool(d2), (f"Đã nạp {drv} → {d2}" if d2 else f"Nạp {drv} xong chưa ra wlx — rút/cắm lại card")
            run_task(f"Nạp driver Wi-Fi ({nm})", "tự động", job, lambda ok: self.kick.set())
        elif not present:
            for c in cards:
                d = c.get("driver")
                if d and d in mods:
                    self.cache["drvmgr"] = (now,)

                    def job(d=d):
                        event(f"[driver] Không còn card Wi-Fi → gỡ {d} (để lần cắm sau không probe trên hub_wq)", "warn")
                        rc, _ = run(["modprobe", "-r", d], 40)
                        return rc == 0, f"Đã gỡ {d}"
                    run_task(f"Gỡ driver Wi-Fi ({d})", "tự động", job, lambda ok: self.kick.set())
                    break

    def base_metric(self, key):
        order = self.cfg["priority"]
        slots = self.cfg["metrics"]
        i = order.index(key)
        return slots[i] if i < len(slots) else slots[-1] + 100 * (i - len(slots) + 1)

    def expected_metric(self, key):
        return self.base_metric(key) + (self.cfg["penalty"] if self.health[key]["penalized"] else 0)

    def cached(self, name, ttl, fn):
        c = self.cache.get(name)
        if c and time.time() - c[0] < ttl:
            return c[1]
        v = fn()
        self.cache[name] = (time.time(), v)
        return v

    def profiles(self, key):
        l = self.cfg["links"][key]
        names = list(l.get("connections", []))
        if l.get("connection_type"):
            rc, out = run(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"], 6)
            for line in out.splitlines():
                parts = [p.replace("\\:", ":") for p in re.split(r"(?<!\\):", line)]
                if len(parts) >= 2 and parts[1] == l["connection_type"]:
                    names.append(parts[0])
        return names

    # -- DNS nhanh cho duong ngoai (vd iPhone: bo DNS proxy cham 172.20.10.1, dung 1.1.1.1/8.8.8.8)
    def sync_link_dns(self, links, hung, force=False):
        if hung:
            return
        now = time.time()
        for key, lk in links.items():
            lc = self.cfg["links"].get(key, {})
            want = [str(x).strip() for x in (lc.get("dns") or []) if str(x).strip()]
            if not want:
                continue
            ignore_auto = bool(lc.get("ignore_auto_dns", False))
            dev = lk.get("dev")
            if not dev or not lk.get("ip4"):
                self.dns_try.pop(key, None)  # rut ra cam lai -> tinh lai tu dau
                continue
            cur = dns_now(dev)
            if cur is None:
                continue
            good = lambda have: set(have) == set(want) if ignore_auto else set(want) <= set(have)
            tr = self.dns_try.get(key, {"n": 0, "t": 0.0})
            age = now - tr["t"]
            if good(cur) and not force:
                if age > 900:
                    self.dns_try.pop(key, None)
                continue
            # 3 lan dau cach 30 giay, sau do 15 phut/lan: khong lap mai mot lenh khong an thua
            if not self.fixes or not (force or age > (30 if tr["n"] < 3 else 900)):
                continue
            n = tr["n"] + 1
            self.dns_try[key] = {"n": n, "t": now}
            if n == 1 or nord_fw_active():
                nm_args = ["ipv4.dns", ",".join(want)]
                if ignore_auto:
                    nm_args += ["ipv4.ignore-auto-dns", "yes", "ipv6.ignore-auto-dns", "yes", "ipv6.dns", ""]
                if n == 1:
                    for prof in self.profiles(key):
                        run(["nmcli", "connection", "modify", prof, *nm_args], 10)
                rc, out = run(["nmcli", "device", "modify", dev, *nm_args], 15)
            else:  # NetworkManager khong an -> dat thang vao systemd-resolved
                rc, out = run(["resolvectl", "dns", dev, *want], 8)
            time.sleep(1)
            live = dns_now(dev)
            name = f"{lk['label']} ({dev})"
            if live is not None and good(live):
                event(f"[DNS] Đặt DNS nhanh cho {name}: {', '.join(want)}" + (" (bỏ auto-DNS)" if ignore_auto else ""), "info")
            else:
                event(f"[DNS] Chưa đặt được DNS nhanh cho {name}, lần {n}; đang là: {', '.join(live or []) or 'trống'}"
                      + (f" — lỗi: {out.strip()[:100]}" if rc != 0 else "")
                      + ("; từ giờ 15 phút mới thử lại" if n == 3 else ""), "warn")

    # -- quan ly trang thai tu ngat / tu ket noi lai Tailscale & VPN
    def _load_vpn_paused(self):
        base = {"tailscale": False, "nordvpn": False, "nm_vpns": [], "systemd_vpns": []}
        try:
            with open(VPN_PAUSED_FILE) as f:
                data = json.load(f)
            if isinstance(data, dict):
                base["tailscale"] = bool(data.get("tailscale"))
                nm = list(data.get("nm_vpns") or [])
                # ban cu ghi 'nordlynx' vao nm_vpns -> chuyen sang co rieng (nmcli khong bat lai duoc NordVPN)
                base["nordvpn"] = bool(data.get("nordvpn")) or any(n in NORD_CONNS for n in nm)
                base["nm_vpns"] = [n for n in nm if n not in NORD_CONNS]
                base["systemd_vpns"] = list(data.get("systemd_vpns") or [])
        except OSError:
            pass
        except Exception:
            pass
        return base

    def _save_vpn_paused(self):
        if not self.fixes:
            return
        try:
            os.makedirs(os.path.dirname(VPN_PAUSED_FILE), exist_ok=True)
            tmp = VPN_PAUSED_FILE + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self.vpn_paused, f, indent=2, ensure_ascii=False)
            os.replace(tmp, VPN_PAUSED_FILE)
        except OSError as e:
            event(f"[VPN] Không lưu được {VPN_PAUSED_FILE}: {e}", "warn")

    def _ts_backend_state(self):
        rc, out = run(["tailscale", "status", "--json"], 5)
        if not out.strip():
            return None
        try:
            return json.loads(out).get("BackendState")
        except Exception:
            return None

    def _active_nm_vpns(self):
        rc, out = run(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show", "--active"], 6)
        if rc != 0:
            return []
        vpns = []
        for line in out.splitlines():
            parts = line.rsplit(":", 1)
            if len(parts) == 2 and parts[1] in ("vpn", "wireguard") and parts[0] not in NORD_CONNS:
                vpns.append(parts[0])
        return vpns

    def _active_systemd_vpns(self):
        rc, out = run(["systemctl", "list-units", "--type=service", "--state=active",
                       "--no-legend", "--no-pager", "openvpn*@*.service"], 6)
        if rc != 0:
            return []
        units = []
        for line in out.splitlines():
            u = line.split()[0] if line.strip() else ""
            if u.endswith(".service"):
                units.append(u)
        return units

    def _paused_any(self):
        return any(self.vpn_paused.get(k) for k in ("tailscale", "nordvpn", "nm_vpns", "systemd_vpns"))

    def _paused_names(self):
        return ((["NordVPN"] if self.vpn_paused.get("nordvpn") else [])
                + list(self.vpn_paused.get("nm_vpns", [])) + list(self.vpn_paused.get("systemd_vpns", [])))

    def heal_nord(self):
        """NordVPN bao Connected nhung card nordlynx mat IP -> ket noi lai (toi da 1 lan/phut)."""
        if not self.autofix() or not os.path.isdir("/sys/class/net/nordlynx"):
            self.nord_bad = 0
            return
        if ip4("nordlynx") or not nord_connected():
            self.nord_bad = 0
            return
        self.nord_bad = getattr(self, "nord_bad", 0) + 1
        now = time.monotonic()
        if self.nord_bad < 2 or now - getattr(self, "nord_last_heal", -999.0) < 60:
            return
        self.nord_last_heal = now
        nord_cli("disconnect", timeout=20)
        rc, out = nord_cli("connect", timeout=45)
        event("[VPN] NordVPN báo Connected nhưng card nordlynx mất IP → kết nối lại"
              + ("" if rc == 0 else f" — lỗi: {out.strip()[-120:]}"), "warn")

    def pause_vpns(self, reason):
        ts_st = self._ts_backend_state()
        changed = False
        if self.fixes and ts_st in ("Running", "Starting"):
            rc, out = run(["tailscale", "down"], 12)
            if rc == 0:
                self.vpn_paused["tailscale"] = True
                changed = True
                ts_st = "Stopped"
                event(f"[VPN] {reason} → tự ngắt Tailscale (không đi qua enp1s0/ZTNA)", "warn")
            else:
                event(f"[VPN] Lỗi tự ngắt Tailscale: {out.strip()[:120]}", "warn")
        if self.fixes and nord_connected():
            # dung lenh cua NordVPN: 'nmcli down' lam nordvpnd tuong van con ket noi. Kill Switch giu nguyen.
            rc, out = nord_cli("disconnect", timeout=20)
            if rc == 0:
                self.vpn_paused["nordvpn"] = True
                changed = True
                event(f"[VPN] {reason} → tự ngắt NordVPN (Kill Switch giữ nguyên)", "warn")
            else:
                event(f"[VPN] Lỗi tự ngắt NordVPN: {out.strip()[-120:]}", "warn")
        if self.fixes:
            for name in self._active_nm_vpns():
                rc, out = run(["nmcli", "connection", "down", name], 12)
                if rc == 0:
                    if name not in self.vpn_paused["nm_vpns"]:
                        self.vpn_paused["nm_vpns"].append(name)
                    changed = True
                    event(f"[VPN] {reason} → tự ngắt VPN '{name}'", "warn")
            for unit in self._active_systemd_vpns():
                rc, out = run(["systemctl", "stop", unit], 12)
                if rc == 0:
                    if unit not in self.vpn_paused["systemd_vpns"]:
                        self.vpn_paused["systemd_vpns"].append(unit)
                    changed = True
                    event(f"[VPN] {reason} → tự dừng {unit}", "warn")
        if changed:
            self._save_vpn_paused()
        self.vpn_want_resume = False
        self.vpn_state = {
            "tailscale": ts_st or "unavailable",
            "auto_paused": self._paused_any(),
            "allow_wired": bool(self.allow_internal_vpn),
            "paused_vpns": self._paused_names(),
        }
        return changed

    def resume_vpns(self, reason, force_ts=False):
        ts_st = self._ts_backend_state()
        now = time.monotonic()
        changed = False
        if force_ts and self.nord.get("ok") and (self.nord.get("connected") or self.nord.get("killswitch")):
            force_ts = self.vpn_want_resume = False  # dang dung NordVPN -> khong ep bat Tailscale
        need_ts = bool(self.vpn_paused.get("tailscale")) or force_ts
        if self.fixes and self.vpn_paused.get("nordvpn"):
            if nord_connected():
                self.vpn_paused["nordvpn"] = False
                changed = True
            elif now - getattr(self, "nord_last_up", -999.0) > 30:
                self.nord_last_up = now
                rc, out = nord_cli("connect", timeout=45)
                if rc == 0:
                    self.vpn_paused["nordvpn"] = False
                    changed = True
                    event(f"[VPN] {reason} → tự kết nối lại NordVPN", "info")
                else:
                    event(f"[VPN] Chưa kết nối lại được NordVPN: {out.strip()[-120:]}", "warn")
        # Tuong lua NordVPN chan goi Tailscale -> 'tailscale up' chi treo. Giu co, doi khi NordVPN tat han.
        if need_ts and not force_ts and ts_st == "Stopped" and nord_fw_active():
            need_ts = False
            if not getattr(self, "ts_wait_nord", False):
                self.ts_wait_nord = True
                event("[VPN] NordVPN/Kill Switch đang bật → chưa tự bật lại Tailscale (hai bên chặn nhau)", "info")
        elif not nord_fw_active():
            self.ts_wait_nord = False
        if self.fixes and need_ts and ts_st == "Stopped" and (now - self.vpn_last_up > 8 or force_ts):
            self.vpn_last_up = now
            rc, out = run(["tailscale", "up", "--accept-dns=false", "--timeout=12s"], 18)
            if rc == 0:
                self.vpn_paused["tailscale"] = False
                self.vpn_want_resume = False
                changed = True
                ts_st = "Running"
                event(f"[VPN] {reason} → tự kết nối lại Tailscale", "info")
            else:
                event(f"[VPN] Chưa kết nối lại được Tailscale: {out.strip()[:120]}", "warn")
        elif ts_st == "Running" and self.vpn_paused.get("tailscale"):
            self.vpn_paused["tailscale"] = False
            self.vpn_want_resume = False
            changed = True
        elif force_ts and ts_st != "Stopped":
            self.vpn_want_resume = False

        if self.fixes and self.vpn_paused.get("nm_vpns"):
            rem = []
            for name in list(self.vpn_paused["nm_vpns"]):
                rc, _ = run(["nmcli", "connection", "up", name], 20)
                if rc == 0:
                    changed = True
                    event(f"[VPN] {reason} → tự kết nối lại VPN '{name}'", "info")
                else:
                    rem.append(name)
            if rem != self.vpn_paused["nm_vpns"]:
                self.vpn_paused["nm_vpns"] = rem
                changed = True

        if self.fixes and self.vpn_paused.get("systemd_vpns"):
            rem = []
            for unit in list(self.vpn_paused["systemd_vpns"]):
                rc, _ = run(["systemctl", "start", unit], 15)
                if rc == 0:
                    changed = True
                    event(f"[VPN] {reason} → tự bật lại {unit}", "info")
                else:
                    rem.append(unit)
            if rem != self.vpn_paused["systemd_vpns"]:
                self.vpn_paused["systemd_vpns"] = rem
                changed = True

        if changed:
            self._save_vpn_paused()
        self.vpn_state = {
            "tailscale": ts_st or "unavailable",
            "auto_paused": self._paused_any(),
            "allow_wired": bool(self.allow_internal_vpn),
            "paused_vpns": self._paused_names(),
        }
        return changed

    # -- chuyen qua lai Tailscale <-> NordVPN (chi khi nguoi dung bam nut)
    def _nord_set(self, key, on):
        """Dat killswitch/autoconnect roi DOC LAI de chac chan (rc cua CLI khong dang tin)."""
        label = {"killswitch": "Kill Switch", "autoconnect": "tự động kết nối NordVPN"}[key]
        info = nord_info()
        if info["ok"] and info[key] == on:
            return True
        rc, out = nord_cli("set", key, "on" if on else "off", timeout=20)
        info = nord_info()
        ok = info["ok"] and info[key] == on
        event(f"[VPN] {'Bật' if on else 'Tắt'} {label}" + ("" if ok else f" — lỗi: {out.strip()[-120:]}"),
              "info" if ok else "warn")
        return ok

    def _nord_link(self, up):
        if nord_connected() == up:
            return True
        rc, out = nord_cli("connect" if up else "disconnect", timeout=45 if up else 20)
        info = nord_info()
        ok = info["ok"] and info["connected"] == up
        event(f"[VPN] {'Kết nối' if up else 'Ngắt'} NordVPN" + ("" if ok else f" — lỗi: {out.strip()[-120:]}"),
              "info" if ok else "warn")
        return ok

    def _ts_online(self):
        rc, out = run(["tailscale", "status", "--json"], 5)
        try:
            j = json.loads(out)
            return j.get("BackendState") == "Running" and bool((j.get("Self") or {}).get("Online"))
        except Exception:
            return False

    def _ts_is_off(self):
        st = self._ts_backend_state()
        if st is None:  # khong hoi duoc tailscaled: chi coi la tat khi card khong con IP
            return not ip4("tailscale0")
        return st in ("Stopped", "NeedsLogin")

    def _ts_has_key(self):
        rc, out = run(["tailscale", "status", "--json"], 5)
        try:
            return bool(json.loads(out).get("HaveNodeKey"))
        except Exception:
            return False

    def _ts_unstick(self):
        """NordVPN vua tat ma tailscaled con ket o ket noi cu (NoState) -> khoi dong lai de noi moi ngay."""
        if self._ts_backend_state() == "NoState":
            rc, out = run(["systemctl", "restart", "tailscaled"], 30)
            event("[VPN] Tailscale kẹt từ lúc NordVPN chặn → khởi động lại dịch vụ Tailscale"
                  + ("" if rc == 0 else f" — lỗi: {out.strip()[-120:]}"), "info" if rc == 0 else "warn")
        return True

    def _ts_link(self, up):
        if not up:
            rc, out = run(["tailscale", "down"], 12)
            deadline = time.monotonic() + 5
            ok = self._ts_is_off()
            while rc == 0 and not ok and time.monotonic() < deadline:
                time.sleep(0.5)
                ok = self._ts_is_off()
        else:
            rc, out = run(["tailscale", "up", "--accept-dns=false", "--timeout=20s"], 26)
            ok = False
            deadline = time.monotonic() + 15
            while rc == 0 and not ok and time.monotonic() < deadline:
                ok = self._ts_online()
                if not ok:
                    time.sleep(1)
        event(f"[VPN] {'Bật' if up else 'Ngắt'} Tailscale"
              + ("" if ok else f" — lỗi: {out.strip()[-120:] or 'chưa thấy online'}"), "info" if ok else "warn")
        return ok

    def _link_allowed(self):
        """Co duong duoc phep cho VPN chua (USB Wi-Fi / iPhone, hoac dang cho di qua enp1s0)."""
        iso = getattr(self, "iso_state", {}) or {}
        return (not self.cfg.get("isolation", {}).get("enabled") or bool(iso.get("ext_ok"))
                or bool(self.allow_internal_vpn))

    def _wait_link(self, limit=90):
        """Vua cam USB Wi-Fi / iPhone thi cho mang len roi moi chuyen VPN. Tra ve "" khi san sang, khong thi ly do.
        Goi khi CHUA giu vpn_lock: vong kiem tra can khoa do de cap nhat ext_ok."""
        keys = [k for k in self.cfg.get("isolation", {}).get("external", []) if k in self.cfg["links"]]
        end, told = time.monotonic() + limit, None
        while not self._link_allowed():
            devs = [(self.cfg["links"][k].get("label") or k, d)
                    for k, d in ((k, find_dev(self.cfg["links"][k]["match"])) for k in keys) if d]
            if not devs:
                return "không thấy USB Wi-Fi / iPhone nào đang cắm"
            up = [(n, d) for n, d in devs if ip4(d)]
            why = (f"{up[0][0]} đã kết nối nhưng chưa ra được Internet" if up
                   else f"{' / '.join(n for n, _ in devs)} đang cắm nhưng chưa vào được mạng")
            left = end - time.monotonic()
            if left <= 0:
                return f"{why} (đã chờ {limit} giây)"
            if why != told:
                told = why
                event(f"[VPN] {why} → chờ tối đa {round(left)} giây", "info")
            # tu ping, co mang moi goi vong kiem tra: goi lien tuc se lam card bi phat oan vi 'mat Internet 3 lan'
            if any(ping(d, t)[0] for _, d in up for t in self.cfg["targets"][:1]):
                self.kick.set()
            time.sleep(2)
        return ""

    def switch_vpn(self, target):
        """target: 'tailscale' | 'nordvpn' | 'off' (tat ca hai). That bai -> tra lai trang thai truoc khi bam."""
        if target != "off":  # tat VPN thi khong can duong ngoai
            why = self._wait_link()
            if why:
                return False, f"Chưa đổi gì: {why}"
        if not self.vpn_lock.acquire(timeout=90):
            return False, "netmon đang tự ngắt/nối VPN — thử lại sau ít phút"
        self.vpn_switching = True
        try:
            can_link = self._link_allowed()
            if not can_link and target != "off":
                return False, "Chưa đổi gì: vừa mất đường ngoài (USB Wi-Fi / iPhone)"
            prev, ts = nord_info(), self._ts_backend_state()
            if not prev["ok"]:
                return False, "Chưa đổi gì: không đọc được trạng thái NordVPN"
            # NoState + con khoa = da dang nhap nhung chua ra duoc may chu (thuong do NordVPN tu noi luc mo may) -> van chuyen
            if ts is None and target != "off":
                return False, "Chưa đổi gì: dịch vụ Tailscale không chạy"
            if target != "off" and ts not in ("Running", "Starting", "Stopped") and not (ts == "NoState" and self._ts_has_key()):
                return False, f"Chưa đổi gì: Tailscale chưa đăng nhập ({ts}) — cần đăng nhập trước"
            nord_was = prev["connected"] or bool(self.vpn_paused.get("nordvpn"))
            ts_was = ts != "Stopped" or bool(self.vpn_paused.get("tailscale"))
            ok = {"tailscale": self._to_tailscale, "nordvpn": self._to_nordvpn, "off": self._to_off}[target]()
            if ok:
                self.vpn_paused["tailscale"] = self.vpn_paused["nordvpn"] = False
                self.vpn_want_resume = False
                if target == "off":  # khong VPN nao duoc tu noi lai nua
                    self.vpn_paused["nm_vpns"], self.vpn_paused["systemd_vpns"] = [], []
                self._save_vpn_paused()
                if target == "off":
                    return True, "Đang dùng mạng bình thường (IP thật). Tailscale, NordVPN và Kill Switch đã tắt"
                return True, ("Đang dùng Tailscale. NordVPN và Kill Switch đã tắt — máy ra Internet bằng IP thật"
                              if target == "tailscale" else
                              "Đang dùng NordVPN, Kill Switch đã bật. Tailscale đã tắt")
            event("[VPN] Chuyển không thành công → trả lại như trước", "warn")
            return False, self._vpn_restore(target, prev, nord_was, ts_was, can_link)
        finally:
            _nord_fw["t"] = -99.0
            self.public["t"] = 0.0
            self.nord = nord_info()
            self.vpn_state = dict(self.vpn_state, tailscale=self._ts_backend_state() or "unavailable",
                                  auto_paused=self._paused_any(), paused_vpns=self._paused_names())
            self.vpn_switching = False
            self.vpn_lock.release()

    def _to_tailscale(self):
        # Tat het phia NordVPN truoc: con Kill Switch thi 'tailscale up' chi treo
        return (self._nord_set("autoconnect", False) and self._nord_link(False)
                and self._nord_set("killswitch", False) and self._ts_unstick() and self._ts_link(True))

    def _to_nordvpn(self):
        # Kill Switch bat SAU khi da ket noi duoc, de loi ket noi khong lam mat mang
        return (self._ts_link(False) and self._nord_link(True)
                and self._nord_set("killswitch", True) and self._nord_set("autoconnect", True))

    def _to_off(self):
        # Tailscale tat SAU CUNG: buoc nao truoc do loi thi Tailscale con nguyen, chi can tra lai NordVPN
        return (self._nord_set("autoconnect", False) and self._nord_link(False)
                and self._nord_set("killswitch", False) and self._ts_link(False))

    def _vpn_restore(self, target, prev, nord_was, ts_was, can_link=True):
        bad = []
        if target != "nordvpn":
            if not ts_was and not self._ts_link(False):
                bad.append("Tailscale chưa ngắt được")
            # Kill Switch truoc, ket noi sau: khong de lo IP that trong luc khoi phuc
            if not self._nord_set("killswitch", prev["killswitch"]):
                bad.append("Kill Switch CHƯA trả lại được")
            if nord_was and not (can_link and self._nord_link(True)):
                self.vpn_paused["nordvpn"] = True
                bad.append("NordVPN chưa nối lại được, netmon sẽ tự thử tiếp")
            if not self._nord_set("autoconnect", prev["autoconnect"]):
                bad.append("tự động kết nối NordVPN chưa trả lại được")
        else:
            if not self._nord_set("autoconnect", prev["autoconnect"]):
                bad.append("tự động kết nối NordVPN chưa trả lại được")
            if not self._nord_set("killswitch", prev["killswitch"]):
                bad.append("Kill Switch chưa trả lại được")
            if not nord_was and not self._nord_link(False):
                bad.append("NordVPN chưa ngắt được")
            if ts_was and not self._ts_link(True):
                self.vpn_paused["tailscale"] = True
                bad.append("Tailscale chưa bật lại được, netmon sẽ tự thử tiếp")
        self._save_vpn_paused()
        name = {"tailscale": "Tailscale", "nordvpn": "NordVPN", "off": "mạng bình thường"}[target]
        return f"Không chuyển được sang {name}. " + ("Còn vướng: " + "; ".join(bad) if bad else "Đã trả lại như trước")

    # -- INT3 (enp1s0): mang mac dinh qua Host. host_off = tat han, chi dung iPhone / USB Wi-Fi
    def host_off(self):
        return bool(self.cfg.get("isolation", {}).get("host_off"))

    def host_devs(self):
        """[(key, card)] cua cac card noi bo dang co trong may."""
        keys = [k for k in self.cfg.get("isolation", {}).get("internal", []) if k in self.cfg["links"]]
        return [(k, d) for k, d in ((k, find_dev(self.cfg["links"][k]["match"])) for k in keys) if d]

    def host_names(self):
        """Ten card can khoa, ke ca luc card tam bien mat."""
        keys = [k for k in self.cfg.get("isolation", {}).get("internal", []) if k in self.cfg["links"]]
        fixed = {m for m in (self.cfg["links"][k]["match"] for k in keys) if not set(m) & set("*?[")}
        names = fixed | {d for _, d in self.host_devs()}
        return sorted(n for n in names if re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", n))

    def int3_lock(self):
        """Khoa cung INT3 va tu va lai neu bi go. Goi khi dang giu host_lock. Ghi cac cho con ho vao int3_bad."""
        names, bad, changed = self.host_names(), [], False
        if not names:
            self.int3_bad = []
            return
        for path, text in int3_files(names).items():
            try:
                with open(path) as f:
                    if f.read() == text:
                        continue
            except OSError:
                pass
            try:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as f:
                    f.write(text)
                changed = True
            except OSError as e:
                bad.append(f"không ghi được {path}: {e.strerror}")
        if changed:
            run(["systemctl", "daemon-reload"], 20)
            run(["nmcli", "general", "reload", "conf"], 10)
        if changed or not getattr(self, "int3_unit_ok", False):
            rc, out = run(["systemctl", "enable", os.path.basename(INT3_UNIT)], 20)
            self.int3_unit_ok = rc == 0
            if rc != 0:
                bad.append("dịch vụ khoá lúc mở máy chưa bật được")
        for fam, path, label in (("inet", INT3_NFT, "tường lửa"), ("netdev", INT3_NFT_L2, "tường lửa tầng thấp")):
            def loaded():
                rc, out = run(["nft", "list", "table", fam, "netmon_int3"], 5)
                return rc == 0 and out.count("drop") >= 2 and all(f'"{n}"' in out for n in names)
            if fam == "netdev" and not self.host_devs():
                continue  # card dang khong co trong may; nhan cu khong nap duoc luat cho card vang mat
            if changed or not loaded():
                run(["nft", "-f", path], 8)
                if not loaded():
                    bad.append(f"{label} chưa nạp được")
                elif not changed:
                    event(f"[INT3] {label} khoá INT3 bị gỡ → đã nạp lại", "warn")
        nmd = nm_devices()
        for _, dev in self.host_devs():
            if (nmd.get(dev) or {}).get("state") not in (None, "unmanaged"):
                run(["nmcli", "device", "set", dev, "managed", "no"], 8)
            if ip4(dev):  # card khong con do NetworkManager quan nen phai tu xoa IP
                run(["ip", "addr", "flush", "dev", dev], 5)
            if link_is_up(dev):
                run(["ip", "link", "set", "dev", dev, "down"], 5)
                if link_is_up(dev):
                    bad.append(f"{dev} chưa đóng được")
                elif not changed:
                    event(f"[INT3] {dev} bị mở lại → đã đóng", "warn")
        if changed and not bad:
            event(f"[INT3] Đã khoá cứng {', '.join(names)}: đóng card, tường lửa chặn 2 tầng, tự khoá từ lúc mở máy", "info")
        elif bad and bad != self.int3_bad:
            event(f"[INT3] Khoá CHƯA đủ: {'; '.join(bad)}", "warn")
        self.int3_bad = bad

    def int3_unlock(self):
        """Go khoa (chi khi nguoi dung bam cho INT3 chay lai). Goi khi dang giu host_lock."""
        run(["systemctl", "disable", os.path.basename(INT3_UNIT)], 20)
        for path in (INT3_NFT, INT3_NFT_L2, INT3_NM, INT3_UNIT):
            try:
                os.remove(path)
            except OSError:
                pass
        run(["systemctl", "daemon-reload"], 20)
        run(["nmcli", "general", "reload", "conf"], 10)
        for fam in ("inet", "netdev"):
            run(["nft", "delete", "table", fam, "netmon_int3"], 5)
        for _, dev in self.host_devs():
            run(["ip", "link", "set", "dev", dev, "up"], 5)
            run(["nmcli", "device", "set", dev, "managed", "yes"], 8)
        self.int3_bad, self.int3_unit_ok = [], False
        event("[INT3] Đã gỡ khoá", "warn")
        time.sleep(2)

    def host_autoconnect(self, on):
        """Ghi vao profile de lan mo may sau NetworkManager khong tu bat INT3 (truoc ca khi netmon chay)."""
        want = "yes" if on else "no"
        for key, _ in self.host_devs():
            for prof in self.profiles(key):
                rc, out = run(["nmcli", "-g", "connection.autoconnect", "connection", "show", prof], 6)
                if rc == 0 and out.strip() != want:
                    rc, out = run(["nmcli", "connection", "modify", prof, "connection.autoconnect", want], 15)
                    event(f"[INT3] Profile {prof}: {'tự bật' if on else 'không tự bật'} khi mở máy"
                          + ("" if rc == 0 else f" — lỗi: {out.strip()[:100]}"), "info" if rc == 0 else "warn")

    def enforce_host_off(self):
        """INT3 dang len thi tat ngay. Khong phu thuoc nut Tu sua, khong cho duong ngoai."""
        if not self.fixes:
            return
        with self.host_lock:
            if not self.host_off():
                return
            nmd, addrs = nm_devices(), ip4_all()
            for _, dev in self.host_devs():
                st = (nmd.get(dev) or {}).get("state") or ""
                if st == "unmanaged" or (not addrs.get(dev) and not st.startswith("connect")):
                    continue
                run(["nmcli", "device", "set", dev, "autoconnect", "no"], 8)
                rc, out = run(["nmcli", "device", "disconnect", dev], 20)
                if rc == 0:
                    event(f"[INT3] Tắt {dev} (mạng qua Host) — chỉ dùng iPhone / USB Wi-Fi", "warn")
                elif time.monotonic() - self.host_err > 60 or not self.host_err:
                    self.host_err = time.monotonic()
                    event(f"[INT3] CHƯA tắt được {dev}: {out.strip()[:120]}", "warn")
            self.int3_lock()

    def host_off_boot(self):
        """Luc mo may: canh INT3 moi giay trong 30 giay dau, khong cho vong kiem tra 15 giay."""
        try:
            if self.host_off():
                self.host_autoconnect(False)
        except Exception as e:
            event(f"[INT3] Lỗi đặt profile: {e}", "warn")
        end = time.monotonic() + 30
        while time.monotonic() < end:
            try:
                self.enforce_host_off()
            except Exception as e:
                event(f"[INT3] Lỗi khi tắt: {e}", "warn")
            time.sleep(1)
        if self.host_off():
            self.host_autoconnect(False)  # lan dau co the qua som, NetworkManager chua san sang

    def host_back_on(self):
        with self.host_lock:
            if self.host_off():
                return False, "Đã có lệnh tắt INT3, bỏ qua"
            self.int3_unlock()
        self.host_autoconnect(True)
        devs, ok = self.host_devs(), True
        for _, dev in devs:
            with self.host_lock:
                if self.host_off():
                    return False, "Đã có lệnh tắt INT3, bỏ qua"
                run(["nmcli", "device", "set", dev, "autoconnect", "yes"], 8)
                rc, out = run(["nmcli", "device", "connect", dev], 45)
            ok = ok and rc == 0
            event(f"[INT3] Bật lại {dev}" + ("" if rc == 0 else f" — lỗi: {out.strip()[:120]}"), "info" if rc == 0 else "warn")
        return (ok and bool(devs)), ("INT3 đã bật lại; netmon vẫn cách ly khi có Wi-Fi / iPhone" if ok and devs
                                     else "Chưa bật lại được INT3")

    # -- cach ly khoi Windows + Tailscale chi di duong ngoai
    def sync_isolation(self, links, hung):
        iso = self.cfg.get("isolation", {})
        res = {"enabled": bool(iso.get("enabled")), "ext_ok": False, "isolated": [], "ts_dev": None,
               "ts_blocked": False, "ts_rule": False, "dns_leak": [], "changed": False, "ext_devs": [],
               "allow_wired_vpn": bool(self.allow_internal_vpn), "vpn_auto_paused": False}
        if not iso.get("enabled") or hung:
            return res
        now = time.time()
        ext = [links[k] for k in iso.get("external", []) if k in links]
        internal = [links[k] for k in iso.get("internal", []) if k in links]
        internal_devs = [l["dev"] for l in internal if l["dev"]]
        ext_ok = any(l.get("health") == "ok" for l in ext)
        # giu duong ngoai trong 1-2 nhip rung 4G (van con card + IP + route), nhung rut cap/tat hotspot -> mat ngay
        ext_holding = ext_ok or any(
            l.get("dev") and l.get("ip4") and l.get("route") and l.get("health") == "failing"
            for l in ext
        )
        res["ext_ok"] = ext_ok
        res["ext_devs"] = [l["dev"] for l in ext if l["dev"]]

        allow_wired = bool(self.allow_internal_vpn)
        cfg_ext_only = bool(iso.get("tailscale_external_only", True))
        ts_ext_only = cfg_ext_only and not allow_wired
        tbl, pref, mark = str(iso.get("table", 100)), str(iso.get("rule_pref", 5200)), iso.get("ts_mark", "0x80000/0xff0000")
        guard_nft = iso.get("ts_guard", "nft") == "nft"

        # 0) BAO VE TRUOC: khi che do chong ZTNA dang BAT (mac dinh), luon dam bao nft chan enp1s0
        #    va tu ngat Tailscale/VPN TRUOC KHI cho enp1s0 lam duong du phong (khong lo ca goi lan DNS).
        if ts_ext_only and guard_nft:
            res["ts_rule"] = self.ensure_ts_guard(internal_devs, mark)
            if self.fixes:
                for fam in ("-4", "-6"):
                    rc, out = run(["ip", fam, "rule", "show", "pref", pref], 5)
                    if f"lookup {tbl}" in out:
                        run(["ip", fam, "rule", "del", "pref", pref], 5)
                        run(["ip", fam, "route", "flush", "table", tbl], 5)
                        event(f"[I13] Gỡ cơ chế cũ {fam} (luật {pref} + bảng {tbl}) → dùng tường lửa nft", "info")
        if ts_ext_only and not ext_holding:
            with self.vpn_lock:  # dang chuyen VPN thi doi xong roi ngat, TRUOC khi mo duong enp1s0
                self.pause_vpns("Mất đường ngoài (USB Wi-Fi / iPhone)")

        # 1) enp1s0/ens37: co duong ngoai -> tu bo default route + DNS (an toan, chay ca khi autofix TAT);
        #    mat duong ngoai -> tu tra lai lam du phong cho mang thuong (SAU KHI da ngat VPN)
        for l in internal:
            dev = l["dev"]
            if not dev or not l["ip4"]:
                continue
            has_route = bool(l["route"])
            has_dns = False
            if ext_ok and not has_route:
                rc_d, out_d = run(["resolvectl", "status", dev], 5)
                has_dns = bool(re.search(r"Default Route:\s*yes", out_d) and re.search(r"DNS Servers?:\s*\S", out_d))
            cool_iso = (now - self.iso_last.get(dev, 0) > 30) or (self.iso_last_mode.get(dev) != "iso")
            cool_fb = (now - self.iso_last.get(dev, 0) > 30) or (self.iso_last_mode.get(dev) != "fb")
            if ext_ok and (has_route or has_dns) and self.fixes and cool_iso:
                rc, out = run(["nmcli", "device", "modify", dev,
                               "ipv4.never-default", "yes", "ipv6.never-default", "yes",
                               "ipv4.ignore-auto-dns", "yes", "ipv6.ignore-auto-dns", "yes",
                               "ipv4.dns", "", "ipv6.dns", ""], 20)
                self.iso_last[dev] = now
                self.iso_last_mode[dev] = "iso"
                res["changed"] = True
                event(f"[I13] Có đường ngoài → cách ly {dev}: bỏ default route và DNS (không đi qua Host/ZTNA)"
                      + ("" if rc == 0 else f" — lỗi: {out.strip()[:100]}"), "warn")
            elif not ext_holding and not has_route and iso.get("fallback_internal", True) and not self.host_off() and self.fixes and cool_fb:
                rc, out = run(["nmcli", "device", "reapply", dev], 20)
                self.iso_last[dev] = now
                self.iso_last_mode[dev] = "fb"
                res["changed"] = True
                event(f"[I13] Không còn đường ngoài → cho {dev} làm đường dự phòng cho mạng thường"
                      + ("" if rc == 0 else f" — lỗi: {out.strip()[:100]}"), "warn")
        if res["changed"]:
            time.sleep(2)
        routes_now = default_routes()
        res["isolated"] = [l["dev"] for l in internal if l["dev"] and l["ip4"] and l["dev"] not in routes_now]
        internal_isolated = all(l["dev"] not in routes_now for l in internal if l["dev"] and l["ip4"])

        # 2) Tailscale: che do table cu hoac cho phep di qua card noi bo (nut goc BAT / config tat)
        if ts_ext_only and not guard_nft:
            ok_rules = True
            for fam in ("-4", "-6"):
                rc, out = run(["ip", fam, "rule", "show", "pref", pref], 5)
                if f"lookup {tbl}" not in out:
                    ok_rules = False
                    if self.iso_force():
                        run(["ip", fam, "rule", "add", "pref", pref, "fwmark", mark, "lookup", tbl], 5)
                        event(f"[I13] Thêm luật định tuyến {fam}: gói Tailscale → bảng {tbl} (chỉ đường ngoài)", "info")
                        ok_rules = True
            res["ts_rule"] = ok_rules
            want = {"-4": [], "-6": []}
            for l in ext:
                dev = l["dev"]
                if not dev:
                    continue
                m = str(self.expected_metric(l["key"]))
                rc, out = run(["ip", "-4", "route", "show", "dev", dev, "scope", "link"], 4)
                for line in out.splitlines():
                    net = line.split()[0] if line.strip() else ""
                    if net and "/" in net:
                        want["-4"].append([net, "dev", dev, "metric", m])
                if l["route"] and l["route"].get("via"):
                    want["-4"].append(["default", "via", l["route"]["via"], "dev", dev, "metric", m])
                rc, out = run(["ip", "-6", "route", "show", "default", "dev", dev], 4)
                mm = re.search(r"via (\S+)", out)
                if mm:
                    want["-6"].append(["default", "via", mm.group(1), "dev", dev, "metric", m])
            for fam in ("-4", "-6"):
                want[fam].append(["unreachable", "default", "metric", "9999"])
                sig = json.dumps(want[fam])
                rc, cur = run(["ip", fam, "route", "show", "table", tbl], 4)
                need_devs = {r[r.index("dev") + 1] for r in want[fam] if r[0] != "unreachable" and "dev" in r}
                stale = "unreachable default" not in cur or any(f"dev {d}" not in cur for d in need_devs)
                if (self.iso_force() or (stale and self.fixes)) and (self.ts_sig.get(fam) != sig or stale):
                    run(["ip", fam, "route", "flush", "table", tbl], 5)
                    all_ok = True
                    for r in want[fam]:
                        rc2, _ = run(["ip", fam, "route", "replace", *r, "table", tbl], 5)
                        if rc2 != 0:
                            all_ok = False
                    if self.ts_sig.get(fam) is not None:
                        event(f"[I13] Cập nhật bảng route Tailscale {fam}: "
                              + (", ".join(r[4] if r[0] == "default" and len(r) > 4 else "" for r in want[fam] if r[0] == "default") or "không có đường ngoài → chặn"),
                              "info")
                    self.ts_sig[fam] = sig if all_ok else None
        elif not ts_ext_only:
            # Cho phep Tailscale/VPN di ca card noi bo (nut "VPN qua enp1s0" dang BAT trong RAM).
            # QUAN TRONG: Neu dang bat bang nut tam thoi (cfg_ext_only=True), CHI go bang nft trong RAM,
            # GIU NGUYEN file /etc/netmon/tsguard.nft tren dia de lan reboot sau luon tu chan an toan!
            res["ts_allow_internal"] = True
            res["ts_rule"] = True
            if self.fixes:
                for fam in ("-4", "-6"):
                    rc, out = run(["ip", fam, "rule", "show", "pref", pref], 5)
                    if f"lookup {tbl}" in out:
                        run(["ip", fam, "rule", "del", "pref", pref], 5)
                        run(["ip", fam, "route", "flush", "table", tbl], 5)
                        event(f"[I13] Gỡ luật Tailscale {fam} (cho phép Tailscale đi {', '.join(internal_devs) or 'enp1s0'})", "info")
                rc, _ = run(["nft", "list", "table", "inet", TSGUARD_TABLE], 5)
                if rc == 0:
                    run(["nft", "delete", "table", "inet", TSGUARD_TABLE], 5)
                    event("[I13] Tạm gỡ tường lửa chặn Tailscale trên enp1s0 (chế độ không ZTNA — tự khóa lại sau reboot)", "warn")
                if not cfg_ext_only:
                    neutral = f"table inet {TSGUARD_TABLE}\ndelete table inet {TSGUARD_TABLE}\n"
                    try:
                        with open(TSGUARD_FILE) as f:
                            cur_file = f.read()
                    except OSError:
                        cur_file = None
                    if cur_file is not None and cur_file != neutral:
                        try:
                            with open(TSGUARD_FILE, "w") as f:
                                f.write(neutral)
                        except OSError as e:
                            event(f"[I13] Không ghi được {TSGUARD_FILE}: {e}", "warn")

        # 2.5) Tu dong ket noi lai Tailscale/VPN khi:
        #      - Co duong ngoai (Wi-Fi / iPhone) VA card noi bo da duoc cach ly; HOAC
        #      - Nguoi dung da BAT nut "VPN qua enp1s0 (Khong ZTNA)"
        if self.vpn_lock.acquire(blocking=False):  # dang chuyen VPN bang nut -> bo qua nhip nay
            try:
                if ext_ok and not self.vpn_paused.get("nordvpn"):
                    self.heal_nord()
                if allow_wired:
                    self.resume_vpns("Đã bật chế độ VPN qua enp1s0 (không ZTNA)", force_ts=self.vpn_want_resume)
                elif ext_ok and internal_isolated:
                    self.resume_vpns("Đã có đường ngoài (USB Wi-Fi / iPhone)")
                elif ext_holding:
                    ts_st = self._ts_backend_state()
                    self.vpn_state = {
                        "tailscale": ts_st or "unavailable",
                        "auto_paused": self._paused_any(),
                        "allow_wired": False,
                        "paused_vpns": self._paused_names(),
                    }
            finally:
                self.vpn_lock.release()
        res["vpn_auto_paused"] = bool(self.vpn_state.get("auto_paused"))
        res["ts_backend"] = self.vpn_state.get("tailscale")

        # 3) Kiem chung: goi Tailscale that su ra card nao?
        rc, out = run(["ip", "route", "get", "1.1.1.1", "mark", "0x80000"], 4)
        if rc != 0 or "unreachable" in out:
            res["ts_blocked"] = True
        else:
            mm = re.search(r"dev (\S+)", out)
            res["ts_dev"] = mm.group(1) if mm else None
            # che do nft: route tro ra card noi bo nhung tuong lua reject -> thuc te la "bi chan"
            if (guard_nft and res["ts_rule"] and not res.get("ts_allow_internal")
                    and res["ts_dev"] in internal_devs):
                res["ts_blocked"], res["ts_dev"] = True, None
        # DNS co bi gui qua card noi bo khong?
        if ext_ok:
            for l in internal:
                if l["dev"]:
                    rc, out = run(["resolvectl", "status", l["dev"]], 5)
                    if re.search(r"Default Route:\s*yes", out) and re.search(r"DNS Servers?:\s*\S", out):
                        res["dns_leak"].append(l["dev"])
        return res

    # -- Tuong lua: goi Tailscale khong bao gio ra card noi bo (ens37 -> Windows/ZTNA)
    def ensure_ts_guard(self, devs, mark):
        devs = sorted(set(devs) | set(getattr(self, "ts_guard_devs", [])))  # ens37 tam mat van giu luat
        if not devs:
            return False
        self.ts_guard_devs = devs
        val, _, mask = mark.partition("/")
        mask = mask or "0xffffffff"
        rc, cur = run(["nft", "list", "table", "inet", TSGUARD_TABLE], 5)
        if rc == 0 and "meta mark" in cur and "reject" in cur and all(f'"{d}"' in cur for d in devs):
            return True
        if not self.fixes:
            return False
        names = ", ".join(f'"{d}"' for d in devs)
        conf = (f"table inet {TSGUARD_TABLE}\ndelete table inet {TSGUARD_TABLE}\n"
                f"table inet {TSGUARD_TABLE} {{\n"
                f"\tchain out {{\n\t\ttype filter hook output priority filter; policy accept;\n"
                f"\t\tmeta mark & {mask} == {val} oifname {{ {names} }} counter reject\n\t}}\n}}\n")
        try:
            os.makedirs(os.path.dirname(TSGUARD_FILE), exist_ok=True)
            with open(TSGUARD_FILE, "w") as f:
                f.write(conf)
        except OSError as e:
            event(f"[I13] Không ghi được {TSGUARD_FILE}: {e}", "warn")
            return False
        rc, out = run(["nft", "-f", TSGUARD_FILE], 8)
        event(f"[I13] Tường lửa: chặn gói Tailscale đi ra {', '.join(devs)}"
              + ("" if rc == 0 else f" — lỗi: {out.strip()[:120]}"), "info" if rc == 0 else "warn")
        return rc == 0

    # -- Tailscale chi route toi dia chi cho phep
    def sync_ts_routes(self, hung):
        tr = self.cfg.get("tailscale_routes", {})
        res = {"enabled": bool(tr.get("enabled")), "up": False, "only": tr.get("only", []),
               "ok_only": None, "ok_other": None, "ok_internet": None, "issues": []}
        if not tr.get("enabled") or hung:
            return res
        res["up"] = os.path.exists("/sys/class/net/tailscale0")
        pref, mtu = str(tr.get("rule_pref", 5260)), str(tr.get("mtu", 1200))
        only = tr.get("only", [])
        # 1) luat: moi dich KHONG nam trong danh sach -> tra bang main (bo qua bang 52 cua Tailscale),
        #    khong co route trong main -> chan (khong roi xuong bang 52)
        want4 = []
        if len(only) == 1:
            want4 = [["not", "to", only[0], "lookup", "main"], ["not", "to", only[0], "unreachable"]]
        elif not only:
            want4 = [["lookup", "main"], ["unreachable"]]
        for fam, rules in (("-4", want4), ("-6", [["lookup", "main"], ["unreachable"]])):
            if not rules:
                continue
            rc, cur = run(["ip", fam, "rule", "show", "pref", pref], 5)
            rc2, cur2 = run(["ip", fam, "rule", "show", "pref", str(int(pref) + 1)], 5)
            if ("lookup main" not in cur or "unreachable" not in cur2) and self.iso_force():
                run(["ip", fam, "rule", "del", "pref", pref], 5)
                run(["ip", fam, "rule", "del", "pref", str(int(pref) + 1)], 5)
                run(["ip", fam, "rule", "add", "pref", pref, *rules[0]], 5)
                run(["ip", fam, "rule", "add", "pref", str(int(pref) + 1), *rules[1]], 5)
                event(f"[I14] Đặt luật {fam}: chỉ {', '.join(only) if fam == '-4' else '(không IPv6 nào)'} được đi qua Tailscale", "info")
        if len(only) > 1:
            res["issues"].append("Hiện chỉ hỗ trợ 1 địa chỉ trong tailscale_routes.only")
        # 2) route toi dia chi cho phep qua tailscale0, MTU co dinh (Tailscale co the ghi de bang 52)
        t52_cache = {}  # P2: tai dung ket qua 'ip route show table 52 <ip>' khi khong replace
        if res["up"]:
            for dst in only:
                ip_ = dst.split("/")[0]
                rc, out = run(["ip", "route", "show", "table", "52", ip_], 4)
                if f"mtu {mtu}" not in out and self.iso_force():
                    run(["ip", "route", "replace", ip_, "dev", "tailscale0", "table", "52", "mtu", mtu], 5)
                    event(f"[I14] Đặt route {ip_} qua tailscale0, MTU {mtu}", "info")
                else:
                    t52_cache[ip_] = out  # chi cache khi KHONG replace (tranh du lieu cu)
        # 3) kiem chung
        if only:
            ip_ = only[0].split("/")[0]
            rc, out = run(["ip", "route", "get", ip_], 4)
            t52 = t52_cache.get(ip_)
            if t52 is None:
                rc2, t52 = run(["ip", "route", "show", "table", "52", ip_], 4)
            res["ok_only"] = ("dev tailscale0" in out) and (f"mtu {mtu}" in t52 or not res["up"])
            out = out.split("\n")[0] + (f" | bảng 52: {t52.strip()}" if t52.strip() else "")
            if not res["up"]:
                res["issues"].append("tailscale0 chưa lên (tailscale chưa chạy / chưa đăng nhập)")
            elif not res["ok_only"]:
                res["issues"].append(f"{ip_} không đi qua tailscale0 với MTU {mtu}: {out.strip()[:80]}")
        other = tr.get("probe_other")
        if other:
            rc, out = run(["ip", "route", "get", other], 4)
            res["ok_other"] = "dev tailscale0" not in out
            if not res["ok_other"]:
                res["issues"].append(f"{other} vẫn đi qua tailscale0")
        rc, out = run(["ip", "route", "get", "8.8.8.8"], 4)
        res["ok_internet"] = "dev tailscale0" not in out
        if not res["ok_internet"]:
            res["issues"].append("Internet đang đi qua tailscale0 (exit node?)")
        return res

    def ipv6_guard(self, links, hung):
        """I15: phat hien dai IPv6 chet tren duong ngoai va xu ly. Tra ve dict ket qua cho tung card."""
        g = self.cfg.get("ipv6_guard", {})
        res = {"enabled": bool(g.get("enabled")), "links": {}}
        if res["enabled"] and nord_fw_active():
            # NordVPN chan IPv6 co chu y -> khong phai loi, dung ket noi lai card
            res.update(enabled=False, why="Bỏ qua: NordVPN chủ động chặn IPv6")
        if not res["enabled"] or hung:
            return res
        st_all = self.__dict__.setdefault("v6st", {})
        targets = g.get("targets") or ["2001:4860:4860::8888"]
        need = max(1, int(g.get("fail_ticks", 2)))
        jobs = {}
        for key in g.get("links", []):
            lk = links.get(key)
            if not lk or not lk.get("dev") or not lk.get("ip4"):
                continue
            dev = lk["dev"]
            addrs = v6_global(dev)
            by_pfx = {}
            for a in addrs:
                by_pfx.setdefault(a["prefix"], []).append(a)
            res["links"][key] = {"dev": dev, "label": lk["label"], "v4_ok": lk.get("health") == "ok",
                                 "prefixes": by_pfx, "ok": {}, "rtt": {}, "actions": []}
            for pfx, lst in by_pfx.items():
                # dia chi dai dien: uu tien temporary chua deprecated (giong nguon ung dung hay dung)
                rep = sorted(lst, key=lambda a: (a["deprecated"], not a["temporary"]))[0]
                jobs[(key, pfx)] = (dev, rep["addr"])
        out = {}
        ths = []
        for jk, (dev, src) in jobs.items():
            th = threading.Thread(target=lambda jk=jk, dev=dev, src=src: out.__setitem__(jk, tcp6_probe(dev, src, targets)),
                                  daemon=True)
            th.start()
            ths.append(th)
        for th in ths:
            th.join(10)
        now = time.time()
        act = self.fixes  # che do 'netmon check' khong sua
        for key, r in res["links"].items():
            dev = r["dev"]
            st = st_all.setdefault(dev, {"fail": {}, "allfail": 0, "reconnects": 0, "last_fix": 0.0, "dropped": {}})
            for pfx in list(st["fail"]):
                if pfx not in r["prefixes"]:
                    del st["fail"][pfx]
            for pfx in r["prefixes"]:
                ok, ms = out.get((key, pfx), (False, None))
                r["ok"][pfx], r["rtt"][pfx] = ok, ms
                st["fail"][pfx] = 0 if ok else st["fail"].get(pfx, 0) + 1
            r["fails"] = dict(st["fail"])
            r["need"] = need
            good = [p for p, ok in r["ok"].items() if ok]
            bad = [p for p, ok in r["ok"].items() if not ok]
            if good:
                st["allfail"] = 0
                st["reconnects"] = 0
                # dai chet trong khi dai khac song -> dai cu (iPhone/nha mang da doi dai)
                for pfx in bad:
                    if st["fail"][pfx] < need or not act:
                        continue
                    if st["dropped"].get(pfx, 0) >= 3:
                        continue  # RA van quang ba dai nay -> khong go mai
                    addrs = [a["addr"] for a in r["prefixes"][pfx]]
                    for a in r["prefixes"][pfx]:
                        run(["ip", "-6", "addr", "del", f"{a['addr']}/{a['plen']}", "dev", dev], 4)
                    n = kill_tcp_from(addrs)
                    st["dropped"][pfx] = st["dropped"].get(pfx, 0) + 1
                    st["fail"].pop(pfx, None)
                    msg = (f"[I15] {r['label']} ({dev}): dải IPv6 {pfx} đã chết (dải {', '.join(good)} vẫn sống) "
                           f"→ gỡ {len(addrs)} địa chỉ, cắt {n} kết nối treo")
                    event(msg, "warn")
                    r["actions"].append(msg)
            elif bad:
                st["allfail"] += 1
                if st["allfail"] < need + 1 or not act or not r["v4_ok"]:
                    continue  # IPv4 cung chet -> loi duong truyen, de I7 xu ly
                addrs = [a["addr"] for lst in r["prefixes"].values() for a in lst]
                n = kill_tcp_from(addrs)
                if n:
                    msg = f"[I15] {r['label']} ({dev}): IPv6 chết, IPv4 vẫn chạy → cắt {n} kết nối IPv6 treo"
                    event(msg, "warn")
                    r["actions"].append(msg)
                if (g.get("reconnect", True) and st["reconnects"] < int(g.get("max_reconnects", 2))
                        and now - st["last_fix"] >= float(g.get("cooldown", 600))):
                    st["reconnects"] += 1
                    st["last_fix"] = now
                    msg = (f"[I15] {r['label']} ({dev}): IPv6 chết {st['allfail']} lần liên tiếp → kết nối lại card "
                           f"(lần {st['reconnects']}/{g.get('max_reconnects', 2)})")
                    event(msg, "warn")
                    r["actions"].append(msg)

                    def rjob(dev=dev):
                        with self.op_lock:
                            run(["nmcli", "device", "disconnect", dev], 15)
                            time.sleep(2)
                            rc, o = run(["nmcli", "device", "connect", dev], 40)
                        if rc != 0:
                            return False, f"nmcli lỗi: {o.strip()[:160]}"
                        time.sleep(8)
                        for a in v6_global(dev):
                            ok, ms = tcp6_probe(dev, a["addr"], targets)
                            if ok:
                                return True, f"{dev} có IPv6 trở lại ({a['prefix']}, {round(ms)} ms)"
                        return False, f"{dev} đã kết nối lại nhưng IPv6 vẫn chưa chạy (IPv4 vẫn dùng bình thường)"
                    run_task(f"Kết nối lại {r['label']} (IPv6 chết)", "tự động", rjob, lambda ok: self.kick.set())
            else:
                st["allfail"] = 0
        return res

    def set_live_metric(self, dev, metric):
        rc, out = run(["nmcli", "device", "modify", dev,
                       "ipv4.route-metric", str(metric), "ipv6.route-metric", str(metric)], 15)
        return rc == 0, out.strip()

    # -- fixes
    def fix_wifi_step(self, step, snap):
        # AN TOAN cho card rtw88 (RTL88x2bu) qua VMware USB-passthrough:
        # CHI ngat/ket noi lai qua NetworkManager. Da BO HAN cac buoc dung USB
        # (unbind/bind driver, authorized 0/1) vi voi rtw88+VMware chung de lam
        # ket usb_hub_wq -> mat han card, phai reboot VM. Loi phan cung thuc su
        # thi chi co cach rut/cam lai card (VM dang chay), khong "cuu" bang phan mem.
        dev = snap.get("dev")
        if step == 0 and dev:
            event(f"[I1] Tự sửa Wi-Fi: ngắt rồi kết nối lại {dev} (không đụng USB/driver)", "warn")
            run(["nmcli", "device", "disconnect", dev], 20)
            time.sleep(3)
            rc, _ = run(["nmcli", "device", "connect", dev], 45)
            return rc == 0
        # Moi truong hop khac: KHONG dung USB/driver nua -> de nguoi dung rut/cam lai.
        event("[I1] Bỏ qua bước đụng USB/driver cho card rtw88 (dễ kẹt usb_hub_wq) — hãy rút/cắm lại card", "warn")
        return False

    def fix_iphone_step(self, step, usb):
        if step == 0:
            event("[I6] Tự sửa iPhone bước 1/2: khởi động lại usbmuxd", "warn")
            rc, _ = run(["systemctl", "restart", "usbmuxd"], 20)
            return rc == 0
        if usb:
            event("[I6] Tự sửa iPhone bước 2/2: reset USB của iPhone", "warn")
            sysfs_write(usb + "/authorized", 0)
            time.sleep(3)
            rc, _ = sysfs_write(usb + "/authorized", 1)
            return rc == 0
        return False

    # -- main check
    def tick(self):
        cfg = self.cfg
        now = time.time()
        checks = {}
        incidents = []

        def chk(code, status, detail):
            checks[code] = {"status": status, "detail": detail}

        def inc(code, sev, title, detail, advice=None, actions=None):
            incidents.append({"code": code, "sev": sev, "title": title, "detail": detail,
                              "advice": advice or [], "actions": actions or []})

        # resume detection (Windows sleep / VM suspend lam dong ho VM nhay)
        delta = time.time() - time.monotonic()
        if abs(delta - self.clock_delta) > 30:
            event(f"VM vừa chạy lại sau khi bị tạm dừng (đồng hồ nhảy {int(delta - self.clock_delta)}s): "
                  "Windows sleep hoặc VM suspend", "warn")
            self.resumed_at = now
        self.clock_delta = delta
        recently_resumed = self.resumed_at and now - self.resumed_at < 300

        # I4: tien trinh ket trong kernel (chi tinh khi cung 1 PID dung yen ctxt_switches >= 40s)
        mono = time.monotonic()
        cur_d = dstate_procs()
        new_track = {}
        ds = []
        for pid, (comm, vcs, nvcs) in cur_d.items():
            prev = self.dstate_track.get(pid)
            if prev and prev[0] == comm and prev[1] == vcs and prev[2] == nvcs:
                since = prev[3]
            else:
                since = mono
            new_track[pid] = (comm, vcs, nvcs, since)
            if mono - since >= 40:
                ds.append(comm)
        self.dstate_track = new_track
        self.dstate_since = min((v[3] for v in new_track.values()), default=None)
        hung = bool(ds)
        mods = modules_loaded()
        old_drv = "rtw88_8821au" in mods
        # Quan ly driver Wi-Fi chu dong (nap/go ngoai usb_hub_wq) neu config bat
        self.manage_wifi_driver(hung)
        if hung:
            chk("I4", "FAIL", f"Tiến trình kẹt trong kernel >40s: {', '.join(sorted(set(ds))[:6])}")
            inc("I4", "crit", "Hệ thống đang kẹt (driver treo)",
                f"Tiến trình ở trạng thái D: {', '.join(sorted(set(ds))[:6])}. Tạm dừng mọi thao tác tự sửa.",
                ["Rút TP-Link ra (driver sẽ nhả khoá)",
                 "Nếu 30 giây sau vẫn kẹt: VMware → Power → Restart Guest, không được thì Reset",
                 "Sau khi khởi động lại: bật VM trước, cắm TP-Link sau"])
        elif old_drv:
            chk("I4", "FAIL", "Driver cũ rtw88_8821au đang được nạp (hay gây treo)")
            inc("I4", "warn", "Driver cũ rtw88 đang chạy",
                "File chặn /etc/modprobe.d/8821au.conf có thể đã mất hoặc chưa có hiệu lực.",
                ["Kiểm tra: cat /etc/modprobe.d/8821au.conf (phải có 'blacklist rtw88_8821au')",
                 "Rút TP-Link, chạy: sudo modprobe -r rtw88_8821au rtw88_8821a rtw88_88xxa rtw88_usb rtw88_core, rồi cắm lại"])
        else:
            chk("I4", "PASS", "Không có tiến trình kẹt, driver cũ không được nạp")

        # I8: NetworkManager tat mang
        rc, out = run(["nmcli", "networking"], 5)
        if out.strip() == "disabled":
            chk("I8", "FAIL", "NetworkManager đang tắt toàn bộ mạng (networking disabled)")
            if self.autofix():
                run(["nmcli", "networking", "on"], 10)
                event("[I8] Đã tự bật lại mạng: nmcli networking on", "warn")
            else:
                inc("I8", "crit", "NetworkManager đang tắt mạng", "Mọi card đều DOWN.",
                    ["Bấm 'Bật lại mạng'"], [{"id": "networking_on", "label": "Bật lại mạng"}])
        else:
            chk("I8", "PASS", "Networking enabled")

        # INT3: tat truoc khi doc trang thai card, de ca vong nay thay dung thuc te
        self.enforce_host_off()
        nmd = nm_devices()
        routes = default_routes()
        addrs = ip4_all()
        host_devs = [d for _, d in self.host_devs()]
        host_up = [d for d in host_devs if addrs.get(d)]
        int3_off = self.host_off() and not host_up

        # ---- links
        links = {}
        for key, l in cfg["links"].items():
            lc = self.wifi_cfg() if key == "wifi" else l
            dev = find_dev(lc["match"])
            usb = usb_find(lc.get("usb"))
            nm = nmd.get(dev, {}) if dev else {}
            links[key] = {"key": key, "label": lc.get("label", key), "dev": dev,
                          "usb": usb, "usb_expected": bool(lc.get("usb")),
                          "nm_state": nm.get("state"), "connection": nm.get("connection"),
                          "ip4": addrs.get(dev) if dev else None,
                          "route": routes.get(dev) if dev else None,
                          "base_metric": self.base_metric(key)}

        # ---- I7: suc khoe tung duong (ping rieng qua tung card, SONG SONG)
        def probe(dev):
            ok, rtt = False, None
            for t in cfg["targets"]:
                ok, rtt = ping(dev, t)
                if ok:
                    break
            return ok, rtt

        internal_keys = set(cfg.get("isolation", {}).get("internal", [])) if cfg.get("isolation", {}).get("enabled") else set()
        # card noi bo dang bi cach ly (khong co default route) thi khong ping duoc -> khong tinh la loi
        iso_now = {k for k in internal_keys if k in links and links[k]["dev"] and links[k]["ip4"] and not links[k]["route"]}
        to_probe = {k: v["dev"] for k, v in links.items() if v["dev"] and v["ip4"] and not hung and k not in iso_now}
        results = {}
        threads = []
        for k, dev in to_probe.items():
            th = threading.Thread(target=lambda k=k, dev=dev: results.__setitem__(k, probe(dev)), daemon=True)
            th.start()
            threads.append(th)
        for th in threads:
            th.join(12)

        any_ok = False
        for key, lk in links.items():
            h = self.health[key]
            if key not in to_probe:
                lk["health"] = "isolated" if key in iso_now else "off" if int3_off and lk["dev"] in host_devs else "n/a"
                h["ok"] = h["fail"] = 0
                lk["hist"] = list(self.hist[key])
                continue
            ok, rtt = results.get(key, (False, None))
            self.hist[key].append(round(rtt, 1) if ok and rtt is not None else None)
            lk["hist"] = list(self.hist[key])
            if ok:
                h["ok"] += 1
                h["fail"] = 0
                h["rtt"] = rtt
                h["last_ok"] = now
                any_ok = True
            else:
                h["fail"] += 1
                h["ok"] = 0
                h["rtt"] = None
            if h["fail"] >= 3 and not h["penalized"]:
                h["penalized"] = True
                event(f"[I7] {lk['label']} ({lk['dev']}) mất Internet 3 lần liên tiếp → hạ ưu tiên (+{cfg['penalty']})", "warn")
            if h["ok"] >= 2 and h["penalized"]:
                h["penalized"] = False
                event(f"[I7] {lk['label']} ({lk['dev']}) có Internet trở lại → trả lại ưu tiên", "info")
            lk["health"] = "ok" if ok else ("penalized" if h["penalized"] else "failing")
            lk["rtt"] = h["rtt"]

        # ap metric mong muon (uu tien + phat)
        drift = []
        for key, lk in links.items():
            lk["penalized"] = self.health[key]["penalized"]
            lk["expected_metric"] = self.expected_metric(key)
            r = lk["route"]
            if lk["dev"] and r and r["metric"] != lk["expected_metric"]:
                drift.append(f"{lk['dev']} {r['metric']}→{lk['expected_metric']}")
                if self.autofix() and not hung:
                    ok, msg = self.set_live_metric(lk["dev"], lk["expected_metric"])
                    event(f"[I11] Đặt metric {lk['dev']} = {lk['expected_metric']}" + ("" if ok else f" (lỗi: {msg})"),
                          "info" if ok else "warn")
        if drift:
            routes = default_routes()
        for lk in links.values():
            lk["route"] = routes.get(lk["dev"]) if lk["dev"] else None

        # ---- Vi tri: Nha / Cong ty -> thu tu uu tien
        self.sync_location(links, hung)

        # ---- DNS nhanh cho duong ngoai (ap TRUOC khi cach ly ens37 de khong bi lag DNS)
        self.sync_link_dns(links, hung)

        # ---- I13: cach ly khoi Windows/ZTNA + Tailscale chi di duong ngoai
        if not self.vpn_switching:
            self.nord = nord_info()
        iso_res = self.sync_isolation(links, hung)
        if iso_res["changed"]:
            routes = default_routes()
            for lk in links.values():
                lk["route"] = routes.get(lk["dev"]) if lk["dev"] else None
        if not iso_res["enabled"]:
            chk("I13", "N/A", "Đã tắt cách ly")
        elif hung:
            chk("I13", "N/A", "Bỏ qua khi hệ thống đang kẹt")
        else:
            p13 = []
            if self.host_off() and host_up:
                p13.append(f"INT3 ({', '.join(host_up)}) vẫn đang bật dù đã đặt tắt")
            if self.host_off() and self.int3_bad:
                p13.append("khoá INT3 chưa đủ: " + "; ".join(self.int3_bad))
            elif iso_res["ext_ok"] and not iso_res["isolated"] and not int3_off:
                p13.append("có đường ngoài nhưng ens37 chưa được cách ly")
            if iso_res["dns_leak"]:
                p13.append("DNS vẫn gửi qua " + ", ".join(iso_res["dns_leak"]))
            if not iso_res["ts_rule"]:
                p13.append("thiếu luật định tuyến cho Tailscale")
            internal_devs = [links[k]["dev"] for k in cfg["isolation"].get("internal", []) if k in links]
            if iso_res["ts_dev"] and iso_res["ts_dev"] in internal_devs and not iso_res.get("ts_allow_internal"):
                p13.append(f"đường hầm Tailscale đang đi qua {iso_res['ts_dev']} (Host/ZTNA)")
            if iso_res.get("allow_wired_vpn"):
                ts_txt = (f"Tailscale/VPN qua {iso_res['ts_dev'] or 'enp1s0'} (đang bật chế độ không ZTNA — tự tắt sau reboot)")
            elif iso_res.get("ts_backend") == "Stopped" and not iso_res.get("vpn_auto_paused"):
                ts_txt = "Tailscale đang tắt"
            elif iso_res.get("vpn_auto_paused"):
                ts_txt = "Tailscale/VPN đã tự ngắt & chặn trên enp1s0 (tự nối lại khi có USB Wi-Fi / iPhone)"
            elif iso_res["ts_dev"]:
                ts_txt = f"Tailscale ra Internet qua {iso_res['ts_dev']}"
            else:
                ts_txt = "Tailscale bị chặn (không có đường ngoài)"
            mode = f"INT3 ({', '.join(host_devs) or 'không có card'}) đã {'khoá cứng' if self.fixes and not self.int3_bad else 'tắt'}" if int3_off else \
                ("đang cách ly " + ", ".join(iso_res["isolated"])) if iso_res["isolated"] else \
                ("không có đường ngoài → enp1s0 làm dự phòng mạng thường" if not iso_res["ext_ok"] else "chưa cách ly")
            if p13:
                chk("I13", "FAIL", "; ".join(p13))
                inc("I13", "crit" if "Tailscale" in " ".join(p13) else "warn",
                    "Lưu lượng có thể đi qua Host/ZTNA", "; ".join(p13),
                    ["Bấm 'Áp lại cấu hình' để netmon cách ly lại",
                     "Kiểm tra: sudo nft list table inet netmon_tsguard ; resolvectl status enp1s0"],
                    [{"id": "reapply", "label": "Áp lại cấu hình"}])
            else:
                chk("I13", "PASS" if iso_res["ext_ok"] or iso_res["ts_blocked"] or iso_res.get("allow_wired_vpn") else "WARN", f"{mode}; {ts_txt}")
        self.iso_state = {"isolated": iso_res["isolated"], "ts_dev": iso_res["ts_dev"],
                          "ts_blocked": iso_res["ts_blocked"], "ext_ok": iso_res["ext_ok"],
                          "allow_wired_vpn": iso_res.get("allow_wired_vpn", False),
                          "vpn_auto_paused": iso_res.get("vpn_auto_paused", False),
                          "ts_backend": iso_res.get("ts_backend")}

        # ---- I14: Tailscale chi route toi dia chi cho phep
        tr_res = self.sync_ts_routes(hung)
        if not tr_res["enabled"]:
            chk("I14", "N/A", "Không giới hạn route Tailscale")
        elif hung:
            chk("I14", "N/A", "Bỏ qua khi hệ thống đang kẹt")
        elif tr_res["issues"]:
            sev = "WARN" if not tr_res["up"] and tr_res["ok_other"] and tr_res["ok_internet"] else "FAIL"
            chk("I14", sev, "; ".join(tr_res["issues"]))
            if sev == "FAIL":
                inc("I14", "warn", "Route Tailscale không đúng", "; ".join(tr_res["issues"]),
                    [f"Chỉ {', '.join(tr_res['only'])} được đi qua tailscale0",
                     "Bấm 'Áp lại cấu hình'; kiểm tra: ip rule | grep 526 ; ip route show table 52"],
                    [{"id": "reapply", "label": "Áp lại cấu hình"}])
        else:
            chk("I14", "PASS", f"Chỉ {', '.join(tr_res['only'])} qua tailscale0 (MTU {cfg['tailscale_routes'].get('mtu')}); "
                               "Internet và địa chỉ Tailscale khác không qua Tailscale")
        self.tr_state = {"up": tr_res["up"], "only": tr_res["only"], "ok": not tr_res["issues"]}

        # ---- I15: IPv6 tren duong ngoai con song khong (dai IPv6 cu chet -> ket noi treo)
        v6 = self.ipv6_guard(links, hung)
        if not v6["enabled"]:
            chk("I15", "N/A", v6.get("why") or "Đã tắt kiểm tra IPv6")
        elif hung:
            chk("I15", "N/A", "Bỏ qua khi hệ thống đang kẹt")
        elif not v6["links"]:
            chk("I15", "N/A", "Không có đường ngoài nào có IPv4")
        else:
            parts, worst, fail_devs = [], "PASS", []
            for key, r in v6["links"].items():
                if not r["prefixes"]:
                    parts.append(f"{r['dev']}: không có IPv6")
                    continue
                good = [p for p, ok in r["ok"].items() if ok]
                bad = [p for p, ok in r["ok"].items() if not ok]
                confirmed = any(r["fails"].get(p, 0) >= r["need"] for p in bad)
                if bad and good:
                    worst = "FAIL" if confirmed else ("WARN" if worst == "PASS" else worst)
                    if confirmed:
                        fail_devs.append(r["dev"])
                    parts.append(f"{r['dev']}: dải {', '.join(bad)} " + ("chết" if confirmed else "lỗi 1 lần") +
                                 f", {', '.join(good)} sống")
                elif bad:
                    worst = "FAIL" if confirmed and r["v4_ok"] else ("WARN" if worst == "PASS" else worst)
                    if confirmed and r["v4_ok"]:
                        fail_devs.append(r["dev"])
                    parts.append(f"{r['dev']}: IPv6 " + ("chết" if confirmed else "lỗi 1 lần") +
                                 (" (IPv4 vẫn chạy)" if r["v4_ok"] else ""))
                else:
                    ms = [round(x) for x in r["rtt"].values() if x is not None]
                    parts.append(f"{r['dev']}: IPv6 sống ({', '.join(good)}; {min(ms) if ms else '?'} ms)")
            chk("I15", worst, "; ".join(parts))
            if worst == "FAIL":
                manual = [f"Xử lý tay: nmcli device disconnect {d} && nmcli device connect {d}"
                          for d in dict.fromkeys(fail_devs)] or [
                              "Xử lý tay: nmcli device disconnect <card> && nmcli device connect <card>"]
                inc("I15", "warn", "IPv6 trên đường ngoài bị chết",
                    "; ".join(parts) + ". Ứng dụng ưu tiên IPv6 (Antigravity, Parsec) sẽ treo cho tới khi xử lý.",
                    ["netmon tự gỡ dải chết / cắt kết nối treo / kết nối lại card sau ~30–45 giây", *manual])

        # ---- I12: card / profile dung cho (profile SSH ap nham sang card khac, duong la lam default route)
        s = cfg["ssh"]
        link_devs = {v["dev"] for v in links.values() if v["dev"]}
        i12 = []
        wrong = [d for d, a in addrs.items() if d != s["dev"] and a.split("/")[0] == s["ip"]]
        if wrong:
            i12.append(f"IP SSH {s['ip']} đang nằm trên {', '.join(wrong)} (profile SSH bị áp nhầm card)")
            ssh_prof = s.get("connection", f"netplan-{s['dev']}")
            if self.autofix() and not hung and now - self.cache.get("i12fix", (0, 0))[0] > 60:
                self.cache["i12fix"] = (now, 0)
                fix_conns = [c for v in links.values() if v["dev"] in wrong
                             for c in cfg["links"][v["key"]].get("connections", [])]

                def fix12(ssh_prof=ssh_prof, fix_conns=fix_conns, wrong=list(wrong)):
                    with self.op_lock:
                        mac = ""
                        try:
                            mac = read(f"/sys/class/net/{s['dev']}/address").upper()
                        except OSError:
                            pass
                        args = ["nmcli", "connection", "modify", ssh_prof, "connection.interface-name", s["dev"]]
                        if mac:
                            args += ["802-3-ethernet.mac-address", mac]
                        event(f"[I12] Gắn lại profile {ssh_prof} vào {s['dev']}" + (f" (MAC {mac})" if mac else ""), "warn")
                        run(args, 15)
                        if not int3_off:
                            run(["nmcli", "connection", "up", ssh_prof, "ifname", s["dev"]], 30)
                        for c in fix_conns:
                            event(f"[I12] Bật lại profile đúng cho card bị áp nhầm: {c}", "warn")
                            run(["nmcli", "connection", "up", c], 45)
                    time.sleep(3)
                    a = ip4_all()
                    still = [d for d in wrong if a.get(d, "").split("/")[0] == s["ip"]]
                    ok = not still and (int3_off or a.get(s["dev"], "").startswith(s["ip"]))
                    return ok, (f"{s['dev']} = {a.get(s['dev'])}, " + ", ".join(f"{d} = {a.get(d)}" for d in wrong)) if ok \
                        else f"Vẫn lệch: {', '.join(still) or s['dev']} — chạy tay các lệnh gợi ý"
                run_task(f"Sửa profile SSH bị áp nhầm ({', '.join(wrong)})", "tự động", fix12, lambda ok: self.kick.set())
            inc("I12", "crit", f"Profile SSH bị áp nhầm sang {', '.join(wrong)}",
                f"{', '.join(wrong)} đang mang IP tĩnh {s['ip']} của {s['dev']} nên mất đường ra Internet của nó.",
                [f"sudo nmcli con mod netplan-{s['dev']} connection.interface-name {s['dev']}",
                 f"sudo nmcli con up netplan-{s['dev']} ifname {s['dev']}",
                 *[f"sudo nmcli con up \"{c}\"" for v in links.values() if v["dev"] in wrong
                   for c in cfg["links"][v["key"]].get("connections", [])]])
        stray = [d for d in routes if d not in link_devs]
        if stray:
            i12.append(f"đường lạ làm default route: {', '.join(stray)}")
            if self.autofix() and not hung:
                for d in stray:
                    run(["nmcli", "device", "modify", d, "ipv4.never-default", "yes", "ipv6.never-default", "yes"], 15)
                    event(f"[I12] {d} không phải đường ra Internet → bỏ default route của nó", "warn")
                routes = default_routes()
            else:
                inc("I12", "warn", "Có đường lạ làm default route", ", ".join(stray),
                    [f"sudo nmcli device modify {d} ipv4.never-default yes" for d in stray])
        if i12:
            chk("I12", "FAIL" if wrong else "WARN", "; ".join(i12))
        else:
            chk("I12", "PASS", "Mỗi card đúng profile, không có đường lạ")

        active_dev = min(routes.items(), key=lambda x: x[1]["metric"])[0] if routes else None
        active_key = next((k for k, v in links.items() if active_dev and v["dev"] == active_dev), None)

        if hung:
            chk("I7", "N/A", "Bỏ qua khi hệ thống đang kẹt")
        elif not routes:
            chk("I7", "FAIL", "Không có đường ra mặc định nào")
            inc("I7", "crit", "Không có đường ra Internet", "Không card nào có default route.",
                ["Cắm iPhone hoặc USB Wi-Fi", "INT3 (mạng qua Host) đang tắt theo cài đặt nên không làm dự phòng" if int3_off
                 else "Kiểm tra ens37 có IP không"])
        elif active_key and links[active_key]["health"] in ("failing", "penalized") and not any_ok:
            chk("I7", "FAIL", "Mọi đường truyền đều không ra được Internet")
            inc("I7", "crit", "Mất Internet trên mọi đường", "Ping 1.1.1.1/8.8.8.8 thất bại qua mọi card.",
                ["Kiểm tra iPhone còn 4G, Wi-Fi nhà còn mạng", "Ở nhà: WARP có thể đang chặn ens37"])
        elif any(v["health"] in ("failing", "penalized") for v in links.values()):
            bad = [f"{v['label']}" for v in links.values() if v["health"] in ("failing", "penalized")]
            chk("I7", "WARN", f"Đường lỗi: {', '.join(bad)} — đang dùng {active_dev}")
        else:
            chk("I7", "PASS", f"Đang ra Internet qua {active_dev}")

        # ---- TP-Link: I2 (co trong VM?) va I1 (bat duoc khong?)
        w = links["wifi"]
        cardnm = self.wifi_cfg().get("card_name") or "card Wi-Fi"
        if w["usb"]:
            chk("I2", "PASS", f"{cardnm} có trong VM ({os.path.basename(w['usb'])})")
        else:
            chk("I2", "WARN", "Không thấy card Wi-Fi trong VM")
            if recently_resumed:
                chk("I3", "FAIL", "VM vừa chạy lại sau sleep và card Wi-Fi không còn trong VM")
                inc("I3", "warn", "Card Wi-Fi bị mất sau khi Windows sleep",
                    "Sau sleep, card thường rơi về Windows hoặc VMware giữ chỗ cũ (\"already connected\").",
                    ["Rút card ra rồi cắm lại (VM đang chạy)",
                     "Nếu VMware báo 'already connected to another virtual machine' hoặc card vào rồi bị gỡ ngay: ĐỪNG rút cắm lặp lại",
                     "Thay vào đó: tắt VM → thoát hẳn ứng dụng VMware → mở lại → bật VM → cắm card sau khi Ubuntu đã lên"])
            else:
                inc("I2", "info", "Không thấy card Wi-Fi trong VM",
                    "Nếu bạn đang cắm card mà vẫn thấy dòng này, VMware chưa đưa card vào VM.",
                    ["Cắm card vào cổng USB 3.0 (không qua hub USB 2.0 cũ), khi VM đang chạy",
                     "VMware báo 'already connected' hoặc card vào rồi bị gỡ ngay → tắt VM, thoát hẳn ứng dụng VMware, mở lại"])
        if "I3" not in checks:
            chk("I3", "PASS" if w["usb"] or not recently_resumed else "N/A",
                "Không có dấu hiệu card bị Windows giành lại")

        wf = self.wifi_fix
        txp = None
        wifi_bad = None
        lw = self.wifi_cfg()
        grace = int(lw.get("grace", 60))
        # cam lai that (so thiet bi USB doi) -> dem lai so lan tu sua
        devnum = None
        if w["usb"]:
            try:
                devnum = read(w["usb"] + "/devnum")
            except OSError:
                pass
        if devnum and devnum != wf.get("devnum"):
            if wf.get("devnum") is not None:
                event(f"[I1] TP-Link được cắm lại (USB #{devnum}) → đếm lại các bước tự sửa", "info")
            wf.update(devnum=devnum, attempts=0, first_bad=None)
        # card (giao dien wlx) vua xuat hien / duoc driver gan lai -> cho khoi tao
        ifidx = None
        if w["dev"]:
            try:
                ifidx = read(f"/sys/class/net/{w['dev']}/ifindex")
            except OSError:
                pass
        if (ifidx or (w["usb"] and "usb")) != wf.get("ifidx"):
            wf["ifidx"] = ifidx or (w["usb"] and "usb")
            wf["arrival"] = now
        # card da ket noi thi khong can cho (vd. netmon vua khoi dong lai)
        in_grace = bool(w["usb"]) and w.get("nm_state") != "connected" and now - wf.get("arrival", 0) < grace
        w["init_left"] = int(grace - (now - wf.get("arrival", 0))) if in_grace else 0
        # MAC sai = chip khong doc duoc efuse -> buoc phan mem vo ich, phai rut cam
        mac_bad = None
        if w["dev"] and lw.get("mac"):
            try:
                cur_mac = read(f"/sys/class/net/{w['dev']}/address").lower()
            except OSError:
                cur_mac = ""
            if cur_mac and cur_mac != lw["mac"].lower():
                mac_bad = cur_mac
        if mac_bad:
            chk("I1", "FAIL", f"MAC của card là {mac_bad}, khác MAC thật {lw['mac']} → chip không đọc được efuse")
            inc("I1", "crit", "Chip TP-Link khởi động lỗi (sai MAC)",
                f"Driver không đọc được bộ nhớ efuse nên tự tạo MAC ngẫu nhiên ({mac_bad}). Các bước phần mềm không cứu được trạng thái này.",
                ["Rút TP-Link ra 15 giây rồi cắm lại (VM đang chạy) để chip mất điện và khởi động sạch",
                 "Nếu vẫn sai MAC sau khi cắm lại: thoát hẳn ứng dụng VMware (tắt VM trước) rồi mở lại"])
        if mac_bad or (in_grace and txp != "TIMEOUT"):
            pass
        elif w["dev"] and not hung:
            txp = iw_txpower(w["dev"])
            w["txpower"] = txp
            if txp == "TIMEOUT":
                wifi_bad = "lệnh iw bị timeout (driver không phản hồi)"
            elif w["nm_state"] in ("unavailable", "unmanaged"):
                wifi_bad = f"NetworkManager báo '{w['nm_state']}'"
            elif isinstance(txp, float) and txp <= -100 and not (w["nm_state"] or "").startswith("connect"):
                rc, out = run(["iw", "dev", w["dev"], "scan", "dump"], 6)
                if rc == 0 and out.count("SSID:") == 0:
                    wifi_bad = "sóng radio tắt (txpower -100 dBm, quét không thấy mạng nào)"
        elif w["usb"] and not w["dev"] and not hung:
            wifi_bad = "card có trong VM nhưng driver chưa tạo được wlx…"

        # Ket o "connecting…" qua lau / wpa_supplicant quet that bai lien tuc = card KHONG khoe
        st = w.get("nm_state") or ""
        if w["dev"] and not hung and (st.startswith("connecting") or st == "failed"):
            wf["conn_since"] = wf.get("conn_since") or now
        else:
            wf["conn_since"] = None
        if not wifi_bad and not mac_bad and not in_grace and w["dev"] and not hung:
            since = max(now - 90, wf.get("arrival", 0))
            rc, jl = run(["journalctl", "-u", "wpa_supplicant", "--since", f"@{int(since)}", "-o", "cat", "--no-pager"], 6)
            n_scanfail = jl.count("SCAN-FAILED")
            if n_scanfail >= 5:
                wifi_bad = f"wpa_supplicant quét thất bại {n_scanfail} lần trong 90 giây (driver không quét được)"
            elif wf.get("conn_since") and now - wf["conn_since"] > 60:
                wifi_bad = f"kẹt ở '{st}' {int(now - wf['conn_since'])}s (không vào được mạng / không lấy được IP)"

        if mac_bad:
            pass
        elif in_grace and not wifi_bad:
            chk("I1", "WARN", f"TP-Link đang khởi tạo — còn {w['init_left']}s mới đánh giá")
        elif wifi_bad:
            wf["first_bad"] = wf["first_bad"] or now
            age = int(now - wf["first_bad"])
            if wf["attempts"] >= 3:
                chk("I1", "FAIL", f"Wi-Fi hỏng: {wifi_bad} — đã tự sửa 3 lần không được")
                inc("I1", "crit", "TP-Link không bật được (đã tự sửa 3 lần)", wifi_bad,
                    ["Rút TP-Link ra, đợi 5 giây, cắm lại đúng cổng (VM đang chạy)",
                     "VMware báo 'already connected': tắt VM → thoát hẳn ứng dụng VMware → mở lại → cắm lại",
                     "Vẫn không được: khởi động lại Ubuntu (sudo reboot), cắm TP-Link sau khi Ubuntu đã lên"],
                    [{"id": "reload_driver", "label": "Nạp lại driver"}, {"id": "fix_wifi", "label": "Thử sửa lại"}])
            else:
                chk("I1", "FAIL", f"Wi-Fi hỏng {age}s: {wifi_bad}")
                wait = max(30 - age, 45 - (now - wf["last"]), 0)
                if self.autofix() and not wf.get("running") and wait <= 0:
                    step = wf["attempts"]
                    wf["attempts"] += 1
                    wf["running"] = True
                    snap_w = dict(w)

                    def job(step=step, snap_w=snap_w):
                        with self.op_lock:
                            self.fix_wifi_step(step, snap_w)
                        event("Chờ 15 giây để kiểm tra kết quả…")
                        time.sleep(15)
                        return self.verify_wifi(step)

                    def done(ok):
                        wf["running"] = False
                        wf["last"] = time.time()
                        self.kick.set()
                    run_task(f"Tự sửa Wi-Fi — bước {step + 1}/3", "tự động", job, done)
                if wf.get("running"):
                    plan = f"Đang chạy bước {wf['attempts']}/3…"
                elif self.autofix():
                    plan = f"Bước {wf['attempts'] + 1}/3 sẽ tự chạy sau {int(wait)} giây"
                else:
                    plan = "Tự sửa đang tắt — bấm 'Sửa Wi-Fi ngay'"
                inc("I1", "warn", "Card Wi-Fi không bật được", f"{wifi_bad} (đã {age}s).",
                    [plan, "Chỉ ngắt/kết nối lại (đã bỏ bước gỡ driver & reset USB cho card rtw88)",
                     "Không lên được: rút card 15 giây rồi cắm lại (VM đang chạy)"],
                    [{"id": "reload_driver", "label": "Nạp lại driver"}, {"id": "fix_wifi", "label": "Kết nối lại Wi-Fi"}])
        else:
            if wf["attempts"] and w["nm_state"] == "connected":
                event("[I1] Wi-Fi đã hoạt động lại", "info")
            if w["nm_state"] == "connected" or not w["usb"]:
                wf.update(first_bad=None, attempts=0)
            if not w["dev"]:
                chk("I1", "N/A", "Chưa có card Wi-Fi")
            elif hung:
                chk("I1", "N/A", "Bỏ qua khi hệ thống đang kẹt")
            elif w["nm_state"] == "connected" and w.get("health") == "penalized":
                # da ket noi Wi-Fi nhung khong ra Internet: thu ket noi lai moi 5 phut
                chk("I1", "WARN", f"Đã kết nối '{w['connection']}' nhưng không ra được Internet")
                if self.autofix() and now - wf.get("reconnect", 0) > 300 and not wf.get("running"):
                    wf["reconnect"] = now
                    dev_ = w["dev"]

                    def rjob(dev_=dev_):
                        event("[I1] Wi-Fi kết nối nhưng không có Internet → kết nối lại", "warn")
                        with self.op_lock:
                            run(["nmcli", "device", "connect", dev_], 40)
                        time.sleep(8)
                        ok = ping(dev_, self.cfg["targets"][0])[0]
                        return ok, "Wi-Fi có Internet trở lại" if ok else "Vẫn không có Internet — kiểm tra router/mạng nhà"
                    run_task("Kết nối lại Wi-Fi (không có Internet)", "tự động", rjob, lambda ok: self.kick.set())
                inc("I1", "warn", "Wi-Fi kết nối nhưng không có Internet",
                    "Card vẫn liên kết với router nhưng ping ra ngoài thất bại. Đã tự hạ ưu tiên Wi-Fi.",
                    ["Kiểm tra router/Internet nhà (máy khác có vào mạng được không)",
                     "Bấm 'Kết nối lại Wi-Fi'; nếu vẫn lỗi: bấm 'Sửa Wi-Fi ngay' (reset card)"],
                    [{"id": "wifi_connect", "label": "Kết nối lại Wi-Fi"}, {"id": "fix_wifi", "label": "Sửa Wi-Fi ngay"}])
            elif w["nm_state"] == "connected":
                chk("I1", "PASS", f"Đã kết nối '{w['connection']}' (txpower {txp} dBm)")
            elif st.startswith("connecting") or st == "failed":
                age_c = int(now - (wf.get("conn_since") or now))
                chk("I1", "WARN", f"Đang kết nối ({st}) {age_c}s — quá 60s sẽ coi là lỗi và tự sửa")
                inc("I1", "info", "Wi-Fi đang kết nối", f"Trạng thái '{st}' ({age_c}s).",
                    [f"Nếu sau {max(0, 60 - age_c)} giây vẫn chưa xong, netmon sẽ tự kết nối lại / reset card"],
                    [{"id": "fix_wifi", "label": "Sửa Wi-Fi ngay"}])
            else:
                chk("I1", "WARN", f"Card khoẻ nhưng chưa kết nối ({st}) — có thể không có Wi-Fi đã lưu ở đây")
                inc("I1", "info", "Wi-Fi chưa kết nối", "Card quét được nhưng chưa vào mạng nào đã lưu.",
                    ["Nếu đang ở nhà: bấm 'Kết nối Wi-Fi'", "Mạng mới: nmcli --ask device wifi connect \"TÊN\""],
                    [{"id": "wifi_connect", "label": "Kết nối Wi-Fi"}])

        # ---- I5: driver cua card dang active co san cho kernel hien tai
        kver = os.uname().release
        drv5 = lw.get("driver", "rtw88_8822bu")
        has_mod = self.cached("modinfo_" + drv5, 600, lambda: run(["modinfo", "-n", drv5], 10)[0] == 0)
        if has_mod:
            chk("I5", "PASS", f"Driver {drv5} có cho kernel {kver}")
        else:
            chk("I5", "FAIL", f"Không có driver {drv5} cho kernel {kver}")
            inc("I5", "warn", "Driver Wi-Fi thiếu cho kernel này",
                f"Kernel {kver} chưa có module {drv5} (nếu là DKMS như 8821au thì cần build lại sau khi nâng kernel).",
                ["Nếu là card DKMS (8821au): bấm 'Build lại driver' (dkms autoinstall)",
                 "In-kernel (rtw88_8822bu): kiểm tra đã khớp kernel; xem dmesg"],
                [{"id": "dkms_autoinstall", "label": "Build lại driver"}])

        # ---- I6: iPhone
        ip_ = links["iphone"]
        ipf = self.iphone_fix
        if ip_["usb"] and not ip_["dev"]:
            ipf["first_seen"] = ipf["first_seen"] or now
            age = int(now - ipf["first_seen"])
            if ipf["attempts"] >= 2:
                chk("I6", "FAIL", "iPhone có trong VM nhưng không có card mạng — đã tự sửa 2 lần")
                inc("I6", "warn", "iPhone không lên mạng", "Lỗi 'Could not set configuration 4'.",
                    ["Mở khoá iPhone, bật Điểm truy cập cá nhân", "Rút iPhone ra cắm lại (VM đang chạy)"],
                    [{"id": "reset_iphone", "label": "Thử sửa lại"}])
            else:
                chk("I6", "FAIL", f"iPhone có trong VM {age}s nhưng chưa có card enx…")
                wait = max(20 - age, 40 - (now - ipf["last"]), 0)
                if self.autofix() and not ipf.get("running") and wait <= 0:
                    step = ipf["attempts"]
                    ipf["attempts"] += 1
                    ipf["running"] = True
                    usb_ = ip_["usb"]

                    def ijob(step=step, usb_=usb_):
                        with self.op_lock:
                            self.fix_iphone_step(step, usb_)
                        event("Chờ 12 giây để kiểm tra kết quả…")
                        time.sleep(12)
                        dev = find_dev(self.cfg["links"]["iphone"]["match"])
                        if dev:
                            return True, f"iPhone đã có card mạng {dev}"
                        return False, ("Chưa có card mạng → bước 2/2 sau 40 giây" if step == 0
                                       else "Đã hết bước tự sửa → mở khoá iPhone, bật Điểm truy cập cá nhân, rút cắm iPhone")

                    def idone(ok):
                        ipf["running"] = False
                        ipf["last"] = time.time()
                        self.kick.set()
                    run_task(f"Tự sửa iPhone — bước {step + 1}/2", "tự động", ijob, idone)
                plan = (f"Đang chạy bước {ipf['attempts']}/2…" if ipf.get("running") else
                        f"Bước {ipf['attempts'] + 1}/2 sẽ tự chạy sau {int(wait)} giây" if self.autofix() else
                        "Tự sửa đang tắt — bấm 'Sửa iPhone ngay'")
                inc("I6", "info", "iPhone chưa lên mạng", f"Chưa có card enx… (đã {age}s).",
                    [plan, "Các bước: 1) khởi động lại usbmuxd → 2) reset USB iPhone", "Mở khoá iPhone, bật Điểm truy cập cá nhân"],
                    [{"id": "reset_iphone", "label": "Sửa iPhone ngay"}])
        else:
            ipf.update(first_seen=None, attempts=0)
            if ip_["dev"] and not ip_["ip4"]:
                self.iphone_noip_since = self.iphone_noip_since or now
                if now - self.iphone_noip_since > 30:
                    chk("I6", "WARN", "Có card iPhone nhưng chưa nhận IP")
                    inc("I6", "info", "iPhone chưa cấp IP", "Card enx… có nhưng không có IPv4.",
                        ["Mở khoá iPhone, bật Điểm truy cập cá nhân"],
                        [{"id": "iphone_up", "label": "Kết nối lại iPhone"}])
                else:
                    chk("I6", "WARN", "Đang chờ iPhone cấp IP")
            else:
                self.iphone_noip_since = None
                chk("I6", "PASS" if ip_["dev"] else "N/A",
                    f"iPhone {ip_['dev']} {ip_['ip4']}" if ip_["dev"] else "Không cắm iPhone")

        # ---- I9: duong SSH ens33 (VMnet8)
        s_ip = addrs.get(s["dev"])
        alt = [f"{v['ip4'].split('/')[0]} ({v['dev']})" for v in links.values()
               if v["ip4"] and v["key"] != "iphone" and v["dev"] not in wrong]
        gw_ok = True
        if s_ip and not hung:
            gw_ok = self.cached("sshgw", 60 if self.cache.get("sshgw", (0, True))[1] else 15,
                                lambda: ping(s["dev"], s["gateway"])[0])
        ssh_off = int3_off and s["dev"] in host_devs
        if ssh_off:
            chk("I9", "N/A", f"{s['dev']} đã tắt cùng INT3" + (f"; SSH qua {', '.join(alt)}" if alt else ""))
        elif not s_ip:
            chk("I9", "FAIL", f"{s['dev']} không có IPv4")
            inc("I9", "warn", "Đường SSH ens33 không có IP", "IP tĩnh có thể đã bị đổi.",
                [f"sudo nmcli con mod netplan-{s['dev']} connection.interface-name {s['dev']} ipv4.method manual ipv4.addresses {s['ip']}/24",
                 f"sudo nmcli con up netplan-{s['dev']} ifname {s['dev']}"])
        elif not hung and not gw_ok:
            chk("I9", "WARN", f"{s_ip} có nhưng không ping được Windows ({s['gateway']}) — VMnet8 phía Windows hỏng")
            inc("I9", "info", "SSH qua ens33 không dùng được",
                "Dịch vụ VMware (VMnet8) trên Windows không chuyển gói. Không sửa được từ Ubuntu.",
                ["Khởi động lại Windows khi tiện", "Trong lúc chờ, SSH qua: " + ", ".join(alt or ["—"])])
        else:
            chk("I9", "PASS" if not hung else "N/A", f"{s['dev']} {s_ip}")

        # ---- I10: DNS
        if not any_ok:
            chk("I10", "N/A", "Không có Internet để thử DNS")
        else:
            prev = self.cache.get("dns", (0, (0, "")))[1]
            rc, out = self.cached("dns", 60 if prev[0] == 0 and prev[1].strip() else 0,
                                  lambda: run(["getent", "hosts", cfg["dns_test"]], 6))
            if rc == 0 and out.strip():
                chk("I10", "PASS", f"{cfg['dns_test']} → {out.split()[0]}")
            else:
                chk("I10", "FAIL", f"Không phân giải được {cfg['dns_test']}")
                inc("I10", "warn", "Lỗi DNS", "Ping được nhưng không phân giải được tên miền.",
                    ["Bấm 'Sửa DNS' (tắt DNS của Tailscale, xoá cache)",
                     "Kiểm tra ens37: nmcli -g ipv4.dns con show \"Wired connection 2\" (phải có 8.8.8.8)"],
                    [{"id": "fix_dns", "label": "Sửa DNS"}])

        # ---- I11: cau hinh bi troi
        drift_msgs = []
        if w["dev"] and not hung and not wifi_bad and now - self.cache.get("wifidrift", (0, 0))[0] > 60:
            self.cache["wifidrift"] = (now, 0)
            rc, out = run(["iw", "reg", "get"], 5)
            if f"country {cfg['regdom']}" not in out:
                drift_msgs.append(f"mã quốc gia ≠ {cfg['regdom']}")
                if self.autofix():
                    run(["iw", "reg", "set", cfg["regdom"]], 5)
                    event(f"[I11] Đặt mã quốc gia {cfg['regdom']}", "info")
            rc, out = run(["iw", "dev", w["dev"], "get", "power_save"], 5)
            if "on" in out.lower():
                drift_msgs.append("power save Wi-Fi đang bật")
                if self.autofix():
                    run(["iw", "dev", w["dev"], "set", "power_save", "off"], 5)
                    event("[I11] Tắt power save Wi-Fi", "info")
        def read_conncheck():
            out = run(["NetworkManager", "--print-config"], 10)[1]
            if "Failed to read" in out:  # khong co root: doc thang cac file conf.d
                out = ""
                for f in sorted(glob.glob("/usr/lib/NetworkManager/conf.d/*.conf")) + \
                        sorted(glob.glob("/etc/NetworkManager/conf.d/*.conf")):
                    try:
                        out += "\n" + read(f)
                    except OSError:
                        pass
                found = re.findall(r"\[connectivity\][^\[]*?enabled\s*=\s*(\w+)", out, re.S)
                return f"[connectivity]\nenabled={found[-1]}" if found else ""
            return out
        conn_check = self.cached("conncheck", 600, read_conncheck)
        m = re.search(r"\[connectivity\][^\[]*?enabled=(\w+)", conn_check, re.S)
        if not m or m.group(1) != "false":
            drift_msgs.append("kiểm tra kết nối của NetworkManager đang bật (sẽ cộng 20000 vào metric)")
        if drift:
            drift_msgs.append("metric lệch: " + ", ".join(drift) + (" (đã tự sửa)" if self.autofix() else ""))
        if drift_msgs:
            fixed_all = self.autofix() and all("đã tự sửa" in d or "mã quốc gia" in d or "power save" in d
                                                for d in drift_msgs)
            chk("I11", "WARN" if fixed_all else "FAIL", "; ".join(drift_msgs))
            if not fixed_all:
                inc("I11", "warn", "Cấu hình bị lệch", "; ".join(drift_msgs),
                    ["Bấm 'Áp lại cấu hình'"], [{"id": "reapply", "label": "Áp lại cấu hình"}])
        else:
            chk("I11", "PASS", "Mã quốc gia, power save, kiểm tra kết nối, metric đều đúng")

        # ---- IP cong cong
        if any_ok and (now - self.public["t"] > 60 or self.public["dev"] != active_dev):
            rc, out = run(["curl", "-4", "-s", "-m", "6", "https://ifconfig.me"], 8)
            self.public = {"ip": out.strip() if rc == 0 else None, "dev": active_dev, "t": now}

        order = cfg["priority"]
        sev_rank = {"crit": 0, "warn": 1, "info": 2}
        incidents.sort(key=lambda x: sev_rank.get(x["sev"], 3))
        overall = "crit" if any(i["sev"] == "crit" for i in incidents) else \
            "warn" if any(i["sev"] == "warn" for i in incidents) else "ok"
        snap = {
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "overall": overall,
            "autofix": self.autofix(),
            "can_fix": self.fixes,
            "active_dev": active_dev,
            "active_label": links[active_key]["label"] if active_key else None,
            "public_ip": self.public["ip"],
            "resumed_at": time.strftime("%H:%M:%S", time.localtime(self.resumed_at)) if self.resumed_at else None,
            "priority": order,
            "links": [links[k] for k in order],
            "checks": [{"code": c, **checks[c]} for c in
                       sorted(checks, key=lambda x: int(x[1:]))],
            "incidents": incidents,
            "events": list(EVENTS)[:60],
            "ssh": {"dev": s["dev"], "ip": s_ip, "alt": alt, "gw_ok": gw_ok, "off": ssh_off},
            "host_off": self.host_off(), "host_up": host_up,
            "host_locked": self.host_off() and not host_up and not self.int3_bad,
            "interval": cfg.get("interval", 15),
            "tick_ms": int((time.time() - now) * 1000),
            "epoch": time.time(),
            "isolation": getattr(self, "iso_state", {}),
            "allow_wired_vpn": bool(self.allow_internal_vpn),
            "vpn": getattr(self, "vpn_state", {}),
            "nord": dict(self.nord),
            "vpn_switching": self.vpn_switching,
            "location": {"current": self.loc.get("current"), "detected": self.loc.get("detected"),
                         "why": (self.loc.get("why") if self.loc.get("detected") == self.loc.get("current") or cfg.get("location_override")
                                 else f"vẫn giữ {cfg['locations'].get(self.loc.get('current') or '', {}).get('label', '—')}; lần kiểm tra mới: {self.loc.get('why')} (chờ xác nhận)"),
                         "override": cfg.get("location_override"),
                         "labels": {k: v.get("label", k) for k, v in cfg.get("locations", {}).items() if isinstance(v, dict)}},
            "ts_routes": getattr(self, "tr_state", {}),
            "tasks": [dict(t, steps=list(t["steps"])) for t in list(TASKS)[:12]],
        }
        for lk in snap["links"]:
            lk["usb"] = os.path.basename(lk["usb"]) if lk["usb"] else None
        with self.lock:
            self.snapshot = snap
        return snap

    # -- actions (tu web / CLI)
    # -- vi tri (Nha / Cong ty)
    def detect_location(self, links):
        L = self.cfg.get("locations", {})
        home = L.get("home", {})
        w = links.get("wifi", {})
        if w.get("nm_state") == "connected" and w.get("connection") in home.get("ssids", []):
            return "home", f"Wi-Fi đang kết nối '{w['connection']}'"
        if w.get("dev") and w.get("route") and w["route"].get("via") and home.get("gw_macs"):
            rc, out = run(["ip", "neigh", "show", w["route"]["via"], "dev", w["dev"]], 4)
            if any(m.lower() in out.lower() for m in home["gw_macs"]):
                return "home", "router mặc định của Wi-Fi là router nhà"
        if w.get("dev"):
            # P1: cache ket qua scan ~45s -> bo lenh 'iw scan dump' (toi 6s) khoi hau het tick o che do office
            out = self.cached("locscan_" + w["dev"], 45, lambda: run(["iw", "dev", w["dev"], "scan", "dump"], 6)[1])
            seen = set(re.findall(r"SSID: (.+)", out))
            hit = [s for s in home.get("ssids", []) if s in seen]
            if hit:
                return "home", f"thấy Wi-Fi nhà '{hit[0]}'"
        return L.get("default", "office"), "không thấy dấu hiệu Wi-Fi nhà"

    def sync_location(self, links, hung):
        L = self.cfg.get("locations", {})
        if not L or hung:
            return
        override = self.cfg.get("location_override")
        det, why = self.detect_location(links)
        self.loc["detected"], self.loc["why"] = det, why
        target = override if override in ("home", "office") else det
        if not override:
            # chong dao chieu: can 2 lan lien tiep cung ket qua moi chuyen
            if target != self.loc.get("candidate"):
                self.loc["candidate"], self.loc["count"] = target, 1
            else:
                self.loc["count"] += 1
            if self.loc["current"] is not None and self.loc["count"] < 2:
                return
        want = L.get(target, {}).get("priority")
        if self.loc.get("applying"):
            return
        if self.loc["current"] != target or (want and want != self.cfg["priority"]):
            prev = self.loc["current"]
            self.loc["current"] = target
            if want and want != self.cfg["priority"] and self.autofix():
                self.loc["applying"] = True
                label = L.get(target, {}).get("label", target)
                plabel = L.get(prev, {}).get("label", prev) if prev else "—"
                mode = "chọn tay" if override else why

                def job(want=list(want), label=label, plabel=plabel, mode=mode):
                    event(f"[LOC] Chuyển vị trí: {plabel} → {label} ({mode})", "warn")
                    ok, msg = self.apply_priority(want, save_location=False)
                    return ok, f"Thứ tự ưu tiên: {' → '.join(want)}"
                run_task(f"Chuyển chế độ vị trí → {label}", "tự động" if not override else "chọn tay", job,
                         lambda ok: (self.loc.__setitem__("applying", False), self.kick.set()))

    def apply_priority(self, order, save_location=True):
        if sorted(order) != sorted(self.cfg["links"]):
            return False, "Thứ tự không hợp lệ"
        with self.op_lock:
            self.cfg["priority"] = order
            cur = self.loc.get("current")
            if save_location and cur in self.cfg.get("locations", {}):
                # doi tay tren web: nho thu tu nay cho vi tri hien tai
                self.cfg["locations"][cur]["priority"] = list(order)
            save_config(self.cfg)
            msgs = []
            for key in order:
                base = self.base_metric(key)
                for prof in self.profiles(key):
                    rc, out = run(["nmcli", "connection", "modify", prof,
                                   "ipv4.route-metric", str(base), "ipv6.route-metric", str(base)], 10)
                    msgs.append(f"{prof}={base}" + ("" if rc == 0 else " (lỗi)"))
                dev = find_dev(self.cfg["links"][key]["match"])
                if dev and default_routes().get(dev):
                    self.set_live_metric(dev, self.expected_metric(key))
            event("Đổi thứ tự ưu tiên: " + " → ".join(order) + " | " + ", ".join(msgs), "info")
        self.kick.set()
        return True, "Đã áp dụng"

    def verify_wifi(self, step=None):
        """Kiem tra Wi-Fi sau khi sua: tra ve (ok, ket_qua)."""
        dev = find_dev(self.cfg["links"]["wifi"]["match"])
        if not dev:
            ok, res = False, "Driver chưa tạo được card wlx…"
        else:
            st = nm_devices().get(dev, {}).get("state", "")
            txp = iw_txpower(dev)
            if st == "connected":
                return True, f"Wi-Fi đã kết nối lại ({dev})"
            rc, sd = run(["iw", "dev", dev, "scan", "dump"], 6)
            if st == "disconnected" and isinstance(txp, float) and txp > -100 and sd.count("SSID:") > 0:
                return True, f"Card đã quét được {sd.count('SSID:')} mạng, chưa có mạng đã lưu để kết nối"
            ok, res = False, f"Vẫn lỗi (trạng thái: {st or '?'}, txpower: {txp}, quét thấy {sd.count('SSID:')} mạng)"
        if step is None:
            return ok, res
        nxt = {0: " → bước 2/3 sau 45 giây", 1: " → bước 3/3 sau 45 giây",
               2: " → hết bước tự sửa: rút cắm TP-Link khi VM đang chạy"}.get(step, "")
        return ok, res + nxt

    def action(self, name):
        snap = self.snapshot or {}
        links = {l["key"]: l for l in snap.get("links", [])}
        w = links.get("wifi", {})
        L = self.cfg["links"]

        def wifi_full_fix():
            dev = find_dev(L["wifi"]["match"])
            if not dev:
                return False, "Không có card Wi-Fi trong VM — hãy cắm card (VM đang chạy)"
            self.wifi_fix.update(first_bad=None, attempts=0, running=True)
            try:
                with self.op_lock:
                    self.fix_wifi_step(0, {"dev": dev, "usb": usb_find(L["wifi"].get("usb"))})
                event("Chờ 15 giây để kiểm tra kết quả…")
                time.sleep(15)
                ok, res = self.verify_wifi()
                if ok:
                    return True, res
                return False, res + " → rút/cắm lại card (VM đang chạy); netmon không reset card bằng phần mềm nữa vì dễ kẹt usb_hub_wq"
            finally:
                self.wifi_fix.update(running=False, last=time.time())

        def iphone_fix():
            self.iphone_fix.update(first_seen=None, attempts=0, running=True)
            try:
                for step in range(2):
                    with self.op_lock:
                        self.fix_iphone_step(step, usb_find(L["iphone"].get("usb")))
                    event("Chờ 12 giây để kiểm tra kết quả…")
                    time.sleep(12)
                    dev = find_dev(L["iphone"]["match"])
                    if dev:
                        return True, f"iPhone đã có card mạng {dev}"
                return False, "Vẫn chưa có card mạng → mở khoá iPhone, bật Điểm truy cập cá nhân, rút cắm iPhone"
            finally:
                self.iphone_fix.update(running=False, last=time.time())

        def simple(cmd, msg, timeout=20):
            event(f"Chạy: {' '.join(cmd)}")
            rc, out = run(cmd, timeout)
            return rc == 0, (f"{msg}: OK" if rc == 0 else f"{msg}: lỗi {out.strip()[:150]}")

        def wifi_connect():
            dev = find_dev(L["wifi"]["match"])
            if not dev:
                return False, "Không có card Wi-Fi"
            ok, res = simple(["nmcli", "device", "connect", dev], "Kết nối Wi-Fi", 45)
            if ok:
                time.sleep(5)
                p = ping(dev, self.cfg["targets"][0])[0]
                return p, "Đã kết nối và có Internet" if p else "Đã kết nối nhưng chưa có Internet"
            return ok, res

        def iphone_up():
            res = [simple(["nmcli", "connection", "up", c], f"Bật {c}", 45) for c in L["iphone"].get("connections", [])]
            return all(r[0] for r in res), "; ".join(r[1] for r in res) or "Không có profile iPhone"

        def fix_dns():
            r1 = simple(["tailscale", "set", "--accept-dns=false"], "Tắt DNS của Tailscale")
            r2 = simple(["resolvectl", "flush-caches"], "Xoá cache DNS")
            rc, out = run(["getent", "hosts", self.cfg["dns_test"]], 6)
            ok = rc == 0 and bool(out.strip())
            return ok, f"{r1[1]}; {r2[1]}; DNS {'đã chạy' if ok else 'vẫn lỗi'}"

        def reapply():
            with self.op_lock:
                for key in self.cfg["priority"]:
                    self.health[key]["penalized"] = False
                self.apply_priority_nolock()
            dev = find_dev(L["wifi"]["match"])
            if dev:
                run(["iw", "reg", "set", self.cfg["regdom"]], 5)
                run(["iw", "dev", dev, "set", "power_save", "off"], 5)
            # Ap tay: mo "cua so ep" de tick ke tiep ap HET phan dang loi
            # (DNS duong ngoai + cach ly ens37 cho I13 + route/luat Tailscale cho I14) du autofix TAT.
            # Chi dinh tuyen/ip-rule/metric/DNS — KHONG dung USB/driver card.
            self.dns_try.clear()
            self.iso_last.clear()
            self.force_fix_until = time.monotonic() + 30
            self.kick.set()
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                time.sleep(2)
                if "ens37" not in default_routes():
                    break
            iso = getattr(self, "iso_state", {}) or {}
            isolated = "ens37" in (iso.get("isolated") or []) or "ens37" not in default_routes()
            return True, ("Đã áp: metric + cách ly ens37 (VM không qua Windows/ZTNA) + route Tailscale"
                          if isolated else
                          "Đã áp metric + route Tailscale; ens37 chưa rời default — bấm lại hoặc kiểm tra đường ngoài")

        def networking_on():
            ok, res = simple(["nmcli", "networking", "on"], "Bật lại mạng")
            return ok, res

        def reload_driver():
            # "Reinstall" kieu Windows: go roi nap lai driver cua card dang active.
            # Chay ngoai usb_hub_wq nen khong treo ca USB; loi thi chi hong lenh nay.
            wc = self.wifi_cfg()
            drv = wc.get("driver")
            if not drv:
                return False, "Không rõ driver cho card hiện tại"
            with self.op_lock:
                event(f"[driver] Nạp lại {drv} (gỡ → nạp, kiểu uninstall/reinstall)", "warn")
                run(["modprobe", "-r", drv], 40)
                time.sleep(3)
                run(["modprobe", drv], 40)
            time.sleep(8)
            dev = find_dev(self.cfg["links"]["wifi"]["match"])
            if dev:
                # card da ve -> mo force-window de tick ke tiep khoi phuc cach ly ens37 + Tailscale (off-ZTNA)
                self.force_fix_until = time.monotonic() + 30
                self.kick.set()
            return (bool(dev),
                    f"Đã nạp lại {drv} → {dev}" if dev else f"Nạp lại {drv} xong chưa ra wlx — rút/cắm lại card")

        jobs = {
            "fix_wifi": ("Kết nối lại Wi-Fi (an toàn)", wifi_full_fix),
            "reload_driver": ("Nạp lại driver Wi-Fi", reload_driver),
            "wifi_connect": ("Kết nối Wi-Fi", wifi_connect),
            "reset_iphone": ("Sửa iPhone (2 bước)", iphone_fix),
            "iphone_up": ("Kết nối lại iPhone", iphone_up),
            "networking_on": ("Bật lại mạng", networking_on),
            "fix_dns": ("Sửa DNS", fix_dns),
            "reapply": ("Áp lại cấu hình", reapply),
            "clear_penalties": ("Bỏ phạt & áp lại metric", reapply),
            "vpn_tailscale": ("Chuyển sang Tailscale", lambda: self.switch_vpn("tailscale")),
            "vpn_nordvpn": ("Chuyển sang NordVPN", lambda: self.switch_vpn("nordvpn")),
            "vpn_off": ("Chuyển sang mạng bình thường", lambda: self.switch_vpn("off")),
            "dkms_autoinstall": ("Build lại driver (dkms)",
                                 lambda: simple(["dkms", "autoinstall"], "dkms autoinstall", 900)),
        }
        if name == "recheck":
            self.kick.set()
            return True, "Đang kiểm tra lại"
        if name.startswith("set_location:"):
            v = name.split(":", 1)[1]
            if v not in ("auto", "home", "office"):
                return False, "Vị trí không hợp lệ"
            self.cfg["location_override"] = None if v == "auto" else v
            save_config(self.cfg)
            self.loc["count"] = 0
            event(f"[LOC] Chế độ vị trí: {'tự động' if v == 'auto' else 'chọn tay → ' + self.cfg['locations'][v].get('label', v)}", "info")
            self.kick.set()
            return True, "Đã đổi chế độ vị trí"
        if name == "toggle_wired_vpn":
            if not self.fixes:
                return False, "Chế độ chỉ kiểm tra"
            if self.host_off() and not self.allow_internal_vpn:
                return False, "INT3 đang tắt — bật lại INT3 trước"
            self.allow_internal_vpn = not self.allow_internal_vpn
            if self.allow_internal_vpn:
                self.vpn_want_resume = True
                event("[VPN] BẬT chế độ không ZTNA: cho phép Tailscale/VPN đi qua enp1s0 (không auto-disconnect; tự tắt sau reboot)", "warn")
                self.kick.set()
                return True, "Đã BẬT: cho phép VPN qua enp1s0 (tự tắt sau reboot)"
            self.vpn_want_resume = False
            event("[VPN] TẮT chế độ không ZTNA: chỉ cho Tailscale/VPN đi qua USB Wi-Fi / iPhone (mất sẽ tự ngắt)", "info")
            self.kick.set()
            return True, "Đã TẮT: chỉ cho VPN qua USB Wi-Fi / iPhone"
        if name == "toggle_host_off":
            if not self.fixes:
                return False, "Chế độ chỉ kiểm tra"
            off = not self.host_off()
            self.cfg["isolation"]["host_off"] = off
            save_config(self.cfg)
            if off:
                self.allow_internal_vpn = self.vpn_want_resume = False
                event("[INT3] BẬT tự động tắt INT3: chỉ dùng iPhone / USB Wi-Fi", "info")

                def off_job():
                    self.host_autoconnect(False)
                    self.enforce_host_off()
                    up = [d for _, d in self.host_devs() if ip4(d)]
                    if up or self.int3_bad:
                        return False, "INT3 chưa khoá hết: " + "; ".join([f"{u} còn IP" for u in up] + self.int3_bad)
                    return True, "INT3 đã khoá cứng, mở máy lại vẫn khoá"
                run_task("Tắt INT3", "bấm tay", off_job, lambda ok: self.kick.set())
                return True, "Đang tắt INT3"
            event("[INT3] TẮT tự động tắt INT3", "warn")
            run_task("Bật lại INT3", "bấm tay", self.host_back_on, lambda ok: self.kick.set())
            return True, "Đang bật lại INT3"
        if name == "toggle_autofix":
            self.cfg["autofix"] = not self.cfg.get("autofix", True)
            save_config(self.cfg)
            event(f"Tự sửa: {'BẬT' if self.cfg['autofix'] else 'TẮT'}", "info")
            # Cach ly ens37 tu dong theo ext_ok (mat duong ngoai tu mo lai) -> khong can go khi tat autofix
            self.kick.set()
            return True, "Đã bật tự sửa" if self.cfg["autofix"] else "Đã tắt tự sửa"
        if name not in jobs:
            return False, "Hành động không hợp lệ"
        if not self.fixes:
            return False, "Chế độ chỉ kiểm tra"
        if name.startswith("vpn_") and any(t["status"] == "running" and t["name"] in
                                           [jobs[k][0] for k in ("vpn_tailscale", "vpn_nordvpn", "vpn_off")] for t in TASKS):
            return False, "Đang chuyển VPN, chờ xong đã"
        if any(t["status"] == "running" and t["name"] == jobs[name][0] for t in TASKS):
            return False, "Tác vụ này đang chạy"
        label, fn = jobs[name]
        run_task(label, "bấm tay", fn, lambda ok: self.kick.set())
        return True, f"Bắt đầu: {label}"

    def apply_priority_nolock(self):
        for key in self.cfg["priority"]:
            base = self.base_metric(key)
            for prof in self.profiles(key):
                run(["nmcli", "connection", "modify", prof,
                     "ipv4.route-metric", str(base), "ipv6.route-metric", str(base)], 10)
            dev = find_dev(self.cfg["links"][key]["match"])
            if dev and default_routes().get(dev):
                self.set_live_metric(dev, base)

    def watch_links(self):
        # Lang nghe su kien rut/cam card (enx/wlx) hoac doi default route -> phan ung <1s thay vi cho 15s
        last_kick = 0.0
        while True:
            try:
                p = subprocess.Popen(["ip", "monitor", "link", "route"],
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     text=True, bufsize=1)
                for line in p.stdout:
                    s = re.sub(r"^\[[A-Z]+\]\s*", "", line.strip())
                    if not s or "tailscale0" in s or " lo:" in s or "dev lo" in s:
                        continue
                    is_link = bool(re.match(r"^(Deleted\s+)?\d+:\s+\S+:", s))
                    is_def_rt = "default " in s
                    if not (is_link or is_def_rt):
                        continue
                    now_m = time.monotonic()
                    if self.in_tick or (now_m - self.last_tick_end < 1.5):
                        continue
                    if now_m - last_kick >= 1.5:
                        last_kick = now_m
                        time.sleep(0.4)
                        self.kick.set()
                p.wait(timeout=5)
            except Exception:
                time.sleep(3)

    def loop(self):
        while True:
            self.in_tick = True
            try:
                self.tick()
            except Exception as e:
                event(f"Lỗi vòng kiểm tra: {e}", "warn")
            finally:
                self.in_tick = False
                self.last_tick_end = time.monotonic()
            self.kick.wait(self.cfg.get("interval", 15))
            self.kick.clear()


# ---------------------------------------------------------------- web
PAGE = r"""<!doctype html><html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Net Monitor</title>
<style>
:root{--bg:#f4f5f7;--card:#fff;--fg:#1b2130;--mute:#6b7280;--line:#e4e7ec;--soft:#f8f9fb;
--ok:#15803d;--okb:#dcfce7;--warn:#b45309;--warnb:#fef3c7;--crit:#b91c1c;--critb:#fee2e2;--info:#1d4ed8;--infob:#dbeafe;--acc:#2563eb}
@media (prefers-color-scheme:dark){:root{--bg:#0e1117;--card:#161a22;--fg:#e6e8ec;--mute:#9aa3b2;--line:#262c38;--soft:#1b2029;
--ok:#4ade80;--okb:#0f2e1b;--warn:#fbbf24;--warnb:#33260b;--crit:#f87171;--critb:#3a1515;--info:#93c5fd;--infob:#14264d;--acc:#60a5fa}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,"Segoe UI",Ubuntu,sans-serif;background:var(--bg);color:var(--fg)}
.wrap{max-width:1180px;margin:0 auto;padding:16px}
header{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;margin-bottom:12px}
h1{font-size:18px;margin:0;display:flex;gap:10px;align-items:center}h2{font-size:12px;margin:0 0 10px;color:var(--mute);text-transform:uppercase;letter-spacing:.06em;font-weight:600}
.dot{width:10px;height:10px;border-radius:50%;background:var(--mute)}.dot.ok{background:var(--ok)}.dot.warn{background:var(--warn)}.dot.crit{background:var(--crit);animation:p 1s infinite}
@keyframes p{50%{opacity:.35}}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px;margin-bottom:12px}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.ok{color:var(--ok);background:var(--okb)}.warn{color:var(--warn);background:var(--warnb)}.crit{color:var(--crit);background:var(--critb)}.info{color:var(--info);background:var(--infob)}.na{color:var(--mute);background:var(--soft)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}
.stat{background:var(--soft);border-radius:10px;padding:10px 12px}.stat .k{font-size:12px;color:var(--mute)}.stat .v{font-weight:600;margin-top:2px;word-break:break-all}
button{font:inherit;border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:8px;padding:5px 10px;cursor:pointer}
button:hover:not(:disabled){border-color:var(--acc)}button.primary{background:var(--acc);border-color:var(--acc);color:#fff}button:disabled{opacity:.45;cursor:default}
button.on{background:var(--okb);color:var(--ok);border-color:transparent;font-weight:600}button.off{background:var(--warnb);color:var(--warn);border-color:transparent;font-weight:600}
.links{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px}
.lk{border:1px solid var(--line);border-radius:12px;padding:12px;background:var(--card);position:relative}
.lk.active{border-color:var(--acc);box-shadow:0 0 0 1px var(--acc) inset}
.lk .top{display:flex;justify-content:space-between;align-items:center;gap:8px}
.rank{display:inline-grid;place-items:center;width:24px;height:24px;border-radius:50%;background:var(--soft);font-weight:700;font-size:12px;margin-right:6px}
.lk .name{font-weight:700;font-size:15px}.lk .rows{display:grid;grid-template-columns:auto 1fr;gap:2px 10px;margin:10px 0;font-size:13px}
.lk .rows span:nth-child(odd){color:var(--mute)}.mono{font-family:ui-monospace,Consolas,monospace;font-size:12.5px}
.lat{display:flex;align-items:flex-end;justify-content:space-between;gap:10px}.lat .big{font-size:24px;font-weight:700;line-height:1}.lat .big small{font-size:12px;color:var(--mute);font-weight:500}
svg.spark{width:150px;height:36px}.lk .btns{display:flex;gap:6px;margin-top:10px;flex-wrap:wrap}
.prio{display:flex;gap:8px;align-items:center;margin-top:10px;padding:10px;border-radius:10px;background:var(--infob)}
.inc{border-left:4px solid;padding:10px 12px;border-radius:10px;margin-bottom:8px;background:var(--card);border-top:1px solid var(--line);border-right:1px solid var(--line);border-bottom:1px solid var(--line)}
.inc.crit{border-left-color:var(--crit)}.inc.warn{border-left-color:var(--warn)}.inc.info{border-left-color:var(--info)}
.inc ul{margin:6px 0 8px;padding-left:18px}.inc li{margin:2px 0}.inc code{background:var(--soft);padding:1px 5px;border-radius:5px}
.checks{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:8px}
.chk{border:1px solid var(--line);border-radius:10px;padding:8px 10px;display:grid;grid-template-columns:auto 1fr;gap:2px 8px;align-items:start}
.chk .d{grid-column:2;color:var(--mute);font-size:12.5px}
.tabs{display:flex;gap:6px;margin-bottom:8px}.tabs button.sel{background:var(--fg);color:var(--bg);border-color:var(--fg)}
.log{max-height:300px;overflow:auto}.log div{padding:4px 0;border-bottom:1px dashed var(--line);display:flex;gap:8px;align-items:baseline}
.small{font-size:12px;color:var(--mute)}.empty{color:var(--mute);padding:6px 0}
#toast{position:fixed;right:16px;bottom:16px;background:var(--fg);color:var(--bg);padding:10px 14px;border-radius:10px;opacity:0;transform:translateY(8px);transition:.2s;pointer-events:none;max-width:360px}
#toast.show{opacity:1;transform:none}
.task{border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin-bottom:8px}
.task.running{border-color:var(--acc)}.task .h{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.task .steps{margin:6px 0 0;padding-left:18px;font-size:12.5px;color:var(--mute)}.task .steps li{margin:1px 0}
.task .res{margin-top:6px;font-size:13px}
.spin{width:12px;height:12px;border:2px solid var(--acc);border-right-color:transparent;border-radius:50%;display:inline-block;animation:r .8s linear infinite}
@keyframes r{to{transform:rotate(360deg)}}
.more{background:none;border:none;color:var(--acc);padding:0;font-size:12px}
@media (max-width:520px){svg.spark{width:110px}}
</style></head><body><div class="wrap">
<header><h1><span class="dot" id="dot"></span>Net Monitor <span class="pill" id="overall">…</span></h1>
<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap"><span class="small" id="next"></span><button id="int3"></button><button id="wiredvpn"></button><button id="autofix">Tự sửa</button><button onclick="act('recheck','Đang kiểm tra lại')">Kiểm tra lại</button></div></header>
<div class="card stats" id="stats"></div>
<div class="card" id="vpncard" style="display:none"><h2>VPN · chọn một chế độ</h2><div class="links" id="vpns"></div><div class="small" id="vpnnote" style="margin-top:8px"></div></div>
<div class="card" id="taskcard" style="display:none"><h2>Tác vụ</h2><div id="tasks"></div></div>
<div id="incidents"></div>
<div class="card"><h2>Đường truyền · thứ tự ưu tiên (trái → phải)</h2><div class="links" id="links"></div><div id="prio"></div></div>
<div class="card"><h2>Bộ kiểm tra</h2><div class="checks" id="checks"></div></div>
<div class="card"><h2>Nhật ký</h2><div class="tabs"><button data-f="all" class="sel">Tất cả</button><button data-f="warn">Cảnh báo & tự sửa</button></div><div class="log mono" id="log"></div></div>
<div class="small" id="foot"></div></div><div id="toast"></div>
<script>
let S=null,pending=null,filter='all',lastOk=0,showAll=false;
const N={I1:"Wi-Fi bật được",I2:"Card Wi-Fi có trong VM",I3:"Không bị Windows giành card",I4:"Không treo / driver cũ",I5:"Driver cho kernel hiện tại",I6:"iPhone có mạng",I7:"Ra được Internet",I8:"NetworkManager bật mạng",I9:"Đường SSH (VMnet8)",I10:"DNS",I11:"Cấu hình không lệch",I12:"Card đúng profile",I13:"Cách ly khỏi Windows/ZTNA",I14:"Tailscale chỉ 1 địa chỉ",I15:"IPv6 đường ngoài còn sống"};
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const CL={PASS:"ok",WARN:"warn",FAIL:"crit","N/A":"na"},$=id=>document.getElementById(id);
function toast(m){const t=$('toast');t.textContent=m;t.classList.add('show');clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove('show'),2600)}
async function load(){try{const r=await fetch('/api/status',{cache:'no-store'});const j=await r.json();if(j&&j.time){S=j;lastOk=Date.now();render()}}catch(e){$('overall').className='pill crit';$('overall').textContent='Mất kết nối tới netmon';$('dot').className='dot crit'}}
async function post(u,b,msg){try{const r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json','X-Netmon':'1'},body:JSON.stringify(b)});const j=await r.json();toast(j.ok?(msg||j.msg):'Lỗi: '+j.msg)}catch(e){toast('Không gửi được lệnh')}setTimeout(load,1200)}
function act(id,msg){post('/api/action',{name:id},msg||'Đã gửi lệnh')}
const VPNQ={tailscale:'Chuyển sang Tailscale?\n\n• Kill Switch và NordVPN sẽ TẮT\n• Máy ra Internet bằng IP thật\n• Kết nối đang chạy qua NordVPN có thể bị ngắt',nordvpn:'Chuyển sang NordVPN?\n\n• Tailscale sẽ TẮT, phiên SSH/kết nối qua Tailscale sẽ mất\n• Kill Switch sẽ BẬT',off:'Tắt hết VPN, dùng mạng bình thường?\n\n• Tailscale, NordVPN và Kill Switch sẽ TẮT\n• Máy ra Internet bằng IP thật\n• Phiên SSH/kết nối qua Tailscale hoặc NordVPN sẽ mất\n• Mở máy lại vẫn tắt, cho đến khi bạn chọn lại'};
function vpnSwitch(k){if(confirm(VPNQ[k]))act('vpn_'+k,'Đang chuyển VPN…')}
function vpnRender(){const n=S.nord||{},v=S.vpn||{};$('vpncard').style.display=n.ok?'':'none';if(!n.ok)return;
const tsUp=v.tailscale==='Running',busy=!!S.vpn_switching||(S.tasks||[]).some(t=>t.status==='running'&&t.name.startsWith('Chuyển sang ')),yn=b=>b?'Bật':'Tắt';
const box=(k,name,on,pill,rows,extra,use)=>`<div class="lk ${on?'active':''}"><div class="top"><span class="name">${name}</span>${pill}</div><div class="rows">${rows}</div><div class="btns">${extra||''}<button ${on||busy||!S.can_fix?'disabled':'class="primary"'} onclick="vpnSwitch('${k}')">${on?'Đang dùng':busy?'Đang chuyển…':use||'Dùng '+name}</button></div></div>`;
const allOff=['Stopped','NeedsLogin','unavailable'].includes(v.tailscale)&&!n.connected&&!n.killswitch&&!n.autoconnect&&!v.auto_paused;
const tsOn=tsUp&&!n.connected&&!n.killswitch,tsWait=v.auto_paused&&!tsUp&&!(v.paused_vpns||[]).length;
$('vpns').innerHTML=box('tailscale','Tailscale',tsOn,tsUp?(n.connected||n.killswitch?'<span class="pill warn">Có thể bị NordVPN chặn</span>':'<span class="pill ok">Đang kết nối</span>'):`<span class="pill na">${tsWait?'Tạm ngắt':'Đang tắt'}</span>`,`<span>Trạng thái</span><span class="mono">${esc(v.tailscale||'—')}</span>`,tsOn&&n.autoconnect?`<button ${busy||!S.can_fix?'disabled':'class="primary"'} onclick="act('vpn_tailscale','Đang tắt tự kết nối NordVPN…')">Tắt tự kết nối NordVPN</button>`:'')
+box('nordvpn','NordVPN',n.connected&&n.killswitch&&!tsUp,n.connected?'<span class="pill ok">Đang kết nối</span>':'<span class="pill na">Đang tắt</span>',`<span>Máy chủ</span><span>${esc(n.connected&&n.where||'—')}</span><span>Kill Switch</span><span>${yn(n.killswitch)}</span><span>Tự động kết nối</span><span>${yn(n.autoconnect)}</span>`)
+box('off','Mạng bình thường',allOff,allOff?'<span class="pill ok">Đang dùng</span>':'<span class="pill na">Không dùng</span>','<span>VPN</span><span>Tắt cả Tailscale và NordVPN</span><span>IP ra Internet</span><span>IP thật</span>','','Tắt VPN, dùng mạng thường');
$('vpnnote').textContent=!n.connected&&n.killswitch?'Kill Switch đang bật nhưng NordVPN chưa kết nối: máy có thể không ra được Internet.':tsOn&&n.autoconnect?'NordVPN vẫn bật tự động kết nối: khởi động lại máy là nó chạy lại và chặn Tailscale.':allOff?'Đang tắt hết VPN. Netmon không tự bật lại, kể cả khi mở máy lại.':'Chuyển không thành công thì netmon tự trả lại như trước.'}
function order(){return pending||S.priority}
function move(i,d){const o=order().slice(),j=i+d;if(j<0||j>=o.length)return;[o[i],o[j]]=[o[j],o[i]];pending=o;render()}
function makePrimary(k){const o=order().filter(x=>x!==k);o.unshift(k);pending=o;applyPrio()}
function applyPrio(){const o=pending;pending=null;post('/api/priority',{order:o},'Đã áp dụng thứ tự: '+o.join(' → '))}
function spark(h){const v=h.filter(x=>x!=null);if(!h.length)return '<span class="small">chưa có dữ liệu</span>';const W=150,H=36,mx=Math.max(50,...v)*1.15,n=h.length,step=n>1?W/(n-1):W;let d='',fails='';
h.forEach((x,i)=>{const X=(i*step).toFixed(1);if(x==null){fails+=`<line x1="${X}" y1="0" x2="${X}" y2="${H}" stroke="var(--crit)" stroke-width="2" opacity=".55"/>`;d+=' ';return}const Y=(H-2-(x/mx)*(H-6)).toFixed(1);d+=(d.trim()===''||d.endsWith(' ')?'M':'L')+X+' '+Y+' '});
return `<svg class="spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${fails}<path d="${d.replace(/\s+$/,'')}" fill="none" stroke="var(--acc)" stroke-width="1.8" stroke-linejoin="round"/></svg>`}
function status(l){if(l.health==='off')return['info','Đã tắt · không dùng mạng Host'];if(l.health==='isolated')return['info','Cách ly · chỉ dự phòng'];if(l.health==='ok')return['ok','Có Internet'];if(l.health==='penalized')return['crit','Mất Internet · đã hạ ưu tiên'];if(l.health==='failing')return['warn','Đang lỗi'];if(!l.dev)return['na',l.usb_expected?'Không có thiết bị':'Không có card'];if(!l.ip4)return['na',l.nm_state||'Chưa có IP'];return['na',l.nm_state||'—']}
function render(){if(!S)return;const ov={ok:'Ổn định',warn:'Cảnh báo',crit:'Lỗi nghiêm trọng'}[S.overall];
$('dot').className='dot '+S.overall;$('overall').className='pill '+S.overall;$('overall').textContent=ov;document.title=(S.overall==='ok'?'✓ ':'⚠ ')+'Net Monitor';
const wv=$('wiredvpn');const aw=!!S.allow_wired_vpn;wv.textContent=aw?'VPN qua enp1s0: BẬT (Không ZTNA)':'VPN qua enp1s0: TẮT';wv.className=aw?'off':'on';wv.disabled=!S.can_fix;wv.title=aw?'Đang cho phép Tailscale/VPN đi qua Wired enp1s0 (không auto-disconnect). Tự tắt lại sau mỗi lần reboot VM.':'Mặc định an toàn: Tailscale/VPN chỉ đi qua USB Wi-Fi hoặc iPhone; mất cả 2 sẽ tự ngắt ngay. Bấm để cho phép đi qua enp1s0 khi Host không bật ZTNA.';wv.onclick=()=>act('toggle_wired_vpn',aw?'Đang tắt VPN qua enp1s0…':'Đang bật VPN qua enp1s0…');
const i3=$('int3'),ho=!!S.host_off,hu=(S.host_up||[]).length>0;i3.textContent=ho?(hu?'INT3: đang tắt…':S.host_locked?'INT3: ĐÃ KHOÁ':'INT3: ĐÃ TẮT'):'INT3: ĐANG CHO PHÉP';i3.className=ho&&!hu?'on':'off';i3.disabled=!S.can_fix;i3.title=ho?'INT3 (enp1s0, mạng qua Host) bị khoá cứng từ lúc mở máy, Netmon có chết thì vẫn khoá. Chỉ dùng iPhone / USB Wi-Fi. Bấm để gỡ khoá.':'INT3 (enp1s0, mạng qua Host) được phép bật. Bấm để tắt và giữ tắt.';i3.onclick=()=>{if(!ho||confirm('GỠ KHOÁ và bật lại INT3 (enp1s0)?\n\n• Máy có thể ra mạng qua Host khi mất iPhone / USB Wi-Fi\n• Lần mở máy sau INT3 sẽ tự bật'))act('toggle_host_off',ho?'Đang bật lại INT3…':'Đang tắt INT3…')};
if(ho){wv.disabled=true;wv.title='INT3 đang tắt nên không dùng được'}
const af=$('autofix');af.textContent='Tự sửa: '+(S.autofix?'BẬT':'TẮT');af.className=S.autofix?'on':'off';af.disabled=!S.can_fix;af.onclick=()=>act('toggle_autofix',S.autofix?'Đã tắt tự sửa':'Đã bật tự sửa');
$('stats').innerHTML=[['Đang ra Internet qua',`${esc(S.active_label||'—')} <span class="mono small">${esc(S.active_dev||'')}</span>`],['IP công cộng',`<span class="mono">${esc(S.public_ip||'—')}</span>`],['SSH ('+esc(S.ssh.dev)+')',`<span class="mono">${esc(S.ssh.off?'tắt cùng INT3':S.ssh.ip||'không có IP')}</span> ${S.ssh.ip&&!S.ssh.gw_ok?'<span class="pill warn">Host không tới được</span>':''}`],['Vị trí',(()=>{const l=S.location||{},lb=l.labels||{};const cur=lb[l.current]||'—';const mode=l.override?'<span class="pill warn">chọn tay</span>':'<span class="pill info">tự động</span>';const b=(v,t)=>`<button style="padding:2px 8px;font-size:12px" ${(v==='auto'&&!l.override)||l.override===v?'class="primary"':''} onclick="act('set_location:${v}','Đã chọn: ${t}')">${t}</button>`;return `<b>${esc(cur)}</b> ${mode}<div class="small" style="margin:3px 0">${esc(l.why||'')}</div>${b('auto','Tự động')} ${b('home',lb.home||'Nhà')} ${b('office',lb.office||'Công ty')}`})()],['Tailscale / VPN',(()=>{const i=S.isolation||{},t=S.ts_routes||{},v=S.vpn||{};const ts=v.tailscale||i.ts_backend||'';if(S.allow_wired_vpn){return `<span class="pill warn">Không ZTNA</span> qua <span class="mono">${esc(i.ts_dev||'enp1s0')}</span> <span class="small">(${esc(ts||'đang mở')})</span>`}const n=S.nord||{};if(n.connected){return '<span class="pill ok">NordVPN</span> <span class="small">'+esc(n.where||'')+'</span>'}if(ts==='Stopped'&&!v.auto_paused){return '<span class="pill na">Đang tắt</span>'}if(v.auto_paused||ts==='Stopped'){return '<span class="pill ok">Tự ngắt</span> <span class="small">'+(n.killswitch?'chờ Kill Switch tắt':'chờ USB Wi-Fi / iPhone')+'</span>'}const via=i.ts_dev?'qua <span class="mono">'+esc(i.ts_dev)+'</span>':'<span class="pill warn">bị chặn — không có đường ngoài</span>';const only=(t.only||[]).length?' · chỉ <span class="mono">'+esc(t.only.join(', '))+'</span>'+(t.ok?'':' <span class="pill crit">lệch</span>'):'';return via+only})()],['INT3 · mạng qua Host',S.host_off&&!(S.host_up||[]).length?'<span class="pill ok">'+(S.host_locked?'Đã khoá':'Đã tắt')+'</span> <span class="small">chỉ dùng iPhone / USB Wi-Fi</span>':(S.isolation&&S.isolation.isolated&&S.isolation.isolated.length)?'<span class="pill ok">Bật</span> không đi qua Host/ZTNA':'<span class="pill warn">Dự phòng</span> '+(S.isolation&&S.isolation.ext_ok===false?'không có đường ngoài':'')],['Lần kiểm tra cuối',`${esc(S.time.slice(11))} <span class="small">· ${S.tick_ms} ms</span>`]].concat(S.resumed_at?[['VM chạy lại sau tạm dừng',esc(S.resumed_at)]]:[]).map(([k,v])=>`<div class="stat"><div class="k">${k}</div><div class="v">${v}</div></div>`).join('');
vpnRender();
const T=S.tasks||[],run=T.filter(t=>t.status==='running');$('taskcard').style.display=T.length?'':'none';
$('tasks').innerHTML=T.slice(0,showAll?12:3).map(t=>{const st=t.status==='running'?'<span class="spin"></span> <span class="pill info">Đang chạy</span>':t.status==='done'?'<span class="pill ok">✓ Xong</span>':'<span class="pill crit">✗ Chưa được</span>';
return `<div class="task ${t.status}"><div class="h">${st}<b>${esc(t.name)}</b><span class="small">${esc(t.source)} · ${t.start}${t.end?' → '+t.end:''}</span></div>${t.steps.length?'<ol class="steps">'+t.steps.map(s=>`<li><span class="mono">${s.t}</span> ${esc(s.msg)}</li>`).join('')+'</ol>':''}${t.result?`<div class="res"><b>Kết quả:</b> ${esc(t.result)}</div>`:''}</div>`}).join('')+(T.length>3?`<button class="more" onclick="showAll=!showAll;render()">${showAll?'Thu gọn':'Xem thêm '+(T.length-3)+' tác vụ'}</button>`:'');
if(run.length)document.title='⏳ Net Monitor';
$('incidents').innerHTML=S.incidents.map(i=>`<div class="inc ${i.sev}"><span class="pill ${i.sev}">${i.code}</span> <b>${esc(i.title)}</b><div class="small" style="margin-top:3px">${esc(i.detail)}</div>${i.advice.length?'<ul>'+i.advice.map(a=>'<li>'+(a.startsWith('sudo ')?'<code class="mono">'+esc(a)+'</code>':esc(a))+'</li>').join('')+'</ul>':''}${i.actions.map(a=>`<button onclick="act('${a.id}','${esc(a.label)}…')">${esc(a.label)}</button> `).join('')}</div>`).join('');
const by=Object.fromEntries(S.links.map(l=>[l.key,l])),o=order();
$('links').innerHTML=o.map((k,i)=>{const l=by[k],[c,t]=status(l),active=S.active_dev&&l.dev===S.active_dev,m=l.route?l.route.metric:'—';
return `<div class="lk ${active?'active':''}"><div class="top"><div><span class="rank">${i+1}</span><span class="name">${esc(l.label)}</span></div>${active?'<span class="pill info">đang dùng</span>':''}</div>
<div style="margin-top:8px"><span class="pill ${c}">${esc(t)}</span></div>
<div class="rows"><span>Card</span><span class="mono">${esc(l.dev||'—')}${l.usb?' · USB '+esc(l.usb):''}</span><span>IP</span><span class="mono">${esc(l.ip4||'—')}</span><span>Metric</span><span class="mono">${m}${l.penalized?' <span class="pill crit">+phạt</span>':''}</span>${l.connection?`<span>Kết nối</span><span>${esc(l.connection)}</span>`:''}</div>
<div class="lat"><div class="big">${l.rtt!=null?Math.round(l.rtt):'—'} <small>ms</small></div>${spark(l.hist||[])}</div>
<div class="btns"><button onclick="move(${i},-1)" ${i==0?'disabled':''}>← Ưu tiên lên</button><button onclick="move(${i},1)" ${i==o.length-1?'disabled':''}>Xuống →</button>${i>0?`<button onclick="makePrimary('${k}')">Đặt làm chính</button>`:''}</div></div>`}).join('');
$('prio').innerHTML=pending?`<div class="prio"><b>Thứ tự mới:</b> ${pending.map(k=>esc(by[k].label)).join(' → ')} <span style="flex:1"></span><button class="primary" onclick="applyPrio()">Áp dụng</button><button onclick="pending=null;render()">Huỷ</button></div>`:'<div class="small" style="margin-top:8px">Metric theo vị trí: 1 = 50 · 2 = 100 · 3 = 500. Đường mất Internet tự bị cộng +1000 và được trả lại khi có mạng.</div>';
$('checks').innerHTML=S.checks.map(c=>`<div class="chk"><span class="pill ${CL[c.status]}">${c.status}</span><span><b>${c.code}</b> ${esc(N[c.code]||'')}</span><span class="d">${esc(c.detail)}</span></div>`).join('');
const ev=S.events.filter(e=>filter==='all'||e.level==='warn');
$('log').innerHTML=ev.map(e=>`<div><span class="small">${e.t}</span><span class="pill ${e.level==='warn'?'warn':'na'}">${e.level}</span><span>${esc(e.msg)}</span></div>`).join('')||'<div class="empty">Chưa có sự kiện</div>';
$('foot').textContent='netmon · tự làm mới mỗi 3 giây (1 giây khi có tác vụ đang chạy)'}
document.querySelectorAll('.tabs button').forEach(b=>b.onclick=()=>{document.querySelectorAll('.tabs button').forEach(x=>x.classList.remove('sel'));b.classList.add('sel');filter=b.dataset.f;render()});
setInterval(()=>{if(!S)return;const left=Math.max(0,Math.round(S.interval-(Date.now()/1000-S.epoch)));$('next').textContent=Date.now()-lastOk>10000?'⚠ không nhận được dữ liệu mới':'Kiểm tra tiếp sau '+left+'s'},1000);
(async function poll(){await load();const busy=S&&(S.tasks||[]).some(t=>t.status==='running');setTimeout(poll,busy?1000:3000)})();
</script></body></html>
"""


def make_handler(mon):
    port = mon.cfg["port"]
    allowed = {f"127.0.0.1:{port}", f"localhost:{port}", f"{mon.cfg['listen']}:{port}"}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _host_ok(self):
            # chong DNS rebinding: chi nhan Host la 127.0.0.1/localhost (cong nao cung duoc, de dung SSH tunnel)
            host = self.headers.get("Host", "")
            return host in allowed or re.fullmatch(r"(127\.0\.0\.1|localhost)(:\d+)?", host) is not None

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, '{"ok":false}')
            if self.path in ("/", "/index.html"):
                return self._send(200, PAGE, "text/html")
            if self.path == "/api/status":
                with mon.lock:
                    snap = dict(mon.snapshot)
                # tac vu & nhat ky lay truc tiep (khong doi vong kiem tra)
                snap["tasks"] = [dict(t, steps=list(t["steps"])) for t in list(TASKS)[:12]]
                snap["events"] = list(EVENTS)[:60]
                snap["autofix"] = bool(mon.fixes and mon.cfg.get("autofix", True))
                snap["allow_wired_vpn"] = bool(mon.allow_internal_vpn)
                snap["vpn"] = dict(mon.vpn_state)
                snap["nord"] = dict(mon.nord)
                snap["vpn_switching"] = mon.vpn_switching
                snap["host_off"] = mon.host_off()
                return self._send(200, json.dumps(snap, ensure_ascii=False))
            self._send(404, '{"ok":false}')

        def do_POST(self):
            if not self._host_ok() or self.headers.get("X-Netmon") != "1":
                return self._send(403, '{"ok":false,"msg":"forbidden"}')
            try:
                n = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(min(n, 10000)) or b"{}")
            except Exception:
                return self._send(400, '{"ok":false,"msg":"bad json"}')
            if self.path == "/api/action":
                ok, msg = mon.action(str(body.get("name", "")))
            elif self.path == "/api/priority":
                order = body.get("order")
                ok, msg = mon.apply_priority(order) if isinstance(order, list) else (False, "order?")
            else:
                return self._send(404, '{"ok":false}')
            self._send(200, json.dumps({"ok": ok, "msg": msg}, ensure_ascii=False))
    return H


# ---------------------------------------------------------------- CLI
def api(cfg, path, body=None):
    url = f"http://127.0.0.1:{cfg['port']}{path}"
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", "X-Netmon": "1"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


def print_snapshot(s):
    print(f"Thời điểm: {s['time']}   Tổng: {s['overall'].upper()}   Tự sửa: {'bật' if s['autofix'] else 'tắt'}")
    print(f"Đang ra Internet qua: {s['active_label']} ({s['active_dev']})   IP công cộng: {s['public_ip']}")
    print("\nĐƯỜNG TRUYỀN (theo ưu tiên)")
    for i, l in enumerate(s["links"], 1):
        m = l["route"]["metric"] if l["route"] else "-"
        rtt = f"{l['rtt']:.0f}ms" if l.get("rtt") else "-"
        print(f"  {i}. {l['label']:<15} {str(l['dev']):<17} {str(l['health']):<10} {str(l['ip4']):<19} metric={m:<5} ping={rtt}")
    print("\nKIỂM TRA")
    for c in s["checks"]:
        print(f"  {c['code']:<4} {c['status']:<5} {c['detail']}")
    if s["incidents"]:
        print("\nSỰ CỐ & NÊN LÀM")
        for i in s["incidents"]:
            print(f"  [{i['sev'].upper()}] {i['code']} {i['title']} — {i['detail']}")
            for a in i["advice"]:
                print(f"       • {a}")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "help"
    cfg = load_config()
    if cmd == "serve":
        if os.geteuid() != 0:
            print("Cần chạy bằng root (systemd service netmon).", file=sys.stderr)
            sys.exit(1)
        mon = Monitor(cfg, fixes=True)
        event(f"netmon khởi động, web: http://{cfg['listen']}:{cfg['port']}", "info")
        threading.Thread(target=mon.host_off_boot, daemon=True).start()
        threading.Thread(target=mon.watch_links, daemon=True).start()
        threading.Thread(target=mon.loop, daemon=True).start()
        srv = ThreadingHTTPServer((cfg["listen"], cfg["port"]), make_handler(mon))
        srv.serve_forever()
    elif cmd == "check":
        mon = Monitor(cfg, fixes=False)
        snap = mon.tick()
        print_snapshot(snap)
    elif cmd == "status":
        print_snapshot(api(cfg, "/api/status"))
    elif cmd == "priority" and len(sys.argv) > 2:
        print(api(cfg, "/api/priority", {"order": sys.argv[2].split(",")}))
    elif cmd == "action" and len(sys.argv) > 2:
        print(api(cfg, "/api/action", {"name": sys.argv[2]}))
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
