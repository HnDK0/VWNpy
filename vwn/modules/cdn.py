"""CDN: Cloudflare IP scanner, watchdog, blacklist, country detection.

Modes:
  off          — no CDN override, use main domain directly
  manual       — fixed IP/domain set by user
  auto_resolve — resolve domains from cdn_domains.txt
  auto_list    — pick from static cdn_ips.txt
  auto_scan    — scan CIDR ranges, pick best from cdn_found.txt (50+ IPs)
"""

import ipaddress
import json
import logging
import os
import random
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from vwn.core import config, shell
from vwn.core.validate import validate_domain

# ── Paths ─────────────────────────────────────────────────────────
XRAY_DIR = "/usr/local/etc/xray"
DOMAINS_FILE = os.path.join(XRAY_DIR, "cdn_domains.txt")
IPS_FILE = os.path.join(XRAY_DIR, "cdn_ips.txt")
FOUND_FILE = os.path.join(XRAY_DIR, "cdn_found.txt")
ACTIVE_IP_FILE = os.path.join(XRAY_DIR, "cdn_active_ip")

PROVIDERS = ("cloudflare", "gcore")
GCORE_IPLIST_TTL = 86400


def provider() -> str:
    """Активный CDN-провайдер из vwn.conf (default cloudflare)."""
    raw = (config.vwn_conf_get("CDN_PROVIDER") or "cloudflare").strip().lower()
    return raw if raw in PROVIDERS else "cloudflare"


def gcore_domain() -> str:
    return (config.vwn_conf_get("GCORE_DOMAIN") or "").strip()


def _provider_found_file(prov: str | None = None) -> str:
    if (prov or provider()) == "gcore":
        return os.path.join(XRAY_DIR, "cdn_found_gcore.txt")
    return FOUND_FILE


def _gcore_ips_file() -> str:
    return os.path.join(XRAY_DIR, "cdn_gcore_ips.txt")

def _conf_int(key: str, default: int) -> int:
    """Число из vwn.conf; при мусоре/пустоте — default (не роняет сканер и вотчер)."""
    try:
        v = int(str(config.vwn_conf_get(key) or "").strip())
        return v if v > 0 else default
    except ValueError:
        return default


def _connect_host_file() -> str:
    return os.path.join(XRAY_DIR, "connect_host")

BLACKLIST_FILE = os.path.join(XRAY_DIR, "cdn_blacklist.txt")
SCAN_LOCK = "/usr/local/etc/xray/.vwn-cdn-scan.lock"
WATCH_LOCK = "/usr/local/etc/xray/.vwn-cdn-watch.lock"
PING_CACHE = os.path.join(XRAY_DIR, "cdn_ping_cache")
BETTER_COUNT_FILE = os.path.join(XRAY_DIR, "cdn_better_count")

EMBEDDED_RANGES = [
    "5.9.0.0/16", "5.15.0.0/16", "5.36.0.0/16",
    "5.56.128.0/17", "5.79.0.0/17", "5.81.0.0/16",
    "5.188.150.0/23", "5.226.179.0/24", "5.253.84.0/22",
    "8.17.205.0/24", "8.23.240.0/24", "8.24.243.0/24",
    "8.209.0.0/16", "8.210.0.0/15", "8.212.0.0/14",
    "23.88.0.0/17", "23.227.38.0/24", "23.227.39.0/24",
    "23.227.60.0/24", "23.239.0.0/18", "23.247.163.0/24",
    "31.22.116.0/24", "31.43.179.0/24", "43.128.0.0/15",
    "43.130.0.0/15", "43.132.0.0/14", "43.136.0.0/14",
    "43.140.0.0/14", "45.8.104.0/24", "45.8.105.0/24",
    "45.8.106.0/24", "45.8.107.0/24", "45.8.211.0/24",
    "45.12.30.0/24", "45.12.31.0/24", "45.14.174.0/24",
    "45.32.0.0/16", "45.32.177.0/24", "45.33.0.0/17",
    "45.55.0.0/16", "45.56.0.0/21", "45.63.0.0/16",
    "45.67.215.0/24", "45.76.0.0/15", "45.79.0.0/16",
    "45.80.111.0/24", "45.85.118.0/24", "45.85.119.0/24",
    "45.87.175.0/24", "45.94.169.0/24", "45.95.241.0/24",
    "45.131.4.0/24", "45.131.5.0/24", "45.131.6.0/24",
    "45.131.7.0/24", "45.131.208.0/24", "45.131.209.0/24",
    "45.131.210.0/24", "45.131.211.0/24", "45.133.247.0/24",
    "45.142.120.0/24", "45.159.216.0/24", "45.159.217.0/24",
    "45.159.218.0/24", "45.159.219.0/24", "46.38.232.0/21",
    "47.52.0.0/14", "47.56.0.0/14", "47.74.0.0/15",
    "47.242.0.0/15", "49.51.0.0/16", "51.15.0.0/16",
    "51.68.0.0/16", "51.75.0.0/16", "51.77.0.0/16",
    "51.89.0.0/16", "51.91.0.0/16", "51.158.0.0/15",
    "51.161.0.0/16", "51.195.0.0/16", "54.36.0.0/16",
    "54.38.0.0/15", "57.128.0.0/16", "62.171.128.0/17",
    "63.141.128.0/24", "64.68.192.0/24", "65.21.0.0/17",
    "66.81.247.0/24", "66.175.208.0/20", "66.235.200.0/24",
    "67.205.0.0/16", "69.84.182.0/24", "72.14.176.0/20",
    "72.249.0.0/18", "74.207.224.0/19", "78.46.0.0/15",
    "80.94.83.0/24", "80.249.144.0/21", "85.10.192.0/18",
    "85.17.0.0/16", "85.198.0.0/16", "87.98.128.0/17",
    "88.198.0.0/16", "89.47.56.0/24", "89.116.250.0/24",
    "89.207.18.0/24", "91.121.0.0/16", "91.193.58.0/24",
    "91.195.110.0/24", "92.222.0.0/16", "92.223.64.0/18",
    "93.123.32.0/19", "93.114.64.0/24", "94.23.0.0/16",
    "95.211.0.0/16", "95.216.0.0/16", "96.126.96.0/19",
    "103.160.204.0/24", "103.184.44.0/24", "103.184.45.0/24",
    "104.156.224.0/20", "104.193.213.0/24", "104.207.128.0/18",
    "104.234.158.0/24", "104.236.0.0/16", "104.238.177.0/24",
    "104.244.72.0/21", "104.254.140.0/24", "107.170.0.0/16",
    "108.61.0.0/17", "108.165.216.0/24", "116.202.0.0/15",
    "123.253.174.0/24", "128.140.0.0/17", "128.199.0.0/16",
    "130.162.158.0/24", "131.0.72.0/22", "135.125.0.0/16",
    "135.181.0.0/16", "136.244.64.0/18", "136.244.87.0/24",
    "136.244.103.0/24", "136.244.111.0/24", "138.68.0.0/15",
    "138.201.0.0/16", "139.162.0.0/16", "139.180.198.0/24",
    "140.27.79.0/24", "140.82.57.0/24", "140.238.170.0/24",
    "140.238.174.0/24", "141.94.0.0/16", "141.11.194.0/24",
    "141.193.213.0/24", "142.44.128.0/17", "144.91.64.0/18",
    "144.202.0.0/16", "145.239.0.0/16", "146.19.22.0/24",
    "146.59.0.0/16", "147.75.0.0/16", "147.78.121.0/24",
    "147.78.140.0/24", "147.78.178.0/24", "147.185.161.0/24",
    "148.252.128.0/17", "149.28.0.0/16", "154.51.129.0/24",
    "154.51.160.0/24", "154.83.2.0/24", "154.83.22.0/24",
    "154.83.30.0/24", "154.84.14.0/24", "154.84.16.0/24",
    "154.84.20.0/24", "154.84.24.0/24", "154.84.26.0/24",
    "154.84.175.0/24", "154.85.8.0/24", "154.85.9.0/24",
    "154.85.99.0/24", "154.94.8.0/24", "154.219.2.0/24",
    "154.219.3.0/24", "155.138.128.0/17", "156.237.4.0/24",
    "156.238.14.0/24", "156.238.18.0/24", "156.239.152.0/24",
    "156.239.154.0/24", "157.90.0.0/16", "158.69.0.0/16",
    "159.65.0.0/16", "159.65.138.0/24", "159.89.0.0/16",
    "159.112.235.0/24", "159.246.55.0/24", "160.153.0.0/24",
    "161.35.0.0/16", "162.44.104.0/24", "162.251.82.0/24",
    "164.38.155.0/24", "164.90.0.0/16", "164.132.0.0/16",
    "165.22.0.0/16", "167.1.148.0/24", "167.1.150.0/24",
    "167.172.0.0/16", "167.224.32.0/24", "167.235.0.0/16",
    "167.235.68.0/24", "168.100.6.0/24", "168.119.0.0/16",
    "170.64.0.0/16", "170.114.45.0/24", "170.114.46.0/24",
    "170.114.52.0/24", "172.104.0.0/15", "172.83.72.0/24",
    "172.83.73.0/24", "172.83.76.0/24", "173.230.128.0/18",
    "173.255.192.0/18", "174.138.0.0/17", "176.9.0.0/18",
    "176.31.0.0/16", "176.126.206.0/24", "178.32.0.0/15",
    "185.16.110.0/24", "185.18.250.0/24", "185.38.135.0/24",
    "185.59.218.0/24", "185.109.21.0/24", "185.122.0.0/24",
    "185.133.35.0/24", "185.135.9.0/24", "185.146.173.0/24",
    "185.148.104.0/24", "185.148.105.0/24", "185.148.106.0/24",
    "185.148.107.0/24", "185.162.228.0/24", "185.162.229.0/24",
    "185.162.230.0/24", "185.162.231.0/24", "185.170.166.0/24",
    "185.173.35.0/24", "185.176.24.0/24", "185.176.26.0/24",
    "185.190.224.0/22", "185.193.28.0/24", "185.193.29.0/24",
    "185.193.30.0/24", "185.193.31.0/24", "185.201.139.0/24",
    "185.215.180.0/22", "185.217.120.0/22", "185.221.160.0/24",
    "185.238.228.0/24", "185.244.106.0/24", "185.25.48.0/22",
    "185.4.104.0/22", "188.42.88.0/24", "188.42.89.0/24",
    "188.244.122.0/24", "192.0.54.0/24", "192.0.63.0/24",
    "192.65.217.0/24", "192.99.0.0/17", "192.133.11.0/24",
    "192.155.80.0/20", "192.200.160.0/24", "193.9.49.0/24",
    "193.70.0.0/17", "193.29.56.0/22", "193.227.99.0/24",
    "194.36.55.0/24", "194.53.53.0/24", "194.76.18.0/24",
    "194.87.58.0/24", "194.87.59.0/24", "194.152.44.0/24",
    "194.163.128.0/17", "195.85.23.0/24", "195.85.59.0/24",
    "195.137.167.0/24", "195.201.0.0/16", "196.13.241.0/24",
    "196.207.45.0/24", "198.23.128.0/18", "198.62.62.0/24",
    "198.74.48.0/21", "198.98.48.0/20", "198.100.144.0/20",
    "199.27.128.0/24", "199.60.103.0/24", "199.195.248.0/22",
    "199.212.90.0/24", "203.13.32.0/24", "203.17.126.0/24",
    "203.22.223.0/24", "203.23.103.0/24", "203.23.104.0/24",
    "203.23.106.0/24", "203.24.102.0/24", "203.24.103.0/24",
    "203.24.108.0/24", "203.24.109.0/24", "203.28.8.0/24",
    "203.28.9.0/24", "203.29.52.0/24", "203.29.53.0/24",
    "203.29.54.0/24", "203.29.55.0/24", "203.30.188.0/24",
    "203.30.189.0/24", "203.30.190.0/24", "203.30.191.0/24",
    "203.32.120.0/24", "203.32.121.0/24", "203.34.28.0/24",
    "203.34.80.0/24", "205.185.112.0/20", "205.233.181.0/24",
    "206.189.0.0/16", "207.246.96.0/20", "209.99.0.0/18",
    "209.123.0.0/19", "212.129.0.0/18", "212.183.88.0/24",
    "213.239.192.0/18", "213.186.0.0/16", "216.24.57.0/24",
    "216.116.134.0/24", "216.128.128.0/17",
]
MMDB_FILE = "/usr/local/share/GeoLite2-Country.mmdb"



def _read_lines(path: str) -> list[str]:
    try:
        return [l.strip() for l in Path(path).read_text().splitlines()
                if l.strip() and not l.strip().startswith("#")]
    except (OSError, UnicodeDecodeError):
        return []


def _write(path: str, content: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(content)


def _try_lock(path: str) -> bool:
    try:
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
        try:
            os.write(fd, str(os.getpid()).encode())
        finally:
            os.close(fd)
        return True
    except FileExistsError:
        try:
            pid = int(Path(path).read_text().strip())
            os.kill(pid, 0)
            return False
        except (ValueError, ProcessLookupError, FileNotFoundError):
            try:
                Path(path).unlink(missing_ok=True)
            except OSError:
                return False
            return _try_lock(path)
        except (PermissionError, OSError):
            return False
    except (PermissionError, OSError):
        return False


def _lock_held(path: str) -> bool:
    """Read-only проверка lock-файла: существует ли живой PID."""
    try:
        raw = Path(path).read_text().strip()
    except (FileNotFoundError, PermissionError, OSError):
        return False
    try:
        pid = int(raw)
    except ValueError:
        return False
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _release_lock(path: str) -> None:
    Path(path).unlink(missing_ok=True)


# ── GeoIP ─────────────────────────────────────────────────────────

def _get_country(ip: str) -> str:
    if not os.path.isfile(MMDB_FILE):
        return "??"
    if not shell.run(["which", "mmdblookup"], check=False, capture=True).returncode == 0:
        return "??"
    r = shell.run(["mmdblookup", "--file", MMDB_FILE, "--ip", ip],
                  capture=True, check=False)
    m = re.search(r'"iso_code":\s+"([A-Z]{2})"', r.stdout or "")
    return m.group(1) if m else "??"


# ── Network ───────────────────────────────────────────────────────

def _check_ip_gcore(ip: str, timeout: int = 5) -> tuple[str, float, bool]:
    """HEAD https://gcore.com/ через IP: TLS-проверка, 200 и заголовок x-id-fe."""
    try:
        r = shell.run([
            "curl", "-sS", "-I", "-w", "\n%{http_code} %{time_connect}",
            "--max-time", str(timeout), "--connect-timeout", str(timeout),
            "--connect-to", f"gcore.com:443:{ip}:443",
            "https://gcore.com/",
        ], capture=True, check=False, timeout=timeout + 3)
        out = r.stdout or ""
        body, sep, tail = out.rpartition("\n")
        if not sep:
            body, tail = "", out
        parts = tail.strip().split()
        hc = parts[0] if parts else "000"
        ms = round(float(parts[1]) * 1000, 2) if len(parts) >= 2 and parts[1] != "0" else 9999
        rc = getattr(r, "returncode", 0)
        ok = (rc == 0 and hc == "200"
              and bool(re.search(r"^x-id-fe:", body, re.M | re.IGNORECASE)))
        return hc, ms, ok
    except Exception:
        return "000", 9999, False


def check_ip(ip: str, timeout: int = 5,
             prov: str | None = None) -> tuple[str, float, bool]:
    """curl via IP: Cloudflare trace или Gcore HEAD gcore.com (провайдер-aware).

    Returns (http_code, tcp_connect_ms, ok)."""
    if (prov or provider()) == "gcore":
        return _check_ip_gcore(ip, timeout)
    try:
        r = shell.run([
            "curl", "-s", "-w", "\n%{http_code} %{time_connect}",
            "--max-time", str(timeout), "--connect-timeout", str(timeout),
            "--connect-to", f"cloudflare.com:443:{ip}:443",
            "https://cloudflare.com/cdn-cgi/trace",
        ], capture=True, check=False, timeout=timeout + 3)
        out = r.stdout or ""
        body, sep, tail = out.rpartition("\n")
        if not sep:
            body, tail = "", out
        parts = tail.strip().split()
        hc = parts[0] if parts else "000"
        ms = round(float(parts[1]) * 1000, 2) if len(parts) >= 2 and parts[1] != "0" else 9999
        ok = "h=cloudflare.com" in body
        return hc, ms, ok
    except Exception:
        return "000", 9999, False


def check_domain_ip(ip: str, domain: str, path: str = "/",
                    timeout: int = 8) -> tuple[str, bool]:
    """Проверить домен через выбранный edge IP (TLS/SNI = domain)."""
    try:
        r = shell.run([
            "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
            "--max-time", str(timeout), "--connect-timeout", str(timeout),
            "--resolve", f"{domain}:443:{ip}",
            f"https://{domain}{path or '/'}",
        ], capture=True, check=False, timeout=timeout + 3)
        code = (r.stdout or "").strip()[:3]
        ok = (getattr(r, "returncode", 0) == 0 and code.isdigit()
              and 200 <= int(code) < 400)
        return code or "000", ok
    except Exception:
        return "000", False


HEAVY_PROBE_MIN_BYTES = 16384
HEAVY_PROBE_BUDGET_SEC = 60
HEAVY_PROBE_MAX_CANDIDATES = 6
HEAVY_CACHE_TTL = 3600


def _sub_probe_dir() -> str:
    return os.path.join(XRAY_DIR, "sub")


def _heavy_cache_file() -> str:
    return os.path.join(XRAY_DIR, "cdn_heavy_cache")


_SUB_HTML_NAME_RE = re.compile(r"[A-Za-z0-9_-]*_[A-Za-z0-9]+\.html")


def _heavy_probe_target() -> "tuple[str, int] | None":
    """Первый существующий HTML подписки: (url_path, порог байт)."""
    sub_dir = _sub_probe_dir()
    try:
        names = sorted(
            n for n in os.listdir(sub_dir)
            if _SUB_HTML_NAME_RE.fullmatch(n)
            and os.path.isfile(os.path.join(sub_dir, n)))
    except OSError:
        return None
    if not names:
        return None
    path = os.path.join(sub_dir, names[0])
    try:
        size = os.path.getsize(path)
    except OSError:
        return None
    if size <= 0:
        return None
    return f"/sub/{names[0]}", min(size, HEAVY_PROBE_MIN_BYTES)


def check_domain_payload(ip: str, domain: str, timeout: int = 15,
                          min_bytes: int = HEAVY_PROBE_MIN_BYTES,
                          path: str | None = None) -> "tuple[str, bool] | None":
    """Проверить крупный ответ origin через edge (HTML подписки).

    URL передаётся curl через --config - (stdin), чтобы токен не светился в
    argv. None — подписок нет, heavy-probe пропускается.
    """
    if path is None:
        target = _heavy_probe_target()
        if target is None:
            return None
        path, threshold = target
    else:
        threshold = int(min_bytes)
    url = f"https://{domain}{path}"
    url_cfg = (url.replace("\\", "\\\\")
               .replace('"', '\\"')
               .replace("\r", "").replace("\n", ""))
    cmd = [
        "curl", "-sS", "--http2", "-H", "Accept-Encoding: identity",
        "--resolve", f"{domain}:443:{ip}",
        "-o", "/dev/null", "-w", "%{http_code} %{size_download}",
        "--max-time", str(int(timeout)),
        "--connect-timeout", str(int(timeout)),
        "--config", "-",
    ]
    try:
        r = shell.run(cmd, capture=True, check=False,
                      timeout=int(timeout) + 3,
                      input=f'url = "{url_cfg}"\n')
    except Exception:
        return "000", False
    rc = getattr(r, "returncode", 1)
    out = (getattr(r, "stdout", "") or "").strip()
    parts = out.split()
    code = parts[0] if parts and parts[0].isdigit() else "000"
    try:
        size = int(float(parts[1])) if len(parts) >= 2 else 0
    except (TypeError, ValueError):
        size = 0
    ok = (rc == 0 and code.isdigit() and 200 <= int(code) < 400
          and size >= threshold)
    return code, ok


def _payload_failed(result) -> bool:
    """None = probe недоступен (не блокирует); tuple(code, ok)."""
    if result is None:
        return False
    if isinstance(result, tuple):
        return len(result) < 2 or not bool(result[1])
    return not bool(result)


def _heavy_probe_ok(ip: str, domain: str, *, attempts: int = 2,
                    timeout: int = 15) -> bool:
    """Подтвердить крупный ответ: N успешных проб подряд.

    None (подписок нет) не блокирует. Для нестабильных edge одна проба может
    случайно пройти; требуем подтверждение.
    """
    for _ in range(max(1, attempts)):
        hv = check_domain_payload(ip, domain, timeout=timeout)
        if hv is None:
            return True
        if _payload_failed(hv):
            return False
    return True


def _heavy_cache_get(ip: str) -> bool:
    now = time.time()
    try:
        lines = _read_lines(_heavy_cache_file())
    except Exception:
        return False
    for line in reversed(lines):
        parts = line.split()
        if len(parts) >= 2 and parts[0] == ip:
            try:
                ts = float(parts[1])
            except ValueError:
                return False
            return now - ts < HEAVY_CACHE_TTL
    return False


def _heavy_cache_put(ip: str) -> None:
    path = _heavy_cache_file()
    now = int(time.time())
    rows = []
    for line in _read_lines(path):
        parts = line.split()
        if len(parts) >= 2 and parts[0] != ip:
            rows.append(line)
    rows.append(f"{ip} {now}")
    try:
        _write(path, "\n".join(rows[-200:]) + "\n")
    except OSError:
        pass


def _wait_local_port(port: int, proc, timeout: float = 1.5) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if proc is not None and proc.poll() is not None:
                return False
        except Exception:
            pass
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.2)
                if sock.connect_ex(("127.0.0.1", port)) == 0:
                    return True
        except OSError:
            pass
        time.sleep(0.05)
    return False


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _stop_probe_process(proc) -> None:
    if proc is None:
        return
    try:
        proc.terminate()
    except Exception:
        pass
    try:
        proc.wait(timeout=2)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass


def _cleanup_stale_probe_files(max_age: int = 3600) -> None:
    """Удалить оставшиеся от SIGKILL временные конфиги xray-probe."""
    try:
        now = time.time()
        for p in Path(tempfile.gettempdir()).glob("vwn-xhttp-probe-*.json"):
            try:
                if now - p.stat().st_mtime >= max_age:
                    p.unlink()
            except OSError:
                pass
    except Exception:
        pass


def check_xhttp_ip(ip: str, timeout: int = 8) -> "bool | None":
    """Функциональная проверка Gcore edge IP для XHTTP packet-up.

    Запускает временный xray-клиент (socks → VLESS+XHTTP+TLS packet-up через
    IP с SNI/Host=GCORE_DOMAIN) и curl через socks. None — probe недоступен
    (нет xray/пользователей/xray-пути/GCORE_DOMAIN/curl), не блокирует выбор.
    """
    xray_bin = config.XRAY_BIN or ""
    if not xray_bin or not os.path.isfile(xray_bin) or not os.access(
            xray_bin, os.X_OK):
        return None
    if shutil.which("curl") is None:
        return None
    xhttp_path = (config.vwn_conf_get("XHTTP_PATH") or "").strip()
    domain = gcore_domain()
    if not xhttp_path or not domain:
        return None
    try:
        from vwn.modules.sub import get_disabled_protocols
        if "xhttp" in get_disabled_protocols():
            return None
    except Exception:
        pass
    try:
        from vwn.modules import users as _users
        users_list = _users.list_users()
    except Exception:
        return None
    uuid_val = ""
    for u in users_list:
        cand = str(u.get("uuid") or "").strip()
        if cand:
            uuid_val = cand
            break
    if not uuid_val:
        return None
    enc = (config.vwn_conf_get("VLESS_ENCRYPTION") or "none").strip() or "none"
    port = _free_loopback_port()
    client_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {"udp": False},
        }],
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "address": ip,
                "port": 443,
                "id": uuid_val,
                "encryption": enc,
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": domain,
                    "alpn": ["h2"],
                    "fingerprint": "chrome",
                    "allowInsecure": False,
                },
                "xhttpSettings": {
                    "path": xhttp_path,
                    "host": domain,
                    "mode": "packet-up",
                    "extra": {
                        "xPaddingBytes": "100-1000",
                        "noGRPCHeader": True,
                    },
                },
            },
        }],
    }
    tmp_path = None
    proc = None
    _cleanup_stale_probe_files()
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="vwn-xhttp-probe-",
                                        suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(client_cfg, fh)
        try:
            proc = subprocess.Popen(
                [xray_bin, "run", "-c", tmp_path],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as exc:
            logging.getLogger(__name__).warning(
                "xhttp probe: не удалось запустить xray: %s", exc)
            return None
        if not _wait_local_port(port, proc, timeout=1.5):
            logging.getLogger(__name__).warning(
                "xhttp probe: локальный xray-клиент не поднялся "
                "(probe пропущен)")
            return None
        # xray уже прочитал конфиг и слушает порт — файл больше не нужен.
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        tmp_path = None
        try:
            r = shell.run([
                "curl", "-sS", "--max-time", str(timeout),
                "--socks5-hostname", f"127.0.0.1:{port}",
                "-o", "/dev/null", "-w", "%{http_code}",
                "https://example.com/",
            ], capture=True, check=False, timeout=int(timeout) + 3)
        except Exception:
            return False
        code = (getattr(r, "stdout", "") or "").strip()
        rc = getattr(r, "returncode", 1)
        return bool(rc == 0 and code.isdigit() and 200 <= int(code) < 400)
    finally:
        _stop_probe_process(proc)
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _ip_ok_for_provider(ip: str, timeout: int | None = None,
                        check_xhttp: bool = True) -> bool:
    if provider() != "gcore":
        return True
    dom = gcore_domain()
    if not dom:
        return True
    to = timeout or _conf_int("CDN_CHECK_TIMEOUT", 5)
    if not check_domain_ip(ip, dom, timeout=to)[1]:
        return False
    if check_xhttp:
        probe = check_xhttp_ip(ip)
        if probe is False:
            return False
    return True


def ping(ip: str, timeout: int = 3, prov: str | None = None) -> float:
    hc, ms, ok = check_ip(ip, timeout, prov=prov)
    return ms if hc == "200" and ok and ms < 9999 else 9999


def ping_with_country(ip: str, timeout: int = 3) -> tuple[float, str]:
    ms = ping(ip, timeout)
    return (ms, _get_country(ip)) if ms < 9999 else (9999, "??")


def resolve_domain(domain: str, timeout: int = 5) -> list[str]:
    ips: set[str] = set()
    try:
        for _, _, _, _, sa in socket.getaddrinfo(domain, None, socket.AF_INET):
            ips.add(sa[0])
    except Exception:
        pass
    if not ips:
        r = shell.run(["dig", "+short", "A", domain], capture=True, check=False,
                      timeout=timeout)
        if r.returncode == 0:
            for line in (r.stdout or "").splitlines():
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", line.strip()):
                    ips.add(line.strip())
    return sorted(ips)


# ── IP sources ────────────────────────────────────────────────────

def _random_ip_from_cidr(cidr: str) -> str:
    net = ipaddress.IPv4Network(cidr, strict=False)
    num = net.num_addresses
    if num <= 2:
        return str(net.network_address + secrets.randbelow(num))
    return str(net.network_address + 1 + secrets.randbelow(num - 2))


def _generate_sample(count: int) -> list[str]:
    ips: set[str] = set()
    attempts = 0
    while len(ips) < count and attempts < count * 10:
        attempts += 1
        cidr = random.choice(EMBEDDED_RANGES)
        try:
            ip = _random_ip_from_cidr(cidr)
            ips.add(ip)
        except Exception:
            pass
    result = list(ips)
    random.shuffle(result)
    return result


_GCORE_API_HOST = "api.gcore.com"
_GCORE_IPLIST_PATH = "/cdn/public-ip-list"
_GCORE_DOH_URLS = (
    ("https://cloudflare-dns.com/dns-query?name=api.gcore.com&type=A",
     {"accept": "application/dns-json", "User-Agent": "vwnpy"}),
    ("https://dns.google/resolve?name=api.gcore.com&type=A",
     {"User-Agent": "vwnpy"}),
)


def _parse_gcore_ip_list(data) -> list[str]:
    """Разобрать ответ public-ip-list: только IPv4, /32 и мусор отбрасываются."""
    raw = data.get("addresses") if isinstance(data, dict) else None
    if not isinstance(raw, list):
        return []
    result: set[str] = set()
    for item in raw:
        s = str(item).strip()
        if s.endswith("/32"):
            s = s[:-3]
        try:
            ipaddress.IPv4Address(s)
        except ValueError:
            continue
        result.add(s)
    return sorted(result)


def _http_get_json(url: str, headers: dict | None = None,
                   timeout: float = 9.0):
    import urllib.request

    hdrs = dict(headers or {})
    hdrs.setdefault("User-Agent", "vwnpy")
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _gcore_doh_ips() -> list[str]:
    """A-записи api.gcore.com через Cloudflare DoH, fallback Google DoH."""
    ips: list[str] = []
    for url, headers in _GCORE_DOH_URLS:
        try:
            data = _http_get_json(url, headers=headers, timeout=6.0)
        except Exception as exc:
            logging.getLogger(__name__).warning(
                "Gcore DoH %s недоступен: %s", url, exc)
            continue
        for ans in (data.get("Answer") or []) if isinstance(data, dict) else []:
            if not isinstance(ans, dict) or str(ans.get("type")) != "1":
                continue
            ip = str(ans.get("data", "")).strip()
            try:
                ipaddress.IPv4Address(ip)
            except ValueError:
                continue
            if ip not in ips:
                ips.append(ip)
        if ips:
            break
    return ips


def _fetch_gcore_ip_list_via_curl(ip: str, timeout: float = 15.0
                                  ) -> list[str]:
    r = shell.run([
        "curl", "-fsS", "--max-time", str(int(timeout)),
        "--connect-timeout", str(min(8, int(timeout))),
        "--resolve", f"{_GCORE_API_HOST}:443:{ip}",
        f"https://{_GCORE_API_HOST}{_GCORE_IPLIST_PATH}",
    ], capture=True, check=False, timeout=int(timeout) + 3)
    if getattr(r, "returncode", 1) != 0:
        raise RuntimeError(f"curl exit={getattr(r, 'returncode', '?')}")
    data = json.loads((r.stdout or "").strip())
    return _parse_gcore_ip_list(data)


def _fetch_gcore_ips() -> list[str]:
    """Скачать список edge-IP Gcore: прямой запрос → DoH+curl --resolve."""
    errors: list[str] = []
    try:
        data = _http_get_json(
            f"https://{_GCORE_API_HOST}{_GCORE_IPLIST_PATH}", timeout=9.0)
        ips = _parse_gcore_ip_list(data)
        if ips:
            return ips
        errors.append("direct: пустой список")
    except Exception as exc:
        errors.append(f"direct: {exc}")
    doh_ips = _gcore_doh_ips()
    if not doh_ips:
        errors.append("DoH: нет A-записей")
    for ip in doh_ips:
        try:
            ips = _fetch_gcore_ip_list_via_curl(ip)
            if ips:
                return ips
            errors.append(f"{ip}: пустой список")
        except Exception as exc:
            errors.append(f"{ip}: {exc}")
    raise RuntimeError("Gcore public-ip-list: " + "; ".join(errors))


def gcore_ips(refresh: bool = False) -> list[str]:
    """Список Gcore IP с кэшем cdn_gcore_ips.txt и fallback на кэш."""
    path = _gcore_ips_file()
    cached = _read_lines(path)
    fresh = False
    try:
        fresh = (not refresh and os.path.isfile(path)
                 and time.time() - os.path.getmtime(path) < GCORE_IPLIST_TTL)
    except OSError:
        fresh = False
    if cached and fresh:
        return cached
    try:
        ips = _fetch_gcore_ips()
    except Exception as exc:
        logging.getLogger(__name__).warning(
            "Gcore public-ip-list недоступен: %s", exc)
        return cached
    if ips:
        _write(path, "\n".join(ips) + "\n")
        return ips
    return cached


def _generate_gcore_sample(count: int) -> list[str]:
    ips = gcore_ips()
    if not ips:
        return []
    if len(ips) <= count:
        result = list(ips)
        random.shuffle(result)
        return result
    return random.sample(ips, count)


def _collect_candidates(mode: str, prov: str | None = None) -> list[str]:
    ips: list[str] = []
    found = _provider_found_file(prov)
    if mode == "auto_resolve":
        for d in _read_lines(DOMAINS_FILE):
            ips.extend(resolve_domain(d))
    elif mode == "auto_list":
        ips = [l.split()[0] for l in _read_lines(IPS_FILE) if l.split()]
    elif mode in ("auto_scan", "auto_list_found"):
        ips = [l.split()[0] for l in _read_lines(found) if l.split()]
    elif mode == "auto_list_both":
        ips1 = [l.split()[0] for l in _read_lines(IPS_FILE) if l.split()]
        ips2 = [l.split()[0] for l in _read_lines(found) if l.split()]
        ips = ips1 + ips2
    else:
        return []
    bl = set(_read_lines(BLACKLIST_FILE))
    return sorted(set(ip for ip in ips if ip and ip not in bl))


# ── Best IP finder ────────────────────────────────────────────────

def _scan_best(candidates: list[str], cur_ip: str = "",
               timeout: int = 3, workers: int = 40,
               prov: str | None = None) -> tuple[str, float, float] | None:
    """Parallel ping all candidates + cur_ip. Returns (best_ip, best_ms, cur_ms)."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    all_ips = list(candidates)
    if cur_ip and cur_ip not in all_ips:
        all_ips.append(cur_ip)
    results: dict[str, float] = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        fut = {ex.submit(ping, ip, timeout, prov): ip for ip in all_ips}
        for f in as_completed(fut):
            ip = fut[f]
            try:
                results[ip] = f.result(timeout=timeout + 2)
            except Exception:
                results[ip] = 9999
    cur_ms = results.get(cur_ip, 9999) if cur_ip else 9999
    cand = sorted([(ms, ip) for ip, ms in results.items()
                   if ip != cur_ip and 0 < ms < 9999])
    if not cand:
        return None
    return cand[0][1], cand[0][0], cur_ms


def find_best(mode: str, cur_ip: str = "", prov: str | None = None) -> str | None:
    candidates = _collect_candidates(mode, prov)
    if not candidates:
        return None
    result = _scan_best(candidates, cur_ip, prov=prov)
    return result[0] if result else None


def find_best_for_domain(mode: str, domain: str, cur_ip: str = "",
                         timeout: int | None = None,
                         workers: int | None = None,
                         prov: str | None = None) -> str | None:
    """Лучший IP, проверенный на реальном домене (для Gcore edge)."""
    candidates = _collect_candidates(mode, prov)
    if not candidates:
        return None
    to = timeout or _conf_int("CDN_SCAN_TIMEOUT", 3)
    wk = workers or _conf_int("CDN_SCAN_PARALLEL", 40)
    from concurrent.futures import ThreadPoolExecutor, as_completed
    all_ips = list(candidates)
    if cur_ip and cur_ip not in all_ips:
        all_ips.append(cur_ip)
    scores: dict[str, float] = {}
    with ThreadPoolExecutor(max_workers=wk) as ex:
        fut = {ex.submit(ping, ip, to, prov): ip for ip in all_ips}
        for f in as_completed(fut):
            ip = fut[f]
            try:
                scores[ip] = f.result(timeout=to + 2)
            except Exception:
                scores[ip] = 9999
    ordered = sorted((ms, ip) for ip, ms in scores.items()
                     if ip != cur_ip and 0 < ms < 9999)
    heavy_checked = 0
    budget = _conf_int("CDN_HEAVY_BUDGET", HEAVY_PROBE_BUDGET_SEC)
    deadline = time.monotonic() + budget
    check_heavy = (prov or provider()) == "gcore"
    for idx, (_ms, ip) in enumerate(ordered):
        if idx >= 20:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if not check_domain_ip(
                ip, domain,
                timeout=max(1, min(to + 3, int(remaining))))[1]:
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        probe = check_xhttp_ip(
            ip, timeout=max(1, min(8, int(remaining))))
        if probe is False:
            continue
        if check_heavy and not _heavy_cache_get(ip):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if heavy_checked >= HEAVY_PROBE_MAX_CANDIDATES:
                continue
            if not _heavy_probe_ok(
                    ip, domain,
                    timeout=max(1, min(15, int(remaining)))):
                heavy_checked += 1
                continue
            heavy_checked += 1
            _heavy_cache_put(ip)
        return ip
    return None


def read_top_files() -> "tuple[list[str], set[str]] | None":
    """Прочитать FOUND_FILE/BLACKLIST_FILE один раз (None при ошибке чтения)."""
    try:
        return _read_lines(_provider_found_file()), set(_read_lines(BLACKLIST_FILE))
    except (OSError, UnicodeDecodeError):
        return None


def top_ips(current: str, count: int | None = None,
            files: "tuple[list[str], set[str]] | None" = None) -> list[str]:
    """IPv4 для доп. ссылок/прокси: current первым, затем быстрые IP из FOUND_FILE."""
    current = (current or "").strip()
    if not current:
        return []
    try:
        addr = ipaddress.ip_address(current)
    except ValueError:
        return [current]
    if not isinstance(addr, ipaddress.IPv4Address):
        return [current]
    if count is None:
        count = _conf_int("CDN_TOP_COUNT", 1)
    count = min(max(count, 1), 10)
    if count <= 1:
        return [current]
    if files is None:
        files = read_top_files()
    if files is None:
        return [current]
    found, blacklist = files
    result = [current]
    seen = {current}
    for line in found:
        if len(result) >= count:
            break
        parts = line.split()
        if not parts:
            continue
        ip = parts[0]
        if ip in seen or ip in blacklist:
            continue
        try:
            cand = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not isinstance(cand, ipaddress.IPv4Address):
            continue
        if (provider() == "gcore"
                and not _ip_ok_for_provider(ip, check_xhttp=False)):
            continue
        seen.add(ip)
        result.append(ip)
    return result


def _rebuild_after_scan() -> None:
    """Пересобрать подписки после скана, если включён CDN и нужно >1 IP."""
    try:
        cur = Path(_connect_host_file()).read_text().strip()
    except (OSError, UnicodeDecodeError):
        return
    domain = config.vwn_conf_get("DOMAIN") or ""
    if not cur or cur == domain:
        return
    try:
        addr = ipaddress.ip_address(cur)
    except ValueError:
        return
    if not isinstance(addr, ipaddress.IPv4Address):
        return
    if _conf_int("CDN_TOP_COUNT", 1) <= 1:
        return
    from vwn.modules.sub import rebuild_all_sub_files
    rebuild_all_sub_files()


# ── Apply IP ──────────────────────────────────────────────────────

def _sync_gcore_dns(ip: str) -> bool:
    """Best-effort reconcile apex A с connect_host (guards в gcore_cdn)."""
    if provider() != "gcore":
        return False
    try:
        from vwn.modules import gcore_cdn
        return bool(gcore_cdn.sync_dns_for_ip(ip))
    except Exception as exc:
        logging.getLogger(__name__).warning("Gcore DNS sync: %s", exc)
        return False


def apply_ip(ip: str) -> bool:
    if not ip:
        return False
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        try:
            validate_domain(ip)
        except ValueError:
            return False
    cur = ""
    try:
        cur = Path(_connect_host_file()).read_text().strip()
    except FileNotFoundError:
        pass
    if ip == cur:
        _sync_gcore_dns(ip)
        return True
    _write(_connect_host_file(), ip + "\n")
    _write(ACTIVE_IP_FILE, ip + "\n")
    for f in [BETTER_COUNT_FILE, f"{BETTER_COUNT_FILE}.ip"]:
        Path(f).unlink(missing_ok=True)
    from vwn.modules.sub import rebuild_all_sub_files
    rebuild_all_sub_files()
    shell.run(["logger", "-t", "vwn-cdn", f"CDN IP: {cur or 'none'} -> {ip}"], check=False)
    _sync_gcore_dns(ip)
    return True


# ── Scanner ───────────────────────────────────────────────────────

def _scan_and_save(count: int = 200, workers: int = 40, timeout: int = 3,
                   progress_cb=None, prov: str | None = None
                   ) -> list[tuple[float, str, str]]:
    """Generate random sample, scan, return sorted (ms, ip, country) list (50+)."""
    active_prov = prov or provider()
    if active_prov == "gcore":
        sample = _generate_gcore_sample(count)
    else:
        sample = _generate_sample(count)
    if not sample:
        return []

    from concurrent.futures import ThreadPoolExecutor
    results: list[tuple[float, str, str]] = []
    lock = threading.Lock()
    done = 0

    def _work(ip: str) -> None:
        nonlocal done
        if active_prov == "gcore":
            hc, ms, ok = check_ip(ip, timeout, prov="gcore")
            if hc == "200" and ok and ms < 9999:
                ms, cc = ms, _get_country(ip)
            else:
                ms, cc = 9999, "??"
        else:
            ms, cc = ping_with_country(ip, timeout)
        with lock:
            done += 1
            if ms < 9999:
                results.append((ms, ip, cc))
            if progress_cb and done % 20 == 0:
                progress_cb(done, len(sample), len(results))

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = [ex.submit(_work, ip) for ip in sample]
        for fut in futures:
            try:
                fut.result()
            except Exception as exc:
                logging.getLogger(__name__).warning(
                    "CDN scan worker failed: %s", exc)

    results.sort(key=lambda x: x[0])
    return results


def scan(foreground: bool = False, count: int | None = None,
         workers: int | None = None, timeout: int | None = None,
         provider_name: str | None = None) -> int:
    active_prov = provider_name or provider()
    count = count or _conf_int("CDN_AUTOSCAN_COUNT", 200)
    workers = workers or _conf_int("CDN_SCAN_PARALLEL", 40)
    timeout = timeout or _conf_int("CDN_SCAN_TIMEOUT", 3)
    if not foreground:
        return _scan_bg(count, workers, timeout, active_prov)

    def _progress(done: int, total: int, found: int) -> None:
        print(f"\r  Scanned: {done}/{total} | Found: {found}      ", end="", flush=True)

    print("  Scanning...")
    results = _scan_and_save(count, workers, timeout,
                             progress_cb=_progress, prov=active_prov)
    print()
    if not results:
        print("  No working IPs found")
        return 1

    lines = [f"{ip:<20} {ms:<6} {cc}" for ms, ip, cc in results]
    found_file = _provider_found_file(active_prov)
    _write(found_file, "\n".join(lines) + "\n")
    print(f"  Saved {len(results)} IPs to {found_file}")
    print(f"  Best: {results[0][1]} ({results[0][0]}ms, {results[0][2]})")
    if active_prov == provider():
        _rebuild_after_scan()
    return 0


def _scan_bg(count: int, workers: int, timeout: int,
             prov: str | None = None) -> int:
    active_prov = prov or provider()
    if not _try_lock(SCAN_LOCK):
        return 1

    def _bg() -> None:
        results = []
        try:
            results = _scan_and_save(count, workers, timeout, prov=active_prov)
            if results:
                lines = [f"{ip:<20} {ms:<6} {cc}" for ms, ip, cc in results]
                _write(_provider_found_file(active_prov),
                       "\n".join(lines) + "\n")
        finally:
            _release_lock(SCAN_LOCK)
        if results and active_prov == provider():
            _rebuild_after_scan()

    t = threading.Thread(target=_bg, daemon=True)
    t.start()
    return 0


def scan_status() -> dict:
    return {"running": _lock_held(SCAN_LOCK)}


def scan_stop() -> None:
    Path(SCAN_LOCK).unlink(missing_ok=True)


# ── Watchdog ──────────────────────────────────────────────────────

def watch() -> int:
    if not _try_lock(WATCH_LOCK):
        return 0
    try:
        mode = config.vwn_conf_get("CDN_MODE") or ""
        if not mode or not mode.startswith("auto_"):
            return 0
        domain = config.vwn_conf_get("DOMAIN") or ""
        if not domain:
            return 0

        cur = ""
        try:
            cur = Path(_connect_host_file()).read_text().strip()
        except FileNotFoundError:
            pass

        if not cur:
            best = find_best_valid(mode)
            if best:
                apply_ip(best)
            return 0

        cur_ms = ping(cur, _conf_int("CDN_CHECK_TIMEOUT", 5))
        if cur_ms < 9999 and cur in set(_read_lines(BLACKLIST_FILE)):
            cur_ms = 9999
        if cur_ms < 9999 and not _ip_ok_for_provider(cur):
            cur_ms = 9999
        if cur_ms < 9999 and provider() == "gcore":
            dom = gcore_domain()
            if dom and not _heavy_probe_ok(cur, dom):
                cur_ms = 9999
        _write(PING_CACHE, f"{cur_ms}\n")

        if cur_ms >= 9999:
            if provider() == "gcore":
                dom = gcore_domain()
                best = (find_best_for_domain(mode, dom, cur_ip=cur)
                        if dom else None)
            else:
                best = find_best(mode, cur)
            if best:
                apply_ip(best)
            return 0

        _sync_gcore_dns(cur)
        if provider() == "gcore":
            # Pinned edge: не гонимся за миллисекундами ping (это давало
            # переключение на нестабильный edge); замена только при сбое.
            return 0

        candidates = _collect_candidates(mode)
        if not candidates:
            return 0

        to = _conf_int("CDN_SCAN_TIMEOUT", 3)
        workers = _conf_int("CDN_SCAN_PARALLEL", 40)
        result = _scan_best(candidates, cur, timeout=to, workers=workers)
        if not result:
            return 0

        best_ip, best_ms, cms = result
        if best_ip == cur or cms >= 9999:
            return 0

        gain = cms - best_ms
        threshold = _conf_int("CDN_PING_THRESHOLD_MS", 5)
        if gain < threshold:
            return 0

        cnt = 0
        try:
            cnt = int(Path(BETTER_COUNT_FILE).read_text().strip())
        except (ValueError, FileNotFoundError):
            pass
        saved = ""
        try:
            saved = Path(f"{BETTER_COUNT_FILE}.ip").read_text().strip()
        except FileNotFoundError:
            pass

        if saved != best_ip:
            cnt = 0
        cnt += 1
        _write(BETTER_COUNT_FILE, f"{cnt}\n")
        _write(f"{BETTER_COUNT_FILE}.ip", f"{best_ip}\n")

        confirm = _conf_int("CDN_PING_CONFIRM_COUNT", 2)
        if cnt >= confirm and _ip_ok_for_provider(best_ip):
            if provider() == "gcore":
                dom = gcore_domain()
                if dom and not _heavy_probe_ok(best_ip, dom):
                    return 0
            apply_ip(best_ip)
        return 0
    finally:
        _release_lock(WATCH_LOCK)


# ── Watcher systemd ───────────────────────────────────────────────

_ECN_SYSCTL_FILE = "/etc/sysctl.d/99-vwn-cdn-ecn.conf"


def ensure_cdn_ecn_disabled(force: bool = False) -> None:
    """Отключить ECN на сервере (обход потерь с частью CDN edge).

    ECN-согласование на пути к отдельным edge Cloudflare/Gcore приводило к
    stall крупных ответов (retrans/RTO). 0 — безопасный откат; пишем
    sysctl.d для сохранения после перезагрузки. Ошибки не фатальны.
    """
    log = logging.getLogger(__name__)
    try:
        from pathlib import Path as _Path
        r = shell.run(["sysctl", "-w", "net.ipv4.tcp_ecn=0"], check=False)
        rc = getattr(r, "returncode", 0)
        if rc not in (0, None):
            log.warning("sysctl -w net.ipv4.tcp_ecn=0: код %s", rc)
        p = _Path(_ECN_SYSCTL_FILE)
        want = "net.ipv4.tcp_ecn = 0\n"
        try:
            current = p.read_text(encoding="utf-8") if p.is_file() else None
        except OSError:
            current = None
        if force or current != want:
            try:
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(want, encoding="utf-8")
            except OSError as exc:
                log.warning("не удалось сохранить %s: %s", p, exc)
    except Exception as exc:
        log.warning("не удалось отключить tcp_ecn: %s", exc)


def install_watcher() -> None:
    service = (
        "[Unit]\nDescription=VWN CDN watch\n"
        "After=network-online.target\nWants=network-online.target\n\n"
        "[Service]\nType=oneshot\n"
        "ExecStart=/usr/local/bin/vwn cdn-watch\n"
        "TimeoutStartSec=120\nKillMode=control-group\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )
    timer = (
        "[Unit]\nDescription=VWN CDN timer\n\n"
        "[Timer]\nOnBootSec=60\nOnUnitActiveSec=300\n"
        "AccuracySec=10\nPersistent=false\n\n"
        "[Install]\nWantedBy=timers.target\n"
    )
    _write("/etc/systemd/system/vwn-cdn-watch.service", service)
    _write("/etc/systemd/system/vwn-cdn-watch.timer", timer)
    if provider() == "gcore":
        ensure_cdn_ecn_disabled()
    shell.run(["systemctl", "daemon-reload"], check=False)
    shell.run(["systemctl", "enable", "--now", "vwn-cdn-watch.timer"], check=False)


def remove_watcher() -> None:
    shell.run(["systemctl", "disable", "--now", "vwn-cdn-watch.timer"], check=False)
    for f in ["/etc/systemd/system/vwn-cdn-watch.service",
              "/etc/systemd/system/vwn-cdn-watch.timer"]:
        Path(f).unlink(missing_ok=True)
    shell.run(["systemctl", "daemon-reload"], check=False)


def watcher_active() -> bool:
    return shell.service_active("vwn-cdn-watch.timer")


# ── Provider management ───────────────────────────────────────────

def set_provider(new_provider: str) -> None:
    """Сменить CDN-провайдера (низкоуровнево: вызывать из мастера/возврата).

    Перерисовывает nginx (checked/rollback), перезагружает его, сбрасывает
    connect_host/ping-кэш и пересобирает подписки. Для mihomo — refresh
    конфигов/nginx. Сохранённые XHTTP_MODE/XHTTP_CDN_MODE не мутирует.
    При любой ошибке (включая rebuild подписок) — полный откат.
    """
    if new_provider not in PROVIDERS:
        raise ValueError(f"Неизвестный CDN-провайдер: {new_provider!r}")
    old = provider()
    if old == new_provider:
        return
    reset_files = [_connect_host_file(), ACTIVE_IP_FILE, PING_CACHE,
                   BETTER_COUNT_FILE, f"{BETTER_COUNT_FILE}.ip"]
    saved: dict[str, bytes] = {}
    for f in reset_files:
        try:
            saved[f] = Path(f).read_bytes()
        except OSError:
            pass
    prev_host = ""
    try:
        prev_host = Path(_connect_host_file()).read_text().strip()
    except (OSError, UnicodeDecodeError):
        prev_host = ""

    def _render() -> None:
        if config.core_name() == "mihomo":
            from vwn.cores import registry
            registry.get_core("mihomo").refresh(restart=False)
            shell.run(["nginx", "-t"], check=True, capture=True, timeout=15)
        else:
            from vwn.modules import xray as _xray
            _xray._re_render_nginx_checked()

    def _restore_files() -> None:
        for f in reset_files:
            try:
                if f in saved:
                    _write_bytes_safe(f, saved[f])
                else:
                    Path(f).unlink(missing_ok=True)
            except OSError:
                pass

    config.vwn_conf_set("CDN_PROVIDER", new_provider)
    subs_touched = False
    try:
        _render()
        shell.run(["systemctl", "reload", "nginx"], check=False)
        for f in reset_files:
            Path(f).unlink(missing_ok=True)
        from vwn.modules.sub import rebuild_all_sub_files
        subs_touched = True
        rebuild_all_sub_files()
    except Exception:
        config.vwn_conf_set("CDN_PROVIDER", old)
        _restore_files()
        try:
            _render()
            shell.run(["systemctl", "reload", "nginx"], check=False)
            if subs_touched:
                from vwn.modules.sub import rebuild_all_sub_files
                rebuild_all_sub_files()
        except Exception as exc:
            logging.getLogger(__name__).warning(
                "не удалось откатить nginx/подписки после смены провайдера: %s",
                exc)
        raise
    if old == "cloudflare" and new_provider == "gcore":
        ensure_cdn_ecn_disabled()
    if old == "cloudflare" and new_provider == "gcore" and prev_host:
        try:
            from vwn.modules import gcore_cdn
            st = gcore_cdn.load_state()
            st["prev_connect_host"] = prev_host
            gcore_cdn.save_state(st)
        except Exception as exc:
            logging.getLogger(__name__).warning(
                "не удалось сохранить prev_connect_host: %s", exc)


def _write_bytes_safe(path: str, data: bytes) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    tmp = path + ".tmp"
    Path(tmp).write_bytes(data)
    os.replace(tmp, path)


def find_best_valid(mode: str, cur_ip: str = "") -> str | None:
    """Лучший IP с проверкой домена для активного провайдера."""
    if provider() == "gcore":
        dom = gcore_domain()
        if not dom:
            return None
        return find_best_for_domain(mode, dom, cur_ip=cur_ip)
    return find_best(mode, cur_ip)


# ── Mode management ───────────────────────────────────────────────

def set_mode(new_mode: str) -> None:
    config.vwn_conf_set("CDN_MODE", new_mode)
    if new_mode.startswith("auto_"):
        install_watcher()
        # сразу применить лучший IP из кэша, если есть (для gcore — с проверкой домена)
        try:
            has_host = bool(Path(_connect_host_file()).read_text().strip())
        except OSError:
            has_host = False
        if not has_host:
            best = find_best_valid(new_mode)
            if best:
                apply_ip(best)
    else:
        remove_watcher()
    if new_mode == "off":
        if (config.vwn_conf_get("XHTTP_DIRECT") or "on").lower() == "off":
            config.vwn_conf_set("XHTTP_DIRECT", "on")
            print("  XHTTP direct снова включён (CDN выключен)")
        for f in [_connect_host_file(), ACTIVE_IP_FILE, BETTER_COUNT_FILE,
                  f"{BETTER_COUNT_FILE}.ip"]:
            Path(f).unlink(missing_ok=True)
        from vwn.modules.sub import rebuild_all_sub_files
        rebuild_all_sub_files()


# ── Status ────────────────────────────────────────────────────────

def status(watcher: "bool | None" = None) -> dict:
    mode = config.vwn_conf_get("CDN_MODE") or "off"
    cur = ""
    try:
        cur = Path(_connect_host_file()).read_text().strip()
    except FileNotFoundError:
        pass
    cached_ping = ""
    if cur and os.path.isfile(PING_CACHE):
        try:
            age = time.time() - os.path.getmtime(PING_CACHE)
            if age < 300:
                cached_ping = Path(PING_CACHE).read_text().strip()
        except Exception:
            pass
    if watcher is None:
        watcher = watcher_active()
    return {
        "mode": mode,
        "ip": cur,
        "ping_ms": cached_ping,
        "watcher": watcher,
        "provider": provider(),
        "found_count": len(_read_lines(_provider_found_file())),
    }


# ── Blacklist ─────────────────────────────────────────────────────

def blacklist_add(ip: str) -> None:
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise ValueError(f"Invalid IP: {ip!r}")
    with open(BLACKLIST_FILE, "a") as f:
        f.write(ip + "\n")


def blacklist_list() -> list[str]:
    return _read_lines(BLACKLIST_FILE)


def blacklist_clear() -> None:
    Path(BLACKLIST_FILE).unlink(missing_ok=True)


# ── Domains list ──────────────────────────────────────────────────

def domains_list() -> list[str]:
    return _read_lines(DOMAINS_FILE)


def domains_add(domain: str) -> None:
    validate_domain(domain)
    lines = _read_lines(DOMAINS_FILE)
    lines.append(domain)
    lines = sorted(set(lines))
    _write(DOMAINS_FILE, "\n".join(lines) + "\n")


def domains_remove(index: int) -> None:
    lines = _read_lines(DOMAINS_FILE)
    if 0 <= index < len(lines):
        lines.pop(index)
        _write(DOMAINS_FILE, "\n".join(lines) + "\n" if lines else "")


# ── Init ──────────────────────────────────────────────────────────

def init_sources() -> None:
    if not os.path.isfile(DOMAINS_FILE):
        _write(DOMAINS_FILE, "# Domains for resolution\n"
               "bestproxy.onecf.eu.org\nworkers.cloudflare.cyou\n")
    if not os.path.isfile(IPS_FILE):
        _write(IPS_FILE, "# Manual IP list\n")
    if not os.path.isfile(FOUND_FILE):
        _write(FOUND_FILE, "# Found by scanner: IP, ms, country\n")
