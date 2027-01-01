import ipaddress
import json
import os
import re
import socket
import tempfile
import time

from vwn.core import config, shell, system
from vwn.core.atomic import write_atomic
from vwn.core.color import console
from vwn.core.validate import validate_domain
from vwn.modules import _countries
from vwn.modules._outbound import add_outbound, remove_outbound

PORT = 40003
CONTROL_PORT = 40004
TAG = "tor"
CONFIG = "/etc/tor/torrc"
COOKIE_FILE = "/var/lib/tor/control_auth_cookie"
GEOIP_FILE = "/usr/share/tor/geoip"
ONIONOO_URL = ("https://onionoo.torproject.org/details?"
               "type=relay&flag=Exit&running=true&fields=country,flags")
ONIONOO_MAX_SIZE = 8 * 1024 * 1024
COOKIE_FILES = (COOKIE_FILE, "/run/tor/control.authcookie",
                "/var/run/tor/control.authcookie")
COOKIE_SIZE = 32
_MAX_CONTROL_LINE = 1024 * 1024
_MAX_CONTROL_REPLY_SIZE = 16 * 1024 * 1024
_MAX_CONTROL_LINES = 200_000
DOMAINS_FILE = "/usr/local/etc/xray/tor_domains.txt"
REPO_FILE = "/etc/apt/sources.list.d/tor.list"
KEYRING = "/usr/share/keyrings/tor-archive-keyring.gpg"

COUNTRIES = [
    ("AT", "Austria"), ("AU", "Australia"), ("BE", "Belgium"),
    ("BG", "Bulgaria"), ("CA", "Canada"), ("CH", "Switzerland"),
    ("CZ", "Czech Republic"), ("DE", "Germany"), ("DK", "Denmark"),
    ("EE", "Estonia"), ("ES", "Spain"), ("FI", "Finland"),
    ("FR", "France"), ("GB", "United Kingdom"), ("HR", "Croatia"),
    ("HU", "Hungary"), ("IE", "Ireland"), ("IN", "India"),
    ("IT", "Italy"), ("JP", "Japan"), ("LV", "Latvia"),
    ("NL", "Netherlands"), ("NO", "Norway"), ("PL", "Poland"),
    ("PT", "Portugal"), ("RO", "Romania"), ("RS", "Serbia"),
    ("SE", "Sweden"), ("SG", "Singapore"), ("SK", "Slovakia"),
    ("US", "United States"),
]


def _runcmd(cmd, check=True, timeout=60, capture=False):
    return shell.run(cmd, check=check, timeout=timeout, capture=capture)


def _codename():
    r = _runcmd(["lsb_release", "-sc"], check=False, capture=True)
    if r.returncode == 0:
        return r.stdout.strip()
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("VERSION_CODENAME="):
                    return line.strip().split("=", 1)[1].strip().strip('"')
    except (OSError, IOError):
        pass
    return ""


def _pm_install(*pkgs, check=False, timeout=180):
    _, pm = system._pm()
    return _runcmd(pm["install"] + list(pkgs), check=check, timeout=timeout)


def _add_official_repo():
    name, pm = system._pm()
    if name != "apt":
        return False
    cn = _codename()
    if not cn or os.path.isfile(REPO_FILE):
        return False
    _runcmd(pm["install"] + ["apt-transport-https", "gpg"], check=False)
    fd, key_tmp = tempfile.mkstemp(prefix="tor-key-", suffix=".asc")
    os.close(fd)
    key_ok = False
    try:
        _runcmd(["curl", "-fL",
                 "https://deb.torproject.org/torproject.org/"
                 "A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89.asc",
                 "-o", key_tmp], check=False)
        if os.path.isfile(key_tmp) and os.path.getsize(key_tmp) > 0:
            _runcmd(["gpg", "--dearmor", "-o", KEYRING, key_tmp], check=False)
            key_ok = os.path.isfile(KEYRING) and os.path.getsize(KEYRING) > 0
    finally:
        try:
            os.remove(key_tmp)
        except OSError:
            pass
    if not key_ok:
        # ключ/репозиторий недоступны (например, свежий релиз Ubuntu):
        # не оставляем битый sources.list, установщик уйдёт в пакет дистрибутива
        return False
    write_atomic(
        REPO_FILE,
        f"deb [signed-by={KEYRING}] https://deb.torproject.org/torproject.org {cn} main\n"
        f"deb-src [signed-by={KEYRING}] https://deb.torproject.org/torproject.org {cn} main\n",
        mode=0o644)
    _runcmd(pm["update"], check=False)
    return True


def _install_direct():
    _pm_install("tor", check=True, timeout=180)


def install(country: str = "") -> bool:
    # Если tor уже стоит — пакеты не ставим, но страну и конфиг всё равно применяем
    # (раньше при повторной «Установке» выбранная страна молча игнорировалась).
    if not shell.run(["which", "tor"], capture=True, check=False).stdout.strip():
        _add_official_repo()
        r = _pm_install("tor", "deb.torproject.org-keyring",
                        check=False, timeout=180)
        if r.returncode != 0:
            _install_direct()
    if not os.path.isfile(GEOIP_FILE):
        _pm_install("tor-geoipdb", check=False)
    _write_config(country)
    _runcmd(["systemctl", "enable", "tor"])
    _runcmd(["systemctl", "restart", "tor"])
    for _ in range(15):
        if shell.port_listening(PORT):
            break
        time.sleep(2)
    if not (shell.service_active("tor") and shell.port_listening(PORT)):
        console.print("[yellow]Tor не запустился (сервис неактивен или порт "
                      f"{PORT} не слушает) — outbound не добавлен[/]")
        return False
    add_outbound(TAG, "socks", PORT)
    from vwn.core import config as _cfg
    if _cfg.core_name() != "mihomo":
        from vwn.cores.refresh import apply_tunnel_change
        apply_tunnel_change()
    return True


def upgrade() -> None:
    _add_official_repo()
    _pm_install("tor", "tor-geoipdb", check=False)
    _runcmd(["systemctl", "restart", "tor"])


def remove() -> None:
    _runcmd(["systemctl", "stop", "tor"], check=False)
    _runcmd(["systemctl", "disable", "tor"], check=False)
    config.vwn_conf_del("TOR_TUNNEL_MODE")
    remove_outbound(TAG)
    if os.path.isfile(CONFIG):
        os.remove(CONFIG)
    if os.path.isfile(DOMAINS_FILE):
        os.remove(DOMAINS_FILE)
    cache = _countries_cache_path()
    if os.path.isfile(cache):
        os.remove(cache)
    _, pm = system._pm()
    _runcmd(pm["remove"] + ["tor"], timeout=60, check=False)
    from vwn.core import config as _cfg
    if _cfg.core_name() != "mihomo":
        from vwn.cores.refresh import apply_tunnel_change
        apply_tunnel_change()


def status(active: "bool | None" = None) -> dict:
    if active is None:
        active = shell.service_active("tor")
    country = ""
    bridges = False
    bridge_count = 0
    if os.path.isfile(CONFIG):
        with open(CONFIG) as f:
            for line in f:
                if line.startswith("ExitNodes"):
                    m = re.search(r"\{(\w+)\}", line)
                    if m:
                        country = m.group(1)
                if line.startswith("UseBridges 1"):
                    bridges = True
                if line.startswith("Bridge "):
                    bridge_count += 1
    return {"active": active, "country": country, "port": PORT,
            "bridges": bridges, "bridge_count": bridge_count}


def change_country(country: str) -> None:
    _write_config(country)
    _runcmd(["systemctl", "restart", "tor"])


class _ControlError(RuntimeError):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


def _read_reply(f) -> tuple[int, list[tuple[str, "str | None"]], str]:
    """Прочитать один ответ control-порта (включая data-блок до точки)."""
    code = None
    items: list[tuple[str, "str | None"]] = []
    total = 0
    lines = 0

    def _readline() -> bytes:
        nonlocal total, lines
        raw = f.readline(_MAX_CONTROL_LINE + 1)
        if len(raw) > _MAX_CONTROL_LINE:
            raise RuntimeError("tor control: слишком длинная строка ответа")
        total += len(raw)
        if total > _MAX_CONTROL_REPLY_SIZE:
            raise RuntimeError("tor control: слишком большой ответ")
        lines += 1
        if lines > _MAX_CONTROL_LINES:
            raise RuntimeError("tor control: слишком много строк ответа")
        return raw

    while True:
        raw = _readline()
        if not raw:
            raise RuntimeError("tor control: соединение закрыто")
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        if len(line) < 3 or not line[:3].isdigit():
            raise RuntimeError(f"tor control: неожиданный ответ: {line!r}")
        line_code = int(line[:3])
        sep = line[3:4]
        text = line[4:] if len(line) > 4 else ""
        if code is None:
            code = line_code
        elif line_code != code:
            raise RuntimeError(
                f"tor control: несогласованный код ответа: {line!r}")
        if sep == "-":
            items.append((text, None))
            continue
        if sep == "+":
            data = []
            while True:
                dline = _readline()
                if not dline:
                    raise RuntimeError(
                        "tor control: соединение закрыто в data-ответе")
                dtext = dline.decode("utf-8", "replace").rstrip("\r\n")
                if dtext == ".":
                    break
                data.append(dtext)
            items.append((text, "\n".join(data)))
            continue
        return code, items, text


def _cookie_path_allowed(path: str) -> bool:
    if not isinstance(path, str) or not path:
        return False
    try:
        normalized = os.path.normpath(path)
        if normalized not in {os.path.normpath(p) for p in COOKIE_FILES}:
            return False
        return not os.path.islink(normalized)
    except (OSError, ValueError):
        return False


def _parse_protocol_info(text: str) -> tuple[set[str], str]:
    methods: set[str] = set()
    cookie_file = COOKIE_FILE
    m = re.search(r"METHODS=(\S+)", text)
    if m:
        methods = {x for x in m.group(1).split(",") if x}
    m = re.search(r'COOKIEFILE="([^"]*)"', text)
    if m and m.group(1) and _cookie_path_allowed(m.group(1)):
        cookie_file = os.path.realpath(m.group(1))
    return methods, cookie_file


class _ControlSession:
    """Подключение к ControlPort с аутентификацией через PROTOCOLINFO."""

    def __init__(self):
        self._sock = None
        self._file = None

    def __enter__(self):
        try:
            self._open_and_auth()
        except BaseException:
            self.close(quit_cmd=False)
            raise
        return self

    def __exit__(self, *args):
        self.close()
        return False

    def close(self, quit_cmd: bool = True):
        if quit_cmd and self._sock is not None:
            try:
                self._sock.sendall(b"QUIT\r\n")
            except OSError:
                pass
        for obj in (self._file, self._sock):
            if obj is not None:
                close = getattr(obj, "close", None)
                if close is not None:
                    try:
                        close()
                    except OSError:
                        pass
        self._file = None
        self._sock = None

    def _connect(self):
        self.close(quit_cmd=False)
        self._sock = socket.create_connection(
            ("127.0.0.1", CONTROL_PORT), timeout=5)
        self._file = self._sock.makefile("rb")

    def _send(self, command: str):
        self._sock.sendall((command + "\r\n").encode("utf-8"))
        return _read_reply(self._file)

    def _protocol_info(self) -> tuple[set[str], str]:
        code, items, final = self._send("PROTOCOLINFO 1")
        if code != 250:
            raise _ControlError(code, final)
        text = "\n".join([t for t, _ in items] + [final])
        return _parse_protocol_info(text)

    def _open_and_auth(self):
        self._connect()
        try:
            methods, cookie_file = self._protocol_info()
        except (OSError, RuntimeError) as exc:
            raise RuntimeError(
                f"tor control authentication failed: {exc}") from exc
        if "COOKIE" in methods:
            cookie = None
            try:
                with open(cookie_file, "rb") as fh:
                    cookie = fh.read(COOKIE_SIZE + 1)
            except OSError:
                cookie = None
            if cookie is not None and len(cookie) != COOKIE_SIZE:
                cookie = None
            if cookie:
                try:
                    code, _, final = self._send(
                        f"AUTHENTICATE {cookie.hex()}")
                except (OSError, RuntimeError) as exc:
                    raise RuntimeError(
                        f"tor control authentication failed: {exc}") from exc
                if code == 250:
                    return
                if code != 515:
                    raise RuntimeError(
                        f"tor control authentication failed: {final}")
                try:
                    self._connect()
                    self._protocol_info()
                except (OSError, RuntimeError) as exc:
                    raise RuntimeError(
                        f"tor control authentication failed: {exc}") from exc
        try:
            code, _, final = self._send("AUTHENTICATE")
        except (OSError, RuntimeError) as exc:
            raise RuntimeError(
                f"tor control authentication failed: {exc}") from exc
        if code != 250:
            raise RuntimeError(
                f"tor control authentication failed: "
                f"{final or f'code {code}'}")

    def command(self, command: str):
        code, items, final = self._send(command)
        if code != 250:
            raise _ControlError(code, final)
        return items, final

    def getinfo(self, *keys: str) -> dict[str, str]:
        items, final = self.command("GETINFO " + " ".join(keys))
        result: dict[str, str] = {}
        entries = list(items)
        if not entries and "=" in final and final != "OK":
            entries = [(final, None)]
        for text, data in entries:
            if "=" not in text:
                continue
            key, value = text.split("=", 1)
            result[key] = data if data is not None else value
        return result


def renew_circuit() -> None:
    with _ControlSession() as session:
        try:
            session.command("SIGNAL NEWNYM")
        except _ControlError as exc:
            raise RuntimeError(f"tor NEWNYM failed: {exc}") from exc


def _exit_ips_from_ns(ns: str) -> list[str]:
    lines = ns.splitlines()
    ips: list[str] = []
    seen: set[str] = set()
    i = 0
    while i < len(lines):
        if not lines[i].startswith("r "):
            i += 1
            continue
        parts = lines[i].split()
        ip = parts[6] if len(parts) > 6 else ""
        or_port = parts[7] if len(parts) > 7 else "0"
        j = i + 1
        flags: set[str] = set()
        while j < len(lines) and not lines[j].startswith("r "):
            if lines[j].startswith("s "):
                flags.update(lines[j].split()[1:])
            j += 1
        i = j
        if not ip or or_port == "0":
            continue
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if not {"Exit", "Running", "Valid"} <= flags or "BadExit" in flags:
            continue
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    return ips


def _countries_from_control() -> set[str]:
    if not shell.port_listening(CONTROL_PORT):
        raise RuntimeError("control-порт Tor не слушает")
    with _ControlSession() as session:
        info = session.getinfo("ip-to-country/ipv4-available")
        if info.get("ip-to-country/ipv4-available", "").strip() != "1":
            raise RuntimeError("tor control: ip-to-country недоступен")
        ns = session.getinfo("ns/all").get("ns/all", "")
        ips = _exit_ips_from_ns(ns)
        if not ips:
            raise RuntimeError("tor control: нет exit-нод")
        codes: set[str] = set()
        for offset in range(0, len(ips), 200):
            batch = ips[offset:offset + 200]
            keys = [f"ip-to-country/{ip}" for ip in batch]
            try:
                values = session.getinfo(*keys)
            except _ControlError as exc:
                if exc.code not in (551, 552):
                    raise
                values = {}
                for key in keys:
                    try:
                        values.update(session.getinfo(key))
                    except _ControlError:
                        continue
            for key, value in values.items():
                if not key.startswith("ip-to-country/"):
                    continue
                code = value.strip().upper()
                if re.fullmatch(r"[A-Z]{2}", code) and code not in (
                        "XZ", "A1", "A2", "??"):
                    codes.add(code)
        if not codes:
            raise RuntimeError("tor control: коды стран не получены")
        return codes


def _fetch_onionoo_countries() -> set[str]:
    r = shell.run(["curl", "-fsSL", "--connect-timeout", "10",
                   "--max-time", "15", "--max-filesize",
                   str(ONIONOO_MAX_SIZE), ONIONOO_URL], capture=True)
    if r.returncode != 0:
        err = (r.stderr or "").strip()[:200]
        raise RuntimeError(
            f"onionoo: curl exit {r.returncode}"
            + (f": {err}" if err else ""))
    if len(r.stdout or "") > ONIONOO_MAX_SIZE:
        raise RuntimeError("onionoo: слишком большой ответ")
    try:
        payload = json.loads(r.stdout)
    except ValueError as exc:
        raise RuntimeError(f"onionoo: некорректный JSON: {exc}") from exc
    relays = payload.get("relays") if isinstance(payload, dict) else None
    if not isinstance(relays, list):
        raise RuntimeError("onionoo: неожиданный формат ответа")
    codes: set[str] = set()
    for relay in relays:
        if not isinstance(relay, dict):
            continue
        flags = relay.get("flags") or []
        if "BadExit" in flags:
            continue
        code = relay.get("country")
        if not isinstance(code, str):
            continue
        code = code.strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", code):
            continue
        if code in ("XZ", "A1", "A2", "??"):
            continue
        codes.add(code)
    if not codes:
        raise RuntimeError("onionoo: страны не получены")
    return codes


def _countries_cache_path() -> str:
    return _countries.cache_path("tor_countries.json")


def list_countries() -> list[tuple[str, str]]:
    path = _countries_cache_path()
    reasons: list[str] = []
    if shell.port_listening(CONTROL_PORT):
        try:
            codes = _countries_from_control()
        except Exception as exc:
            reasons.append(str(exc))
        else:
            try:
                _countries.write_country_cache(path, codes)
            except OSError as exc:
                console.print(f"Список стран Tor получен, но кэш не записан: "
                              f"{exc}", style="yellow", markup=False)
            return _countries.countries_from_codes(codes)
    cached, fresh = _countries.read_country_cache(path)
    if fresh and cached:
        return _countries.countries_from_codes(cached)
    try:
        codes = _fetch_onionoo_countries()
    except Exception as exc:
        reasons.append(str(exc))
    else:
        try:
            _countries.write_country_cache(path, codes)
        except OSError as exc:
            console.print(f"Список стран Tor получен, но кэш не записан: "
                          f"{exc}", style="yellow", markup=False)
        return _countries.countries_from_codes(codes)
    reason = "; ".join(reasons)
    if cached:
        console.print(f"Не удалось получить список стран Tor ({reason}): "
                      "использую кэш", style="yellow", markup=False)
        return _countries.countries_from_codes(cached)
    console.print(f"Не удалось получить список стран Tor ({reason}): "
                  "использую встроенный список", style="yellow", markup=False)
    return COUNTRIES


def check_ip() -> dict:
    import subprocess
    result = {"direct": "", "tor": "", "country": "", "error": ""}
    r = subprocess.run(["curl", "-fL", "--max-time", "15", "https://api.ipify.org"],
                       capture_output=True, text=True, timeout=20)
    result["direct"] = r.stdout.strip() if r.returncode == 0 else ""
    for attempt in range(3):
        r = subprocess.run(["curl", "-fL", "--max-time", "15",
                            "--socks5-hostname", f"127.0.0.1:{PORT}",
                            "https://api.ipify.org"],
                           capture_output=True, text=True, timeout=20)
        if r.returncode == 0:
            result["tor"] = r.stdout.strip()
            break
        result["error"] = r.stderr.strip()[:200] if r.stderr.strip() else f"curl exit {r.returncode}"
        if attempt < 2:
            time.sleep(3)
    if result["tor"]:
        try:
            r = subprocess.run(["mmdblookup", "--file", "/usr/local/share/GeoLite2-Country.mmdb",
                               "--ip", result["tor"]],
                              capture_output=True, text=True, check=False)
        except FileNotFoundError:
            return result
        m = re.search(r'"iso_code":\s+"([A-Z]{2})"', r.stdout or "")
        result["country"] = m.group(1) if m else ""
    return result


# ── Мосты (Bridges) ───────────────────────────────────────────

def install_obfs4() -> bool:
    if shell.run(["which", "obfs4proxy"], capture=True, check=False).stdout.strip():
        return True
    r = _pm_install("obfs4proxy", check=False)
    if r.returncode == 0:
        return True
    r = _pm_install("lyrebird", check=False)
    return r.returncode == 0


def add_bridges(bridge_type: str, bridges: list[str]) -> bool:
    if bridge_type in ("obfs4", "meek_lite"):
        if not install_obfs4():
            return False
    if bridge_type == "snowflake":
        _pm_install("snowflake-client", check=False)
    if not bridges:
        return False
    for b in bridges:
        if not b.strip() or "\n" in b or "\r" in b:
            raise ValueError(f"Invalid bridge line: {b!r}")
        if b.lstrip().startswith(("Bridge ", "ExitNodes", "UseBridges", "ClientTransportPlugin")):
            raise ValueError(f"Invalid bridge line: {b!r}")
    with open(CONFIG) as f:
        current = f.read().splitlines()
    lines = [l for l in current
             if not l.startswith(("UseBridges", "ClientTransportPlugin", "Bridge "))]
    lines.append("UseBridges 1")
    if bridge_type in ("obfs4", "meek_lite"):
        obfs4_bin = (shell.run(["which", "obfs4proxy"], capture=True, check=False).stdout.strip()
                     or shell.run(["which", "lyrebird"], capture=True, check=False).stdout.strip()
                     or "obfs4proxy")
        lines.append(f"ClientTransportPlugin obfs4,meek_lite exec {obfs4_bin}")
    if bridge_type == "snowflake":
        sf_bin = (shell.run(["which", "snowflake-client"], capture=True, check=False).stdout.strip()
                  or "snowflake-client")
        lines.append(f"ClientTransportPlugin snowflake exec {sf_bin} -log /var/log/tor/snowflake.log")
    for b in bridges:
        lines.append(f"Bridge {b}")
    write_atomic(CONFIG, "\n".join(lines) + "\n", mode=0o644)
    _runcmd(["systemctl", "restart", "tor"])
    return True


def remove_bridges() -> None:
    if not os.path.isfile(CONFIG):
        return
    with open(CONFIG) as f:
        current = f.read().splitlines()
    lines = [l for l in current
             if not l.startswith(("UseBridges", "ClientTransportPlugin", "Bridge "))]
    write_atomic(CONFIG, "\n".join(lines) + "\n", mode=0o644)
    _runcmd(["systemctl", "restart", "tor"])


# ── Domains (Split-режим) ──────────────────────────────────────

def _apply_domains() -> None:
    import json
    from vwn.modules._outbound import _paths, read_cfg
    from vwn.modules.tunnels import get_tunnel_mode, insert_before_catchall

    domains = list_domains()
    if not domains and config.vwn_conf_get("TOR_TUNNEL_MODE") == "Split":
        config.vwn_conf_del("TOR_TUNNEL_MODE")
    if not os.path.isfile(DOMAINS_FILE):
        return
    has_outbound = False
    global_blocked = False
    for path in _paths():
        if not os.path.isfile(path):
            continue
        cfg = read_cfg(path)
        if cfg is None:
            continue
        if not any(o.get("tag") == TAG for o in cfg.get("outbounds", []) or []):
            continue
        has_outbound = True
        if get_tunnel_mode(cfg, TAG) == "Global":
            global_blocked = True
            continue
        routing = cfg.get("routing")
        if not isinstance(routing, dict):
            routing = {}
            cfg["routing"] = routing
        rules = routing.setdefault("rules", [])
        if not domains:
            new_rules = [
                r for r in rules
                if not (r.get("outboundTag") == TAG
                        and not r.get("inboundTag")
                        and "domain" in r)]
            changed = new_rules != rules
            routing["rules"] = new_rules
        else:
            domains_json = [f"domain:{d}" for d in domains]
            changed = False
            updated = False
            for r in rules:
                if (r.get("outboundTag") == TAG
                        and not r.get("inboundTag")
                        and r.get("port") != "0-65535"):
                    if r.get("domain") != domains_json or "port" in r:
                        r["domain"] = domains_json
                        r.pop("port", None)
                        changed = True
                    updated = True
            if not updated:
                insert_before_catchall(
                    rules, {"type": "field", "domain": domains_json,
                            "outboundTag": TAG})
                changed = True
        if changed:
            write_atomic(path, json.dumps(cfg, indent=2, ensure_ascii=False))
    if domains and has_outbound and not global_blocked:
        config.vwn_conf_set("TOR_TUNNEL_MODE", "Split")
    if has_outbound and not global_blocked:
        from vwn.core import tunnel_state
        tunnel_state.sync()
        from vwn.cores.refresh import apply_tunnel_change
        apply_tunnel_change()


def _remove_from_configs() -> None:
    remove_outbound(TAG)


def add_domain(domain: str) -> bool:
    from vwn.modules._domains import _has_outbound
    from vwn.modules._outbound import _paths, read_cfg
    from vwn.modules.tunnels import get_tunnel_mode

    validate_domain(domain)
    for path in _paths():
        if not os.path.isfile(path):
            continue
        cfg = read_cfg(path)
        if cfg is None:
            continue
        if get_tunnel_mode(cfg, TAG) == "Global":
            return False
    os.makedirs(os.path.dirname(DOMAINS_FILE), exist_ok=True)
    lines = sorted(set(list_domains() + [domain]))
    write_atomic(DOMAINS_FILE, "\n".join(lines) + "\n")
    if _has_outbound(TAG):
        _apply_domains()
    return True


def remove_domain(index: int) -> None:
    if not os.path.isfile(DOMAINS_FILE):
        return
    lines = list_domains()
    if 0 <= index < len(lines):
        lines.pop(index)
        write_atomic(DOMAINS_FILE, "\n".join(lines) + "\n" if lines else "")
        _apply_domains()


def list_domains() -> list[str]:
    if not os.path.isfile(DOMAINS_FILE):
        return []
    with open(DOMAINS_FILE) as f:
        return [l.strip() for l in f if l.strip()]


def reapply_routing() -> None:
    """Повторно применить outbound + routing rule для Tor (после rebuild_configs)."""
    import json as _j
    from vwn.core import config as _cfg
    from vwn.core.atomic import write_atomic
    from vwn.modules._outbound import _paths, add_outbound, has_outbound, is_installed
    from vwn.modules.tunnels import insert_before_catchall, normalize_tunnel_conflicts
    normalize_tunnel_conflicts()
    mode = _cfg.vwn_conf_get("TOR_TUNNEL_MODE") or ""
    if not (os.path.isfile(CONFIG) or is_installed(TAG)):
        return
    if not has_outbound(TAG):
        add_outbound(TAG, "socks", PORT)
    rule = None
    if mode == "Global":
        rule = {"type": "field", "port": "0-65535", "outboundTag": TAG}
    elif mode == "Split":
        domains = list_domains()
        if not domains:
            domains = ["whoer.net"]
        rule = {"type": "field", "domain": [f"domain:{d}" for d in domains],
                "outboundTag": TAG}
    from vwn.modules._outbound import read_cfg
    for path in _paths():
        if not os.path.isfile(path):
            continue
        cfg = read_cfg(path)
        if cfg is None:
            continue
        rules = cfg.setdefault("routing", {}).setdefault("rules", [])
        new_rules = [r for r in rules
                     if not (r.get("outboundTag") == TAG and "inboundTag" not in r)]
        if rule:
            insert_before_catchall(new_rules, rule)
        if new_rules != rules:
            cfg["routing"]["rules"] = new_rules
            write_atomic(path, _j.dumps(cfg, indent=2, ensure_ascii=False))
    from vwn.cores.refresh import after_xray_config_change
    after_xray_config_change()


def _write_config(country: str) -> None:
    if country and not re.fullmatch(r"[A-Z]{2}", country):
        raise ValueError(f"Invalid country code: {country!r}")
    preserved = []
    if os.path.isfile(CONFIG):
        with open(CONFIG) as f:
            preserved = [l.rstrip("\n") for l in f
                         if l.startswith(("UseBridges", "Bridge ",
                                          "ClientTransportPlugin"))]
    lines = [
        f"SocksPort 127.0.0.1:{PORT}",
        f"ControlPort 127.0.0.1:{CONTROL_PORT}",
        "SocksPolicy accept 127.0.0.1",
        "Log notice file /var/log/tor/notices.log",
        "DataDirectory /var/lib/tor",
    ]
    if country:
        lines.append(f"ExitNodes {{{country}}}")
        lines.append("StrictNodes 1")
    lines.extend(preserved)
    write_atomic(CONFIG, "\n".join(lines) + "\n", mode=0o644)
