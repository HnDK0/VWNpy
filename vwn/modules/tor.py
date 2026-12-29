import os
import re
import tempfile
import time

from vwn.core import config, shell, system
from vwn.core.atomic import write_atomic
from vwn.core.color import console
from vwn.core.validate import validate_domain
from vwn.modules._outbound import add_outbound, remove_outbound

PORT = 40003
CONTROL_PORT = 40004
TAG = "tor"
CONFIG = "/etc/tor/torrc"
COOKIE_FILE = "/var/lib/tor/control_auth_cookie"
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
    _pm_install("tor-geoipdb", check=False)


def install(country: str = "") -> bool:
    # Если tor уже стоит — пакеты не ставим, но страну и конфиг всё равно применяем
    # (раньше при повторной «Установке» выбранная страна молча игнорировалась).
    if not shell.run(["which", "tor"], capture=True, check=False).stdout.strip():
        _add_official_repo()
        r = _pm_install("tor", "deb.torproject.org-keyring",
                        check=False, timeout=180)
        if r.returncode != 0:
            _install_direct()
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


def renew_circuit() -> None:
    import socket
    if os.path.isfile(COOKIE_FILE):
        with open(COOKIE_FILE, "rb") as f:
            auth = f.read().hex()
        auth_cmd = f"AUTHENTICATE {auth}\r\n"
    else:
        # Tor с CookieAuthentication 0 (или без cookie-файла) принимает пустой AUTHENTICATE.
        auth_cmd = "AUTHENTICATE\r\n"
    with socket.create_connection(("127.0.0.1", CONTROL_PORT), timeout=5) as s:
        with s.makefile("rb") as f:
            s.sendall(auth_cmd.encode())
            reply = f.readline().decode("utf-8", "replace").strip()
            if not reply.startswith("250"):
                raise RuntimeError(f"tor control authentication failed: {reply}")
            s.sendall(b"SIGNAL NEWNYM\r\n")
            reply = f.readline().decode("utf-8", "replace").strip()
            if not reply.startswith("250"):
                raise RuntimeError(f"tor NEWNYM failed: {reply}")
        try:
            s.sendall(b"QUIT\r\n")
        except OSError:
            pass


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
