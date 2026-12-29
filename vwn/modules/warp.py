"""WARP tunnel — 3 метода: native (wgcf→Xray WG), amnezia (kernel only), warp-svc.

Каждый метод получает уникальный тег outbound в конфиге Xray:
  native   → "warp-native"
  amnezia  → "warp-amnezia"
  warp-svc → "warp-svc"

AmneziaWG требует linux-headers для текущего ядра. Если headers
недоступны — ошибка с рекомендацией использовать native.
"""

import glob
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from vwn.core import config, shell
from vwn.core.atomic import write_atomic
from vwn.modules._outbound import read_cfg

WGCF_BIN = "/usr/local/bin/wgcf"
WGCF_WORKDIR = "/etc/wgcf"
WARP_KEYS_FILE = "/etc/vwn/warp-keys.env"
WARP_SERVER_PUBKEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

AWG_SERVICE = "amnezia-warp"
AWG_IFACE = "warp0"
AWG_CONF_DIR = "/etc/amnezia"
AWG_CONF = f"{AWG_CONF_DIR}/{AWG_IFACE}.conf"
AWG_SERVICE_FILE = f"/etc/systemd/system/{AWG_SERVICE}.service"
AWG_GO_BIN = "/usr/local/bin/amneziawg-go"
AWG_QUICK_BIN = "/usr/local/bin/awg-quick"

WG_QUICK_BIN = "/usr/bin/wg-quick"

WARP_TAG = "warp"
WARP_DOMAIN_TAG = "warp"
WARP_TAGS = {
    "native": "warp-native",
    "amnezia": "warp-amnezia",
    "warp-svc": "warp-svc",
}
SOCKS_TAG = "socks-warp"

AWG_GO_URL = "https://github.com/HnDK0/amneziawg-go-build/releases/latest/download/amneziawg-go-{arch}"

MODE_KERNEL = "kernel"


def _tag_for_method(method: str) -> str:
    return WARP_TAGS.get(method, "warp-svc")


def _is_warp_tag(tag: str) -> bool:
    return tag.startswith("warp-") or tag == WARP_TAG


def _is_warp_routing(rule: dict) -> bool:
    return _is_warp_tag(rule.get("outboundTag", ""))


def _xray_config_paths() -> list[str]:
    from vwn.modules._outbound import _paths
    return [p for p in _paths() if os.path.exists(p)]


def _active_config_paths() -> list[str]:
    from vwn.modules._outbound import _active_paths
    return [p for p in _active_paths() if os.path.exists(p)]


def _apply_config_paths() -> list[str]:
    """Активные конфиги; если активных нет — существующие .disabled/runtime."""
    active = _active_config_paths()
    return active if active else _xray_config_paths()


def _finish_change() -> None:
    from vwn.cores.refresh import after_xray_config_change, restart_active_services
    if not after_xray_config_change():
        restart_active_services()


def _remove_outbound(method: str = "", notify: bool = True) -> None:
    tag = _tag_for_method(method) if method else ""
    for path in _xray_config_paths():
        cfg = read_cfg(path)
        if cfg is None:
            continue
        if tag:
            cfg["outbounds"] = [o for o in cfg.get("outbounds", [])
                               if o.get("tag") != tag]
        else:
            cfg["outbounds"] = [o for o in cfg.get("outbounds", [])
                               if not _is_warp_tag(o.get("tag", ""))]
        cfg["inbounds"] = [i for i in cfg.get("inbounds", [])
                          if i.get("tag") != SOCKS_TAG]
        if "listeners" in cfg:
            cfg["listeners"] = [l for l in cfg.get("listeners") or []
                               if l.get("tag") != SOCKS_TAG
                               and l.get("name") != SOCKS_TAG]
        routing = cfg.setdefault("routing", {})
        routing["rules"] = [r for r in routing.get("rules", [])
                            if not _is_warp_routing(r)]
        write_atomic(path, json.dumps(cfg, indent=2, ensure_ascii=False))
    if notify:
        from vwn.cores.refresh import after_xray_config_change
        after_xray_config_change()


def _add_routing_rule_if_missing(tag: str, mode: str = "Global",
                                 notify: bool = True) -> None:
    from vwn.modules.tunnels import insert_before_catchall
    for path in _apply_config_paths():
        cfg = read_cfg(path)
        if cfg is None:
            continue
        rules = cfg.setdefault("routing", {}).setdefault("rules", [])
        # Удаляем только warp routing rules БЕЗ inboundTag
        # (socks-warp rules с inboundTag не трогаем)
        rules[:] = [r for r in rules
                    if not (_is_warp_routing(r) and not r.get("inboundTag"))]
        if mode == "Global":
            insert_before_catchall(rules, {"type": "field", "port": "0-65535", "outboundTag": tag})
        elif mode == "Split":
            from vwn.modules._domains import list_domains
            domains = list_domains(WARP_DOMAIN_TAG)
            if not domains:
                domains = ["whoer.net"]
            domains_json = [f"domain:{d}" for d in domains]
            insert_before_catchall(rules, {"type": "field", "domain": domains_json, "outboundTag": tag})
        cfg["routing"]["rules"] = rules
        write_atomic(path, json.dumps(cfg, indent=2, ensure_ascii=False))
    if notify:
        from vwn.cores.refresh import after_xray_config_change
        after_xray_config_change()


# ── Method A: native (wgcf → Xray WireGuard) ──────────────────────

def _install_wgcf() -> None:
    if os.path.exists(WGCF_BIN):
        return
    arch = (shell.run(["uname", "-m"], capture=True).stdout or "").strip()
    wgcf_arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(arch)
    if not wgcf_arch:
        raise RuntimeError(f"Unsupported arch: {arch}")
    r = shell.run(["curl", "-fL",
        "https://api.github.com/repos/ViRb3/wgcf/releases/latest"],
        capture=True, timeout=15)
    tag = re.search(r'"tag_name"\s*:\s*"([^"]+)"', r.stdout or "")
    if not tag:
        raise RuntimeError("Failed to get wgcf version")
    latest_tag = tag.group(1)
    version = latest_tag.lstrip("v")
    url = (f"https://github.com/ViRb3/wgcf/releases/download/"
           f"{latest_tag}/wgcf_{version}_linux_{wgcf_arch}")
    shell.run(["curl", "-fL", "-o", WGCF_BIN, url], timeout=60, check=True)
    os.chmod(WGCF_BIN, 0o755)


def _generate_keys(force_new: bool = False) -> dict[str, str]:
    if not os.path.exists(WGCF_BIN):
        _install_wgcf()
    keys = {}
    if not force_new and os.path.exists(WARP_KEYS_FILE):
        with open(WARP_KEYS_FILE) as f:
            for line in f:
                line = line.strip()
                if "=" in line:
                    k, v = line.split("=", 1)
                    keys[k] = v
        if keys.get("WARP_PRIVATE_KEY"):
            return keys
    os.makedirs(WGCF_WORKDIR, exist_ok=True)
    os.chmod(WGCF_WORKDIR, 0o700)
    cwd = os.getcwd()
    os.chdir(WGCF_WORKDIR)
    try:
        for f in ("wgcf-account.toml", "wgcf-profile.conf"):
            (Path(WGCF_WORKDIR) / f).unlink(missing_ok=True)
        for attempt in range(3):
            r = shell.run([WGCF_BIN, "register", "--accept-tos"],
                         timeout=30, check=False)
            if r.returncode == 0:
                break
            time.sleep(2)
        else:
            raise RuntimeError("wgcf register failed after 3 attempts")
        shell.run([WGCF_BIN, "generate"], timeout=30, check=True)
        prof = Path(WGCF_WORKDIR) / "wgcf-profile.conf"
        if not prof.exists():
            raise RuntimeError("wgcf-profile.conf not created")
        for f in ("wgcf-account.toml", "wgcf-profile.conf"):
            p = Path(WGCF_WORKDIR) / f
            if p.exists():
                os.chmod(p, 0o600)
        text = prof.read_text()
        private_key = re.search(r"^PrivateKey\s*=\s*(\S+)", text, re.M)
        addresses = re.findall(r"^Address\s*=\s*(\S+)", text, re.M)
        ipv4 = ipv6 = ""
        for a in addresses:
            a = a.split("/")[0]
            if ":" in a:
                ipv6 = a
            else:
                ipv4 = a
        pk = private_key.group(1) if private_key else ""
        keys = {"WARP_PRIVATE_KEY": pk, "WARP_IPV4": ipv4 or "172.16.0.2", "WARP_IPV6": ipv6}
        write_atomic(WARP_KEYS_FILE,
                     "".join(f"{k}={v}\n" for k, v in keys.items()),
                     mode=0o600)
        return keys
    finally:
        os.chdir(cwd)


def _pick_endpoint(prefer_port: int = 2408) -> str:
    ranges = ["162.159.192", "162.159.195", "188.114.96",
              "188.114.97", "188.114.98", "188.114.99", "8.47.69"]
    suffixes = [1, 5, 10, 50, 100, 200]
    candidates = [f"{r}.{s}" for r in ranges for s in suffixes]
    results: dict[str, float] = {}
    for ip in candidates:
        r = shell.run(["ping", "-c", "1", "-W", "1", ip],
                      check=False, capture=True, timeout=5)
        m = re.search(r"time=([0-9.]+)", r.stdout or "")
        if m:
            results[ip] = float(m.group(1))
    sorted_ips = sorted(results, key=results.get)[:3]
    if not sorted_ips:
        return f"162.159.192.1:{prefer_port}"
    ports = [2408, 500, 4500, 1701] if prefer_port == 2408 else [500, 2408, 4500, 1701]
    for ip in sorted_ips:
        for port in ports:
            r = shell.run(["nc", "-zu", "-w", "2", ip, str(port)],
                          check=False, timeout=5)
            if r.returncode == 0:
                return f"{ip}:{port}"
    return f"{sorted_ips[0]}:{prefer_port}"


def _apply_socks_inbound(path: str, port: int = 10808, warp_tag: str = "") -> None:
    """Добавить SOCKS inbound + routing rule в конфиг Xray."""
    cfg = read_cfg(path)
    if cfg is None:
        return
    if config.core_name() == "mihomo":
        # В mihomo state/runtime listener хранится в нормализованном виде.
        listeners = [l for l in cfg.get("listeners") or []
                     if l.get("tag") != SOCKS_TAG
                     and l.get("name") != SOCKS_TAG]
        listeners.append({
            "tag": SOCKS_TAG, "protocol": "socks",
            "listen": "127.0.0.1", "port": port,
        })
        cfg["listeners"] = listeners
        if cfg.get("inbounds"):
            cfg["inbounds"] = [i for i in cfg["inbounds"]
                               if i.get("tag") != SOCKS_TAG]
    else:
        socks_inbound = {
            "listen": "127.0.0.1", "port": port,
            "protocol": "socks", "settings": {"udp": True},
            "tag": SOCKS_TAG,
        }
        cfg.setdefault("inbounds", [])
        cfg["inbounds"] = [i for i in cfg["inbounds"]
                           if i.get("tag") != SOCKS_TAG
                           or i.get("port") not in {10808, 10809}]
        cfg["inbounds"].append(socks_inbound)
    rules = cfg.setdefault("routing", {}).setdefault("rules", [])
    rules = [r for r in rules if r.get("inboundTag") != [SOCKS_TAG]]
    rules.insert(0, {"type": "field", "inboundTag": [SOCKS_TAG], "outboundTag": warp_tag})
    cfg["routing"]["rules"] = rules
    write_atomic(path, json.dumps(cfg, indent=2, ensure_ascii=False))


def _apply_native_outbound(private_key: str, ipv4: str, endpoint: str,
                           notify: bool = True) -> None:
    tag = _tag_for_method("native")
    outbound = {
        "tag": tag, "protocol": "wireguard",
        "settings": {
            "secretKey": private_key,
            "address": [f"{ipv4}/32"],
            "peers": [{"publicKey": WARP_SERVER_PUBKEY, "endpoint": endpoint}],
            "mtu": 1280,
        },
    }
    paths = _apply_config_paths()
    for path in paths:
        cfg = read_cfg(path)
        if cfg is None:
            continue
        cfg.setdefault("outbounds", [])
        cfg["outbounds"] = [o for o in cfg["outbounds"] if o.get("tag") != tag]
        cfg["outbounds"].append(outbound)
        write_atomic(path, json.dumps(cfg, indent=2, ensure_ascii=False))
    if paths:
        _apply_socks_inbound(paths[0], 10808, tag)
    if notify:
        from vwn.cores.refresh import after_xray_config_change
        after_xray_config_change()


def install_native() -> None:
    print("  wgcf...")
    _install_wgcf()
    print("  WARP keys...")
    keys = _generate_keys()
    if not keys.get("WARP_PRIVATE_KEY"):
        raise RuntimeError("Failed to get WARP private key")
    print("  Endpoint...")
    endpoint = _pick_endpoint()
    print(f"  {endpoint}")
    _apply_native_outbound(keys["WARP_PRIVATE_KEY"], keys["WARP_IPV4"], endpoint,
                           notify=False)
    config.vwn_conf_set("WARP_METHOD", "native")
    config.vwn_conf_set("WARP_ENDPOINT", endpoint)
    config.vwn_conf_del("WARP_STOPPED")
    _finish_change()
    print("  WARP (native) installed")


def remove_native(notify: bool = True) -> None:
    _remove_outbound("native", notify=notify)
    for f in (WARP_KEYS_FILE, WGCF_BIN):
        if os.path.exists(f):
            os.remove(f)
    if os.path.exists(WGCF_WORKDIR):
        shutil.rmtree(WGCF_WORKDIR, ignore_errors=True)


# ── Method B: AmneziaWG ────────────────────────────────────────────

def _kernel_module_available() -> bool:
    """Проверить, загружен ли amneziawg. Если нет — попробовать загрузить."""
    r = shell.run(["lsmod"], capture=True, check=False)
    if r.returncode == 0 and "amneziawg" in (r.stdout or ""):
        return True
    shell.run(["modprobe", "amneziawg"], check=False)
    r2 = shell.run(["lsmod"], capture=True, check=False)
    if r2.returncode == 0 and "amneziawg" in (r2.stdout or ""):
        return True
    # ponytail: modprobe может не найти модуль в depmod-базе, но .ko есть.
    kver = _get_running_kernel()
    for pattern in (f"/lib/modules/{kver}/updates/dkms/amneziawg.ko",
                    f"/lib/modules/{kver}/extra/amneziawg.ko"):
        hits = glob.glob(pattern)
        if hits:
            shell.run(["insmod", hits[0]], check=False)
            r3 = shell.run(["lsmod"], capture=True, check=False)
            if r3.returncode == 0 and "amneziawg" in (r3.stdout or ""):
                return True
    return False


def _add_ppa_and_install(packages: list[str]) -> bool:
    """Добавить PPA amnezia/ppa и установить пакеты. Вернёт True если успешно."""
    if shell.run(["add-apt-repository", "-y", "ppa:amnezia/ppa"],
                  timeout=60, check=False).returncode != 0:
        return False
    shell.run(["apt-get", "update"], timeout=60, check=False)
    r = shell.run(["apt-get", "install", "-y"] + packages, timeout=120, check=False)
    return r.returncode == 0


def _get_running_kernel() -> str:
    r = shell.run(["uname", "-r"], capture=True, check=True)
    return (r.stdout or "").strip()


def _cleanup_broken_dkms() -> None:
    """Очистить сломанное dpkg-состояние amneziawg."""
    shell.run(["dpkg", "--purge", "--force-remove-reinstreq",
               "amneziawg", "amneziawg-dkms"], check=False, timeout=30)
    shell.run(["apt-get", "-f", "install", "-y"], check=False, timeout=30)


def _cleanup_stale_dkms() -> None:
    """Удалить DKMS-записи для ядер, у которых нет /lib/modules/<kver>/build."""
    r = shell.run(["dkms", "status"], capture=True, check=False)
    if r.returncode != 0:
        return
    for line in (r.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"(\S+)/(\S+?)[,\s]+\s*(\S+?)[,\s]", line)
        if not m:
            m = re.match(r"(\S+?),\s+(\S+?)[,\s]+\s*(\S+?)[,\s]", line)
        if not m:
            continue
        mod_name, mod_ver, kver = m.group(1), m.group(2), m.group(3)
        if not glob.glob(f"/lib/modules/{kver}/build"):
            shell.run(["dkms", "remove", "-m", mod_name, "-v", mod_ver,
                        "-k", kver], check=False, timeout=15)


def _ensure_debsrc() -> None:
    """Убедиться что deb-src репозитории включены (нужно для DKMS source tree)."""
    codename = (shell.run(["lsb_release", "-cs"], capture=True,
                           check=False).stdout or "").strip()
    if not codename:
        return
    sources = Path("/etc/apt/sources.list")
    if sources.exists():
        text = sources.read_text(errors="ignore")
        if "deb-src" in text and codename in text:
            return
    for d in [Path("/etc/apt/sources.list.d")]:
        for f in d.glob("*.sources"):
            text = f.read_text(errors="ignore")
            if "deb-src" in text and codename in text:
                return
        for f in d.glob("*.list"):
            text = f.read_text(errors="ignore")
            if "deb-src" in text and codename in text:
                return
    line = (f"deb-src http://archive.ubuntu.com/ubuntu/ {codename} main restricted "
            f"universe multiverse\n")
    try:
        with open("/etc/apt/sources.list", "a") as f:
            f.write(line)
    except OSError:
        pass


def _ensure_build_prereqs() -> None:
    """Установить build-essential, dkms, headers для текущего ядра."""
    _ensure_debsrc()
    shell.run(["apt-get", "update"], timeout=60, check=False)
    shell.run(["apt-get", "install", "-y", "build-essential", "dkms"],
              timeout=120, check=False)


def _remove_old_kernel_headers(running: str) -> None:
    """Удалить headers старых ядер чтобы DKMS не пытался для них собирать."""
    r = shell.run(["dpkg", "-l"], capture=True, check=False)
    if r.returncode != 0:
        return
    pkgs = []
    base = running.rsplit("-", 1)[0] if "-" in running else running
    for line in (r.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[1]
        if name.startswith(f"linux-headers-{base}"):
            continue
        if name.startswith("linux-headers-"):
            pkgs.append(name)
    if pkgs:
        print(f"  Удаляю headers старых ядер: {', '.join(pkgs)}...")
        shell.run(["apt-get", "remove", "-y"] + pkgs, timeout=60, check=False)


def _ensure_kernel_env() -> str:
    """Подготовить окружение: почистить dpkg, убрать старые headers, поставить текущие."""
    _cleanup_broken_dkms()
    running = _get_running_kernel()
    _remove_old_kernel_headers(running)
    _cleanup_stale_dkms()
    check = shell.run(["dpkg", "-s", f"linux-headers-{running}"],
                      check=False, capture=True)
    if check.returncode == 0 and "Status: install ok installed" in (check.stdout or ""):
        return running
    print(f"  Устанавливаю linux-headers-{running}...")
    inst = shell.run(["apt-get", "install", "-y", f"linux-headers-{running}"],
                     timeout=120, check=False)
    if inst.returncode == 0:
        return running
    raise RuntimeError(
        f"linux-headers-{running} недоступны. "
        f"AmneziaWG требует headers для текущего ядра. "
        f"Установите вручную или используйте метод native."
    )


def _install_amneziawg() -> str:
    """Установить AmneziaWG (kernel mode). Вернёт MODE_KERNEL."""
    if _kernel_module_available():
        if not shutil.which("awg-quick") or not shutil.which("awg"):
            shell.run(["apt-get", "install", "-y", "amneziawg-tools"],
                      timeout=60, check=False)
        if not shutil.which("resolvconf"):
            shell.run(["apt-get", "install", "-y", "openresolv"],
                      timeout=60, check=False)
        config.vwn_conf_set("AWG_MODE", MODE_KERNEL)
        return MODE_KERNEL

    _ensure_build_prereqs()
    running = _ensure_kernel_env()

    print("  Устанавливаю AmneziaWG через PPA...")
    apt_ok = _add_ppa_and_install(["amneziawg"])
    if not apt_ok:
        _cleanup_broken_dkms()
        raise RuntimeError("Не удалось установить amneziawg из PPA")

    if _kernel_module_available():
        if not shutil.which("resolvconf"):
            shell.run(["apt-get", "install", "-y", "openresolv"],
                      timeout=60, check=False)
        config.vwn_conf_set("AWG_MODE", MODE_KERNEL)
        return MODE_KERNEL

    # ponytail: apt install прошёл, DKMS собрал, но модуль не грузится.
    # Пробуем dkms install --force для текущего ядра.
    r = shell.run(["dkms", "status"], capture=True, check=False)
    m = re.search(r"amneziawg[/ ,](\S+?)[, ]", r.stdout or "")
    if m:
        ver = m.group(1)
        print(f"  DKMS: ручная сборка amneziawg/{ver} для {running}...")
        shell.run(["dkms", "install", "-m", "amneziawg", "-v", ver,
                    "-k", running, "--force"], timeout=120, check=False)
        shell.run(["dpkg", "--configure", "-a"], check=False, timeout=60)

    if _kernel_module_available():
        if not shutil.which("resolvconf"):
            shell.run(["apt-get", "install", "-y", "openresolv"],
                      timeout=60, check=False)
        config.vwn_conf_set("AWG_MODE", MODE_KERNEL)
        return MODE_KERNEL

    # ponytail: пакеты установлены, DKMS собрал, но модуль не грузится.
    # НЕ пуржим — скорее всего нужен ребут.
    raise RuntimeError(
        f"AmneziaWG установлен, модуль собран для {running}, "
        f"но не загружается. Попробуйте reboot, затем запустите снова. "
        f"Или используйте метод native."
    )



# ponytail: I1/I2 генерики для AmneziaWG init пакетов — если реальный
# хендшейк с WARP потребует других значений, заменить константы.
_I1_VAL = "<b 0xc0><b 0x00000001><b 0x08><r 8><b 0x0000><b 0x4400><b 0x00><r 200>"
_I2_VAL = "<r 16><c><t><r 32>"


def _build_awg_conf(private_key: str, ipv4: str, endpoint: str,
                    mode: str = MODE_KERNEL) -> None:
    host, port = endpoint.split(":")
    obfuscation = ""
    if mode == MODE_KERNEL:
        obfuscation = f"""Jc = 4
Jmin = 40
Jmax = 70
S1 = 0
S2 = 0
H1 = 1
H2 = 2
H3 = 3
H4 = 4
I1 = {_I1_VAL}
I2 = {_I2_VAL}
"""
    dns_v4 = config.vwn_conf_get("DNS_V4_PRIMARY") or "1.1.1.1"
    conf = f"""[Interface]
PrivateKey = {private_key}
Address = {ipv4}/32
DNS = {dns_v4}
MTU = 1280
Table = off
{obfuscation}
[Peer]
PublicKey = {WARP_SERVER_PUBKEY}
Endpoint = {host}:{port}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
"""
    write_atomic(AWG_CONF, conf, mode=0o600)


def _create_awg_systemd() -> None:
    unit = f"""[Unit]
Description=AmneziaWG WARP tunnel (warp0)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={AWG_QUICK_BIN} up {AWG_CONF}
ExecStop={AWG_QUICK_BIN} down {AWG_CONF}

[Install]
WantedBy=multi-user.target
"""
    write_atomic(AWG_SERVICE_FILE, unit, mode=0o644)
    shell.run(["systemctl", "daemon-reload"], check=False)


def _apply_amnezia_outbound(notify: bool = True) -> None:
    tag = _tag_for_method("amnezia")
    outbound = {
        "tag": tag, "protocol": "freedom",
        "settings": {},
        "streamSettings": {"sockopt": {"interface": AWG_IFACE}},
    }
    paths = _apply_config_paths()
    for path in paths:
        cfg = read_cfg(path)
        if cfg is None:
            continue
        cfg.setdefault("outbounds", [])
        cfg["outbounds"] = [o for o in cfg["outbounds"] if o.get("tag") != tag]
        cfg["outbounds"].append(outbound)
        write_atomic(path, json.dumps(cfg, indent=2, ensure_ascii=False))
    if paths:
        _apply_socks_inbound(paths[0], 10809, tag)
    if notify:
        from vwn.cores.refresh import after_xray_config_change
        after_xray_config_change()


def _download_amneziawg_go() -> None:
    """Скачать amneziawg-go (нужен для systemd unit в kernel mode)."""
    if os.path.exists(AWG_GO_BIN):
        return
    arch = (shell.run(["uname", "-m"], capture=True).stdout or "").strip()
    mapped = {"x86_64": "amd64", "aarch64": "arm64"}.get(arch, "amd64")
    url = AWG_GO_URL.format(arch=mapped)
    shell.run(["curl", "-fL", "-o", AWG_GO_BIN, url], timeout=60, check=True)
    os.chmod(AWG_GO_BIN, 0o755)


def install_amnezia() -> None:
    print("  WARP keys...")
    keys = _generate_keys()
    if not keys.get("WARP_PRIVATE_KEY"):
        raise RuntimeError("Failed to get WARP private key")
    print("  Endpoint...")
    endpoint = _pick_endpoint(500)
    print(f"  {endpoint}")
    print("  AmneziaWG...")
    mode = _install_amneziawg()
    print(f"  Mode: kernel module")
    _build_awg_conf(keys["WARP_PRIVATE_KEY"], keys["WARP_IPV4"], endpoint, mode)
    _create_awg_systemd()
    print("  Starting amnezia-warp...")
    r = shell.run(["systemctl", "enable", "--now", AWG_SERVICE], check=False, timeout=30)
    time.sleep(5)
    if not shell.service_active(AWG_SERVICE):
        j = shell.run(["journalctl", "-u", AWG_SERVICE, "-n", "10", "--no-pager"],
                      capture=True, check=False)
        raise RuntimeError(f"{AWG_SERVICE} не запустился:\n{j.stdout or j.stderr}")
    # ponytail: проверяем что интерфейс действительно поднят
    if not _check_tunnel_alive("amnezia"):
        raise RuntimeError(f"Интерфейс {AWG_IFACE} не появился после запуска {AWG_SERVICE}")
    _apply_amnezia_outbound(notify=False)
    config.vwn_conf_set("WARP_METHOD", "amnezia")
    config.vwn_conf_set("WARP_ENDPOINT", endpoint)
    config.vwn_conf_del("WARP_STOPPED")
    _finish_change()
    print("  WARP (AmneziaWG) installed")


def remove_amnezia(notify: bool = True) -> None:
    shell.run(["systemctl", "stop", AWG_SERVICE], check=False)
    shell.run(["systemctl", "disable", AWG_SERVICE], check=False)
    for f in (AWG_SERVICE_FILE, AWG_CONF):
        if os.path.exists(f):
            os.remove(f)
    for b in (AWG_GO_BIN, "/usr/local/bin/wireguard-go"):
        if os.path.exists(b):
            os.remove(b)
    shell.run(["systemctl", "daemon-reload"], check=False)
    _remove_outbound("amnezia", notify=notify)
    config.vwn_conf_del("AWG_MODE")


# ── Method C: warp-svc (legacy) ────────────────────────────────────

def _install_warp_svc() -> None:
    if shutil.which("warp-cli"):
        return
    shell.run(["apt-get", "update"], timeout=60, check=False)
    fd, key_tmp = tempfile.mkstemp(prefix="cloudflare-warp-", suffix=".asc")
    os.close(fd)
    try:
        shell.run(["curl", "-fL",
            "https://pkg.cloudflareclient.com/pubkey.gpg", "-o",
            key_tmp], timeout=30, check=False)
        shell.run(["gpg", "--yes", "--dearmor", "-o",
            "/usr/share/keyrings/cloudflare-warp.gpg",
            key_tmp], timeout=10, check=False)
    finally:
        try:
            os.remove(key_tmp)
        except OSError:
            pass
    lsb = (shell.run(["lsb_release", "-cs"], capture=True, check=False).stdout or "jammy").strip()
    write_atomic(
        "/etc/apt/sources.list.d/cloudflare-client.list",
        f"deb [arch=amd64 signed-by=/usr/share/keyrings/cloudflare-warp.gpg] "
        f"https://pkg.cloudflareclient.com/ {lsb} main\n",
        mode=0o644)
    shell.run(["apt-get", "update"], timeout=60, check=False)
    r = shell.run(["apt-get", "install", "-y", "cloudflare-warp"], timeout=120, check=False)
    if r.returncode != 0 or not shutil.which("warp-cli"):
        raise RuntimeError("Failed to install cloudflare-warp package")
    # stop after install — apt may auto-start and hijack routing
    shell.run(["systemctl", "stop", "warp-svc"], check=False)


def _run_warp_register() -> subprocess.CompletedProcess:
    return subprocess.run(
        ["script", "-q", "-c", "warp-cli registration new", "/dev/null"],
        input="y\n", capture_output=True, text=True, timeout=60)


def _config_warp_svc() -> None:
    # start daemon WITHOUT auto-connect (prevent full-tunnel hijack)
    shell.run(["systemctl", "start", "warp-svc"], check=False)
    time.sleep(3)
    # set proxy mode BEFORE registration
    shell.run(["warp-cli", "mode", "proxy"], check=False)
    shell.run(["warp-cli", "proxy", "port", "40000"], check=False)
    r = _run_warp_register()
    if r.returncode != 0:
        shell.run(["warp-cli", "registration", "delete"], check=False)
        time.sleep(2)
        for _ in range(3):
            r = _run_warp_register()
            if r.returncode == 0:
                break
            time.sleep(3)
    shell.run(["warp-cli", "connect"], check=False)
    time.sleep(5)
    # enable on boot only after everything is working
    shell.run(["systemctl", "enable", "warp-svc"], check=False)


def _apply_warp_svc_outbound(notify: bool = True) -> None:
    tag = _tag_for_method("warp-svc")
    outbound = {
        "tag": tag, "protocol": "freedom",
        "settings": {},
        "streamSettings": {"sockopt": {"dialerProxy": "socks5://127.0.0.1:40000"}},
    }
    for path in _apply_config_paths():
        cfg = read_cfg(path)
        if cfg is None:
            continue
        cfg.setdefault("outbounds", [])
        cfg["outbounds"] = [o for o in cfg["outbounds"] if o.get("tag") != tag]
        cfg["outbounds"].append(outbound)
        write_atomic(path, json.dumps(cfg, indent=2, ensure_ascii=False))
    if notify:
        from vwn.cores.refresh import after_xray_config_change
        after_xray_config_change()


def install_warp_svc() -> None:
    print("  Installing cloudflare-warp package...")
    _install_warp_svc()
    print("  Configuring...")
    _config_warp_svc()
    # ponytail: проверяем что warp-svc реально подключился
    if not _check_tunnel_alive("warp-svc"):
        print("  Warning: warp-svc may not be connected, check 'warp-cli status'")
    print("  Applying Xray outbound...")
    _apply_warp_svc_outbound(notify=False)
    config.vwn_conf_set("WARP_METHOD", "warp-svc")
    config.vwn_conf_del("WARP_STOPPED")
    _finish_change()
    print("  WARP (warp-svc) installed")


def remove_warp_svc(notify: bool = True) -> None:
    shell.run(["warp-cli", "disconnect"], check=False)
    shell.run(["systemctl", "stop", "warp-svc"], check=False)
    shell.run(["systemctl", "disable", "warp-svc"], check=False)
    shell.run(["apt-get", "remove", "-y", "cloudflare-warp"], check=False)
    for f in ("/etc/apt/sources.list.d/cloudflare-client.list",
              "/usr/share/keyrings/cloudflare-warp.gpg"):
        if os.path.exists(f):
            os.remove(f)
    _remove_outbound("warp-svc", notify=notify)


# ── Unified API ────────────────────────────────────────────────────

_METHODS = {
    "native": (install_native, remove_native),
    "amnezia": (install_amnezia, remove_amnezia),
    "warp-svc": (install_warp_svc, remove_warp_svc),
}


def install(method: str = "native") -> None:
    if method not in _METHODS:
        raise ValueError(f"Unknown WARP method: {method}")
    cur = config.vwn_conf_get("WARP_METHOD")
    if cur:
        print(f"  WARP already installed ({cur}). Remove first.")
        return
    _METHODS[method][0]()


def remove() -> None:
    cur = config.vwn_conf_get("WARP_METHOD") or ""
    remover = _METHODS.get(cur, (None, remove_native))[1]
    remover(notify=False)
    config.vwn_conf_del("WARP_METHOD")
    config.vwn_conf_del("WARP_ENDPOINT")
    config.vwn_conf_del("WARP_TUNNEL_MODE")
    config.vwn_conf_del("WARP_STOPPED")
    _finish_change()
    print("  WARP removed")


# ponytail: stop/start без удаления (FIX #5 из оригинала).
# Stop убирает outbound + routing из конфигов, ключи и конфиг остаются.
# Start восстанавливает outbound + routing из сохранённых данных.

def stop() -> None:
    """Остановить WARP без удаления конфига и ключей."""
    method = config.vwn_conf_get("WARP_METHOD") or ""
    if not method:
        print("  WARP не настроен")
        return
    if method == "native":
        pass  # ponytail: native — kernel wireguard, нет сервиса для остановки
    elif method == "amnezia":
        shell.run(["systemctl", "stop", AWG_SERVICE], check=False)
    elif method == "warp-svc":
        shell.run(["warp-cli", "disconnect"], check=False)
    _remove_outbound(method, notify=False)
    config.vwn_conf_set("WARP_STOPPED", "1")
    # ponytail: WARP_TUNNEL_MODE НЕ удаляем — start() восстановит routing
    _finish_change()
    print(f"  WARP ({method}) остановлен — ключи и конфиг сохранены")


def start() -> None:
    """Запустить ранее остановленный WARP (без переустановки)."""
    method = config.vwn_conf_get("WARP_METHOD") or ""
    if not method:
        print("  WARP не настроен")
        return
    keys = _load_saved_keys()
    endpoint = config.vwn_conf_get("WARP_ENDPOINT") or ""
    if method == "native":
        if not keys or not endpoint:
            print("  Ключи WARP не найдены, переустановите WARP")
            return
        _apply_native_outbound(keys["WARP_PRIVATE_KEY"], keys["WARP_IPV4"],
                               endpoint, notify=False)
    elif method == "amnezia":
        if not shell.service_active(AWG_SERVICE):
            shell.run(["systemctl", "start", AWG_SERVICE], check=False, timeout=30)
            time.sleep(3)
        if not _check_tunnel_alive("amnezia"):
            print(f"  Интерфейс {AWG_IFACE} не поднялся")
            return
        _apply_amnezia_outbound(notify=False)
    elif method == "warp-svc":
        shell.run(["warp-cli", "connect"], check=False)
        time.sleep(5)
        _apply_warp_svc_outbound(notify=False)
    tag = _tag_for_method(method)
    mode = config.vwn_conf_get("WARP_TUNNEL_MODE") or ""
    if mode and _check_tunnel_alive(method):
        _add_routing_rule_if_missing(tag, mode, notify=False)
    config.vwn_conf_del("WARP_STOPPED")
    _finish_change()
    print(f"  WARP ({method}) запущен")


def _check_tunnel_alive(method: str) -> bool:
    """Проверить, что туннель WARP реально работает перед добавлением routing."""
    if method == "native":
        keys = _load_saved_keys()
        endpoint = config.vwn_conf_get("WARP_ENDPOINT") or ""
        return bool(keys.get("WARP_PRIVATE_KEY") and endpoint)
    elif method == "amnezia":
        r = shell.run(["ip", "link", "show", AWG_IFACE],
                      check=False, capture=True, timeout=5)
        return r.returncode == 0
    elif method == "warp-svc":
        r = shell.run(["warp-cli", "status"], check=False, capture=True, timeout=10)
        return r.returncode == 0 and "Connected" in (r.stdout or "")
    return False


def reapply_warp() -> None:
    """Повторно применить WARP outbound ко всем конфигам (после provision)."""
    from vwn.core import config as _cfg
    from vwn.modules.tunnels import normalize_tunnel_conflicts

    normalize_tunnel_conflicts()
    method = config.vwn_conf_get("WARP_METHOD") or ""
    if not method:
        return
    if (_cfg.vwn_conf_get("WARP_STOPPED") or "") == "1":
        return
    tag = _tag_for_method(method)
    if method == "native":
        keys = _load_saved_keys()
        endpoint = config.vwn_conf_get("WARP_ENDPOINT") or ""
        if keys and endpoint:
            _apply_native_outbound(keys["WARP_PRIVATE_KEY"], keys["WARP_IPV4"],
                                   endpoint, notify=False)
    elif method == "amnezia":
        _apply_amnezia_outbound(notify=False)
    elif method == "warp-svc":
        _apply_warp_svc_outbound(notify=False)
    mode = config.vwn_conf_get("WARP_TUNNEL_MODE") or ""
    _add_routing_rule_if_missing(tag, mode, notify=False)
    from vwn.cores.refresh import after_xray_config_change
    after_xray_config_change()


def _load_saved_keys() -> dict[str, str]:
    """Прочитать сохранённые WARP-ключи из warp-keys.env."""
    if not os.path.exists(WARP_KEYS_FILE):
        return {}
    keys = {}
    with open(WARP_KEYS_FILE) as f:
        for line in f:
            line = line.strip()
            if "=" in line:
                k, v = line.split("=", 1)
                keys[k] = v
    return keys


def status() -> dict:
    method = config.vwn_conf_get("WARP_METHOD") or ""
    stopped = (config.vwn_conf_get("WARP_STOPPED") or "") == "1"
    active = bool(method) and not stopped
    return {"method": method, "active": active, "stopped": stopped,
            "endpoint": config.vwn_conf_get("WARP_ENDPOINT") or "",
            "awg_mode": config.vwn_conf_get("AWG_MODE") or ""}

def add_domain(domain: str) -> bool:
    from vwn.modules._domains import add_domain as _ad
    method = config.vwn_conf_get("WARP_METHOD") or "warp-svc"
    return _ad(WARP_DOMAIN_TAG, domain, routing_tag=_tag_for_method(method))


def remove_domain(index: int) -> None:
    from vwn.modules._domains import remove_domain as _rd
    method = config.vwn_conf_get("WARP_METHOD") or "warp-svc"
    _rd(WARP_DOMAIN_TAG, index, routing_tag=_tag_for_method(method))


def list_domains() -> list[str]:
    from vwn.modules._domains import list_domains as _ld
    return _ld(WARP_DOMAIN_TAG)


def check_ip() -> dict:
    import subprocess as _sp
    result: dict[str, str] = {"direct": "", "warp": "", "country": "", "error": ""}
    r = _sp.run(["curl", "-fL", "--max-time", "15", "https://api.ipify.org"],
                capture_output=True, text=True, timeout=20)
    result["direct"] = r.stdout.strip() if r.returncode == 0 else ""
    method = config.vwn_conf_get("WARP_METHOD") or ""
    if method == "native":
        r = _sp.run(["curl", "-fL", "--max-time", "15",
                     "--socks5-hostname", "127.0.0.1:10808",
                     "https://api.ipify.org"],
                    capture_output=True, text=True, timeout=20)
    elif method == "warp-svc":
        r = _sp.run(["curl", "-fL", "--max-time", "15",
                     "-x", "socks5://127.0.0.1:40000",
                     "https://api.ipify.org"],
                    capture_output=True, text=True, timeout=20)
    elif method == "amnezia":
        r = _sp.run(["curl", "-fL", "--max-time", "15",
                     "--socks5-hostname", "127.0.0.1:10809",
                     "https://api.ipify.org"],
                    capture_output=True, text=True, timeout=20)
    else:
        r = _sp.run(["false"], capture_output=True, timeout=5)
    result["warp"] = r.stdout.strip() if r.returncode == 0 else ""
    if r.returncode != 0 and not result["warp"]:
        err = (r.stderr or "").strip()
        result["error"] = err[:200] if err else f"exit code {r.returncode}"
    if result["warp"]:
        try:
            r = _sp.run(["mmdblookup", "--file", "/usr/local/share/GeoLite2-Country.mmdb",
                         "--ip", result["warp"]],
                        capture_output=True, text=True, check=False)
        except FileNotFoundError:
            return result
        m = __import__("re").search(r'"iso_code":\s+"([A-Z]{2})"', r.stdout or "")
        result["country"] = m.group(1) if m else ""
    return result


def upgrade() -> None:
    method = config.vwn_conf_get("WARP_METHOD") or ""
    if not method:
        return
    stopped = (config.vwn_conf_get("WARP_STOPPED") or "") == "1"
    if method == "native":
        old = WGCF_BIN + ".bak"
        old_keys = None
        if os.path.exists(WARP_KEYS_FILE):
            with open(WARP_KEYS_FILE, "rb") as fh:
                old_keys = fh.read()
        if os.path.exists(WGCF_BIN):
            shutil.move(WGCF_BIN, old)
        try:
            _install_wgcf()
            keys = _generate_keys(force_new=True)
            endpoint = _pick_endpoint()
            if not stopped:
                _apply_native_outbound(keys["WARP_PRIVATE_KEY"],
                                       keys["WARP_IPV4"], endpoint,
                                       notify=False)
            config.vwn_conf_set("WARP_ENDPOINT", endpoint)
        except Exception:
            if old_keys is not None:
                write_atomic(WARP_KEYS_FILE, old_keys, mode=0o600)
            elif os.path.exists(WARP_KEYS_FILE):
                os.remove(WARP_KEYS_FILE)
            if os.path.exists(old):
                shutil.move(old, WGCF_BIN)
            raise
        finally:
            Path(old).unlink(missing_ok=True)
    elif method == "amnezia":
        shell.run(["apt-get", "install", "-y", "--only-upgrade",
                   "amneziawg", "amneziawg-tools"], timeout=60, check=False)
        if not stopped:
            shell.run(["systemctl", "restart", AWG_SERVICE], check=False)
    elif method == "warp-svc":
        shell.run(["apt-get", "install", "-y", "--only-upgrade",
                   "cloudflare-warp"], timeout=120, check=False)
        if not stopped:
            shell.run(["systemctl", "restart", "warp-svc"], check=False)
    if stopped:
        return
    _finish_change()
