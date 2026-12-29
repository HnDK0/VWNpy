import base64
import json
import os
import re
import time

from vwn.core import config, shell
from vwn.core.atomic import write_atomic
from vwn.core.color import console
from vwn.modules._outbound import add_outbound, read_cfg, remove_outbound

PORT = 40002
TAG = "psiphon"
BIN = "/usr/local/bin/psiphon-tunnel-core"
CONFIG = "/usr/local/etc/xray/psiphon.json"
SERVICE = "/etc/systemd/system/psiphon.service"
MODE_FILE = "/usr/local/etc/xray/psiphon_mode"
COUNTRY_FILE = "/usr/local/etc/xray/psiphon_country"
DATA_DIR = "/var/lib/psiphon"
LOG_DIR = "/var/log/psiphon"
USER = "psiphon"

SERVER_LIST_URL = ("https://s3.amazonaws.com/psiphon/web/"
                   "mjr4-p23r-puwl/server_list_compressed")
# Ключ подписи server_list_compressed. Обязан быть ровно 732 симв. и совпадать
# с signingPublicKeyDigest (sha256 строки ключа) в скачанном листе.
# Если Psiphon падает в логе с "illegal base64 data at input byte N" — ключ
# повреждён. Проверка: python -m pytest tests/test_psiphon.py::test_server_list_key_valid
#
# Как получить актуальный ключ, если Psiphon его сменит:
#   1. Скачать лист: curl -sSfL <SERVER_LIST_URL> -o list.gz (gzip, скип 2 байт
#      заголовка), распаковать -> JSON -> поле signingPublicKeyDigest = sha256
#      строки ключа.
#   2. Извлечь кандидата из официальных клиентов Psiphon (Android/iOS/Windows):
#      grep бинаря по base64-префиксу "MIICIDAN...".
#   3. Принять кандидата, у которого sha256(строка) == signingPublicKeyDigest.
SERVER_LIST_KEY = ("MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEA"
                   "t7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax"
                   "3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdym"
                   "twzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvK"
                   "wRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RR"
                   "wLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/K"
                   "rvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVt"
                   "cTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7Gs"
                   "tZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqco"
                   "dWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGj"
                   "VZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZY"
                   "sje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6"
                   "YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV"
                   "7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBs"
                   "oAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4e"
                   "r68iCID+rsCAQM=")


COUNTRIES = [
    ("AU", "Australia"), ("AT", "Austria"), ("BR", "Brazil"),
    ("BG", "Bulgaria"), ("CA", "Canada"), ("CZ", "Czech Republic"),
    ("EE", "Estonia"), ("FI", "Finland"), ("FR", "France"),
    ("DE", "Germany"), ("HU", "Hungary"), ("IN", "India"),
    ("IE", "Ireland"), ("IL", "Israel"), ("IT", "Italy"),
    ("JP", "Japan"), ("LV", "Latvia"), ("LT", "Lithuania"),
    ("MY", "Malaysia"), ("NL", "Netherlands"), ("NO", "Norway"),
    ("PL", "Poland"), ("RO", "Romania"), ("SG", "Singapore"),
    ("SK", "Slovakia"), ("ES", "Spain"), ("SE", "Sweden"),
    ("CH", "Switzerland"), ("UA", "Ukraine"),
    ("GB", "United Kingdom"), ("US", "United States"),
]


def _bin_url() -> str:
    arch = shell.run(["uname", "-m"], capture=True).stdout.strip()
    if arch != "x86_64":
        raise RuntimeError(
            f"Psiphon tunnel-core доступен только для x86_64, "
            f"ваша архитектура: {arch}"
        )
    return ("https://github.com/Psiphon-Labs/"
            "psiphon-tunnel-core-binaries/raw/master/linux/"
            "psiphon-tunnel-core-x86_64")


_WARP_PORTS = {"native": 10808, "amnezia": 10809, "warp-svc": 40000}


def _warp_method() -> str:
    return config.vwn_conf_get("WARP_METHOD") or ""


def _warp_port() -> int:
    """SOCKS-порт WARP по текущему WARP_METHOD (legacy fallback 40000)."""
    method = _warp_method()
    if method in _WARP_PORTS:
        return _WARP_PORTS[method]
    if method:
        console.print(
            f"[yellow]Неизвестный WARP_METHOD={method!r}: использую порт 40000[/]")
    else:
        console.print("[yellow]WARP_METHOD не задан: legacy-порт 40000[/]")
    return 40000


def _warp_upstream() -> str:
    return f"socks5://127.0.0.1:{_warp_port()}"


def _write_config(country: str = "", upstream: str = "") -> None:
    if country and not re.fullmatch(r"[A-Z]{2}", country):
        raise ValueError(f"Invalid country code: {country!r}")
    os.makedirs(os.path.dirname(CONFIG), exist_ok=True)
    cfg = {
        "PropagationChannelId": "FFFFFFFFFFFFFFFF",
        "SponsorId": "FFFFFFFFFFFFFFFF",
        "LocalSocksProxyPort": PORT,
        "DisableLocalHTTPProxy": True,
        "EgressRegion": country,
        "DataRootDirectory": DATA_DIR,
        "RemoteServerListSignaturePublicKey": SERVER_LIST_KEY,
        "RemoteServerListURLs": [
            {
                "URL": base64.b64encode(SERVER_LIST_URL.encode()).decode(),
                "OnlyAfterAttempts": 0,
                "SkipVerify": False,
            }
        ],
        "RemoteServerListDownloadFilename": "remote_server_list",
        "NetworkID": "default",
        "ConnectionWorkerPoolSize": 10,
        "LimitTunnelProtocols": [],
        "EmitDiagnosticNotices": True,
    }
    if upstream:
        cfg["UpstreamProxyURL"] = upstream
    write_atomic(CONFIG, json.dumps(cfg, indent=2), mode=0o644)
    write_atomic(COUNTRY_FILE, country + "\n", mode=0o644)


def _setup_service() -> bool:
    os.makedirs(LOG_DIR, exist_ok=True)
    os.makedirs(DATA_DIR, exist_ok=True)
    if shell.run(["id", USER], check=False, capture=True).returncode != 0:
        shell.run(["useradd", "-r", "-s", "/sbin/nologin", "-d", DATA_DIR, USER],
                  check=False)
    shell.run(["chown", "-R", f"{USER}:{USER}", DATA_DIR], check=False)
    shell.run(["chown", "-R", f"{USER}:{USER}", LOG_DIR], check=False)
    unit = f"""[Unit]
Description=Psiphon Tunnel Core
After=network.target

[Service]
Type=simple
User={USER}
ExecStart={BIN} -config {CONFIG}
Restart=on-failure
RestartSec=5
StandardOutput=append:{LOG_DIR}/psiphon.log
StandardError=append:{LOG_DIR}/psiphon.log

[Install]
WantedBy=multi-user.target
"""
    write_atomic(SERVICE, unit, mode=0o644)
    shell.run(["systemctl", "daemon-reload"], check=False)
    shell.run(["systemctl", "enable", "psiphon"], check=False)
    shell.run(["systemctl", "restart", "psiphon"], check=False)
    for _ in range(15):
        if shell.port_listening(PORT):
            break
        time.sleep(2)
    if not (shell.service_active("psiphon") and shell.port_listening(PORT)):
        console.print("[yellow]Psiphon не запустился (сервис неактивен или порт "
                      f"{PORT} не слушает) — outbound не добавлен[/]")
        return False
    return True


def install(country: str = "", tunnel_mode: str = "plain") -> bool:
    if not os.path.isfile(BIN):
        url = _bin_url()
        shell.run(["curl", "-fL", "-o", BIN, url], timeout=120, check=True)
        shell.run(["chmod", "+x", BIN], check=True)
    upstream = ""
    if tunnel_mode == "warp":
        if (config.vwn_conf_get("WARP_STOPPED") or "") == "1":
            console.print(
                "[yellow]WARP остановлен — сначала запустите WARP, "
                "Psiphon не установлен[/]")
            return False
        port = _warp_port()
        if _warp_method() and not shell.port_listening(port):
            console.print(
                f"[yellow]WARP не готов: порт 127.0.0.1:{port} не слушает — "
                "Psiphon не установлен[/]")
            return False
        upstream = f"socks5://127.0.0.1:{port}"
    write_atomic(MODE_FILE, tunnel_mode, mode=0o644)
    _write_config(country, upstream)
    if not _setup_service():
        return False
    add_outbound(TAG, "socks", PORT)
    from vwn.core import config as _cfg
    if _cfg.core_name() != "mihomo":
        # add_outbound уже обновил mihomo; рестарт нужен только Xray
        from vwn.cores.refresh import restart_active_services
        restart_active_services()
    time.sleep(3)
    return True


def change_country(country: str) -> None:
    """Сменить страну выхода и перезапустить Psiphon (режим plain/warp сохраняется)."""
    mode = "plain"
    if os.path.isfile(MODE_FILE):
        with open(MODE_FILE) as f:
            mode = f.read().strip() or "plain"
    if mode == "warp" and (config.vwn_conf_get("WARP_STOPPED") or "") == "1":
        console.print(
            "[yellow]WARP остановлен — сначала запустите WARP (warp start), "
            "затем меняйте страну Psiphon[/]")
        return False
    upstream = _warp_upstream() if mode == "warp" else ""
    _write_config(country, upstream)
    shell.run(["systemctl", "restart", "psiphon"], check=False)


def remove() -> None:
    shell.run(["systemctl", "stop", "psiphon"], check=False)
    shell.run(["systemctl", "disable", "psiphon"], check=False)
    for f in [SERVICE, BIN, CONFIG, MODE_FILE, COUNTRY_FILE]:
        if os.path.isfile(f):
            os.remove(f)
    for d in [DATA_DIR, LOG_DIR]:
        if os.path.isdir(d):
            shell.run(["rm", "-rf", d], check=False)
    shell.run(["systemctl", "daemon-reload"], check=False)
    config.vwn_conf_del("PSIPHON_TUNNEL_MODE")
    remove_outbound(TAG)
    from vwn.modules._domains import remove_file as _rmd
    _rmd(TAG)
    from vwn.core import config as _cfg
    if _cfg.core_name() != "mihomo":
        from vwn.cores.refresh import restart_active_services
        restart_active_services()


def add_domain(domain: str) -> bool:
    from vwn.modules._domains import add_domain as _ad
    return _ad(TAG, domain)


def remove_domain(index: int) -> None:
    from vwn.modules._domains import remove_domain as _rd
    _rd(TAG, index)


def list_domains() -> list[str]:
    from vwn.modules._domains import list_domains as _ld
    return _ld(TAG)


def reapply_routing() -> None:
    """Повторно применить outbound + routing rule для Psiphon (после rebuild_configs)."""
    from vwn.core import config as _cfg
    from vwn.core.atomic import write_atomic
    from vwn.modules._outbound import _paths, add_outbound, has_outbound, is_installed
    from vwn.modules.tunnels import insert_before_catchall, normalize_tunnel_conflicts
    from vwn.modules._domains import list_domains as _ld
    normalize_tunnel_conflicts()
    mode = _cfg.vwn_conf_get("PSIPHON_TUNNEL_MODE") or ""
    if not (os.path.isfile(BIN) or is_installed(TAG)):
        return
    if not has_outbound(TAG):
        add_outbound(TAG, "socks", PORT)
    rule = None
    if mode == "Global":
        rule = {"type": "field", "port": "0-65535", "outboundTag": TAG}
    elif mode == "Split":
        domains = _ld(TAG)
        if not domains:
            domains = ["whoer.net"]
        rule = {"type": "field", "domain": [f"domain:{d}" for d in domains],
                "outboundTag": TAG}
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
            write_atomic(path, json.dumps(cfg, indent=2, ensure_ascii=False))
    from vwn.cores.refresh import after_xray_config_change
    after_xray_config_change()


def status(active: "bool | None" = None) -> dict:
    if active is None:
        active = shell.service_active("psiphon")
    country = ""
    if os.path.isfile(COUNTRY_FILE):
        with open(COUNTRY_FILE) as f:
            country = f.read().strip()
    mode = "plain"
    if os.path.isfile(MODE_FILE):
        with open(MODE_FILE) as f:
            mode = f.read().strip()
    return {"active": active, "country": country, "mode": mode, "port": PORT}
