"""Единый источник путей и CRUD для vwn.conf."""

import base64
import os
import re

from vwn.core.atomic import write_atomic

XRAY_DIR = "/usr/local/etc/xray"
XRAY_BIN = "/usr/local/bin/xray"

def vwn_conf_path() -> str:
    return os.path.join(XRAY_DIR, "vwn.conf")

VWN_LIB = "/usr/local/lib/vwn"
CONFIG_DIR = os.path.join(VWN_LIB, "config")
NGINX_CONF_DIR = "/etc/nginx/conf.d"
NGINX_LOOPBACK_CONF = os.path.join(NGINX_CONF_DIR, "xray.conf")
NGINX_MAIN_CONF = "/etc/nginx/nginx.conf"
SYSTEMD_DIR = "/etc/systemd/system"
CERT_DIR = "/etc/nginx/cert"

def connect_host_file_path() -> str:
    return os.path.join(XRAY_DIR, "connect_host")


def connect_host() -> str:
    """Хост подключения CDN из connect_host (пусто, если файла нет)."""
    try:
        with open(connect_host_file_path(), encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""

# Внутренние порты (loopback, в UFW не идут)
NGINX_LOOPBACK_PORT = 8443
XRAY_GRPC_PORT = 50001
XRAY_XHTTP_PORT = 50002
XRAY_WS_PORT = 50003
REALITY_PUBLIC_PORT = 443

NGINX_SERVICE = "nginx"
XRAY_CONFIG_FILES = ("xray-reality.json", "grpc.json", "xhttp.json", "ws.json")
XRAY_SERVICES = ("xray-reality", "xray-grpc", "xray-xhttp", "xray-ws")

# ── Selectable core ────────────────────────────────────────────────
CORE_DEFAULT = "xray"
CORE_NAMES = ("xray", "mihomo")
MIHOMO_BIN = "/usr/local/bin/mihomo"
MIHOMO_DIR = "/usr/local/etc/mihomo"
MIHOMO_CONFIG_FILES = ("reality.yaml", "grpc.yaml", "xhttp.yaml", "ws.yaml")
MIHOMO_SERVICES = ("mihomo-reality", "mihomo-grpc", "mihomo-xhttp", "mihomo-ws")
KEYSTORE = os.path.join(XRAY_DIR, "keys.env")

KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_B64_PREFIX = "@b64:"
_CONF_CACHE: "tuple[tuple, dict[str, str]] | None" = None


def _read_conf_values(path: str) -> "dict[str, str] | None":
    global _CONF_CACHE
    try:
        st = os.stat(path)
    except OSError:
        _CONF_CACHE = None
        return None
    key = (path, st.st_ino, st.st_mtime_ns, st.st_size)
    if _CONF_CACHE is not None and _CONF_CACHE[0] == key:
        return _CONF_CACHE[1]
    values: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.rstrip("\n")
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                values[k] = v.strip()
    except OSError:
        _CONF_CACHE = None
        return None
    _CONF_CACHE = (key, values)
    return values


def vwn_conf_get(key: str) -> "str | None":
    """Прочитать значение из vwn.conf (с декодом @b64)."""
    values = _read_conf_values(vwn_conf_path())
    if values is None:
        return None
    v = values.get(key)
    if v is None:
        return None
    if v.startswith(_B64_PREFIX):
        try:
            return base64.b64decode(v[len(_B64_PREFIX):]).decode("utf-8")
        except Exception as exc:
            from vwn.core.color import _err
            _err.print(f"vwn.conf: повреждённое значение @b64 для {key}: {exc}")
            return None
    return v


def _write_conf_lines(lines: "list[str]") -> None:
    global _CONF_CACHE
    write_atomic(vwn_conf_path(), "\n".join(lines) + ("\n" if lines else ""))
    _CONF_CACHE = None


def vwn_conf_set(key: str, value: str) -> None:
    """Записать/обновить значение в vwn.conf. Небезопасные значения кодируются в @b64."""
    if not KEY_RE.match(key):
        raise ValueError(f"Недопустимый ключ: {key}")
    value = "" if value is None else str(value)
    safe = value
    if re.search(r"[^a-zA-Z0-9_=.,:@%/\-]", value):
        safe = _B64_PREFIX + base64.b64encode(value.encode("utf-8")).decode("ascii")

    lines = []
    found = False
    if os.path.isfile(vwn_conf_path()):
        with open(vwn_conf_path(), encoding="utf-8") as fh:
            for raw in fh:
                line = raw.rstrip("\n")
                if line.split("=", 1)[0] == key:
                    lines.append(f"{key}={safe}")
                    found = True
                else:
                    lines.append(line)
    if not found:
        lines.append(f"{key}={safe}")
    _write_conf_lines(lines)


def vwn_conf_del(key: str) -> None:
    """Удалить ключ из vwn.conf."""
    if not os.path.isfile(vwn_conf_path()):
        return
    lines = []
    with open(vwn_conf_path(), encoding="utf-8") as fh:
        for raw in fh:
            if raw.rstrip("\n").split("=", 1)[0] == key:
                continue
            lines.append(raw.rstrip("\n"))
    _write_conf_lines(lines)


def core_name() -> str:
    """Активное ядро из vwn.conf (по умолчанию xray)."""
    value = vwn_conf_get("CORE") or CORE_DEFAULT
    return value if value in CORE_NAMES else CORE_DEFAULT
