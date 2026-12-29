"""Генерация конфигов Xray (Reality / gRPC / XHTTP) и loopback-nginx.

Архитектура (self-steal): 443 → Xray(Reality, serverNames=[DOMAIN],
dest=127.0.0.1:8443) → не прошедшие Reality-аутентификацию уходят в nginx
(loopback, настоящий сертификат DOMAIN) → location /<serviceName> (grpc_pass)
→ Xray(gRPC) :50001, /xhttp (grpc_pass) → Xray(XHTTP) :50002.

SNI Reality всегда равен DOMAIN: зонд получает ваш реальный сайт с
сертификатом, совпадающим с SNI. Менять SNI отдельно от домена нельзя —
используйте update_domain().

Настройки максимально близки к боевым шаблонам оригинального VWN
(sockopt BBR, routeOnly-sniffing, dns, outbounds туннелей, блокировки
mail/bt/private, policy). Каждый протокол — отдельный конфиг-файл.
"""

import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import urllib.parse
import uuid
from contextlib import contextmanager

from vwn.core import config, render, shell, system
from vwn.core.atomic import write_atomic
from vwn.core.validate import (validate_domain, validate_grpc_service,
                               validate_port, validate_url)

_logger = logging.getLogger(__name__)

_SNIFFING = {
    "enabled": True,
    "destOverride": ["http", "tls"],
    "routeOnly": True,
}


def _bbr_available() -> bool:
    """BBR реально доступен в ядре (иначе Xray падает на TCP_CONGESTION)."""
    p = "/proc/sys/net/ipv4/tcp_available_congestion_control"
    try:
        with open(p, encoding="utf-8") as fh:
            if "bbr" not in fh.read().split():
                shell.run(["modprobe", "tcp_bbr"], check=False)
        with open(p, encoding="utf-8") as fh:
            return "bbr" in fh.read().split()
    except OSError:
        return False


def _tfo_server_ok() -> bool:
    try:
        with open("/proc/sys/net/ipv4/tcp_fastopen", encoding="utf-8") as fh:
            return int(fh.read().strip()) & 2 != 0
    except (OSError, ValueError):
        return False


def _sockopt(public: bool = True) -> dict:
    """sockopt inbound'а.

    loopback-inbound'ы (grpc/xhttp за nginx): только keepalive — TFO/BBR там
    бессмысленны. Публичный Reality: TFO/BBR только если их поддерживает ядро
    этого сервера, иначе Xray не может выставить опцию сокета.
    """
    opt = {"tcpKeepAliveIdle": 60, "tcpKeepAliveInterval": 10}
    if public:
        if _tfo_server_ok():
            opt["tcpFastOpen"] = True
        if _bbr_available():
            opt["tcpCongestion"] = "bbr"
    return opt


_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")


def _norm_path(path: str) -> str:
    """Путь XHTTP/WS/Reality: ведущий "/", без хвостового, безопасные символы.

    Хвостовой "/" в prefix-location с grpc_pass даёт 301 на запрос без слеша
    и выдаёт существование пути сканеру. Символы ; { } пробелы, переводы строк
    и ".." запрещены (инъекция в nginx/JSON).
    """
    p = (path or "").strip()
    if p and not p.startswith("/"):
        p = "/" + p
    p = p.rstrip("/")
    if not p:
        return "/"
    if not _PATH_RE.fullmatch(p) or ".." in p.split("/"):
        raise ValueError(f"Некорректный путь: {path!r}")
    return p


def _conf_path(raw: str, default: str, what: str) -> str:
    """Публичный путь из старого vwn.conf: при мусоре — warning и default."""
    try:
        p = validate_public_path(raw)
    except ValueError:
        p = "/"
    if p == "/" or not p:
        if raw:
            _logger.warning("%s=%r некорректен — используется %r", what, raw, default)
        return default
    return p


def validate_public_path(path: str, *, other_paths=(), reserved=()) -> str:
    """Строгая проверка пользовательского публичного пути для nginx/клиентов."""
    if not isinstance(path, str) or any(ch.isspace() for ch in path):
        raise ValueError(f"Некорректный путь: {path!r}")
    p = _norm_path(path)
    if p == "/":
        raise ValueError(f"Некорректный путь: {path!r}")
    segs = p[1:].split("/")
    if any(seg in ("", ".", "..") for seg in segs):
        raise ValueError(f"Некорректный путь: {path!r}")
    if "/sub".startswith(p) or p.startswith("/sub/"):
        raise ValueError(f"Путь /sub зарезервирован для подписок: {path!r}")
    for other in (*other_paths, *reserved):
        try:
            o = _norm_path(other)
        except ValueError:
            continue
        if o != "/" and o == p:
            raise ValueError(f"Путь {p!r} конфликтует с {o!r}")
    return p


def _other_public_paths(proto: str) -> list[str]:
    """Занятые/зарезервированные публичные пути других активных протоколов."""
    from vwn.modules.sub import get_disabled_protocols

    disabled = get_disabled_protocols()
    paths: list[str] = []
    if proto != "grpc" and "grpc" not in disabled:
        svc = config.vwn_conf_get("GRPC_SERVICE") or ""
        if svc:
            try:
                paths.append("/" + validate_grpc_service(svc))
            except ValueError:
                pass
    if proto != "xhttp" and "xhttp" not in disabled:
        p = _conf_path(config.vwn_conf_get("XHTTP_PATH") or "",
                       "/xhttp", "XHTTP_PATH")
        if p and p != "/":
            paths.append(p)
        paths.append("/xhttp")
    if proto != "ws" and "ws" not in disabled:
        p = _conf_path(config.vwn_conf_get("WS_PATH") or "", "/ws", "WS_PATH")
        if p and p != "/":
            paths.append(p)
        paths.append("/ws")
    if (proto != "reality" and "reality" not in disabled
            and (config.vwn_conf_get("REALITY_MODE") or "tcp") == "xhttp"):
        rp_raw = config.vwn_conf_get("REALITY_XHTTP_PATH") or ""
        if rp_raw:
            try:
                rp = _norm_path(rp_raw)
            except ValueError:
                rp = ""
            if rp and rp != "/":
                paths.append(rp)
    return paths


def _resolve_reality_xhttp_path(xhttp_path: "str | None") -> str:
    """Путь Reality-XHTTP: новый ввод — строго, legacy — fallback/замена."""
    others = _other_public_paths("reality")
    if xhttp_path:
        return validate_public_path(xhttp_path, other_paths=others)
    raw_p = config.vwn_conf_get("REALITY_XHTTP_PATH") or ""
    try:
        p = _norm_path(raw_p)
    except ValueError:
        _logger.warning("REALITY_XHTTP_PATH=%r некорректен — сгенерирован новый",
                        raw_p)
        p = "/"
    normalized = []
    for other in others:
        try:
            normalized.append(_norm_path(other))
        except ValueError:
            continue
    xhttp_cur = config.vwn_conf_get("XHTTP_PATH")
    if xhttp_cur:
        try:
            normalized.append(_norm_path(xhttp_cur))
        except ValueError:
            pass
    invalid = not p or p == "/" or p == "/r" or p in normalized
    if not invalid:
        try:
            validate_public_path(p, other_paths=others)
        except ValueError:
            invalid = True
    if invalid:
        if raw_p and p != "/":
            _logger.warning("REALITY_XHTTP_PATH=%r некорректен — сгенерирован новый",
                            raw_p)
        p = validate_public_path(system.generate_random_path(),
                                 other_paths=normalized)
    return p


def resolve_grpc_service_conf(raw: "str | None") -> str:
    """serviceName gRPC из conf: legacy-мусор → grpc с записью в conf."""
    try:
        return validate_grpc_service(raw or "")
    except ValueError:
        _logger.warning("GRPC_SERVICE=%r некорректен — используется grpc", raw)
        if (config.vwn_conf_get("GRPC_SERVICE") or "") == (raw or ""):
            config.vwn_conf_set("GRPC_SERVICE", "grpc")
        return "grpc"


def resolve_domain_conf(raw: "str | None") -> str:
    """DOMAIN из vwn.conf: legacy-мусор → example.com с записью в conf."""
    if not raw:
        return ""
    try:
        return validate_domain(raw)
    except ValueError:
        _logger.warning("DOMAIN=%r некорректен — используется example.com", raw)
        config.vwn_conf_set("DOMAIN", "example.com")
        return "example.com"


_MIHOMO_PROTO_TITLES = {
    "reality": "Reality",
    "grpc": "gRPC",
    "xhttp": "XHTTP",
    "ws": "WS",
}


def _apply_privacy_configs() -> None:
    from vwn.modules import privacy
    privacy._apply_privacy_to_configs()


def _mihomo_active() -> bool:
    return config.core_name() == "mihomo"


def _mihomo_config_path(proto: str) -> str:
    from vwn.cores import mihomo

    return os.path.join(config.MIHOMO_DIR, proto, mihomo._CONFIG_NAMES[proto])


_MIHOMO_PROTO_CONF_KEY = {
    "reality": "DOMAIN",
    "grpc": "GRPC_SERVICE",
    "xhttp": "XHTTP_PATH",
    "ws": "WS_PATH",
}


def _mihomo_protocol_installed(proto: str) -> bool:
    key = _MIHOMO_PROTO_CONF_KEY.get(proto)
    if key and config.vwn_conf_get(key):
        return True
    return os.path.isfile(_mihomo_config_path(proto))


def _require_mihomo_protocol(proto: str) -> None:
    if not _mihomo_protocol_installed(proto):
        raise RuntimeError(f"{_MIHOMO_PROTO_TITLES[proto]} не установлен")


_UNREADABLE = object()


def _snapshot_file(path: str):
    try:
        with open(path, "rb") as fh:
            content = fh.read()
    except OSError:
        if os.path.lexists(path):
            return (_UNREADABLE, None)
        return None
    try:
        mode = os.stat(path).st_mode & 0o7777
    except OSError:
        mode = 0o644
    return content, mode


def _restore_file(path: str, snap) -> None:
    try:
        if snap is None:
            if os.path.exists(path):
                os.unlink(path)
            return
        content, mode = snap
        if content is _UNREADABLE:
            return
        write_atomic(path, content, mode=mode)
    except OSError as exc:
        _logger.warning("не удалось восстановить %s: %s", path, exc)


def _mihomo_snapshot_paths() -> list[str]:
    from vwn.core import tunnel_state

    files = [_mihomo_config_path(k) for k in ("reality", "grpc", "xhttp", "ws")]
    files.extend([config.NGINX_LOOPBACK_CONF, config.NGINX_MAIN_CONF,
                  os.path.join(config.NGINX_CONF_DIR, "sub_map.conf")])
    try:
        files.append(tunnel_state.runtime_file())
    except Exception:
        pass
    return files


@contextmanager
def _mihomo_transaction(keys):
    """Снимок vwn.conf-ключей, YAML и nginx; откат при любой ошибке."""
    from vwn.cores import registry

    snap_keys = set(keys) | {"TUNNELS_STATE", "GRPC_SERVICE", "DOMAIN"}
    from vwn.modules import sub as sub_mod

    conf_snap = {key: config.vwn_conf_get(key) for key in snap_keys}
    file_snap = {path: _snapshot_file(path)
                 for path in _mihomo_snapshot_paths()}
    sub_dir = sub_mod.SUB_DIR
    sub_before: set[str] = set()
    if os.path.isdir(sub_dir):
        for name in os.listdir(sub_dir):
            path = os.path.join(sub_dir, name)
            if os.path.isfile(path):
                sub_before.add(path)
                file_snap.setdefault(path, _snapshot_file(path))
    state = {"nginx_reloaded": False, "services_restarted": False}
    try:
        yield state
    except BaseException:
        for key, value in conf_snap.items():
            if value is None:
                config.vwn_conf_del(key)
            else:
                config.vwn_conf_set(key, value)
        for path, snap in file_snap.items():
            _restore_file(path, snap)
        if os.path.isdir(sub_dir):
            for name in os.listdir(sub_dir):
                path = os.path.join(sub_dir, name)
                if os.path.isfile(path) and path not in sub_before:
                    try:
                        os.remove(path)
                    except OSError as exc:
                        _logger.warning("не удалось удалить %s: %s", path, exc)
        if state["nginx_reloaded"]:
            shell.run(["systemctl", "reload", "nginx"], check=False)
        if state["services_restarted"]:
            try:
                registry.get_core("mihomo").restart_services()
            except Exception as exc:
                _logger.warning(
                    "не удалось перезапустить mihomo после отката: %s", exc)
        raise


def _nginx_test() -> None:
    try:
        shell.run(["nginx", "-t"], check=True, capture=True, timeout=15)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired,
            OSError) as exc:
        detail = ""
        if isinstance(exc, subprocess.CalledProcessError):
            detail = ((exc.stderr or exc.stdout or "") or "").strip()[-500:]
        raise RuntimeError(
            f"nginx config invalid: {detail or exc}") from exc


def _mihomo_commit(state, *, restart: bool = True,
                   rebuild_subs: bool = False) -> None:
    _nginx_test()
    if rebuild_subs:
        from vwn.modules.sub import rebuild_all_sub_files
        rebuild_all_sub_files()
    shell.run(["systemctl", "reload", "nginx"], check=False)
    state["nginx_reloaded"] = True
    if restart:
        from vwn.cores import registry
        state["services_restarted"] = True
        registry.get_core("mihomo").restart_services()


def _yaml_unquote(raw: str) -> str:
    raw = raw.strip()
    if raw.startswith('"'):
        try:
            return str(json.loads(raw))
        except ValueError:
            return raw.strip('"')
    if raw.startswith("'") and raw.endswith("'"):
        return raw[1:-1]
    return raw


def _yaml_scalar(text: str, key: str) -> "str | None":
    m = re.search(rf"^\s*{re.escape(key)}:\s*(.+?)\s*$", text, re.M)
    return _yaml_unquote(m.group(1)) if m else None


def _yaml_list_first(text: str, key: str) -> "str | None":
    m = re.search(rf"^\s*{re.escape(key)}:\s*\n\s*-\s*(.+?)\s*$", text, re.M)
    return _yaml_unquote(m.group(1)) if m else None


def _yaml_xhttp_path(text: str) -> "str | None":
    m = re.search(r"^\s*xhttp-config:\s*\n\s+path:\s*(.+?)\s*$", text, re.M)
    return _yaml_unquote(m.group(1)) if m else None


def all_config_paths() -> list[str]:
    return [os.path.join(config.XRAY_DIR, p) for p in config.XRAY_CONFIG_FILES]


def all_services() -> list[str]:
    return list(config.XRAY_SERVICES)


def generate_vless_keypair(strict: bool = False) -> "tuple[str | None, str | None]":
    """Обёртка над system.generate_vless_keypair (для единообразия и тестов)."""
    return system.generate_vless_keypair(strict=strict)


_XHTTP_SERVER_EXTRA = {"xPaddingBytes": "100-1000"}


def _xhttp_server_settings(path: str) -> dict:
    """Серверный XHTTP всегда mode=auto: принимает stream-one/stream-up/
    packet-up. Закреплённый режим режет клиентов. Версионно-зависимые поля
    (scMax*) не пишем. xmux/noGRPCHeader — только клиентские поля и на сервере
    не применяются. Клиентский auto без Reality фактически packet-up, но для
    Gcore публикуем явный packet-up."""
    return {"path": path, "mode": "auto", "extra": dict(_XHTTP_SERVER_EXTRA)}


def _dns() -> dict:
    """DNS конфиг для Xray. Читает выбор пользователя из vwn.conf."""
    from vwn.core import config
    v4_primary = config.vwn_conf_get("DNS_V4_PRIMARY") or "1.1.1.1"
    v4_fallback = config.vwn_conf_get("DNS_V4_FALLBACK") or "9.9.9.9"
    v6_primary = config.vwn_conf_get("DNS_V6_PRIMARY") or ""
    servers = [v4_primary, v4_fallback]
    if v6_primary:
        servers.append(v6_primary)
        query_strategy = "UseIP"
    else:
        query_strategy = "UseIPv4"
    # системный резолвер — последний шанс, если провайдер режет 1.1.1.1/9.9.9.9
    servers.append("localhost")
    return {"servers": servers, "queryStrategy": query_strategy}


def _outbounds() -> list:
    # ponytail: outbound'ы туннелей (warp/psiphon/tor) добавляются
    # модулями при установке через add_outbound(). Здесь только базовые.
    from vwn.core import config
    v6 = config.vwn_conf_get("DNS_V6_PRIMARY") or ""
    strategy = "UseIP" if v6 else "UseIPv4"
    return [
        {"tag": "dns-out", "protocol": "dns"},
        {"tag": "free", "protocol": "freedom", "settings": {"domainStrategy": strategy}},
        {"tag": "block", "protocol": "blackhole"},
    ]


def _routing_base() -> dict:
    return {
        "domainStrategy": "IPIfNonMatch",
        "rules": [
            {"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block"},
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"},
            {"type": "field", "port": "25, 587, 465, 2525", "network": "tcp",
             "outboundTag": "block"},
            {"type": "field", "protocol": ["bittorrent"], "outboundTag": "block"},
            {"type": "field", "port": "0-65535", "outboundTag": "free"},
        ],
    }


def _policy(conn_idle: int = 3600) -> dict:
    # uplinkOnly/downlinkOnly = 0 официальная документация советует только для
    # HTTP-браузинга: при half-close соединение рвётся мгновенно. Это общий
    # прокси, на нём бывают и протоколы с half-close, поэтому 1 с запаса.
    return {"levels": {"0": {
        "handshake": 15, "connIdle": conn_idle, "uplinkOnly": 1,
        "downlinkOnly": 1, "bufferSize": 512,
    }}}


def _log(error_path: str) -> dict:
    return {"loglevel": "warning", "error": error_path}


def generate_uuid() -> str:
    return str(uuid.uuid4())


def generate_short_id() -> str:
    return secrets.token_hex(8)


def _parse_reality_keypair(text: str) -> "tuple[str | None, str | None]":
    priv = pub = None
    for line in (text or "").splitlines():
        # Старые/новые версии xray выводят по-разному:
        #   "Private key:" / "Public key:"   либо
        #   "PrivateKey:" / "Password:" / "Password (PublicKey):"
        if line.startswith("Private key:") or line.startswith("PrivateKey:"):
            priv = line.split(":", 1)[1].strip()
        elif (line.startswith("Public key:")
              or line.startswith("Password:")
              or line.startswith("Password (PublicKey):")):
            pub = line.split(":", 1)[1].strip()
    return priv, pub


def generate_reality_keypair() -> "tuple[str, str]":
    """Сгенерировать (private, public) через `xray x25519`."""
    r = shell.run([config.XRAY_BIN, "x25519"], capture=True)
    priv, pub = _parse_reality_keypair(r.stdout or "")
    if not priv or not pub:
        raise RuntimeError("Не удалось сгенерировать Reality-ключи (xray недоступен)")
    return priv, pub


def derive_reality_public(private_key: str) -> "str | None":
    """Получить public key из private через `xray x25519 -i`."""
    if not private_key or not os.path.isfile(config.XRAY_BIN):
        return None
    r = shell.run([config.XRAY_BIN, "x25519", "-i", private_key],
                  capture=True, check=False)
    _, pub = _parse_reality_keypair(r.stdout or "")
    return pub or None


def reality_config(uuid: str, server_name: str,
                    private_key: str, short_id: str,
                    port: int = config.REALITY_PUBLIC_PORT,
                    fallback_port: int = config.NGINX_LOOPBACK_PORT,
                    decryption: str = "none") -> dict:
    """Reality на 443 публично (self-steal).

    server_name — собственный домен (DOMAIN): он же в сертификате nginx.
    Не прошедшие Reality-аутентификацию уходят на target = nginx на
    localhost:fallback_port (xver=0: nginx не ждёт PROXY protocol).
    """
    return {
        "log": _log("/var/log/xray/reality-error.log"),
        "dns": _dns(),
        "inbounds": [{
            "listen": "0.0.0.0",
            "port": port,
            "protocol": "vless",
            "settings": {
                "clients": [{
                    "id": uuid, "flow": "xtls-rprx-vision", "email": "default",
                }],
                "decryption": decryption,
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "show": False,
                    "target": f"127.0.0.1:{fallback_port}",
                    "xver": 0,
                    "serverNames": [server_name],
                    "privateKey": private_key,
                    "minClientVer": "",
                    "maxClientVer": "",
                    "maxTimeDiff": 0,
                    "shortIds": [short_id],
                },
                "sockopt": _sockopt(public=True),
            },
            "sniffing": _SNIFFING,
            "tag": "reality-inbound",
        }],
        "outbounds": _outbounds(),
        "routing": _routing_base(),
        "policy": _policy(conn_idle=3600),
    }


def grpc_config(uuid: str, port: int, service_name: str,
                decryption: str = "none") -> dict:
    """VLESS+gRPC за nginx: Xray слушает h2c на loopback, TLS терминирует nginx.

    serviceName — один сегмент пути без "/" (Xray трактует имя с ведущим "/"
    как собственный путь). Клиент ходит на /<serviceName>/Tun (gun) или
    /<serviceName>/TunMulti (multi); сервер принимает оба, режим выбирает
    клиентская ссылка.
    """
    return {
        "log": _log("/var/log/xray/error.log"),
        "dns": _dns(),
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "vless",
            "settings": {"clients": [{"id": uuid, "level": 0}], "decryption": decryption},
            "streamSettings": {
                "network": "grpc",
                "security": "none",
                "grpcSettings": {"serviceName": service_name},
                "sockopt": _sockopt(public=False),
            },
            "sniffing": _SNIFFING,
            "tag": "grpc-inbound",
        }],
        "outbounds": _outbounds(),
        "routing": _routing_base(),
        "policy": _policy(),
    }


def xhttp_config(uuid: str, port: int, xhttp_path: str, domain: str,
                  mode: str = "auto", decryption: str = "none") -> dict:
    return {
        "log": _log("/var/log/xray/error.log"),
        "dns": _dns(),
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "vless",
            "settings": {"clients": [{"id": uuid, "level": 0}], "decryption": decryption},
            "streamSettings": {
                "network": "xhttp",
                "security": "none",
                "xhttpSettings": _xhttp_server_settings(xhttp_path),
                "sockopt": _sockopt(public=False),
            },
            "sniffing": _SNIFFING,
            "tag": "xhttp-inbound",
        }],
        "outbounds": _outbounds(),
        "routing": _routing_base(),
        "policy": _policy(),
    }


def _write_json(path: str, data: dict) -> None:
    write_atomic(path, json.dumps(data, indent=2, ensure_ascii=False))


def write_reality_config(path: str, *a, **kw) -> None:
    _write_json(path, reality_config(*a, **kw))


def write_grpc_config(path: str, *a, **kw) -> None:
    _write_json(path, grpc_config(*a, **kw))


def write_xhttp_config(path: str, *a, **kw) -> None:
    _write_json(path, xhttp_config(*a, **kw))


def ws_config(uuid: str, port: int, ws_path: str,
              decryption: str = "none") -> dict:
    return {
        "log": _log("/var/log/xray/error.log"),
        "dns": _dns(),
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "vless",
            "settings": {"clients": [{"id": uuid, "level": 0}],
                         "decryption": decryption},
            "streamSettings": {
                "network": "ws",
                "security": "none",
                "wsSettings": {"path": _norm_path(ws_path)},
                "sockopt": _sockopt(public=False),
            },
            "sniffing": _SNIFFING,
            "tag": "ws-inbound",
        }],
        "outbounds": _outbounds(),
        "routing": _routing_base(),
        "policy": _policy(),
    }


def write_ws_config(path: str, *a, **kw) -> None:
    _write_json(path, ws_config(*a, **kw))


# ── Reality management helpers ──────────────────────────────────────

def _xray_test_config(path: str):
    """Запустить `xray -test`; для .disabled — через временную .json-копию.

    Xray выбирает формат конфига по расширению файла, поэтому
    xray-reality.json.disabled/xhttp.json.disabled он не принимает напрямую.
    """
    if not os.path.isfile(config.XRAY_BIN):
        return None
    test_path = path
    tmp = None
    try:
        if path.endswith(".disabled"):
            d = os.path.dirname(path) or "."
            fd, tmp = tempfile.mkstemp(prefix=".vwn-test-", suffix=".json", dir=d)
            with os.fdopen(fd, "wb") as out, open(path, "rb") as src:
                out.write(src.read())
            test_path = tmp
        return shell.run([config.XRAY_BIN, "-test", "-config", test_path],
                         capture=True, check=False, timeout=15)
    finally:
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass


def _read_json(path: str) -> dict | None:
    if not os.path.isfile(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _read_mihomo_reality_info() -> dict | None:
    from vwn.cores import keystore

    p = _mihomo_config_path("reality")
    try:
        with open(p, encoding="utf-8") as fh:
            text = fh.read()
        yaml_present = True
    except OSError:
        text = ""
        yaml_present = False
    if not yaml_present and not config.vwn_conf_get("DOMAIN"):
        return None
    raw_port = config.vwn_conf_get("REALITY_PORT")
    port = None
    if raw_port:
        try:
            port = int(raw_port)
        except ValueError:
            port = None
    if port is None:
        yaml_port = _yaml_scalar(text, "port")
        try:
            port = int(yaml_port) if yaml_port else None
        except ValueError:
            port = None
    if port is None:
        port = config.REALITY_PUBLIC_PORT
    mode = config.vwn_conf_get("REALITY_MODE") or (
        "xhttp" if _yaml_xhttp_path(text) else "tcp")
    info = {
        "port": port,
        "sni": (config.vwn_conf_get("DOMAIN")
                or _yaml_list_first(text, "server-names") or ""),
        "uuid": config.vwn_conf_get("UUID") or _yaml_scalar(text, "uuid") or "",
        "short_id": (config.vwn_conf_get("SHORT_ID")
                     or _yaml_list_first(text, "short-id") or ""),
        "private_key": (_yaml_scalar(text, "private-key")
                        or keystore.get("REALITY_PRIVKEY") or ""),
        "pub_key": config.vwn_conf_get("REALITY_PUBKEY") or "",
        "mode": mode,
    }
    if mode == "xhttp":
        info["xhttp_path"] = (config.vwn_conf_get("REALITY_XHTTP_PATH")
                              or _yaml_xhttp_path(text) or "")
        info["xhttp_mode"] = config.vwn_conf_get("REALITY_XHTTP_MODE") or "auto"
    return info


def read_reality_info(path: str | None = None) -> dict | None:
    if _mihomo_active():
        return _read_mihomo_reality_info()
    p = path or os.path.join(config.XRAY_DIR, "xray-reality.json")
    cfg = _read_json(p)
    if cfg is None:
        cfg = _read_json(p + ".disabled")
    if cfg is None:
        return None
    ib = cfg.get("inbounds", [{}])[0]
    ss = ib.get("streamSettings", {})
    rs = ss.get("realitySettings", {})
    mode = ss.get("network") or config.vwn_conf_get("REALITY_MODE") or "tcp"
    info = {
        "port": ib.get("port"),
        "sni": (rs.get("serverNames") or [""])[0],
        "uuid": (ib.get("settings", {}).get("clients") or [{}])[0].get("id", ""),
        "short_id": (rs.get("shortIds") or [""])[0],
        "private_key": rs.get("privateKey", ""),
        "pub_key": config.vwn_conf_get("REALITY_PUBKEY") or "",
        "mode": mode,
    }
    if mode == "xhttp":
        xs = ss.get("xhttpSettings", {})
        info["xhttp_path"] = xs.get("path") or config.vwn_conf_get("REALITY_XHTTP_PATH") or ""
        info["xhttp_mode"] = config.vwn_conf_get("REALITY_XHTTP_MODE") or "auto"
    return info


def _mihomo_update_reality_port(port: int) -> None:
    from vwn.cores import registry

    _require_mihomo_protocol("reality")
    raw_old = config.vwn_conf_get("REALITY_PORT")
    try:
        old_port = validate_port(
            raw_old or config.REALITY_PUBLIC_PORT, 1, 65535)
    except ValueError:
        old_port = config.REALITY_PUBLIC_PORT
    if port == old_port:
        return
    if shell.port_listening(port, timeout=0.25):
        raise RuntimeError(f"Port {port} already in use")
    backend = registry.get_core("mihomo")
    reality_active = shell.service_active("mihomo-reality")
    with _mihomo_transaction(["REALITY_PORT"]) as state:
        try:
            config.vwn_conf_set("REALITY_PORT", str(port))
            shell.run(["ufw", "allow", f"{port}/tcp"], check=False)
            backend.refresh(restart=False)
            _nginx_test()
            if reality_active:
                backend.restart_services()
                state["services_restarted"] = True
                if not shell.service_active("mihomo-reality"):
                    raise RuntimeError(
                        f"mihomo-reality не запустился на порту {port}")
            from vwn.modules.sub import rebuild_all_sub_files
            rebuild_all_sub_files()
            shell.run(["systemctl", "reload", "nginx"], check=False)
            state["nginx_reloaded"] = True
        except BaseException:
            shell.run(["ufw", "delete", "allow", f"{port}/tcp"], check=False)
            raise
        shell.run(["ufw", "delete", "allow", f"{old_port}/tcp"], check=False)


def update_reality_port(port: int) -> None:
    """Сменить порт Reality с проверкой занятости и откатом при провале."""
    port = validate_port(port, 1, 65535)
    reserved = {config.NGINX_LOOPBACK_PORT, config.XRAY_GRPC_PORT,
                config.XRAY_XHTTP_PORT, config.XRAY_WS_PORT}
    if port in reserved:
        raise ValueError(f"Port {port} занят внутренним сервисом")
    if _mihomo_active():
        _mihomo_update_reality_port(port)
        return
    path = os.path.join(config.XRAY_DIR, "xray-reality.json")
    cfg = _read_json(path)
    if cfg is None:
        raise RuntimeError("Reality не установлен")
    old_port = cfg["inbounds"][0]["port"]
    if port == old_port:
        return
    if shell.port_listening(port, timeout=0.25):
        raise RuntimeError(f"Port {port} already in use")

    old_conf_port = config.vwn_conf_get("REALITY_PORT")
    cfg["inbounds"][0]["port"] = port
    _write_json(path, cfg)
    _apply_privacy_configs()
    config.vwn_conf_set("REALITY_PORT", str(port))
    shell.run(["ufw", "allow", f"{port}/tcp"], check=False)

    def _rollback() -> None:
        cfg["inbounds"][0]["port"] = old_port
        _write_json(path, cfg)
        _apply_privacy_configs()
        if old_conf_port is None:
            config.vwn_conf_del("REALITY_PORT")
        else:
            config.vwn_conf_set("REALITY_PORT", old_conf_port)
        shell.run(["ufw", "delete", "allow", f"{port}/tcp"], check=False)
        shell.run(["systemctl", "restart", "xray-reality"], check=False)

    if os.path.isfile(config.XRAY_BIN):
        r = shell.run([config.XRAY_BIN, "-test", "-config", path],
                      capture=True, check=False, timeout=15)
        if r is not None and r.returncode != 0:
            _rollback()
            raise RuntimeError(
                "Xray config invalid: xray-reality.json\n%s"
                % ((r.stdout or r.stderr or "").strip()[-500:])
            )
    started = shell.run(["systemctl", "restart", "xray-reality"], check=False)
    if started is not None and started.returncode != 0:
        _rollback()
        raise RuntimeError(f"xray-reality не запустился на порту {port}")
    if not shell.service_active("xray-reality"):
        _rollback()
        raise RuntimeError(f"xray-reality не запустился на порту {port}")

    shell.run(["ufw", "delete", "allow", f"{old_port}/tcp"], check=False)
    from vwn.modules.sub import rebuild_all_sub_files
    rebuild_all_sub_files()


def update_reality_sni(dest: str) -> None:
    """Отключено: при self-steal SNI Reality всегда равен DOMAIN.

    serverNames обязан совпадать с доменом сертификата nginx, иначе зонд
    увидит расхождение SNI и сертификата. Для смены используйте update_domain().
    """
    raise RuntimeError(
        "Self-steal: SNI Reality всегда равен DOMAIN. "
        "Чтобы сменить домен, используйте update_domain()."
    )


def _ensure_reality_fields(ib: dict) -> None:
    ss = ib.setdefault("streamSettings", {})
    ss["security"] = "reality"
    rs = ss.setdefault("realitySettings", {})
    rs.setdefault("show", False)
    if "target" not in rs:
        if "dest" in rs:
            rs["target"] = rs.pop("dest")
        else:
            rs["target"] = f"127.0.0.1:{config.NGINX_LOOPBACK_PORT}"
    else:
        rs.pop("dest", None)
    rs.setdefault("xver", 0)
    rs.setdefault("minClientVer", "")
    rs.setdefault("maxClientVer", "")
    if "maxTimeDiff" not in rs and "maxTimediff" in rs:
        rs["maxTimeDiff"] = rs.pop("maxTimediff")
    rs.setdefault("maxTimeDiff", 0)
    domain = config.vwn_conf_get("DOMAIN") or ""
    if domain and not rs.get("serverNames"):
        rs["serverNames"] = [domain]
    if not rs.get("privateKey"):
        raise RuntimeError("Reality privateKey отсутствует — нужен vwn rebuild")
    if not rs.get("shortIds"):
        sid = config.vwn_conf_get("SHORT_ID")
        if sid:
            rs["shortIds"] = [sid]
    ib.setdefault("settings", {})["decryption"] = "none"


def _mihomo_set_reality_mode(mode: str, xhttp_path: str | None,
                             xhttp_mode: str | None,
                             restart: bool) -> None:
    from vwn.cores import registry

    if mode not in ("tcp", "xhttp"):
        raise ValueError("Режим Reality: tcp или xhttp")
    _require_mihomo_protocol("reality")
    updates: dict[str, str] = {}
    if mode == "xhttp":
        p = _resolve_reality_xhttp_path(xhttp_path)
        xm = xhttp_mode or config.vwn_conf_get("REALITY_XHTTP_MODE") or "auto"
        updates = {
            "REALITY_MODE": "xhttp",
            "REALITY_XHTTP_PATH": p,
            "REALITY_XHTTP_MODE": xm,
        }
    else:
        updates = {"REALITY_MODE": "tcp"}
    backend = registry.get_core("mihomo")
    with _mihomo_transaction(list(updates)) as state:
        for key, value in updates.items():
            config.vwn_conf_set(key, value)
        backend.refresh(restart=False)
        if restart:
            _mihomo_commit(state, restart=True, rebuild_subs=False)


def set_reality_mode(mode: str, xhttp_path: str | None = None,
                     xhttp_mode: str | None = None,
                     restart: bool = True,
                     path: str | None = None) -> None:
    if _mihomo_active():
        _mihomo_set_reality_mode(mode, xhttp_path, xhttp_mode, restart)
        return
    path = path or os.path.join(config.XRAY_DIR, "xray-reality.json")
    cfg = _read_json(path)
    if cfg is None:
        raise RuntimeError("Reality не установлен")
    old = json.loads(json.dumps(cfg))
    ib = cfg["inbounds"][0]
    _ensure_reality_fields(ib)
    ss = ib["streamSettings"]
    p = xm = ""
    if mode == "xhttp":
        p = _resolve_reality_xhttp_path(xhttp_path)
        xm = xhttp_mode or config.vwn_conf_get("REALITY_XHTTP_MODE") or "auto"
        ss["network"] = "xhttp"
        ss["xhttpSettings"] = _xhttp_server_settings(p)
        ss["sockopt"] = _sockopt(public=True)
        for c in ib.get("settings", {}).get("clients", []):
            c.pop("flow", None)
    else:
        ss["network"] = "tcp"
        ss.pop("xhttpSettings", None)
        ss["sockopt"] = _sockopt(public=True)
        for c in ib.get("settings", {}).get("clients", []):
            c["flow"] = "xtls-rprx-vision"

    _write_json(path, cfg)
    _apply_privacy_configs()
    if os.path.isfile(config.XRAY_BIN):
        r = _xray_test_config(path)
        if r is not None and r.returncode != 0:
            _write_json(path, old)
            _apply_privacy_configs()
            raise RuntimeError(
                "Xray config invalid: xray-reality.json\n%s"
                % ((r.stdout or r.stderr or "").strip()[-500:])
            )

    config.vwn_conf_set("REALITY_MODE", "xhttp" if mode == "xhttp" else "tcp")
    if mode == "xhttp":
        config.vwn_conf_set("REALITY_XHTTP_PATH", p)
        config.vwn_conf_set("REALITY_XHTTP_MODE", xm)
    if restart and not path.endswith(".disabled"):
        shell.run(["systemctl", "restart", "xray-reality"], check=False)


def _add_disabled(protocol: str) -> None:
    from vwn.modules.sub import get_disabled_protocols
    disabled = get_disabled_protocols()
    disabled.add(protocol)
    config.vwn_conf_set("DISABLED_PROTOCOLS", ",".join(sorted(disabled)))


def _del_disabled(protocol: str) -> None:
    from vwn.modules.sub import get_disabled_protocols
    disabled = get_disabled_protocols()
    disabled.discard(protocol)
    if disabled:
        config.vwn_conf_set("DISABLED_PROTOCOLS", ",".join(sorted(disabled)))
    else:
        config.vwn_conf_del("DISABLED_PROTOCOLS")


# ── Миграция WebSocket → gRPC ──────────────────────────────────────

LEGACY_WS_SERVICE = "xray-ws"


def legacy_ws_present() -> bool:
    """Установка ещё на WebSocket: старый config.json или unit без ws.json/WS_PATH."""
    return bool(
        os.path.isfile(os.path.join(config.XRAY_DIR, "config.json"))
        or os.path.isfile(os.path.join(config.XRAY_DIR, "config.json.disabled"))
        or (
            os.path.isfile(os.path.join(config.SYSTEMD_DIR, LEGACY_WS_SERVICE + ".service"))
            and not os.path.isfile(os.path.join(config.XRAY_DIR, "ws.json"))
            and not config.vwn_conf_get("WS_PATH")
        )
    )


def migrate_ws_to_grpc() -> bool:
    """Перевести существующую установку с WebSocket на gRPC (идемпотентно).

    Останавливает и удаляет xray-ws, убирает старый config.json (inbound WS;
    его outbound'ы туннелей заново проставят reapply_* в rebuild), заводит
    GRPC_SERVICE, переносит флаг отключения ws→grpc, пишет юнит xray-grpc.
    WS_PATH удаляется ПОСЛЕДНИМ: при обрыве на полпути повторный запуск
    продолжит миграцию. Возвращает True, если миграция выполнялась.
    """
    if not legacy_ws_present():
        return False

    shell.run(["systemctl", "stop", LEGACY_WS_SERVICE], check=False)
    shell.run(["systemctl", "disable", LEGACY_WS_SERVICE], check=False)

    if not config.vwn_conf_get("GRPC_SERVICE"):
        config.vwn_conf_set("GRPC_SERVICE", system.generate_grpc_service())

    from vwn.modules.sub import get_disabled_protocols
    disabled = get_disabled_protocols()
    if "ws" in disabled:
        # ws уже был отключён: оставляем флаг ws (иначе следующий rebuild
        # включит новый WS) и переносим отключение на gRPC.
        disabled.add("grpc")
    else:
        # LEGACY_WS_SERVICE удалён: ws больше не активен, исключаем из active_services.
        disabled.add("ws")
    config.vwn_conf_set("DISABLED_PROTOCOLS", ",".join(sorted(disabled)))

    for name in ("config.json", "config.json.disabled", "ws.json", "ws.json.disabled"):
        p = os.path.join(config.XRAY_DIR, name)
        if os.path.isfile(p):
            os.remove(p)

    unit = os.path.join(config.SYSTEMD_DIR, LEGACY_WS_SERVICE + ".service")
    if os.path.isfile(unit):
        os.remove(unit)
    shutil.rmtree(os.path.join(config.SYSTEMD_DIR, LEGACY_WS_SERVICE + ".service.d"),
                  ignore_errors=True)

    write_xray_units(include_ws=False, disabled=disabled)
    shell.run(["systemctl", "daemon-reload"], check=False)
    if "grpc" not in disabled:
        shell.run(["systemctl", "enable", "xray-grpc"], check=False)

    # CPU Guard включён → распространить на новый сервис (drop-in xray-ws удалён выше)
    try:
        from vwn.modules import security
        if security.cpu_guard_status():
            security.cpu_guard_enable()
    except (ImportError, OSError) as exc:
        _logger.warning("CPU Guard не применён при миграции WS→gRPC: %s", exc)

    config.vwn_conf_del("WS_PATH")
    return True


def _restart_nginx_checked() -> None:
    try:
        shell.run(["nginx", "-t"], capture=True, check=True, timeout=15)
    except subprocess.CalledProcessError as exc:
        detail = ((exc.stderr or exc.stdout or "") or "").strip()[-500:]
        raise RuntimeError(f"nginx config invalid: {detail}") from exc
    except subprocess.TimeoutExpired as exc:
        detail = exc.stderr or exc.stdout or ""
        if isinstance(detail, bytes):
            detail = detail.decode(errors="replace")
        detail = str(detail).strip()[-500:]
        suffix = f" {detail}" if detail else ""
        raise RuntimeError(
            f"nginx config invalid: timeout{suffix}") from exc
    except OSError as exc:
        raise RuntimeError(f"nginx config invalid: {exc}") from exc
    shell.run(["systemctl", "enable", "nginx"], check=False)
    shell.run(["systemctl", "restart", "nginx"], check=False)


def _read_nginx_conf() -> "str | None":
    try:
        with open(config.NGINX_LOOPBACK_CONF, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


def _restore_nginx_conf(old: "str | None") -> None:
    if old is None:
        return
    try:
        write_atomic(config.NGINX_LOOPBACK_CONF, old, mode=0o644)
        shell.run(["systemctl", "restart", "nginx"], check=False)
    except OSError as exc:
        _logger.warning("не удалось восстановить %s: %s",
                        config.NGINX_LOOPBACK_CONF, exc)


def disable_reality() -> None:
    from vwn.cores import registry
    backend = registry.get_core()
    if backend.name == "mihomo":
        backend.disable_protocol("reality")
        return
    old_conf = _read_nginx_conf()
    p = os.path.join(config.XRAY_DIR, "xray-reality.json")
    renamed = False
    try:
        shell.run(["systemctl", "stop", "xray-reality"], check=False)
        shell.run(["systemctl", "disable", "xray-reality"], check=False)
        if os.path.isfile(p):
            os.rename(p, p + ".disabled")
            renamed = True
        _add_disabled("reality")
        _re_render_nginx()
        _restart_nginx_checked()
    except Exception:
        if renamed and os.path.isfile(p + ".disabled"):
            os.rename(p + ".disabled", p)
        _del_disabled("reality")
        _restore_nginx_conf(old_conf)
        shell.run(["systemctl", "enable", "xray-reality"], check=False)
        shell.run(["systemctl", "start", "xray-reality"], check=False)
        _apply_privacy_configs()
        raise
    _apply_privacy_configs()
    from vwn.modules.sub import rebuild_all_sub_files
    rebuild_all_sub_files()


_PROTO_BY_FILE = {
    "xray-reality.json": "reality",
    "grpc.json": "grpc",
    "xhttp.json": "xhttp",
    "ws.json": "ws",
}


def _sync_disabled_config(name: str) -> None:
    """Обновить `.disabled`-копию конфига: clients/outbounds/routing/log/dns/decryption.

    Собственный inbound сохраняется; из активного источника (или другого
    .disabled, если активных нет) копируются только общие поля.
    """
    disabled_path = os.path.join(config.XRAY_DIR, name + ".disabled")
    cfg = _read_json(disabled_path)
    if not isinstance(cfg, dict):
        return
    proto = _PROTO_BY_FILE.get(name)
    try:
        from vwn.modules import users as _users
        users_list = _users.list_users()
        users_file_exists = os.path.isfile(_users.USERS_FILE)
    except OSError:
        users_list, users_file_exists = [], False
    if users_list or users_file_exists:
        if proto == "reality":
            reality_mode = config.vwn_conf_get("REALITY_MODE") or "tcp"
            if reality_mode == "xhttp":
                clients = [{"id": u["uuid"], "email": u["label"]}
                           for u in users_list]
            else:
                clients = [{"id": u["uuid"], "flow": "xtls-rprx-vision",
                            "email": u["label"]} for u in users_list]
        else:
            clients = [{"id": u["uuid"], "email": u["label"]}
                       for u in users_list]
        ib = cfg.setdefault("inbounds", [{}])[0]
        ib.setdefault("settings", {})["clients"] = clients
    src = None
    src_name = None
    cand_names = list(config.XRAY_CONFIG_FILES)
    if proto != "reality":
        cand_names = [n for n in cand_names
                      if n != "xray-reality.json"] + ["xray-reality.json"]
    for suffix in ("", ".disabled"):
        for cand_name in cand_names:
            if suffix and cand_name == name:
                continue
            cand = _read_json(os.path.join(config.XRAY_DIR,
                                           cand_name + suffix))
            if isinstance(cand, dict):
                src = cand
                src_name = cand_name
                break
        if src is not None:
            break
    if src is not None:
        for key in ("outbounds", "routing", "dns"):
            if key in src:
                cfg[key] = src[key]
        if "log" in src and isinstance(src.get("log"), dict):
            log_cfg = dict(src["log"])
            old_log = cfg.get("log")
            if isinstance(old_log, dict) and old_log.get("error"):
                log_cfg["error"] = old_log["error"]
            cfg["log"] = log_cfg
        src_in = (src.get("inbounds") or [{}])[0]
        dec = (src_in.get("settings") or {}).get("decryption")
        if dec is not None and ((proto == "reality")
                                == (src_name == "xray-reality.json")):
            cfg.setdefault("inbounds", [{}])[0].setdefault(
                "settings", {})["decryption"] = dec
    if proto == "reality":
        domain = resolve_domain_conf(config.vwn_conf_get("DOMAIN"))
        if domain:
            rs = (cfg.setdefault("inbounds", [{}])[0]
                  .setdefault("streamSettings", {})
                  .setdefault("realitySettings", {}))
            rs["serverNames"] = [domain]
    _write_json(disabled_path, cfg)


def _sync_disabled_reality(disabled_path: str) -> None:
    """Совместимость: синхронизировать именно .disabled-конфиг Reality."""
    _sync_disabled_config(
        os.path.basename(disabled_path).removesuffix(".disabled"))


def enable_reality() -> None:
    from vwn.cores import registry
    backend = registry.get_core()
    if backend.name == "mihomo":
        backend.enable_protocol("reality")
        return
    old_conf = _read_nginx_conf()
    active = os.path.join(config.XRAY_DIR, "xray-reality.json")
    p = active + ".disabled"
    renamed = False
    stale_disabled = False
    if not os.path.isfile(active) and os.path.isfile(p):
        _sync_disabled_reality(p)
        renamed = True
    elif os.path.isfile(active) and os.path.isfile(p):
        stale_disabled = True
    svc = "xray-reality"
    unit_path = os.path.join(config.SYSTEMD_DIR, svc + ".service")
    unit_created = not os.path.isfile(unit_path)
    if unit_created:
        write_xray_units(include_ws=True, only=[svc], disabled=set())
    dropin_dir = os.path.join(config.SYSTEMD_DIR, svc + ".service.d")
    dropin_file = os.path.join(dropin_dir, "no-journal.conf")
    dropin_existed = os.path.isfile(dropin_file)
    privacy_written = False
    try:
        from vwn.modules import privacy
        if privacy.flag_enabled():
            privacy._systemd_output(svc, "disable")
            privacy_written = not dropin_existed
    except Exception as exc:
        _logger.warning("не удалось восстановить privacy drop-in %s: %s",
                        svc, exc)
    dropin_created = (not dropin_existed) and os.path.isfile(dropin_file)
    if unit_created or privacy_written or dropin_created:
        shell.run(["systemctl", "daemon-reload"], check=False)
    try:
        _del_disabled("reality")
        _re_render_nginx()
        _restart_nginx_checked()
        if renamed and os.path.isfile(p):
            os.rename(p, active)
    except Exception:
        if renamed and os.path.isfile(active) and not os.path.isfile(p):
            try:
                os.rename(active, p)
            except OSError:
                pass
        if unit_created:
            try:
                os.remove(unit_path)
            except OSError:
                pass
            shutil.rmtree(dropin_dir, ignore_errors=True)
            shell.run(["systemctl", "daemon-reload"], check=False)
        elif dropin_created:
            try:
                os.remove(dropin_file)
                os.rmdir(dropin_dir)
            except OSError:
                pass
            shell.run(["systemctl", "daemon-reload"], check=False)
        _add_disabled("reality")
        _restore_nginx_conf(old_conf)
        raise
    if stale_disabled:
        try:
            os.remove(p)
        except OSError:
            pass
    _apply_privacy_configs()
    shell.run(["systemctl", "enable", "xray-reality"], check=False)
    shell.run(["systemctl", "start", "xray-reality"], check=False)
    from vwn.modules.sub import rebuild_all_sub_files
    rebuild_all_sub_files()


def _mihomo_set_client_mode(proto: str, key: str, value: str) -> None:
    _require_mihomo_protocol(proto)
    with _mihomo_transaction([key]):
        config.vwn_conf_set(key, value)
        from vwn.modules.sub import rebuild_all_sub_files
        rebuild_all_sub_files()


def set_xhttp_mode(mode: str) -> None:
    """Режим XHTTP для КЛИЕНТСКИХ ссылок (direct). Серверный inbound всегда auto,
    поэтому JSON и сервис не трогаем."""
    if _mihomo_active():
        _mihomo_set_client_mode("xhttp", "XHTTP_MODE", mode)
        return
    if _read_json(os.path.join(config.XRAY_DIR, "xhttp.json")) is None:
        raise RuntimeError("XHTTP не установлен")
    config.vwn_conf_set("XHTTP_MODE", mode)
    from vwn.modules.sub import rebuild_all_sub_files
    rebuild_all_sub_files()


def set_xhttp_cdn_mode(mode: str) -> None:
    """Режим XHTTP для КЛИЕНТСКИХ ссылок через CDN."""
    if _mihomo_active():
        _mihomo_set_client_mode("xhttp", "XHTTP_CDN_MODE", mode)
        return
    if _read_json(os.path.join(config.XRAY_DIR, "xhttp.json")) is None:
        raise RuntimeError("XHTTP не установлен")
    config.vwn_conf_set("XHTTP_CDN_MODE", mode)
    from vwn.modules.sub import rebuild_all_sub_files
    rebuild_all_sub_files()


def nginx_grpc_location(service: str, port: int) -> str:
    return (
        "location ^~ /" + service + " {\n"
        '    if ($content_type !~ "^application/grpc") {\n'
        "        return 404;\n"
        "    }\n"
        "    client_max_body_size 0;\n"
        # grpc-модуль сам читает тело без буфера; 0 в nginx 1.31.9+ отвергается
        "    client_body_timeout 1w;\n"
        "    grpc_read_timeout 1w;\n"
        "    grpc_send_timeout 1w;\n"
        "    grpc_buffer_size 64k;\n"
        "    send_timeout 1w;\n"
        "    grpc_set_header Host $host;\n"
        "    access_log off;\n"
        "    grpc_pass grpc://127.0.0.1:" + str(port) + ";\n"
        "}"
    )


def nginx_xhttp_location(path: str, port: int,
                         provider: str = "cloudflare") -> str:
    if provider == "gcore":
        # Gcore edge ходит к origin только по HTTP/1.1 (HTTP/2/gRPC не поддерживается).
        return (
            "location ^~ " + path + " {\n"
            "    if ($request_method !~ ^(GET|POST)$) { return 404; }\n"
            "    client_max_body_size 0;\n"
            "    client_body_timeout 1w;\n"
            "    proxy_http_version 1.1;\n"
            "    proxy_set_header Host $host;\n"
            "    proxy_set_header Connection \"\";\n"
            "    proxy_buffering off;\n"
            "    proxy_request_buffering off;\n"
            "    proxy_read_timeout 1w;\n"
            "    proxy_send_timeout 1w;\n"
            "    send_timeout 1w;\n"
            "    proxy_pass http://127.0.0.1:" + str(port) + ";\n"
            "}"
        )
    return (
        "location ^~ " + path + " {\n"
        "    if ($request_method !~ ^(GET|POST)$) { return 404; }\n"
        "    client_max_body_size 0;\n"
        # grpc-модуль сам читает тело без буфера; 0 в nginx 1.31.9+ отвергается
        "    client_body_timeout 1w;\n"
        "    grpc_read_timeout 1w;\n"
        "    grpc_send_timeout 1w;\n"
        "    grpc_buffer_size 64k;\n"
        "    send_timeout 1w;\n"
        "    grpc_set_header Host $host;\n"
        "    grpc_pass grpc://127.0.0.1:" + str(port) + ";\n"
        "}"
    )


def write_nginx_loopback_config(template: str, output: str, **kw) -> None:
    os.makedirs(os.path.dirname(output), exist_ok=True)
    # 127.0.0.53 в resolver nginx — только если там реально слушает резолвер
    kw.setdefault("RESOLVER", "127.0.0.53 1.1.1.1" if system.local_resolver_active() else "1.1.1.1 9.9.9.9")
    render.render_config(template, output, kw, mode=0o644)


# Unit-шаблон (по образцу оригинала, reality.sh:279-297): отдельный процесс
# на каждый inbound, чтобы TUI мог стартовать/стопать их независимо.
_UNIT_TPL = """[Unit]
Description={desc}
After=network.target nss-lookup.target

[Service]
User=xray
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ExecStart={xray_bin} run -config {config_path}
Restart=on-failure
RestartSec=5
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
"""


def write_xray_units(units_dir: "str | None" = None,
                      xray_bin: "str | None" = None,
                      config_dir: "str | None" = None,
                      include_ws: "bool | None" = None,
                      only: "list[str] | None" = None,
                      disabled: "set[str] | None" = None) -> "list[str]":
    """Создать unit-файлы reality/grpc/xhttp и, при необходимости, ws."""
    units_dir = units_dir or config.SYSTEMD_DIR
    xray_bin = xray_bin or config.XRAY_BIN
    config_dir = config_dir or config.XRAY_DIR
    if include_ws is None:
        include_ws = os.path.isfile(os.path.join(config_dir, "ws.json"))
    names = ["xray-reality", "xray-grpc", "xray-xhttp"]
    if include_ws:
        names.append("xray-ws")
    proto_by_svc = {
        "xray-reality": "reality",
        "xray-grpc": "grpc",
        "xray-xhttp": "xhttp",
        "xray-ws": "ws",
    }
    if disabled is not None:
        names = [n for n in names if proto_by_svc[n] not in disabled]
    if only is not None:
        names = [n for n in names if n in only]
    descs = {
        "xray-reality": "Xray Reality Service",
        "xray-grpc": "Xray gRPC Service",
        "xray-xhttp": "Xray XHTTP Service",
        "xray-ws": "Xray WebSocket Service",
    }
    configs = {
        "xray-reality": "xray-reality.json",
        "xray-grpc": "grpc.json",
        "xray-xhttp": "xhttp.json",
        "xray-ws": "ws.json",
    }
    written = []
    os.makedirs(units_dir, exist_ok=True)
    for svc in names:
        cfg = os.path.join(config_dir, configs[svc])
        content = _UNIT_TPL.format(desc=descs[svc], xray_bin=xray_bin,
                                   config_path=cfg)
        path = os.path.join(units_dir, svc + ".service")
        write_atomic(path, content, mode=0o644)
        written.append(path)
    if only is None:
        remove_names = [n for n in
                        ("xray-reality", "xray-grpc", "xray-xhttp", "xray-ws")
                        if n not in names
                        and (n != "xray-ws" or not include_ws
                             or disabled is not None)]
        for svc in remove_names:
            unit = os.path.join(units_dir, svc + ".service")
            if os.path.isfile(unit):
                os.remove(unit)
            shutil.rmtree(os.path.join(units_dir, svc + ".service.d"),
                          ignore_errors=True)
    return written


def _sync_disabled_configs(disabled: set[str]) -> None:
    for name, proto in _PROTO_BY_FILE.items():
        if proto in disabled:
            _sync_disabled_config(name)


def _write_target(name: str, disabled: set[str]) -> str:
    """Путь записи конфига: .disabled для отключённого протокола, иначе активный."""
    active = os.path.join(config.XRAY_DIR, name)
    if _PROTO_BY_FILE[name] in disabled:
        if os.path.isfile(active):
            os.remove(active)
        return active + ".disabled"
    if os.path.isfile(active + ".disabled"):
        os.remove(active + ".disabled")
    return active


def provision_configs(domain: str, stub: str, reality_dest: str = "",
                      reality_port: int = config.REALITY_PUBLIC_PORT,
                      xhttp_mode: str = "auto",
                      private_key: "str | None" = None,
                      server_name: "str | None" = None,
                      vless_encryption: "bool | None" = None,
                      reality_mode: "str | None" = None) -> dict:
    """Сгенерировать ВСЕ конфиги сразу (полные, self-steal).

    Параметр reality_dest оставлен ради совместимости вызовов и не
    используется: SNI Reality всегда равен domain.

    Возвращает словарь с параметрами (uuid, пути), сохранёнными в vwn.conf.
    """
    validate_domain(domain)
    validate_url(stub)
    reality_port = validate_port(reality_port, 1, 65535)

    os.makedirs(config.XRAY_DIR, exist_ok=True)
    uuid_ = generate_uuid()
    grpc_service = system.generate_grpc_service()
    xhttp_path = validate_public_path(system.generate_random_path())
    ws_path = validate_public_path(system.generate_random_path())
    reality_xhttp_path = validate_public_path(
        system.generate_random_path(),
        other_paths=[xhttp_path, ws_path, "/" + grpc_service])
    short_id = generate_short_id()

    if private_key:
        priv = private_key
        pub = derive_reality_public(priv) or ""
        if not pub:
            raise RuntimeError(
                "Не удалось определить REALITY_PUBKEY из private_key"
            )
    else:
        priv, pub = generate_reality_keypair()
    # Self-steal: serverNames (клиентский SNI) = собственный домен.
    sname = server_name or domain
    proxy_host = urllib.parse.urlparse(stub).netloc or domain

    if vless_encryption is False:
        config.vwn_conf_set("VLESS_DECRYPTION", "none")
        config.vwn_conf_del("VLESS_ENCRYPTION")
        decryption = "none"
    else:
        decryption = resolve_vless_policy(force=(vless_encryption is True))
    reality_decryption = "none"
    if reality_mode is None:
        if (config.vwn_conf_get("REALITY_MODE")
                or os.path.isfile(os.path.join(config.XRAY_DIR, "xray-reality.json"))
                or os.path.isfile(os.path.join(config.XRAY_DIR, "xray-reality.json.disabled"))):
            reality_mode = config.vwn_conf_get("REALITY_MODE") or "tcp"
        else:
            reality_mode = "xhttp"

    from vwn.modules.sub import get_disabled_protocols
    disabled = get_disabled_protocols()
    reality_path = _write_target("xray-reality.json", disabled)
    grpc_path = _write_target("grpc.json", disabled)
    xhttp_path_cfg = _write_target("xhttp.json", disabled)
    ws_path_cfg = _write_target("ws.json", disabled)

    write_reality_config(reality_path,
                          uuid_, sname, priv, short_id,
                          port=reality_port, decryption=reality_decryption)
    write_grpc_config(grpc_path,
                       uuid_, config.XRAY_GRPC_PORT, grpc_service,
                       decryption=decryption)
    write_xhttp_config(xhttp_path_cfg,
                        uuid_, config.XRAY_XHTTP_PORT, xhttp_path, domain,
                        mode=xhttp_mode, decryption=decryption)
    write_ws_config(ws_path_cfg,
                    uuid_, config.XRAY_WS_PORT, ws_path,
                    decryption=decryption)

    _re_render_nginx(domain=domain, stub=stub, grpc_service=grpc_service,
                     xhttp_path=xhttp_path, ws_path=ws_path,
                     proxy_host=proxy_host)

    config.vwn_conf_set("DOMAIN", domain)
    config.vwn_conf_set("STUB_URL", stub)
    config.vwn_conf_set("UUID", uuid_)
    config.vwn_conf_set("GRPC_SERVICE", grpc_service)
    config.vwn_conf_set("XHTTP_PATH", xhttp_path)
    config.vwn_conf_set("WS_PATH", ws_path)
    config.vwn_conf_set("REALITY_DEST", f"{sname}:443")
    config.vwn_conf_set("REALITY_PORT", str(reality_port))
    config.vwn_conf_set("XHTTP_MODE", xhttp_mode)
    config.vwn_conf_set("REALITY_MODE", reality_mode)
    if reality_mode == "xhttp":
        config.vwn_conf_set("REALITY_XHTTP_PATH", reality_xhttp_path)
        config.vwn_conf_set("REALITY_XHTTP_MODE", xhttp_mode)
    config.vwn_conf_set("REALITY_PUBKEY", pub)
    config.vwn_conf_set("SHORT_ID", short_id)

    if reality_mode == "xhttp":
        set_reality_mode("xhttp", xhttp_path=reality_xhttp_path,
                         xhttp_mode=xhttp_mode,
                         restart=False, path=reality_path)
    units = write_xray_units(include_ws=("ws" not in disabled),
                             disabled=disabled)

    from vwn.modules.warp import reapply_warp
    reapply_warp()
    from vwn.modules.psiphon import reapply_routing as reapply_psiphon
    reapply_psiphon()
    from vwn.modules.tor import reapply_routing as reapply_tor
    reapply_tor()
    from vwn.modules.relay import reapply_routing as reapply_relay
    reapply_relay()
    from vwn.modules import users as users_mod
    users_mod.apply_users_to_configs(restart=False, backend="xray")
    users_list = users_mod.list_users()
    if users_list:
        uuid_ = users_list[0]["uuid"]
        config.vwn_conf_set("UUID", uuid_)
    _sync_disabled_configs(disabled)
    _apply_privacy_configs()

    return {
        "uuid": uuid_, "grpc_service": grpc_service, "xhttp_path": xhttp_path,
        "reality_port": reality_port, "short_id": short_id,
        "units": units,
    }


def rebuild_configs(refresh_ip: bool = False) -> None:
    """Пересобрать все конфиги Xray из сохранённых параметров vwn.conf.

    Перезаписывает JSON-конфиги текущими шаблонами (подхватывая новые
    поля из обновлений), затем применяет пользователей из users.conf,
    пересоздаёт nginx loopback и файлы подписок.

    Для уже установленных серверов это же миграция на self-steal: SNI Reality
    заменяется на DOMAIN. После пересборки нужен restart xray-reality.
    """
    from vwn.modules.sub import get_disabled_protocols
    from vwn.cores import keystore
    keystore.repair_reality_pubkey()

    # Сначала политика VLESS Encryption (fail-fast, до миграции и записи)
    decryption = resolve_vless_policy()
    reality_decryption = "none"

    # установки до перехода на gRPC: WS_PATH/xray-ws/config.json → gRPC
    had_legacy = migrate_ws_to_grpc()

    disabled = get_disabled_protocols()
    reality_disabled = "reality" in disabled
    domain = resolve_domain_conf(config.vwn_conf_get("DOMAIN"))
    stub = config.vwn_conf_get("STUB_URL") or ""
    try:
        stub = validate_url(stub)
    except ValueError:
        _logger.warning("STUB_URL=%r некорректен — используется https://example.com", stub)
        stub = "https://example.com/"
        config.vwn_conf_set("STUB_URL", stub)
    uuid_ = config.vwn_conf_get("UUID")
    raw_grpc_service = config.vwn_conf_get("GRPC_SERVICE")
    grpc_service = resolve_grpc_service_conf(raw_grpc_service)
    raw_xhttp = config.vwn_conf_get("XHTTP_PATH") or ""
    try:
        xhttp_path = validate_public_path(raw_xhttp)
    except ValueError:
        xhttp_path = "/"
    if xhttp_path == "/":
        xhttp_path = _norm_path(system.generate_random_path())
        _logger.warning("XHTTP_PATH=%r некорректен — сгенерирован %s",
                     raw_xhttp, xhttp_path)
        config.vwn_conf_set("XHTTP_PATH", xhttp_path)
    short_id = config.vwn_conf_get("SHORT_ID")
    raw_port = config.vwn_conf_get("REALITY_PORT")
    try:
        reality_port = validate_port(raw_port or config.REALITY_PUBLIC_PORT, 1, 65535)
    except ValueError:
        _logger.warning("REALITY_PORT=%r некорректен — используется %s",
                     raw_port, config.REALITY_PUBLIC_PORT)
        reality_port = config.REALITY_PUBLIC_PORT
    config.vwn_conf_set("REALITY_PORT", str(reality_port))
    xhttp_mode = config.vwn_conf_get("XHTTP_MODE") or "auto"
    ws_disabled = "ws" in disabled
    ws_on = (not had_legacy) and (not ws_disabled)
    raw_ws = config.vwn_conf_get("WS_PATH") or ""
    try:
        ws_path = validate_public_path(raw_ws)
    except ValueError:
        ws_path = "/"
    if not had_legacy and (ws_path == "/" or ws_path == xhttp_path):
        ws_path = _norm_path(system.generate_random_path())
        _logger.warning("WS_PATH=%r некорректен — сгенерирован %s", raw_ws, ws_path)
        config.vwn_conf_set("WS_PATH", ws_path)
    if not all([domain, stub, uuid_, grpc_service, xhttp_path, short_id]):
        raise RuntimeError("Конфиг неполный — сначала выполните vwn install")

    reality_path = os.path.join(config.XRAY_DIR, "xray-reality.json")
    reality_disabled_path = reality_path + ".disabled"
    # Приоритет: vwn.conf/keystore; старый JSON — только fallback.
    private_key = keystore.reality_private_key() or ""
    if not private_key:
        r_cfg = _read_json(reality_path) or _read_json(reality_disabled_path)
        if r_cfg:
            private_key = (r_cfg.get("inbounds", [{}])[0]
                           .get("streamSettings", {}).get("realitySettings", {})
                           .get("privateKey", ""))
    if not private_key:
        raise RuntimeError("Reality private_key не найден (vwn.conf/xray-reality.json)")
    # Если Reality был отключён, пересборка не должна оставлять его выключенным
    # без явного пользователя; конфиг пересоздаётся, но статус сохраняется.

    # Self-steal: SNI Reality = DOMAIN.
    server_name = domain
    config.vwn_conf_set("REALITY_DEST", f"{domain}:443")
    config.vwn_conf_set("XHTTP_PATH", xhttp_path)
    reality_path = _write_target("xray-reality.json", disabled)
    write_reality_config(reality_path, uuid_, server_name,
                          private_key, short_id, port=reality_port,
                          decryption=reality_decryption)

    reality_mode = config.vwn_conf_get("REALITY_MODE") or "tcp"
    if reality_mode != "tcp":
        set_reality_mode(reality_mode, restart=False, path=reality_path)

    grpc_path = _write_target("grpc.json", disabled)
    write_grpc_config(grpc_path,
                       uuid_, config.XRAY_GRPC_PORT, grpc_service,
                       decryption=decryption)
    xhttp_path_cfg = _write_target("xhttp.json", disabled)
    write_xhttp_config(xhttp_path_cfg,
                        uuid_, config.XRAY_XHTTP_PORT, xhttp_path, domain,
                        mode=xhttp_mode, decryption=decryption)

    written_paths = [reality_path, grpc_path, xhttp_path_cfg]
    if not had_legacy:
        ws_target = _write_target("ws.json", disabled)
        write_ws_config(ws_target,
                        uuid_, config.XRAY_WS_PORT, ws_path,
                        decryption=decryption)
        written_paths.append(ws_target)

    write_xray_units(include_ws=ws_on, disabled=disabled)
    shell.run(["systemctl", "daemon-reload"], check=False)
    for proto_name, svc in (("reality", "xray-reality"),
                            ("grpc", "xray-grpc"),
                            ("xhttp", "xray-xhttp"),
                            ("ws", "xray-ws")):
        if proto_name in disabled:
            shell.run(["systemctl", "disable", svc], check=False)
            shell.run(["systemctl", "stop", svc], check=False)
        else:
            shell.run(["systemctl", "enable", svc], check=False)

    # Валидация конфигов до рестарта (на dev-машине без xray пропускаем)
    if os.path.isfile(config.XRAY_BIN):
        for _p in written_paths:
            if not os.path.isfile(_p):
                continue
            _cfg_name = os.path.basename(_p)
            _r = _xray_test_config(_p)
            if _r is not None and _r.returncode != 0:
                raise RuntimeError(
                    "Xray config invalid: %s\n%s" % (_cfg_name, (_r.stdout or _r.stderr or "").strip()[-500:])
                )

    from vwn.modules import users as users_mod
    users_mod.apply_users_to_configs(restart=False, backend="xray")
    users_list = users_mod.list_users()
    if users_list:
        config.vwn_conf_set("UUID", users_list[0]["uuid"])
    _re_render_nginx()

    from vwn.modules.warp import reapply_warp
    reapply_warp()
    from vwn.modules.psiphon import reapply_routing as reapply_psiphon
    reapply_psiphon()
    from vwn.modules.tor import reapply_routing as reapply_tor
    reapply_tor()
    from vwn.modules.relay import reapply_routing as reapply_relay
    reapply_relay()
    _sync_disabled_configs(disabled)
    _apply_privacy_configs()
    from vwn.modules.sub import rebuild_all_sub_files
    rebuild_all_sub_files(refresh_ip=refresh_ip)


# ── gRPC / XHTTP management ────────────────────────────────────────

def _cdn_provider() -> str:
    from vwn.modules import cdn as _cdn
    return _cdn.provider()


def _re_render_nginx(**overrides) -> None:
    from urllib.parse import urlparse
    tpl = os.path.join(os.path.dirname(__file__), "..", "data", "nginx_loopback.conf")
    domain = overrides.get("domain") or config.vwn_conf_get("DOMAIN") or "example.com"
    try:
        validate_domain(domain)
    except ValueError:
        _logger.warning("DOMAIN=%r некорректен — используется example.com", domain)
        if domain == (config.vwn_conf_get("DOMAIN") or ""):
            config.vwn_conf_set("DOMAIN", "example.com")
        domain = "example.com"
    stub = overrides.get("stub") or config.vwn_conf_get("STUB_URL") or "https://example.com/"
    try:
        validate_url(stub)
    except ValueError:
        _logger.warning("STUB_URL=%r некорректен — используется https://example.com", stub)
        stub = "https://example.com/"
    raw_grpc = (overrides.get("grpc_service")
                or config.vwn_conf_get("GRPC_SERVICE") or "grpc")
    grpc_service = resolve_grpc_service_conf(raw_grpc)
    if "xhttp_path" in overrides:
        xhttp_path = (_conf_path(overrides["xhttp_path"] or "",
                                 "/xhttp", "XHTTP_PATH") or "/xhttp")
    else:
        xhttp_path = _conf_path(config.vwn_conf_get("XHTTP_PATH") or "",
                                "/xhttp", "XHTTP_PATH") or "/xhttp"
    if "ws_path" in overrides:
        ws_path = _conf_path(overrides["ws_path"] or "", "", "WS_PATH")
    else:
        ws_path = _conf_path(config.vwn_conf_get("WS_PATH") or "", "", "WS_PATH")
    proxy_host = overrides.get("proxy_host") or urlparse(stub).netloc or domain
    from vwn.modules.sub import get_disabled_protocols
    disabled = get_disabled_protocols()
    ws_on = (os.path.isfile(os.path.join(config.XRAY_DIR, "ws.json"))
             and bool(ws_path) and "ws" not in disabled)
    if ws_on:
        ws_map = ("map $http_upgrade $connection_upgrade {\n"
                  "    default upgrade;\n    '' close;\n}")
        ws_location = ("location ^~ " + ws_path + " {\n"
                       "    if ($http_upgrade !~* \"websocket\") { return 404; }\n"
                       "    client_max_body_size 0;\n"
                       "    proxy_http_version 1.1;\n"
                       "    proxy_set_header Upgrade $http_upgrade;\n"
                       "    proxy_set_header Connection $connection_upgrade;\n"
                       "    proxy_set_header Host $host;\n"
                       "    proxy_set_header X-Real-IP $remote_addr;\n"
                       "    proxy_buffering off;\n"
                       "    proxy_read_timeout 1w;\n"
                       "    proxy_send_timeout 1w;\n"
                       "    access_log off;\n"
                       "    proxy_pass http://127.0.0.1:" + str(config.XRAY_WS_PORT) + ";\n"
                       "}")
    else:
        ws_map = ""
        ws_location = ""
    try:
        system._write_nginx_main_conf()
    except OSError as exc:
        _logger.warning("не удалось записать %s: %s", config.NGINX_MAIN_CONF, exc)
    public = "reality" in disabled
    bind = "0.0.0.0" if public else "127.0.0.1"
    nginx_port = 443 if public else config.NGINX_LOOPBACK_PORT
    write_nginx_loopback_config(
        tpl, config.NGINX_LOOPBACK_CONF,
        NGINX_BIND=bind,
        NGINX_LOOPBACK_PORT=nginx_port, DOMAIN=domain, STUB=stub,
        PROXY_HOST=proxy_host, GRPC_SERVICE=grpc_service, XHTTP_PATH=xhttp_path,
        WS_PATH=ws_path, XRAY_WS_PORT=config.XRAY_WS_PORT,
        WS_MAP=ws_map, WS_LOCATION=ws_location,
        GRPC_LOCATION=("" if "grpc" in disabled else
                       nginx_grpc_location(grpc_service, config.XRAY_GRPC_PORT)),
        XHTTP_LOCATION=("" if "xhttp" in disabled else
                        nginx_xhttp_location(
                            xhttp_path, config.XRAY_XHTTP_PORT,
                            provider=overrides.get("provider") or _cdn_provider())),
        XRAY_GRPC_PORT=config.XRAY_GRPC_PORT, XRAY_XHTTP_PORT=config.XRAY_XHTTP_PORT,
    )
    _apply_privacy_configs()


def _re_render_nginx_checked(**overrides) -> None:
    """Отрендерить loopback-nginx, проверить `nginx -t` и откатить при ошибке."""
    old_conf = _read_nginx_conf()
    _re_render_nginx(**overrides)
    try:
        shell.run(["nginx", "-t"], check=True, capture=True, timeout=15)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        if old_conf is None:
            try:
                os.remove(config.NGINX_LOOPBACK_CONF)
            except OSError:
                pass
        else:
            try:
                write_atomic(config.NGINX_LOOPBACK_CONF, old_conf, mode=0o644)
            except OSError as write_exc:
                _logger.warning("не удалось откатить %s: %s",
                             config.NGINX_LOOPBACK_CONF, write_exc)
        detail = ""
        if isinstance(exc, subprocess.CalledProcessError):
            detail = ((exc.stderr or exc.stdout or "") or "").strip()[-500:]
        raise RuntimeError(f"nginx config invalid: {detail or exc}") from exc

def _read_mihomo_grpc_xhttp_info() -> dict:
    from vwn.modules.sub import get_disabled_protocols

    disabled = get_disabled_protocols()

    def _yaml_text(proto: str) -> str:
        try:
            with open(_mihomo_config_path(proto), encoding="utf-8") as fh:
                return fh.read()
        except OSError:
            return ""

    grpc_text = _yaml_text("grpc")
    xhttp_text = _yaml_text("xhttp")
    ws_text = _yaml_text("ws")
    return {
        "domain": config.vwn_conf_get("DOMAIN") or "",
        "stub_url": config.vwn_conf_get("STUB_URL") or "",
        "uuid": config.vwn_conf_get("UUID") or "",
        "grpc_active": "grpc" not in disabled,
        "xhttp_active": "xhttp" not in disabled,
        "ws_active": "ws" not in disabled,
        "ws_path": (config.vwn_conf_get("WS_PATH")
                    or _yaml_scalar(ws_text, "ws-path") or ""),
        "vless_encryption": config.vwn_conf_get("VLESS_ENCRYPTION") or "none",
        "grpc_mode": config.vwn_conf_get("GRPC_MODE") or "gun",
        "grpc_service": (config.vwn_conf_get("GRPC_SERVICE")
                         or _yaml_scalar(grpc_text, "grpc-service-name") or ""),
        "grpc_port": config.XRAY_GRPC_PORT,
        "xhttp_path": (config.vwn_conf_get("XHTTP_PATH")
                       or _yaml_xhttp_path(xhttp_text) or ""),
        "xhttp_port": config.XRAY_XHTTP_PORT,
        "xhttp_mode": config.vwn_conf_get("XHTTP_MODE") or "auto",
        "xhttp_cdn_mode": config.vwn_conf_get("XHTTP_CDN_MODE") or "auto",
    }


def read_grpc_xhttp_info() -> dict:
    if _mihomo_active():
        return _read_mihomo_grpc_xhttp_info()
    grpc_cfg = _read_json(os.path.join(config.XRAY_DIR, "grpc.json"))
    xh_cfg = _read_json(os.path.join(config.XRAY_DIR, "xhttp.json"))
    ws_cfg = _read_json(os.path.join(config.XRAY_DIR, "ws.json"))
    info = {
        "domain": config.vwn_conf_get("DOMAIN") or "",
        "stub_url": config.vwn_conf_get("STUB_URL") or "",
        "uuid": config.vwn_conf_get("UUID") or "",
        "grpc_active": grpc_cfg is not None,
        "xhttp_active": xh_cfg is not None,
        "ws_active": ws_cfg is not None,
        "ws_path": (ws_cfg.get("inbounds", [{}])[0].get("streamSettings", {})
                    .get("wsSettings", {}).get("path", "")
                    if ws_cfg else (config.vwn_conf_get("WS_PATH") or "")),
        "vless_encryption": config.vwn_conf_get("VLESS_ENCRYPTION") or "none",
    }
    info["grpc_mode"] = config.vwn_conf_get("GRPC_MODE") or "gun"
    if grpc_cfg:
        ib = grpc_cfg.get("inbounds", [{}])[0]
        ss = ib.get("streamSettings", {})
        info["grpc_service"] = ss.get("grpcSettings", {}).get("serviceName", "")
        info["grpc_port"] = ib.get("port")
    else:
        info["grpc_service"] = config.vwn_conf_get("GRPC_SERVICE") or ""
    if xh_cfg:
        ib = xh_cfg.get("inbounds", [{}])[0]
        ss = ib.get("streamSettings", {})
        info["xhttp_path"] = ss.get("xhttpSettings", {}).get("path", "")
        info["xhttp_port"] = ib.get("port")
    else:
        info["xhttp_path"] = config.vwn_conf_get("XHTTP_PATH") or ""
    # mode — клиентский; серверный inbound всегда auto (см. _xhttp_server_settings)
    info["xhttp_mode"] = config.vwn_conf_get("XHTTP_MODE") or "auto"
    info["xhttp_cdn_mode"] = config.vwn_conf_get("XHTTP_CDN_MODE") or "auto"
    return info


def update_uuid_all(new_uuid: str | None = None) -> str:
    """Сменить UUID первого пользователя."""
    from vwn.modules import users as usr
    usr.init_users_file()
    user_list = usr.list_users()
    if _mihomo_active():
        from vwn.cores import registry
        backend = registry.get_core("mihomo")
        if user_list:
            with _mihomo_transaction(["UUID"]) as state:
                users_snap = usr._snapshot_users_state()
                try:
                    uuid_val = usr.rekey_user(1)
                    if not uuid_val:
                        return ""
                    # rekey_user уже применил users к YAML и мог перезапустить сервисы.
                    state["services_restarted"] = True
                    config.vwn_conf_set("UUID", uuid_val)
                    backend.refresh(restart=False)
                    _mihomo_commit(state, restart=True, rebuild_subs=True)
                except BaseException:
                    usr._restore_users_state(users_snap)
                    raise
            return uuid_val
        uuid_val = new_uuid or generate_uuid()
        from vwn.cores import registry
        backend = registry.get_core("mihomo")
        with _mihomo_transaction(["UUID"]) as state:
            config.vwn_conf_set("UUID", uuid_val)
            backend.refresh(restart=False)
            _mihomo_commit(state, restart=True, rebuild_subs=True)
        return uuid_val
    if user_list:
        snap = usr._snapshot_users_state()
        old_uuid = config.vwn_conf_get("UUID")
        try:
            uuid_val = usr.rekey_user(1)
            if uuid_val:
                config.vwn_conf_set("UUID", uuid_val)
                from vwn.modules.sub import rebuild_all_sub_files
                rebuild_all_sub_files()
        except BaseException:
            usr._restore_users_state(snap)
            if old_uuid is None:
                config.vwn_conf_del("UUID")
            else:
                config.vwn_conf_set("UUID", old_uuid)
            try:
                from vwn.cores import refresh
                refresh.restart_active_services()
            except Exception as exc:
                _logger.warning(
                    "не удалось перезапустить сервисы после отката UUID: %s",
                    exc)
            raise
        _apply_privacy_configs()
        return uuid_val or ""
    uuid_val = new_uuid or generate_uuid()
    config.vwn_conf_set("UUID", uuid_val)
    _apply_privacy_configs()
    return uuid_val


def update_grpc_service(name: str) -> None:
    """Сменить serviceName gRPC (путь в nginx, grpc.json, подписки)."""
    name = validate_grpc_service(name)
    if _mihomo_active():
        _require_mihomo_protocol("grpc")
        from vwn.cores import registry
        backend = registry.get_core("mihomo")
        with _mihomo_transaction(["GRPC_SERVICE"]) as state:
            config.vwn_conf_set("GRPC_SERVICE", name)
            backend.refresh(restart=False)
            _mihomo_commit(state, restart=True, rebuild_subs=True)
        return
    p = os.path.join(config.XRAY_DIR, "grpc.json")
    cfg = _read_json(p)
    if cfg is None:
        raise RuntimeError("gRPC не установлен")
    # Сначала проверяем nginx с новым именем: при провале nginx -t ничего
    # в grpc.json/vwn.conf не меняем (иначе конфиги расходятся).
    _re_render_nginx_checked(grpc_service=name)
    ib = cfg.get("inbounds", [{}])[0]
    ss = ib.setdefault("streamSettings", {})
    gs = ss.setdefault("grpcSettings", {})
    gs["serviceName"] = name
    _write_json(p, cfg)
    _apply_privacy_configs()
    config.vwn_conf_set("GRPC_SERVICE", name)
    from vwn.modules.sub import rebuild_all_sub_files
    rebuild_all_sub_files()
    shell.run(["systemctl", "restart", "xray-grpc"], check=False)
    shell.run(["systemctl", "reload", "nginx"], check=False)


def set_grpc_mode(mode: str) -> None:
    """Режим gRPC для КЛИЕНТСКИХ ссылок (gun / multi). Серверный inbound
    принимает оба (/Tun и /TunMulti), поэтому JSON и сервис не трогаем."""
    if mode not in ("gun", "multi"):
        raise ValueError("Режим gRPC: gun или multi")
    if _mihomo_active():
        _mihomo_set_client_mode("grpc", "GRPC_MODE", mode)
        return
    if _read_json(os.path.join(config.XRAY_DIR, "grpc.json")) is None:
        raise RuntimeError("gRPC не установлен")
    config.vwn_conf_set("GRPC_MODE", mode)
    from vwn.modules.sub import rebuild_all_sub_files
    rebuild_all_sub_files()


def update_xhttp_path(path: str) -> None:
    path = validate_public_path(path, other_paths=_other_public_paths("xhttp"))
    if _mihomo_active():
        _require_mihomo_protocol("xhttp")
        from vwn.cores import registry
        backend = registry.get_core("mihomo")
        with _mihomo_transaction(["XHTTP_PATH"]) as state:
            config.vwn_conf_set("XHTTP_PATH", path)
            backend.refresh(restart=False)
            _mihomo_commit(state, restart=True, rebuild_subs=True)
        return
    p = os.path.join(config.XRAY_DIR, "xhttp.json")
    cfg = _read_json(p)
    if cfg is None:
        raise RuntimeError("XHTTP не установлен")
    _re_render_nginx_checked(xhttp_path=path)
    ib = cfg.get("inbounds", [{}])[0]
    ss = ib.setdefault("streamSettings", {})
    xhs = ss.setdefault("xhttpSettings", {})
    xhs["path"] = path
    _write_json(p, cfg)
    _apply_privacy_configs()
    config.vwn_conf_set("XHTTP_PATH", path)
    from vwn.modules.sub import rebuild_all_sub_files
    rebuild_all_sub_files()
    shell.run(["systemctl", "restart", "xray-xhttp"], check=False)
    shell.run(["systemctl", "reload", "nginx"], check=False)


def update_domain(domain: str) -> None:
    """Сменить домен. При self-steal он же SNI Reality, поэтому serverNames
    обновляется вместе с nginx и подписками.

    Порядок: сначала выпустите сертификат на новый домен (renew_ssl),
    затем вызывайте update_domain.
    """
    validate_domain(domain)
    if _mihomo_active():
        from vwn.cores import registry
        backend = registry.get_core("mihomo")
        with _mihomo_transaction(["DOMAIN", "REALITY_DEST"]) as state:
            config.vwn_conf_set("DOMAIN", domain)
            config.vwn_conf_set("REALITY_DEST", f"{domain}:443")
            backend.refresh(restart=False)
            _mihomo_commit(state, restart=True, rebuild_subs=True)
        return
    _re_render_nginx_checked(domain=domain)
    config.vwn_conf_set("DOMAIN", domain)
    config.vwn_conf_set("REALITY_DEST", f"{domain}:443")
    p = os.path.join(config.XRAY_DIR, "xray-reality.json")
    for rp in (p, p + ".disabled"):
        cfg = _read_json(rp)
        if cfg is not None:
            cfg["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"] = [domain]
            _write_json(rp, cfg)
    _apply_privacy_configs()
    if _read_json(p) is not None:
        shell.run(["systemctl", "restart", "xray-reality"], check=False)
    from vwn.modules.sub import rebuild_all_sub_files
    rebuild_all_sub_files()
    shell.run(["systemctl", "reload", "nginx"], check=False)


def update_stub_url(url: str) -> None:
    from urllib.parse import urlparse
    validate_url(url)
    if _mihomo_active():
        from vwn.cores import mihomo as mihomo_mod
        with _mihomo_transaction(["STUB_URL"]) as state:
            config.vwn_conf_set("STUB_URL", url)
            users = mihomo_mod.users_mod.list_users()
            params = mihomo_mod._params_from_conf(users)
            mihomo_mod._render_nginx(params)
            _mihomo_commit(state, restart=False, rebuild_subs=False)
        return
    parsed = urlparse(url)
    proxy_host = parsed.netloc
    _re_render_nginx_checked(stub=url, proxy_host=proxy_host)
    config.vwn_conf_set("STUB_URL", url)
    shell.run(["systemctl", "reload", "nginx"], check=False)


def check_cert(domain: str) -> dict:
    import re
    from datetime import datetime
    cert = os.path.join(config.CERT_DIR, "cert.pem")
    if not os.path.isfile(cert):
        return {"valid": False, "reason": "no_cert"}
    try:
        r = shell.run(["openssl", "x509", "-in", cert, "-noout",
                        "-enddate", "-subject", "-ext", "subjectAltName"],
                       capture=True, check=False)
        if r is None or r.returncode != 0:
            return {"valid": False, "reason": "openssl_error"}
        lines = r.stdout or ""
        end_date = ""
        for line in lines.splitlines():
            if line.startswith("notAfter="):
                end_date = line.split("=", 1)[1]
        if not end_date:
            return {"valid": False, "reason": "no_enddate"}
        fmt = "%b %d %H:%M:%S %Y %Z"
        try:
            from datetime import timezone
            expires = datetime.strptime(end_date, fmt).replace(
                tzinfo=timezone.utc)
            days_left = (expires - datetime.now(timezone.utc)).days
        except ValueError:
            return {"valid": False, "reason": "parse_error"}
        sans = re.findall(r"DNS:([^,\s]+)", lines)
        cert_domain = sans[0] if sans else ""
        if not cert_domain:
            for line in lines.splitlines():
                if line.startswith("subject="):
                    m = re.search(r"CN\s*=\s*([^,/\s]+)", line)
                    if m:
                        cert_domain = m.group(1)
                    break
        names = {n.lower() for n in sans}
        if cert_domain:
            names.add(cert_domain.lower())

        def _matches(name: str, host: str) -> bool:
            name = name.lower().rstrip(".")
            host = host.lower().rstrip(".")
            if name == host:
                return True
            if name.startswith("*."):
                suffix = name[1:]
                return host.endswith(suffix) and host.count(".") == name.count(".")
            return False

        matched = bool(domain) and any(_matches(n, domain) for n in names)
        if domain and not matched:
            return {
                "valid": False,
                "reason": "domain_mismatch",
                "domain": cert_domain,
                "domains": sans,
                "domain_match": False,
                "days_left": days_left,
                "expires": end_date,
            }
        return {
            "valid": True,
            "domain": cert_domain,
            "domains": sans,
            "domain_match": matched,
            "days_left": days_left,
            "expires": end_date,
        }
    except Exception:
        return {"valid": False, "reason": "error"}

def renew_ssl(domain: str, method: str = "standalone",
              cf_email: str = "", cf_key: str = "") -> None:
    from vwn.core.cert import provision_cert
    provision_cert(domain, method=method, cf_email=cf_email, cf_key=cf_key)
    shell.run(["systemctl", "reload", "nginx"], check=False)


_PROTOCOLS = {
    "grpc": ("xray-grpc", "grpc.json"),
    "xhttp": ("xray-xhttp", "xhttp.json"),
    "ws": ("xray-ws", "ws.json"),
}


def _toggle_protocol(proto: str, on: bool) -> None:
    from vwn.cores import registry

    backend = registry.get_core()
    if backend.name == "mihomo":
        if on:
            backend.enable_protocol(proto)
        else:
            backend.disable_protocol(proto)
        return
    svc, name = _PROTOCOLS[proto]
    p = os.path.join(config.XRAY_DIR, name)
    prev_disabled = config.vwn_conf_get("DISABLED_PROTOCOLS")
    renamed = False

    def _restore_disabled() -> None:
        if prev_disabled is None:
            config.vwn_conf_del("DISABLED_PROTOCOLS")
        else:
            config.vwn_conf_set("DISABLED_PROTOCOLS", prev_disabled)

    if on:
        stale_disabled = False
        if not os.path.isfile(p) and os.path.isfile(p + ".disabled"):
            _sync_disabled_config(name)
            os.rename(p + ".disabled", p)
            renamed = True
        elif os.path.isfile(p) and os.path.isfile(p + ".disabled"):
            # Активный конфиг свежее старой .disabled-копии — не затираем его.
            stale_disabled = True
        unit_path = os.path.join(config.SYSTEMD_DIR, svc + ".service")
        unit_created = not os.path.isfile(unit_path)
        if unit_created:
            write_xray_units(include_ws=True, only=[svc], disabled=set())
        dropin_dir = os.path.join(config.SYSTEMD_DIR, svc + ".service.d")
        dropin_file = os.path.join(dropin_dir, "no-journal.conf")
        dropin_existed = os.path.isfile(dropin_file)
        privacy_written = False
        privacy_dropins: list[str] = []
        try:
            from vwn.modules import privacy
            if privacy.flag_enabled():
                targets = list(privacy._services())
                if svc not in targets:
                    targets.append(svc)
                for target_svc in targets:
                    tdir = os.path.join(config.SYSTEMD_DIR,
                                        target_svc + ".service.d")
                    tfile = os.path.join(tdir, "no-journal.conf")
                    existed = os.path.isfile(tfile)
                    privacy._systemd_output(target_svc, "disable")
                    if not existed and os.path.isfile(tfile):
                        privacy_dropins.append(target_svc)
                privacy_written = bool(privacy_dropins)
        except Exception as exc:
            _logger.warning("не удалось восстановить privacy drop-in %s: %s",
                            svc, exc)
        dropin_created = (not dropin_existed) and os.path.isfile(dropin_file)
        if unit_created or privacy_written or dropin_created:
            shell.run(["systemctl", "daemon-reload"], check=False)
        _del_disabled(proto)
        try:
            _re_render_nginx_checked()
            _apply_privacy_configs()
        except Exception:
            if renamed and os.path.isfile(p):
                os.rename(p, p + ".disabled")
            if unit_created:
                try:
                    os.remove(unit_path)
                except OSError:
                    pass
                shutil.rmtree(dropin_dir, ignore_errors=True)
                shell.run(["systemctl", "daemon-reload"], check=False)
            elif dropin_created:
                try:
                    os.remove(dropin_file)
                    os.rmdir(dropin_dir)
                except OSError:
                    pass
                shell.run(["systemctl", "daemon-reload"], check=False)
            removed_any = False
            for target_svc in privacy_dropins:
                tdir = os.path.join(config.SYSTEMD_DIR,
                                    target_svc + ".service.d")
                tfile = os.path.join(tdir, "no-journal.conf")
                try:
                    if os.path.isfile(tfile):
                        os.remove(tfile)
                        removed_any = True
                    if os.path.isdir(tdir) and not os.listdir(tdir):
                        os.rmdir(tdir)
                except OSError:
                    pass
            if removed_any and not (unit_created or dropin_created):
                shell.run(["systemctl", "daemon-reload"], check=False)
            _restore_disabled()
            raise
        if stale_disabled:
            try:
                os.remove(p + ".disabled")
            except OSError:
                pass
        shell.run(["systemctl", "enable", svc], check=False)
        shell.run(["systemctl", "start", svc], check=False)
    else:
        shell.run(["systemctl", "stop", svc], check=False)
        shell.run(["systemctl", "disable", svc], check=False)
        if os.path.isfile(p):
            os.rename(p, p + ".disabled")
            renamed = True
        _add_disabled(proto)
        try:
            _re_render_nginx_checked()
            _apply_privacy_configs()
        except Exception:
            if renamed and os.path.isfile(p + ".disabled"):
                os.rename(p + ".disabled", p)
            _restore_disabled()
            shell.run(["systemctl", "enable", svc], check=False)
            shell.run(["systemctl", "start", svc], check=False)
            raise
    from vwn.modules.sub import rebuild_all_sub_files
    rebuild_all_sub_files()
    shell.run(["systemctl", "reload", "nginx"], check=False)


def disable_grpc() -> None:
    _toggle_protocol("grpc", False)


def enable_grpc() -> None:
    _toggle_protocol("grpc", True)


def disable_xhttp() -> None:
    _toggle_protocol("xhttp", False)


def enable_xhttp() -> None:
    _toggle_protocol("xhttp", True)


def disable_ws() -> None:
    _toggle_protocol("ws", False)


def enable_ws() -> None:
    _toggle_protocol("ws", True)


def update_ws_path(path: str) -> None:
    path = validate_public_path(path, other_paths=_other_public_paths("ws"))
    if _mihomo_active():
        _require_mihomo_protocol("ws")
        from vwn.cores import registry
        backend = registry.get_core("mihomo")
        with _mihomo_transaction(["WS_PATH"]) as state:
            config.vwn_conf_set("WS_PATH", path)
            backend.refresh(restart=False)
            _mihomo_commit(state, restart=True, rebuild_subs=True)
        return
    p = os.path.join(config.XRAY_DIR, "ws.json")
    cfg = _read_json(p)
    if cfg is None:
        raise RuntimeError("WS не установлен")
    _re_render_nginx_checked(ws_path=path)
    ib = cfg.get("inbounds", [{}])[0]
    ss = ib.setdefault("streamSettings", {})
    wss = ss.setdefault("wsSettings", {})
    wss["path"] = path
    _write_json(p, cfg)
    _apply_privacy_configs()
    config.vwn_conf_set("WS_PATH", path)
    from vwn.modules.sub import rebuild_all_sub_files
    rebuild_all_sub_files()
    shell.run(["systemctl", "restart", "xray-ws"], check=False)
    shell.run(["systemctl", "reload", "nginx"], check=False)


def read_vless_encryption() -> dict:
    dec = config.vwn_conf_get("VLESS_DECRYPTION") or "none"
    enc = config.vwn_conf_get("VLESS_ENCRYPTION") or "none"
    if dec == "none" or enc == "none":
        return {"enabled": False, "decryption": "none", "encryption": "none"}
    return {"enabled": True, "decryption": dec, "encryption": enc}


def _generate_and_store_vless() -> str:
    dec, enc = generate_vless_keypair(strict=True)
    if not (dec and enc):
        raise RuntimeError("xray vlessenc не вернул ключи")
    config.vwn_conf_set("VLESS_DECRYPTION", dec)
    config.vwn_conf_set("VLESS_ENCRYPTION", enc)
    from vwn.cores import keystore
    keystore.set("VLESS_DECRYPTION", dec)
    keystore.set("VLESS_ENCRYPTION", enc)
    return dec


def resolve_vless_policy(force_new_keys: bool = False,
                        force: bool = False) -> str:
    dec = config.vwn_conf_get("VLESS_DECRYPTION")
    enc = config.vwn_conf_get("VLESS_ENCRYPTION")
    if dec == "none":
        if force:
            return _generate_and_store_vless()
        return "none"
    if dec and enc:
        from vwn.cores import keystore
        keystore.set("VLESS_DECRYPTION", dec)
        keystore.set("VLESS_ENCRYPTION", enc)
        return dec
    if dec and not enc:
        if force or force_new_keys:
            return _generate_and_store_vless()
        raise RuntimeError(
            "VLESS_DECRYPTION есть, но VLESS_ENCRYPTION потерян. "
            "Запустите vwn vless-enc on --force-new-keys "
            "(все клиенты должны переимпортировать подписку)."
        )
    # ключа нет -> default-on
    return _generate_and_store_vless()


def enable_vless_encryption(force_new_keys: bool = False) -> None:
    print("  Внимание: старые клиенты без поддержки VLESS Encryption перестанут работать")
    resolve_vless_policy(force=True, force_new_keys=force_new_keys)
    from vwn.cores import refresh, registry
    backend = registry.get_core()
    backend.rebuild()
    if backend.name != "mihomo":
        refresh.restart_active_services()


def disable_vless_encryption() -> None:
    config.vwn_conf_set("VLESS_DECRYPTION", "none")
    config.vwn_conf_del("VLESS_ENCRYPTION")
    from vwn.cores import keystore, refresh, registry
    keystore.set("VLESS_DECRYPTION", "none", overwrite=True)
    backend = registry.get_core()
    backend.rebuild()
    if backend.name != "mihomo":
        refresh.restart_active_services()
