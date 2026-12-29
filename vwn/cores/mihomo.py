"""mihomo backend: YAML-конфиги, unit-файлы, валидация."""

from __future__ import annotations

import json
import logging
import os
import shutil
from contextlib import contextmanager

from vwn.core import config, shell
from vwn.core.atomic import write_atomic
from vwn.modules import users as users_mod

from .base import ProvisionParams
from . import keystore

_logger = logging.getLogger(__name__)

_UNIT_TPL = """[Unit]
Description=VWN mihomo {proto}
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
User=mihomo
ExecStartPre={bin} -t -f {config} -d {home}
ExecStart={bin} -d {home} -f {config}
Restart=on-failure
RestartPreventExitStatus=23
RestartSec=3
StartLimitBurst=5
LimitNPROC=10000
LimitNOFILE=1000000
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
"""

_SERVICE_NAMES = {
    "reality": "mihomo-reality",
    "grpc": "mihomo-grpc",
    "xhttp": "mihomo-xhttp",
    "ws": "mihomo-ws",
}
_CONFIG_NAMES = {
    "reality": "reality.yaml",
    "grpc": "grpc.yaml",
    "xhttp": "xhttp.yaml",
    "ws": "ws.yaml",
}


def _scalar(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, (int, float)):
        return str(value)
    return json.dumps(str(value), ensure_ascii=False)


def _yaml_dump(obj, indent: int = 0) -> list[str]:
    lines: list[str] = []
    sp = "  " * indent
    if isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(value, dict):
                if value:
                    lines.append(f"{sp}{key}:")
                    lines.extend(_yaml_dump(value, indent + 1))
                else:
                    lines.append(f"{sp}{key}: {{}}")
            elif isinstance(value, list):
                if value:
                    lines.append(f"{sp}{key}:")
                    lines.extend(_yaml_dump(value, indent + 1))
                else:
                    lines.append(f"{sp}{key}: []")
            else:
                lines.append(f"{sp}{key}: {_scalar(value)}")
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                if item:
                    lines.append(f"{sp}-")
                    lines.extend(_yaml_dump(item, indent + 1))
                else:
                    lines.append(f"{sp}- {{}}")
            elif isinstance(item, list):
                lines.append(f"{sp}-")
                lines.extend(_yaml_dump(item, indent + 1))
            else:
                lines.append(f"{sp}- {_scalar(item)}")
    return lines


def _config_text(data: dict) -> str:
    return "\n".join(_yaml_dump(data)) + "\n"


def _apply_perms(path: str) -> None:
    try:
        os.chmod(path, 0o640)
        if os.geteuid() == 0:
            import grp
            gid = grp.getgrnam("mihomo").gr_gid
            os.chown(path, 0, gid)
    except (OSError, KeyError):
        pass


def _write_temp(tmp: str, content: "str | bytes") -> None:
    data = content.encode("utf-8") if isinstance(content, str) else content
    os.makedirs(os.path.dirname(tmp) or ".", exist_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _apply_perms(tmp)


def _unlink_quiet(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def _write_config(path: str, data: dict) -> None:
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    tmp = os.path.join(directory, f".{os.path.basename(path)}.tmp")
    _write_temp(tmp, _config_text(data))
    try:
        os.replace(tmp, path)
        _apply_perms(path)
    finally:
        if os.path.exists(tmp):
            _unlink_quiet(tmp)


def _dns() -> dict:
    v4_primary = config.vwn_conf_get("DNS_V4_PRIMARY") or "1.1.1.1"
    v4_fallback = config.vwn_conf_get("DNS_V4_FALLBACK") or "9.9.9.9"
    v6_primary = config.vwn_conf_get("DNS_V6_PRIMARY") or ""
    servers = [v4_primary, v4_fallback]
    if v6_primary:
        servers.append(v6_primary)
    dns = {
        "enable": True,
        "enhanced-mode": "redir-host",
        "nameserver": servers,
        # Если внешние DNS недоступны (провайдер режет 1.1.1.1/9.9.9.9),
        # DIRECT-трафик должен резолвиться системным resolver'ом, как в Xray.
        "direct-nameserver": ["system"],
    }
    if v6_primary:
        dns["fallback"] = [v6_primary]
    return dns


def _rules() -> list[str]:
    return [
        "GEOSITE,category-ads-all,REJECT",
        "GEOIP,LAN,REJECT,no-resolve",
        "DST-PORT,25,REJECT",
        "DST-PORT,587,REJECT",
        "DST-PORT,465,REJECT",
        "DST-PORT,2525,REJECT",
        "MATCH,DIRECT",
    ]


def _base_config(proxies: "list[dict] | None" = None,
                 extra_rules: "list[str] | None" = None,
                 extra_listeners: "list[dict] | None" = None) -> dict:
    v6 = bool(config.vwn_conf_get("DNS_V6_PRIMARY"))
    from vwn.modules import privacy
    data = {
        "log-level": privacy._mihomo_effective_log_level(),
        "mode": "rule",
        "ipv6": v6,
        "external-controller": "",
        "allow-lan": False,
        "mixed-port": 0,
        "socks-port": 0,
        "redir-port": 0,
        "tproxy-port": 0,
        "profile": {"store-selected": False, "store-fake-ip": False},
        "dns": _dns(),
        "sniffer": {"enable": True, "override-destination": True},
        "rules": _rules(),
    }
    if proxies:
        data["proxies"] = proxies
    if extra_rules:
        rules = [r for r in data["rules"] if not r.startswith("MATCH,")]
        for rule in extra_rules:
            if rule not in rules:
                rules.append(rule)
        match = [r for r in rules if r.startswith("MATCH,")]
        if match:
            rules = [r for r in rules if not r.startswith("MATCH,")] + [match[-1]]
        else:
            rules.append("MATCH,DIRECT")
        data["rules"] = rules
    if extra_listeners:
        data["listeners"] = list(extra_listeners)
    return data


def _usernames(users: list[dict]) -> list[dict]:
    seen: set[str] = set()
    result = []
    for user in users:
        label = users_mod.safe_label(user.get("label") or "") or "user"
        name = label
        i = 1
        while name in seen:
            i += 1
            name = f"{label}-{i}"
        seen.add(name)
        result.append({"username": name, "uuid": user.get("uuid", ""),
                       "label": user.get("label") or name})
    return result


def _listener_users(params: ProvisionParams, users: list[dict], flow: bool) -> list[dict]:
    out = []
    for user in _usernames(users):
        entry = {"username": user["username"], "uuid": user["uuid"]}
        if flow:
            entry["flow"] = "xtls-rprx-vision"
        out.append(entry)
    return out


def _reality_listener(params: ProvisionParams, users: list[dict]) -> dict:
    flow = params.reality_mode == "tcp"
    listener = {
        "name": "reality-in",
        "type": "vless",
        "listen": "0.0.0.0",
        "port": params.reality_port,
        "users": _listener_users(params, users, flow),
        "reality-config": {
            "dest": f"127.0.0.1:{params.fallback_port}",
            "proxy": "DIRECT",
            "private-key": params.private_key,
            "short-id": [params.short_id],
            "server-names": [params.domain],
        },
    }
    if not flow:
        listener["xhttp-config"] = {
            "path": params.reality_xhttp_path or params.xhttp_path,
            "mode": "auto",
        }
    return listener


def _loopback_listener(kind: str, params: ProvisionParams,
                       users: list[dict]) -> dict:
    ports = {
        "grpc": config.XRAY_GRPC_PORT,
        "xhttp": config.XRAY_XHTTP_PORT,
        "ws": config.XRAY_WS_PORT,
    }
    listener = {
        "name": f"{kind}-in",
        "type": "vless",
        "listen": "127.0.0.1",
        "port": ports[kind],
        "users": _listener_users(params, users, flow=False),
    }
    if params.decryption and params.decryption != "none":
        # VLESS Encryption сама аутентифицирует и шифрует поток, поэтому
        # allow-insecure для loopback за nginx не нужен.
        listener["decryption"] = params.decryption
    else:
        # nginx уже терминирует TLS и проксирует в loopback; без TLS и без
        # VLESS Encryption mihomo требует явного allow-insecure.
        listener["allow-insecure"] = True
    if kind == "grpc":
        listener["grpc-service-name"] = params.grpc_service
    elif kind == "xhttp":
        listener["xhttp-config"] = {"path": params.xhttp_path, "mode": "auto"}
    elif kind == "ws":
        listener["ws-path"] = params.ws_path
    return listener


def _link_geo(home: str) -> None:
    os.makedirs(home, exist_ok=True)
    for src, dst in (
        ("/usr/local/share/xray/geoip.dat", "GeoIP.dat"),
        ("/usr/local/share/xray/geosite.dat", "GeoSite.dat"),
    ):
        target = os.path.join(home, dst)
        try:
            if os.path.exists(src) and not os.path.lexists(target):
                os.symlink(src, target)
        except OSError:
            pass


def _ensure_dirs() -> None:
    os.makedirs(config.MIHOMO_DIR, exist_ok=True)
    for key in _CONFIG_NAMES:
        home = os.path.join(config.MIHOMO_DIR, key)
        os.makedirs(home, exist_ok=True)
        _link_geo(home)
    if os.geteuid() == 0:
        try:
            import grp
            gid = grp.getgrnam("mihomo").gr_gid
            os.chown(config.MIHOMO_DIR, 0, gid)
            os.chmod(config.MIHOMO_DIR, 0o750)
            for key in _CONFIG_NAMES:
                home = os.path.join(config.MIHOMO_DIR, key)
                os.chown(home, gid, gid)
                os.chmod(home, 0o750)
        except (OSError, KeyError):
            pass


def _render_specs(params: ProvisionParams, users: list[dict],
                  from_state_only: bool = False) -> list[tuple[str, str, dict]]:
    from vwn.core import tunnel_state
    from . import mihomo_tunnels

    if from_state_only:
        proxies, extra_rules, socks_listeners = mihomo_tunnels.state_from_configs(
            [tunnel_state.load_effective()])
    else:
        proxies, extra_rules, socks_listeners = mihomo_tunnels.state()
    disabled = _disabled_protocols()
    socks_key = next(
        (k for k in ("reality", "grpc", "xhttp", "ws") if k not in disabled),
        None,
    )
    files = {
        "reality": _reality_listener(params, users),
        "grpc": _loopback_listener("grpc", params, users),
        "xhttp": _loopback_listener("xhttp", params, users),
        "ws": _loopback_listener("ws", params, users),
    }
    specs = []
    for key, listener in files.items():
        listeners = [listener]
        if key == socks_key:
            listeners.extend(socks_listeners)
        data = _base_config(proxies, extra_rules, listeners)
        path = os.path.join(config.MIHOMO_DIR, key, _CONFIG_NAMES[key])
        specs.append((key, path, data))
    return specs


def _stage_and_commit(specs: list[tuple[str, str, dict]],
                      validate) -> dict[str, str]:
    """Записать все YAML в staging, провалидировать все, затем заменить."""
    staged: list[tuple[str, str, str]] = []
    try:
        for key, path, data in specs:
            tmp = os.path.join(os.path.dirname(path),
                               f".{os.path.basename(path)}.tmp")
            _write_temp(tmp, _config_text(data))
            staged.append((key, tmp, path))
        for _, tmp, _ in staged:
            validate(tmp)
    except BaseException:
        for _, tmp, _ in staged:
            _unlink_quiet(tmp)
        raise
    old: dict[str, "bytes | None"] = {}
    for _, _, path in staged:
        try:
            with open(path, "rb") as fh:
                old[path] = fh.read()
        except OSError:
            old[path] = None
    replaced: list[str] = []
    try:
        for _, tmp, path in staged:
            os.replace(tmp, path)
            _apply_perms(path)
            replaced.append(path)
    except BaseException:
        for path in replaced:
            content = old.get(path)
            try:
                if content is None:
                    if os.path.exists(path):
                        os.unlink(path)
                else:
                    with open(path, "wb") as fh:
                        fh.write(content)
                    _apply_perms(path)
            except OSError as exc:
                _logger.warning("не удалось откатить %s: %s", path, exc)
        for _, tmp, _ in staged:
            _unlink_quiet(tmp)
        raise
    return {key: path for key, _, path in staged}


def _render_all(params: ProvisionParams, users: list[dict],
                validate=None, from_state_only: bool = False) -> dict[str, str]:
    _ensure_dirs()
    specs = _render_specs(params, users, from_state_only=from_state_only)
    if validate is not None:
        return _stage_and_commit(specs, validate)
    paths = {}
    for key, path, data in specs:
        _write_config(path, data)
        paths[key] = path
    return paths


def _params_from_conf(users: list[dict]) -> ProvisionParams:
    domain = config.vwn_conf_get("DOMAIN")
    stub = config.vwn_conf_get("STUB_URL")
    uuid_ = config.vwn_conf_get("UUID")
    grpc_service = config.vwn_conf_get("GRPC_SERVICE")
    xhttp_path = config.vwn_conf_get("XHTTP_PATH")
    ws_path = config.vwn_conf_get("WS_PATH")
    short_id = config.vwn_conf_get("SHORT_ID")
    if not all([domain, stub, uuid_, grpc_service, xhttp_path, short_id]):
        raise RuntimeError("Конфиг неполный — сначала выполните vwn install")
    from vwn.core.color import _err
    from vwn.core.validate import (validate_domain, validate_grpc_service,
                                   validate_port, validate_url)
    from vwn.modules import xray as _xray
    # Легаси-значения из старого vwn.conf/бэкапа: не падать, а чинить безопасно.
    try:
        domain = validate_domain(domain)
    except ValueError:
        _err.print(f"mihomo: DOMAIN={domain!r} некорректен — используется example.com")
        domain = _xray.resolve_domain_conf(domain)
    try:
        stub = validate_url(stub)
    except ValueError:
        _err.print(f"mihomo: STUB_URL={stub!r} некорректен — используется https://example.com")
        stub = "https://example.com/"
    grpc_service = _xray.resolve_grpc_service_conf(grpc_service)
    xhttp_path = _xray._conf_path(xhttp_path or "", "/xhttp", "XHTTP_PATH") or "/xhttp"
    reality_xhttp = _xray._conf_path(
        config.vwn_conf_get("REALITY_XHTTP_PATH") or "", xhttp_path,
        "REALITY_XHTTP_PATH") or xhttp_path
    ws_path = _xray._conf_path(ws_path or "", "", "WS_PATH") or "/ws"
    try:
        reality_port = validate_port(
            config.vwn_conf_get("REALITY_PORT") or config.REALITY_PUBLIC_PORT, 1, 65535)
    except ValueError:
        _err.print("mihomo: REALITY_PORT некорректен — используется 443")
        reality_port = config.REALITY_PUBLIC_PORT
    if reality_port in (8443, 50001, 50002, 50003, 40002):
        _err.print(f"mihomo: REALITY_PORT={reality_port} занят — используется 443")
        reality_port = config.REALITY_PUBLIC_PORT
    private_key = keystore.reality_private_key()
    if not private_key:
        raise RuntimeError("Reality private key не найден (vwn.conf/xray-reality.json)")
    return ProvisionParams(
        domain=domain,
        stub=stub,
        uuid=uuid_,
        grpc_service=grpc_service,
        xhttp_path=xhttp_path,
        reality_xhttp_path=reality_xhttp,
        ws_path=ws_path or "/ws",
        short_id=short_id,
        private_key=private_key,
        grpc_mode=config.vwn_conf_get("GRPC_MODE") or "gun",
        xhttp_mode=config.vwn_conf_get("XHTTP_MODE") or "auto",
        xhttp_cdn_mode=config.vwn_conf_get("XHTTP_CDN_MODE") or "auto",
        reality_mode=config.vwn_conf_get("REALITY_MODE") or "tcp",
        reality_port=reality_port,
        fallback_port=config.NGINX_LOOPBACK_PORT,
        reality_decryption="none",
        decryption=keystore.vless_decryption(),
        server_ip=config.vwn_conf_get("SERVER_IP") or "",
    )


def _disabled_protocols() -> set[str]:
    from vwn.modules.sub import get_disabled_protocols
    return get_disabled_protocols()


def _render_nginx(params: ProvisionParams) -> None:
    from vwn.core.color import _err
    from vwn.core.validate import (validate_domain, validate_grpc_service,
                                   validate_url)
    from vwn.modules import xray

    domain = params.domain
    try:
        domain = validate_domain(domain)
    except ValueError:
        _err.print(f"mihomo: DOMAIN={domain!r} некорректен — используется example.com")
        if domain == (config.vwn_conf_get("DOMAIN") or ""):
            config.vwn_conf_set("DOMAIN", "example.com")
        domain = "example.com"
    stub = params.stub
    try:
        stub = validate_url(stub)
    except ValueError:
        _err.print(f"mihomo: STUB_URL={stub!r} некорректен — используется https://example.com")
        stub = "https://example.com/"
    grpc_service = xray.resolve_grpc_service_conf(params.grpc_service)
    try:
        xhttp_path = (xray.validate_public_path(params.xhttp_path)
                      if params.xhttp_path else "/xhttp")
    except ValueError:
        _err.print(f"mihomo: XHTTP_PATH={params.xhttp_path!r} некорректен — /xhttp")
        xhttp_path = "/xhttp"
    try:
        ws_path = (xray.validate_public_path(params.ws_path)
                   if params.ws_path else "")
    except ValueError:
        _err.print(f"mihomo: WS_PATH={params.ws_path!r} некорректен — /ws")
        ws_path = "/ws"

    tpl = os.path.join(os.path.dirname(__file__), "..", "data", "nginx_loopback.conf")
    disabled = _disabled_protocols()
    public = "reality" in disabled
    bind = "0.0.0.0" if public else "127.0.0.1"
    port = 443 if public else config.NGINX_LOOPBACK_PORT
    if "ws" in disabled or not ws_path:
        ws_map = ""
        ws_location = ""
    else:
        ws_map = ("map $http_upgrade $connection_upgrade {\n"
                  "    default upgrade;\n"
                  "    '' close;\n"
                  "}")
        ws_location = (
            "location ^~ " + ws_path + " {\n"
        '    if ($http_upgrade !~* "websocket") { return 404; }\n'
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
        "}"
    )
    import urllib.parse

    try:
        from vwn.core import system
        system._write_nginx_main_conf()
    except OSError:
        pass
    proxy_host = urllib.parse.urlparse(stub).netloc or domain
    xray.write_nginx_loopback_config(
        tpl, config.NGINX_LOOPBACK_CONF,
        NGINX_BIND=bind,
        NGINX_LOOPBACK_PORT=port,
        DOMAIN=domain,
        STUB=stub,
        PROXY_HOST=proxy_host,
        GRPC_SERVICE=grpc_service,
        XHTTP_PATH=xhttp_path,
        WS_PATH=ws_path,
        XRAY_WS_PORT=config.XRAY_WS_PORT,
        WS_MAP=ws_map,
        WS_LOCATION=ws_location,
        GRPC_LOCATION=("" if "grpc" in disabled else
                       xray.nginx_grpc_location(grpc_service,
                                                config.XRAY_GRPC_PORT)),
        XHTTP_LOCATION=("" if "xhttp" in disabled else
                        xray.nginx_xhttp_location(
                            xhttp_path, config.XRAY_XHTTP_PORT,
                            provider=xray._cdn_provider())),
        XRAY_GRPC_PORT=config.XRAY_GRPC_PORT,
        XRAY_XHTTP_PORT=config.XRAY_XHTTP_PORT,
    )
    from vwn.modules import privacy
    privacy._apply_privacy_to_configs()


def _read_bytes(path: str):
    try:
        with open(path, "rb") as fh:
            content = fh.read()
        mode = os.stat(path).st_mode & 0o7777
        return content, mode
    except OSError:
        return None


def _snapshot_tree(directory: str):
    if not os.path.isdir(directory):
        return None
    snap = {}
    for root, _dirs, files in os.walk(directory):
        for name in files:
            path = os.path.join(root, name)
            entry = _read_bytes(path)
            if entry is not None:
                snap[os.path.relpath(path, directory)] = entry
    return snap


def _restore_tree(directory: str, snap) -> bool:
    if snap is None:
        if os.path.isdir(directory):
            shutil.rmtree(directory, ignore_errors=True)
            return True
        return False
    changed = False
    os.makedirs(directory, exist_ok=True)
    current = _snapshot_tree(directory) or {}
    for rel in list(current):
        if rel not in snap:
            try:
                os.remove(os.path.join(directory, rel))
                changed = True
            except OSError as exc:
                _logger.warning("не удалось удалить %s: %s",
                                os.path.join(directory, rel), exc)
    for rel, (content, mode) in snap.items():
        if current.get(rel) == (content, mode):
            continue
        path = os.path.join(directory, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(content)
        try:
            os.chmod(path, mode)
        except OSError:
            pass
        changed = True
    return changed


def _restore_file_snapshot(path: str, snap) -> bool:
    if _read_bytes(path) == snap:
        return False
    if snap is None:
        if os.path.exists(path):
            os.unlink(path)
            return True
        return False
    write_atomic(path, snap[0], mode=snap[1])
    return True


def _service_enabled(svc: str) -> bool:
    r = shell.run(["systemctl", "is-enabled", "--quiet", svc], check=False)
    return r is not None and getattr(r, "returncode", 1) == 0


@contextmanager
def _protocol_transaction():
    """Снимок состояния для enable/disable_protocol с полным откатом."""
    from vwn.core import tunnel_state
    from vwn.modules import sub as sub_mod

    sub_dir = sub_mod.SUB_DIR
    conf_snap = {key: config.vwn_conf_get(key)
                 for key in ("DISABLED_PROTOCOLS", "TUNNELS_STATE")}
    files = [os.path.join(config.MIHOMO_DIR, key, _CONFIG_NAMES[key])
             for key in _CONFIG_NAMES]
    files.extend([config.NGINX_LOOPBACK_CONF, config.NGINX_MAIN_CONF])
    try:
        files.append(tunnel_state.runtime_file())
    except Exception:
        pass
    file_snap = {path: _read_bytes(path) for path in files}
    sub_snap = _snapshot_tree(sub_dir)
    units_snap = {}
    for svc in _SERVICE_NAMES.values():
        unit = os.path.join(config.SYSTEMD_DIR, svc + ".service")
        units_snap[unit] = _read_bytes(unit)
        dropin_dir = os.path.join(config.SYSTEMD_DIR, svc + ".service.d")
        units_snap[dropin_dir] = _snapshot_tree(dropin_dir)
    services = list(_SERVICE_NAMES.values())
    active_snap = {svc: shell.service_active(svc) for svc in services}
    enabled_snap = {svc: _service_enabled(svc) for svc in services}
    state = {"nginx_reloaded": False}
    try:
        yield state
    except BaseException:
        for key, value in conf_snap.items():
            if value is None:
                config.vwn_conf_del(key)
            else:
                config.vwn_conf_set(key, value)
        for path, snap in file_snap.items():
            try:
                _restore_file_snapshot(path, snap)
            except OSError as exc:
                _logger.warning("не удалось восстановить %s: %s", path, exc)
        units_changed = False
        for path, snap in units_snap.items():
            try:
                if path.endswith(".service.d"):
                    units_changed = _restore_tree(path, snap) or units_changed
                else:
                    units_changed = (
                        _restore_file_snapshot(path, snap) or units_changed)
            except OSError as exc:
                _logger.warning("не удалось восстановить %s: %s", path, exc)
        if units_changed:
            shell.run(["systemctl", "daemon-reload"], check=False)
        try:
            _restore_tree(sub_dir, sub_snap)
        except OSError as exc:
            _logger.warning("не удалось восстановить %s: %s",
                            sub_dir, exc)
        for svc in services:
            try:
                if enabled_snap.get(svc):
                    shell.run(["systemctl", "enable", svc], check=False)
                else:
                    shell.run(["systemctl", "disable", svc], check=False)
                if active_snap.get(svc):
                    shell.run(["systemctl", "restart", svc], check=False)
                else:
                    shell.run(["systemctl", "stop", svc], check=False)
            except Exception as exc:
                _logger.warning("не удалось восстановить статус %s: %s",
                                svc, exc)
        if state["nginx_reloaded"]:
            try:
                shell.run(["systemctl", "reload", "nginx"], check=False)
            except Exception as exc:
                _logger.warning("не удалось перезагрузить nginx: %s", exc)
        raise


class MihomoBackend:
    name = "mihomo"
    bin = config.MIHOMO_BIN
    config_dir = config.MIHOMO_DIR
    config_files = config.MIHOMO_CONFIG_FILES
    services = config.MIHOMO_SERVICES
    capabilities = frozenset({
        "reality-tcp", "reality-xhttp", "xhttp", "grpc", "ws",
        "vless-enc",
    })

    def available(self) -> bool:
        return os.path.isfile(self.bin)

    def install(self, version: "str | None" = None,
                latest: bool = False) -> None:
        from . import versions

        if latest:
            try:
                version = versions.latest_version()
            except Exception as exc:
                raise RuntimeError(
                    f"не удалось узнать последнюю версию mihomo: {exc}") from exc
        shell.run(["groupadd", "-f", "mihomo"], check=False)
        shell.run(["useradd", "-r", "-g", "mihomo", "-s", "/usr/sbin/nologin",
                   "-d", config.MIHOMO_DIR, "mihomo"], check=False)
        versions.install_mihomo(version)
        try:
            from vwn.core import system
            system._install_geo_databases()
        except Exception as exc:
            print(f"warn: не удалось установить geo-базы: {exc}")
        _ensure_dirs()

    def validate(self, config_path: str) -> None:
        if not os.path.isfile(self.bin):
            return
        home = os.path.dirname(config_path)
        r = shell.run([self.bin, "-t", "-f", config_path, "-d", home],
                      capture=True, check=False, timeout=30)
        if r is not None and r.returncode != 0:
            raise RuntimeError(
                f"mihomo config invalid: {config_path}\n"
                + (r.stdout or r.stderr or "").strip()[-500:]
            )

    def provision(self, params: ProvisionParams) -> list[str]:
        from vwn.core.validate import (validate_domain, validate_grpc_service,
                                       validate_url)
        from vwn.modules import xray as _xray
        validate_domain(params.domain)
        validate_url(params.stub)
        validate_grpc_service(params.grpc_service)
        _xray.validate_public_path(params.xhttp_path, reserved=["/ws"])
        if params.reality_xhttp_path:
            _xray.validate_public_path(params.reality_xhttp_path,
                                       reserved=["/ws", "/xhttp"])
        if params.ws_path:
            _xray.validate_public_path(params.ws_path, reserved=["/xhttp"])
        if (params.vless_encryption is not False
                and not (params.decryption or "").strip()):
            raise RuntimeError(
                "mihomo: пустой VLESS decryption "
                "(используйте --no-vless-enc для отключения)")
        key = keystore.reality_private_key()
        if not key:
            keystore.set("REALITY_PRIVKEY", params.private_key)
        keystore.set("REALITY_PUBKEY", config.vwn_conf_get("REALITY_PUBKEY"))
        keystore.set("SHORT_ID", params.short_id)
        if params.decryption and params.decryption != "none":
            keystore.set("VLESS_DECRYPTION", params.decryption)
        from vwn.core import tunnel_state

        users = users_mod.list_users()
        if users:
            config.vwn_conf_set("UUID", users[0]["uuid"])
        else:
            users = [{"uuid": params.uuid, "label": "default"}]
        # Fresh provision игнорирует старые Xray-JSON и ставит маркер listeners.
        tunnel_state.ensure_listeners_marker()
        from vwn.modules import privacy
        privacy._apply_privacy_to_configs()
        _render_all(params, users, validate=self.validate,
                    from_state_only=True)
        _render_nginx(params)
        privacy._apply_privacy_to_configs()
        return self.write_units(include_ws=True)

    def refresh(self, restart: bool = True) -> None:
        """Перегенерировать YAML из vwn.conf + состояния туннелей."""
        from vwn.core import tunnel_state

        from vwn.modules import privacy
        privacy._apply_privacy_to_configs()
        tunnel_state.migrate_listeners_from_xray()
        users = users_mod.list_users()
        params = _params_from_conf(users)
        if not users:
            users = [{"uuid": params.uuid, "label": "default"}]
        _render_all(params, users, validate=self.validate)
        _render_nginx(params)
        privacy._apply_privacy_to_configs()
        if not restart:
            return
        self.restart_services()

    def rebuild(self, refresh_ip: bool = False) -> None:
        from vwn.core import tunnel_state

        keystore.repair_reality_pubkey()
        tunnel_state.migrate_listeners_from_xray()
        self.refresh()
        self.write_units(include_ws=True)
        from vwn.modules import sub

        sub.rebuild_all_sub_files(refresh_ip=refresh_ip)

    def write_units(self, include_ws: bool = True) -> list[str]:
        units_dir = config.SYSTEMD_DIR
        os.makedirs(units_dir, exist_ok=True)
        written = []
        disabled = _disabled_protocols()
        names = ["reality", "grpc", "xhttp"] + (["ws"] if include_ws else [])
        names = [n for n in names if n not in disabled]
        for key in names:
            home = os.path.join(config.MIHOMO_DIR, key)
            cfg = os.path.join(home, _CONFIG_NAMES[key])
            content = _UNIT_TPL.format(
                proto=key, bin=self.bin, config=cfg, home=home,
            )
            path = os.path.join(units_dir, _SERVICE_NAMES[key] + ".service")
            write_atomic(path, content, mode=0o644)
            written.append(path)
        for key, svc in _SERVICE_NAMES.items():
            if key in names:
                continue
            unit = os.path.join(units_dir, svc + ".service")
            if os.path.isfile(unit):
                os.remove(unit)
            shutil.rmtree(os.path.join(units_dir, svc + ".service.d"),
                          ignore_errors=True)
        return written

    def apply_users(self, users: list[dict], restart: bool = True) -> None:
        self.refresh(restart=restart)

    def disable_protocol(self, proto: str) -> None:
        from vwn.modules.xray import _add_disabled

        svc = _SERVICE_NAMES.get(proto)
        if not svc:
            raise ValueError(f"Неизвестный протокол: {proto}")
        with _protocol_transaction() as state:
            shell.run(["systemctl", "stop", svc], check=False)
            shell.run(["systemctl", "disable", svc], check=False)
            _add_disabled(proto)
            self.rebuild(refresh_ip=False)
            shell.nginx_reload()
            state["nginx_reloaded"] = True

    def enable_protocol(self, proto: str) -> None:
        from vwn.modules.xray import _del_disabled

        svc = _SERVICE_NAMES.get(proto)
        if not svc:
            raise ValueError(f"Неизвестный протокол: {proto}")
        with _protocol_transaction() as state:
            _del_disabled(proto)
            self.rebuild(refresh_ip=False)
            shell.nginx_reload()
            state["nginx_reloaded"] = True
            try:
                from vwn.modules import privacy
                if privacy.flag_enabled():
                    targets = list(privacy._services())
                    if svc not in targets:
                        targets.append(svc)
                    for target_svc in targets:
                        privacy._systemd_output(target_svc, "disable")
            except Exception as exc:
                _logger.warning(
                    "не удалось восстановить privacy drop-in %s: %s", svc, exc)
            shell.run(["systemctl", "daemon-reload"], check=False)
            shell.run(["systemctl", "enable", svc], check=False)
            shell.run(["systemctl", "start", svc], check=False)
            if not shell.service_active(svc):
                raise RuntimeError(
                    f"mihomo: сервис {svc} не запустился после включения {proto}")

    def restart_services(self) -> None:
        services = [svc for svc in self.services if shell.service_active(svc)]
        if services:
            shell.run(["systemctl", "restart", *services], check=False)

    def generate_reality_keypair(self) -> tuple[str, str]:
        if not os.path.isfile(self.bin):
            raise RuntimeError("mihomo не установлен")
        r = shell.run([self.bin, "generate", "reality-keypair"],
                      capture=True, check=False, timeout=20)
        private = public = ""
        for line in (r.stdout or "").splitlines():
            if line.startswith("PrivateKey:"):
                private = line.split(":", 1)[1].strip()
            elif line.startswith("PublicKey:"):
                public = line.split(":", 1)[1].strip()
        if not private or not public:
            raise RuntimeError("mihomo: не удалось разобрать reality-keypair")
        return private, public

    def generate_vless_keypair(self, strict: bool = False):
        if not os.path.isfile(self.bin):
            from .xray_backend import XrayBackend

            return XrayBackend().generate_vless_keypair(strict=strict)
        r = shell.run([self.bin, "generate", "vless-mlkem768"],
                      capture=True, check=False, timeout=20)
        out = r.stdout or ""
        decryption = encryption = ""
        for line in out.splitlines():
            if "[Server]" in line and "decryption:" in line:
                decryption = line.split("decryption:", 1)[1].strip().strip('"')
            elif "[Client]" in line and "encryption:" in line:
                encryption = line.split("encryption:", 1)[1].strip().strip('"')
        if not decryption or not encryption:
            from .xray_backend import XrayBackend

            return XrayBackend().generate_vless_keypair(strict=strict)
        return decryption, encryption
