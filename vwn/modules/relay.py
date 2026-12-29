import json
import os
import re
import tempfile
import urllib.parse

from vwn.core import config, shell
from vwn.core.atomic import write_atomic
from vwn.modules._outbound import add_outbound, read_cfg, remove_outbound

TAG = "relay"
CONFIG = "/usr/local/etc/xray/relay.json"

_ALLOWED_SCHEMES = ("vless", "vmess", "trojan", "socks")
_NETWORKS = {"tcp", "ws", "httpupgrade", "grpc", "xhttp", "splithttp", "kcp", "h2", "http", "quic"}
_SECURITIES = {"none", "tls", "reality"}
_HOST_RE = re.compile(r"^[A-Za-z0-9._:\-\[\]]{1,253}$")


def _clean_host(host) -> str:
    value = host.strip() if isinstance(host, str) else ""
    if not value or not _HOST_RE.fullmatch(value):
        raise ValueError(f"Некорректный host в relay URL: {host!r}")
    return value


def _validate_port(value) -> int:
    from vwn.core.validate import validate_port

    if isinstance(value, bool):
        raise ValueError(f"Некорректный порт relay: {value!r}")
    try:
        return validate_port(value, 1, 65535)
    except ValueError as exc:
        raise ValueError(f"Некорректный порт relay: {value!r}") from exc


def _clean_text(value, name: str, *, required: bool = False,
                max_len: int = 1024) -> str:
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ValueError(f"Недопустимые символы в поле relay: {name}")
    if len(text) > max_len:
        raise ValueError(f"Слишком длинное поле relay: {name}")
    if required and not text:
        raise ValueError(f"Пустое поле relay: {name}")
    return text


def _normalize_protocol(proto) -> str:
    value = proto.strip().lower() if isinstance(proto, str) else ""
    if value == "socks5":
        value = "socks"
    if value not in _ALLOWED_SCHEMES:
        raise ValueError(f"Неподдерживаемая схема relay: {proto!r}")
    return value


def configure(url: str) -> dict:
    parsed = _parse_url(url)
    ob = _build_outbound(parsed)
    snap = _snapshot()
    try:
        _save_config(parsed)
        _apply_outbound(ob)
        from vwn.modules import users as _users
        config.vwn_conf_set(
            "RELAY_COUNTRY", _users.country_for_host(parsed.get("host", "")))
        from vwn.core import config as _cfg
        if _cfg.core_name() != "mihomo":
            from vwn.cores.refresh import restart_active_services
            restart_active_services()
    except BaseException:
        _restore(snap)
        raise
    return parsed


def remove() -> None:
    from vwn.modules._domains import _file as _domains_file
    from vwn.modules._outbound import _paths, read_cfg
    affected: list[str] = []
    if config.core_name() != "mihomo":
        for path in _paths():
            cfg = read_cfg(path)
            if cfg is None:
                continue
            if (any(o.get("tag") == TAG for o in cfg.get("outbounds", []) or [])
                    or any(r.get("outboundTag") == TAG
                           for r in (cfg.get("routing") or {}).get("rules", []) or [])):
                affected.append(path)
    snap = _snapshot(extra=[_domains_file(TAG)])
    try:
        if os.path.isfile(CONFIG):
            os.remove(CONFIG)
        from vwn.modules._domains import remove_file as _rmd
        _rmd(TAG)
        remove_outbound(TAG)
        config.vwn_conf_del("RELAY_COUNTRY")
        config.vwn_conf_del("RELAY_TUNNEL_MODE")
        if config.core_name() != "mihomo":
            _validate_existing_xray_configs(affected)
            from vwn.cores.refresh import restart_active_services
            restart_active_services()
    except BaseException:
        _restore(snap)
        raise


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
    """Повторно применить outbound + routing для Relay (после rebuild_configs)."""
    from vwn.core import config as _cfg
    from vwn.modules.tunnels import normalize_tunnel_conflicts
    normalize_tunnel_conflicts()
    mode = _cfg.vwn_conf_get("RELAY_TUNNEL_MODE") or ""
    if not os.path.isfile(CONFIG):
        if mode:
            from vwn.core.color import _err
            _err.print("relay: relay.json не найден — outbound не восстановлен")
        return
    try:
        with open(CONFIG) as f:
            saved = json.load(f)
    except (OSError, ValueError) as exc:
        from vwn.core.color import _err
        _err.print(f"relay: пропущен битый {CONFIG}: {exc}")
        return
    try:
        ob = _build_outbound(saved)
    except (ValueError, KeyError, TypeError) as exc:
        from vwn.core.color import _err
        _err.print(f"relay: пропущен некорректный {CONFIG}: {exc}")
        return
    from vwn.modules.tunnels import insert_before_catchall
    from vwn.modules._domains import list_domains as _ld
    rule = None
    if mode == "Global":
        rule = {"type": "field", "port": "0-65535", "outboundTag": TAG}
    elif mode == "Split":
        domains = _ld(TAG)
        if not domains:
            domains = ["whoer.net"]
        rule = {"type": "field", "domain": [f"domain:{d}" for d in domains],
                "outboundTag": TAG}

    def _mutate(cfg: dict) -> bool:
        changed = False
        obs = [o for o in cfg.get("outbounds", []) if o.get("tag") != TAG]
        obs.insert(-1, ob)
        if obs != cfg.get("outbounds", []):
            cfg["outbounds"] = obs
            changed = True
        rules = cfg.setdefault("routing", {}).setdefault("rules", [])
        new_rules = [r for r in rules
                     if not (r.get("outboundTag") == TAG and "inboundTag" not in r)]
        if rule:
            insert_before_catchall(new_rules, rule)
        if new_rules != rules:
            cfg["routing"]["rules"] = new_rules
            changed = True
        return changed

    snap = _snapshot()
    try:
        _apply_config_mutation(_mutate)
    except BaseException:
        _restore(snap)
        raise


def status() -> dict:
    if not os.path.isfile(CONFIG):
        return {"configured": False}
    try:
        with open(CONFIG) as f:
            cfg = json.load(f)
    except (OSError, ValueError):
        return {"configured": False}
    if not isinstance(cfg, dict):
        return {"configured": False}
    return {"configured": True, **cfg}


def _apply_config_mutation(mutate) -> None:
    from vwn.modules._outbound import _paths
    candidates: dict[str, str] = {}
    for path in _paths():
        if not os.path.isfile(path):
            continue
        xcfg = read_cfg(path)
        if xcfg is None:
            continue
        if not mutate(xcfg):
            continue
        candidates[path] = json.dumps(xcfg, indent=2, ensure_ascii=False)
    _validate_xray_candidates(candidates)
    for path, content in candidates.items():
        write_atomic(path, content)
    from vwn.cores.refresh import after_xray_config_change
    after_xray_config_change()


def _apply_outbound(ob: dict) -> None:
    def _put(xcfg: dict) -> bool:
        obs = [o for o in xcfg.get("outbounds", []) if o.get("tag") != TAG]
        obs.insert(-1, ob)
        xcfg["outbounds"] = obs
        return True

    _apply_config_mutation(_put)


def _validate_xray_candidates(candidates: dict[str, "str | bytes"]) -> None:
    if config.core_name() == "mihomo":
        return
    if not os.path.isfile(config.XRAY_BIN):
        return
    for path, content in candidates.items():
        directory = os.path.dirname(path) or "."
        fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.",
                                   suffix=".json", dir=directory)
        try:
            data = content.encode("utf-8") if isinstance(content, str) else content
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            r = shell.run([config.XRAY_BIN, "-test", "-config", tmp],
                          capture=True, check=False, timeout=20)
            if r is not None and r.returncode != 0:
                raise RuntimeError(
                    f"Xray config invalid: {path}\n"
                    + (r.stdout or r.stderr or "").strip()[-500:]
                )
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _validate_existing_xray_configs(paths: "list[str] | None" = None) -> None:
    if config.core_name() == "mihomo" or not os.path.isfile(config.XRAY_BIN):
        return
    from vwn.modules._outbound import _paths
    candidates: dict[str, bytes] = {}
    for path in (_paths() if paths is None else paths):
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as fh:
                candidates[path] = fh.read()
        except OSError:
            continue
    _validate_xray_candidates(candidates)


_UNREADABLE = object()


def _snapshot_file(path: str) -> tuple:
    try:
        with open(path, "rb") as fh:
            content = fh.read()
        st = os.stat(path)
        return (content, st.st_mode & 0o7777, st.st_uid, st.st_gid)
    except OSError:
        if os.path.lexists(path):
            return (_UNREADABLE, None, None, None)
        return (None, None, None, None)


def _snapshot(extra: "list[str] | None" = None) -> dict:
    from vwn.core import tunnel_state
    from vwn.modules._outbound import _paths

    files: dict[str, tuple] = {}

    def _capture(path: str) -> None:
        if path not in files:
            files[path] = _snapshot_file(path)

    _capture(CONFIG)
    _capture(tunnel_state.runtime_file())
    _capture(config.vwn_conf_path())
    if os.path.isdir(config.XRAY_DIR):
        for path in _paths():
            _capture(path)
    if config.core_name() == "mihomo":
        for name in config.MIHOMO_CONFIG_FILES:
            key = name[:-len(".yaml")] if name.endswith(".yaml") else name
            _capture(os.path.join(config.MIHOMO_DIR, key, name))
        _capture(config.NGINX_LOOPBACK_CONF)
        _capture(config.NGINX_MAIN_CONF)
    for path in extra or []:
        _capture(path)
    return {"files": files, "tunnels_state": config.vwn_conf_get("TUNNELS_STATE")}


def _restore(snap: dict) -> None:
    from vwn.core import tunnel_state
    from vwn.core.color import _err

    for path, (content, mode, uid, gid) in snap["files"].items():
        if content is _UNREADABLE:
            continue
        try:
            with open(path, "rb") as fh:
                current = fh.read()
        except OSError:
            current = None
        if current == content:
            continue
        try:
            if content is None:
                if os.path.exists(path):
                    os.unlink(path)
                continue
            write_atomic(path, content, mode=mode)
            if mode is not None and uid is not None and hasattr(os, "chown"):
                try:
                    os.chown(path, uid, gid)
                except OSError:
                    pass
        except OSError as exc:
            _err.print(f"relay: не удалось откатить {path}: {exc}")
    state = snap["tunnels_state"]
    try:
        current = config.vwn_conf_get("TUNNELS_STATE")
        if state is None:
            if current is not None:
                config.vwn_conf_del("TUNNELS_STATE")
        elif current != state:
            config.vwn_conf_set("TUNNELS_STATE", state)
    except OSError as exc:
        _err.print(f"relay: не удалось откатить TUNNELS_STATE: {exc}")
    tunnel_state._runtime_file = None
    tunnel_state._runtime_sig = None


def _save_config(data: dict) -> None:
    write_atomic(CONFIG, json.dumps(data, indent=2))


def _parse_url(url: str) -> dict:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Invalid relay URL: пустая ссылка")
    if url[:8].lower() == "vmess://":
        import base64
        b64 = url[8:]
        try:
            padded = b64 + "=" * (4 - len(b64) % 4) if len(b64) % 4 else b64
            decoded = base64.b64decode(padded).decode()
            v = json.loads(decoded)
            if not isinstance(v, dict):
                raise ValueError("VMess JSON должен быть объектом")
            host = _clean_host(v.get("add", ""))
            port = _validate_port(v.get("port", 0))
            uuid = _clean_text(v.get("id", ""), "uuid", required=True, max_len=512)
            net = _clean_text(v.get("net") or "tcp", "net", max_len=32).lower()
            if net not in _NETWORKS:
                raise ValueError(f"Неподдерживаемая сеть relay: {net!r}")
            security = _clean_text(v.get("tls") or "none", "security",
                                   max_len=32).lower()
            if security not in _SECURITIES:
                raise ValueError(f"Неподдерживаемая security relay: {security!r}")
            path = _clean_text(v.get("path", "/"), "path")
            ws_host = _clean_text(v.get("host") or host, "ws_host", max_len=253)
            service = _clean_text(v.get("path", "") if net == "grpc" else "",
                                  "service", max_len=128)
            return {"protocol": "vmess", "host": host, "port": port,
                    "uuid": uuid, "user": "", "pass": "",
                    "security": security,
                    "sni": _clean_text(v.get("sni", ""), "sni", max_len=253),
                    "pbk": "", "sid": "", "net": net, "path": path,
                    "ws_host": ws_host, "service": service,
                    "grpc_mode": "multi" if v.get("type") == "multi" else "gun",
                    "encryption": "none"}
        except Exception as e:
            if isinstance(e, ValueError) and str(e).startswith("Failed to parse VMess"):
                raise
            raise ValueError(f"Failed to parse VMess URL: {e}") from e

    parsed = urllib.parse.urlparse(url)
    proto = _normalize_protocol(parsed.scheme)
    if proto == "vmess":
        raise ValueError("VMess URL должен быть в формате vmess://base64")
    host = _clean_host(parsed.hostname or "")
    try:
        port_raw = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid relay URL: {url}") from exc
    if port_raw is None:
        raise ValueError(f"Invalid relay URL: {url}")
    port = _validate_port(port_raw)
    result = {"protocol": proto, "host": host, "port": port,
              "uuid": "", "user": "", "pass": "",
              "security": "none", "sni": "", "pbk": "",
              "sid": "", "net": "tcp", "path": "/", "ws_host": host,
              "service": "", "grpc_mode": "gun", "encryption": "none"}
    if proto == "socks":
        result["user"] = _clean_text(urllib.parse.unquote(parsed.username or ""),
                                     "user", max_len=256)
        result["pass"] = _clean_text(urllib.parse.unquote(parsed.password or ""),
                                     "pass", max_len=256)
    if proto in ("vless", "trojan"):
        uuid = _clean_text(urllib.parse.unquote(parsed.username or ""),
                           "uuid", required=True, max_len=512)
        result["uuid"] = uuid
        qs = urllib.parse.parse_qs(parsed.query)
        security = _clean_text(qs.get("security", ["none"])[0] or "none",
                               "security", max_len=32).lower()
        if security not in _SECURITIES:
            raise ValueError(f"Неподдерживаемая security relay: {security!r}")
        result["security"] = security
        result["sni"] = _clean_text(qs.get("sni", [""])[0], "sni", max_len=253)
        result["pbk"] = _clean_text(qs.get("pbk", [""])[0], "pbk", max_len=512)
        result["sid"] = _clean_text(qs.get("sid", [""])[0], "sid", max_len=128)
        net = _clean_text(qs.get("type", ["tcp"])[0] or "tcp", "net",
                          max_len=32).lower()
        if net not in _NETWORKS:
            raise ValueError(f"Неподдерживаемая сеть relay: {net!r}")
        result["net"] = net
        result["path"] = _clean_text(qs.get("path", ["/"])[0] or "/", "path")
        if qs.get("host"):
            result["ws_host"] = _clean_text(qs["host"][0], "ws_host", max_len=253)
        result["service"] = _clean_text(qs.get("serviceName", [""])[0],
                                        "service", max_len=128)
        result["grpc_mode"] = "multi" if qs.get("mode", [""])[0] == "multi" else "gun"
        result["encryption"] = _clean_text(
            qs.get("encryption", ["none"])[0] or "none", "encryption", max_len=256)
    return result


def _build_outbound(cfg: dict) -> dict:
    if not isinstance(cfg, dict):
        raise ValueError("Некорректная конфигурация relay")
    proto = _normalize_protocol(cfg.get("protocol", ""))
    host = _clean_host(cfg.get("host", ""))
    port = _validate_port(cfg.get("port"))
    if proto == "socks":
        settings = {"address": host, "port": port}
        user = _clean_text(cfg.get("user") or "", "user", max_len=256)
        password = _clean_text(cfg.get("pass") or "", "pass", max_len=256)
        if user:
            settings["user"] = user
        if password:
            settings["pass"] = password
        return {"tag": TAG, "protocol": "socks", "settings": settings}
    uuid = _clean_text(cfg.get("uuid") or "", "uuid", required=True, max_len=512)
    security = _clean_text(cfg.get("security") or "none", "security",
                           max_len=32).lower()
    if security not in _SECURITIES:
        raise ValueError(f"Неподдерживаемая security relay: {security!r}")
    net = _clean_text(cfg.get("net") or "tcp", "net", max_len=32).lower()
    if net not in _NETWORKS:
        raise ValueError(f"Неподдерживаемая сеть relay: {net!r}")
    sni = _clean_text(cfg.get("sni") or "", "sni", max_len=253)
    path = _clean_text(cfg.get("path") or "/", "path")
    ws_host = _clean_text(cfg.get("ws_host") or host, "ws_host", max_len=253)
    pbk = _clean_text(cfg.get("pbk") or "", "pbk", max_len=512)
    sid = _clean_text(cfg.get("sid") or "", "sid", max_len=128)
    service = _clean_text(cfg.get("service") or "", "service", max_len=128)
    encryption = _clean_text(cfg.get("encryption") or "none", "encryption",
                             max_len=256) or "none"
    stream = {"network": net, "security": security}
    if security == "reality":
        stream["realitySettings"] = {"serverName": sni,
                                      "publicKey": pbk,
                                      "shortId": sid,
                                      "fingerprint": "chrome"}
    elif net == "ws":
        stream["wsSettings"] = {"path": path,
                                "headers": {"Host": ws_host}}
        stream["tlsSettings"] = {"serverName": sni,
                                  "allowInsecure": False}
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": service,
                                  "multiMode": cfg.get("grpc_mode") == "multi"}
        stream["tlsSettings"] = {"serverName": sni,
                                  "allowInsecure": False}
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": path, "host": ws_host}
        stream["tlsSettings"] = {"serverName": sni,
                                  "allowInsecure": False}
    else:
        stream["tlsSettings"] = {"serverName": sni,
                                  "allowInsecure": False}
    if proto == "vmess":
        return {"tag": TAG, "protocol": "vmess",
                "settings": {"address": host,
                             "port": port,
                             "id": uuid,
                             "security": "auto"},
                "streamSettings": stream}
    if proto == "trojan":
        return {"tag": TAG, "protocol": "trojan",
                "settings": {"address": host,
                             "port": port,
                             "password": uuid},
                "streamSettings": stream}
    return {"tag": TAG, "protocol": proto,
            "settings": {"address": host,
                         "port": port,
                         "id": uuid,
                         "encryption": encryption,
                         "flow": ""},
            "streamSettings": stream}
