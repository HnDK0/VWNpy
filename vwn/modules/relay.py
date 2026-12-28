import json
import os
import re
import urllib.parse

from vwn.core import config, shell
from vwn.core.atomic import write_atomic
from vwn.modules._outbound import add_outbound, read_cfg, remove_outbound

TAG = "relay"
CONFIG = "/usr/local/etc/xray/relay.json"


def configure(url: str) -> dict:
    parsed = _parse_url(url)
    _save_config(parsed)
    ob = _build_outbound(parsed)
    _apply_outbound(ob)
    from vwn.core import config as _cfg
    if _cfg.core_name() != "mihomo":
        from vwn.cores.refresh import restart_active_services
        restart_active_services()
    return parsed


def remove() -> None:
    if os.path.isfile(CONFIG):
        os.remove(CONFIG)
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
    """Повторно применить outbound + routing для Relay (после rebuild_configs)."""
    from vwn.core import config as _cfg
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
    ob = _build_outbound(saved)
    _apply_outbound(ob)
    from vwn.modules._outbound import _paths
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


def _apply_outbound(ob: dict) -> None:
    import os as _os
    from vwn.modules._outbound import _paths
    for path in _paths():
        if not _os.path.isfile(path):
            continue
        xcfg = read_cfg(path)
        if xcfg is None:
            continue
        obs = xcfg.setdefault("outbounds", [])
        obs = [o for o in obs if o.get("tag") != TAG]
        obs.insert(-1, ob)
        xcfg["outbounds"] = obs
        write_atomic(path, json.dumps(xcfg, indent=2, ensure_ascii=False))
    from vwn.cores.refresh import after_xray_config_change
    after_xray_config_change()


def _save_config(data: dict) -> None:
    write_atomic(CONFIG, json.dumps(data, indent=2))


def _parse_url(url: str) -> dict:
    if url.startswith("vmess://"):
        import base64
        b64 = url.replace("vmess://", "", 1)
        try:
            padded = b64 + "=" * (4 - len(b64) % 4) if len(b64) % 4 else b64
            decoded = base64.b64decode(padded).decode()
            v = json.loads(decoded)
            return {"protocol": "vmess", "host": v.get("add", ""),
                    "port": v.get("port", 0), "uuid": v.get("id", ""),
                    "user": "", "pass": "",
                    "security": v.get("tls", "none"), "sni": v.get("sni", ""),
                    "pbk": "", "sid": "", "net": v.get("net", "tcp"),
                    "path": v.get("path", "/"),
                    "ws_host": v.get("host", v.get("add", "")),
                    # vmess-json для grpc кладёт serviceName в поле path
                    "service": v.get("path", "") if v.get("net") == "grpc" else "",
                    "grpc_mode": "multi" if v.get("type") == "multi" else "gun"}
        except Exception as e:
            raise ValueError(f"Failed to parse VMess URL: {e}")

    parsed = urllib.parse.urlparse(url)
    proto = parsed.scheme
    if proto == "socks5":
        proto = "socks"
    host = parsed.hostname or ""
    port = parsed.port or 0
    if not host or not port:
        raise ValueError(f"Invalid relay URL: {url}")
    result = {"protocol": proto, "host": host, "port": port,
              "uuid": "", "user": "", "pass": "",
              "security": "none", "sni": "", "pbk": "",
              "sid": "", "net": "tcp", "path": "/", "ws_host": host,
              "service": "", "grpc_mode": "gun"}
    if proto == "socks":
        result["user"] = urllib.parse.unquote(parsed.username or "")
        result["pass"] = urllib.parse.unquote(parsed.password or "")
    if proto in ("vless", "trojan"):
        result["uuid"] = urllib.parse.unquote(parsed.username or "")
        qs = urllib.parse.parse_qs(parsed.query)
        result["security"] = qs.get("security", ["none"])[0]
        result["sni"] = qs.get("sni", [""])[0]
        result["pbk"] = qs.get("pbk", [""])[0]
        result["sid"] = qs.get("sid", [""])[0]
        result["net"] = qs.get("type", ["tcp"])[0]
        result["path"] = qs.get("path", ["/"])[0]
        if qs.get("host"):
            result["ws_host"] = qs["host"][0]
        result["service"] = qs.get("serviceName", [""])[0]
        result["grpc_mode"] = "multi" if qs.get("mode", [""])[0] == "multi" else "gun"
    return result


def _build_outbound(cfg: dict) -> dict:
    proto = cfg["protocol"]
    if proto == "socks":
        settings = {"address": cfg["host"], "port": cfg["port"]}
        if cfg.get("user"):
            settings["user"] = cfg["user"]
        if cfg.get("pass"):
            settings["pass"] = cfg["pass"]
        return {"tag": TAG, "protocol": "socks", "settings": settings}
    stream = {"network": cfg["net"], "security": cfg["security"]}
    if cfg["security"] == "reality":
        stream["realitySettings"] = {"serverName": cfg["sni"],
                                      "publicKey": cfg["pbk"],
                                      "shortId": cfg["sid"],
                                      "fingerprint": "chrome"}
    elif cfg["net"] == "ws":
        stream["wsSettings"] = {"path": cfg["path"],
                                "headers": {"Host": cfg["ws_host"]}}
        stream["tlsSettings"] = {"serverName": cfg["sni"],
                                  "allowInsecure": False}
    elif cfg["net"] == "grpc":
        stream["grpcSettings"] = {"serviceName": cfg.get("service", ""),
                                  "multiMode": cfg.get("grpc_mode") == "multi"}
        stream["tlsSettings"] = {"serverName": cfg["sni"],
                                  "allowInsecure": False}
    else:
        stream["tlsSettings"] = {"serverName": cfg["sni"],
                                  "allowInsecure": False}
    if proto == "vmess":
        return {"tag": TAG, "protocol": "vmess",
                "settings": {"address": cfg["host"],
                             "port": cfg["port"],
                             "id": cfg["uuid"],
                             "security": "auto"},
                "streamSettings": stream}
    if proto == "trojan":
        return {"tag": TAG, "protocol": "trojan",
                "settings": {"address": cfg["host"],
                             "port": cfg["port"],
                             "password": cfg["uuid"]},
                "streamSettings": stream}
    return {"tag": TAG, "protocol": proto,
            "settings": {"address": cfg["host"],
                         "port": cfg["port"],
                         "id": cfg["uuid"],
                         "encryption": "none",
                         "flow": ""},
            "streamSettings": stream}
