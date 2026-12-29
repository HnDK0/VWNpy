"""Трансляция Xray outbounds/rules/inbounds в mihomo-конфиг.

Существующие модули туннелей (WARP/Psiphon/Tor/Relay/_domains) продолжают
писать Xray-JSON. Mihomo backend читает эти же JSON и переводит состояние
в proxies/rules/listeners, поэтому переключение ядра не теряет туннели.
"""

from __future__ import annotations

import json
import os

from vwn.core import config
from vwn.core.color import _err

_SKIP_TAGS = {"", "block", "free", "dns-out"}


def _read_json(path: str) -> "dict | None":
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        if os.path.isfile(path):
            _err.print(f"mihomo: пропущен битый конфиг {path}: {exc}")
        return None
    return data if isinstance(data, dict) else None


def _configs() -> list[dict]:
    from vwn.core import tunnel_state
    if config.core_name() == "xray":
        out = []
        found = False
        for name in config.XRAY_CONFIG_FILES:
            path = os.path.join(config.XRAY_DIR, name)
            if not os.path.isfile(path):
                continue
            found = True
            cfg = _read_json(path)
            if cfg is not None:
                out.append(cfg)
        if out or found:
            return out
    return [tunnel_state.load_effective()]


def _wireguard_proxy(tag: str, settings: dict) -> dict:
    peer = (settings.get("peers") or [{}])[0]
    endpoint = peer.get("endpoint") or ""
    host, _, port = endpoint.rpartition(":")
    try:
        port_i = int(port)
    except ValueError:
        port_i = 0
    address = (settings.get("address") or [""])[0]
    proxy = {
        "name": tag,
        "type": "wireguard",
        "private-key": settings.get("secretKey", ""),
        "server": host,
        "port": port_i,
        "public-key": peer.get("publicKey", ""),
        "ip": address.split("/", 1)[0],
        "udp": True,
    }
    if settings.get("reserved"):
        proxy["reserved"] = settings["reserved"]
    return proxy


def _apply_stream_settings(proxy: dict, outbound: dict) -> None:
    stream = outbound.get("streamSettings", {}) or {}
    network = stream.get("network", "tcp")
    security = stream.get("security", "none")
    reality = stream.get("realitySettings", {}) or {}
    tls = stream.get("tlsSettings", {}) or {}
    if security == "reality":
        proxy["tls"] = True
        proxy["servername"] = reality.get("serverName", "")
        proxy["client-fingerprint"] = reality.get("fingerprint") or "chrome"
        proxy["reality-opts"] = {
            "public-key": reality.get("publicKey", ""),
            "short-id": reality.get("shortId", ""),
        }
    elif security == "tls":
        proxy["tls"] = True
        proxy["servername"] = tls.get("serverName", "")
        proxy["skip-cert-verify"] = bool(tls.get("allowInsecure"))
        proxy["client-fingerprint"] = tls.get("fingerprint") or "chrome"
    if network == "ws":
        ws = stream.get("wsSettings", {}) or {}
        proxy["network"] = "ws"
        proxy["ws-opts"] = {
            "path": ws.get("path", "/"),
            "headers": ws.get("headers", {}) or {},
        }
    elif network == "grpc":
        grpc = stream.get("grpcSettings", {}) or {}
        proxy["network"] = "grpc"
        proxy["grpc-opts"] = {"grpc-service-name": grpc.get("serviceName", "")}
    elif network in ("tcp", "raw"):
        proxy["network"] = "tcp"
    elif network == "httpupgrade":
        hu = stream.get("httpupgradeSettings", {}) or {}
        proxy["network"] = "ws"
        proxy["ws-opts"] = {
            "path": hu.get("path", "/"),
            "headers": {"Host": hu.get("host", "")},
        }


def _vless_vmess_proxy(tag: str, protocol: str, outbound: dict) -> dict:
    settings = outbound.get("settings", {}) or {}
    if "vnext" in settings:
        vnext = (settings.get("vnext") or [{}])[0]
        user = (vnext.get("users") or [{}])[0]
        server = vnext.get("address", "")
        port = vnext.get("port", 0)
        uuid = user.get("id", "")
        flow = user.get("flow")
        encryption = user.get("encryption")
    else:
        server = settings.get("address", "")
        port = settings.get("port", 0)
        uuid = settings.get("id", "")
        flow = settings.get("flow")
        encryption = settings.get("encryption")
    proxy = {
        "name": tag,
        "type": protocol,
        "server": server,
        "port": port,
        "uuid": uuid,
        "udp": True,
    }
    if flow:
        proxy["flow"] = flow
    if encryption and encryption != "none":
        proxy["encryption"] = encryption
    if protocol == "vmess":
        proxy["alterId"] = 0
        proxy["cipher"] = "auto"
    _apply_stream_settings(proxy, outbound)
    return proxy


def _trojan_proxy(tag: str, outbound: dict) -> dict:
    settings = outbound.get("settings", {}) or {}
    if "servers" in settings:
        server = (settings.get("servers") or [{}])[0]
    else:
        server = settings
    proxy = {
        "name": tag,
        "type": "trojan",
        "server": server.get("address", ""),
        "port": server.get("port", 0),
        "password": server.get("password", ""),
        "udp": True,
    }
    _apply_stream_settings(proxy, outbound)
    return proxy


def _socks_proxy(tag: str, outbound: dict) -> dict:
    settings = outbound.get("settings", {}) or {}
    server = (settings.get("servers") or [{}])[0]
    user = (server.get("users") or [{}])[0]
    proxy = {
        "name": tag, "type": "socks5",
        "server": server.get("address") or settings.get("address", "127.0.0.1"),
        "port": server.get("port") or settings.get("port", 0),
    }
    username = (settings.get("user") or server.get("user")
                or user.get("user") or "")
    password = (settings.get("pass") or server.get("pass")
                or user.get("pass") or "")
    if username:
        proxy["username"] = username
    if password:
        proxy["password"] = password
    return proxy


def _proxies_from(configs: list[dict]) -> list[dict]:
    socks_by_tag: dict[str, dict] = {}
    for cfg in configs:
        for outbound in cfg.get("outbounds", []) or []:
            tag = outbound.get("tag", "")
            if (outbound.get("protocol") != "socks" or not tag
                    or tag in _SKIP_TAGS or tag in socks_by_tag):
                continue
            socks_by_tag[tag] = _socks_proxy(tag, outbound)

    result: list[dict] = []
    seen: set[str] = set()
    for cfg in configs:
        for outbound in cfg.get("outbounds", []) or []:
            tag = outbound.get("tag", "")
            if not tag or tag in _SKIP_TAGS or tag in seen:
                continue
            protocol = outbound.get("protocol", "")
            if protocol == "socks":
                proxy = socks_by_tag.get(tag)
                if not proxy:
                    continue
            elif protocol == "wireguard":
                proxy = _wireguard_proxy(tag, outbound.get("settings", {}))
            elif protocol in ("vless", "vmess"):
                proxy = _vless_vmess_proxy(tag, protocol, outbound)
            elif protocol == "trojan":
                proxy = _trojan_proxy(tag, outbound)
            elif protocol == "freedom":
                sockopt = ((outbound.get("settings", {}) or {}).get("sockopt")
                           or (outbound.get("streamSettings", {}) or {}).get("sockopt")
                           or {})
                dialer = sockopt.get("dialerProxy", "")
                interface = sockopt.get("interface", "")
                if interface:
                    proxy = {"name": tag, "type": "direct",
                             "interface-name": interface}
                elif dialer in socks_by_tag:
                    proxy = dict(socks_by_tag[dialer])
                    proxy["name"] = tag
                elif dialer.startswith("socks5://"):
                    hp = dialer.split("://", 1)[1]
                    host, _, port = hp.rpartition(":")
                    proxy = {"name": tag, "type": "socks5", "server": host,
                             "port": int(port or 0)}
                else:
                    continue
            else:
                continue
            result.append(proxy)
            seen.add(tag)
    return result


def proxies() -> list[dict]:
    """Уникальные outbound'ы Xray, кроме служебных."""
    return _proxies_from(_configs())


def _domain_conds(entries: list[str]) -> list[str]:
    out = []
    for entry in entries:
        if entry.startswith("geosite:"):
            out.append(f"GEOSITE,{entry.split(':', 1)[1]}")
        elif entry.startswith("domain:"):
            out.append(f"DOMAIN-SUFFIX,{entry.split(':', 1)[1]}")
        elif entry.startswith("full:"):
            out.append(f"DOMAIN,{entry.split(':', 1)[1]}")
        elif entry.startswith("keyword:"):
            out.append(f"DOMAIN-KEYWORD,{entry.split(':', 1)[1]}")
        elif entry.startswith("regexp:"):
            out.append(f"DOMAIN-REGEX,{entry.split(':', 1)[1]}")
        elif entry.startswith("ext:"):
            continue
        else:
            out.append(f"DOMAIN-SUFFIX,{entry}")
    return out


def _ip_conds(entries: list[str]) -> list[str]:
    out = []
    for entry in entries:
        if entry.startswith("geoip:private"):
            out.append("GEOIP,LAN")
        elif entry.startswith("geoip:"):
            out.append(f"GEOIP,{entry.split(':', 1)[1].upper()}")
        elif entry.startswith("ext:"):
            continue
        else:
            out.append(f"IP-CIDR,{entry}")
    return out


def _port_conds(port) -> list[str]:
    if not port or str(port) == "0-65535":
        return []
    parts = [part for part in str(port).replace(",", " ").split() if part]
    if len(parts) == 1:
        return [f"DST-PORT,{parts[0]}"]
    inner = ",".join(f"(DST-PORT,{part})" for part in parts)
    return [f"OR,({inner})"]


def _rule_line(conds: list[str], target: str, no_resolve: bool = False) -> str:
    if not conds:
        return f"MATCH,{target}"
    if len(conds) == 1:
        line = f"{conds[0]},{target}"
    else:
        inner = ",".join(f"({c})" for c in conds)
        line = f"AND,({inner}),{target}"
    return line + (",no-resolve" if no_resolve else "")


def _rules_from(configs: list[dict], proxy_tags: set[str]) -> list[str]:
    result: list[str] = []
    match_rules: list[str] = []
    warned: set[str] = set()

    def target_of(rule: dict) -> "str | None":
        tag = rule.get("outboundTag", "")
        if tag == "block":
            return "REJECT"
        if tag == "free":
            return "DIRECT"
        if tag in proxy_tags:
            return tag
        if tag and tag not in _SKIP_TAGS and tag not in warned:
            warned.add(tag)
            _err.print(
                f"mihomo: правило для неизвестного outbound {tag!r} пропущено",
                markup=False,
            )
        return None

    def add(line: str) -> None:
        if line.startswith("MATCH,"):
            match_rules.append(line)
        elif line not in result:
            result.append(line)

    for cfg in configs:
        for rule in cfg.get("routing", {}).get("rules", []) or []:
            target = target_of(rule)
            if not target:
                continue
            if rule.get("protocol"):
                # bittorrent-правила у mihomo нет
                proto_rule = ",".join(str(p) for p in rule.get("protocol") or [])
                key = "protocol:" + proto_rule
                if key not in warned:
                    warned.add(key)
                    _err.print(
                        f"mihomo: правило protocol={proto_rule!r} пропущено "
                        "(не поддерживается mihomo)",
                        markup=False,
                    )
                continue

            base: list[str] = []
            names = rule.get("inboundTag") or []
            if isinstance(names, str):
                names = [names]
            if names:
                if len(names) == 1:
                    base.append(f"IN-NAME,{names[0]}")
                else:
                    inner = ",".join(f"(IN-NAME,{n})" for n in names)
                    base.append(f"OR,({inner})")
            if rule.get("network"):
                base.append(f"NETWORK,{rule['network']}")
            base.extend(_port_conds(rule.get("port")))

            domains = _domain_conds(rule.get("domain") or [])
            ips = _ip_conds(rule.get("ip") or [])
            if not domains and not ips:
                if base:
                    add(_rule_line(base, target))
                elif str(rule.get("port") or "") == "0-65535":
                    add(_rule_line([], target))
                continue
            for cond in domains:
                add(_rule_line([cond] + base, target))
            for cond in ips:
                add(_rule_line([cond] + base, target, no_resolve=True))

    # MATCH всегда последний. Xray матчит первым правилом, а catch-all идёт
    # последним, поэтому Global-туннель стоит перед ним — берём первый MATCH,
    # иначе туннель затирается MATCH,DIRECT из catch-all.
    if match_rules:
        result = [r for r in result if not r.startswith("MATCH,")]
        result.append(match_rules[0])
    return result


def rules(proxy_tags: set[str]) -> list[str]:
    """Перевести routing.rules Xray в mihomo-правила (порядок сохраняется)."""
    return _rules_from(_configs(), proxy_tags)


def _listener_configs() -> list[dict]:
    """Конфиги-источники listener'ов в порядке приоритета.

    xray: активные JSON > runtime/state > .disabled; mihomo: только state
    (read-only, без миграции и записи).
    """
    from vwn.core import tunnel_state
    if config.core_name() == "mihomo":
        return [tunnel_state.load_effective()]
    configs: list[dict] = []
    for name in config.XRAY_CONFIG_FILES:
        path = os.path.join(config.XRAY_DIR, name)
        if not os.path.isfile(path):
            continue
        cfg = _read_json(path)
        if cfg is not None:
            configs.append(cfg)
    configs.append(tunnel_state.load_effective())
    for name in config.XRAY_CONFIG_FILES:
        path = os.path.join(config.XRAY_DIR, name + ".disabled")
        if not os.path.isfile(path):
            continue
        cfg = _read_json(path)
        if cfg is not None:
            configs.append(cfg)
    return configs


def _listeners_from_cfg(cfg: dict) -> list[tuple[str, dict]]:
    result: list[tuple[str, dict]] = []
    for listener in cfg.get("listeners", []) or []:
        if not isinstance(listener, dict):
            continue
        protocol = listener.get("protocol", listener.get("type", "socks"))
        if protocol != "socks":
            continue
        port = listener.get("port", 0)
        name = listener.get("tag") or listener.get("name") or f"socks-{port}"
        result.append((name, {
            "name": name,
            "type": "socks",
            "listen": listener.get("listen", "127.0.0.1"),
            "port": port,
        }))
    for inbound in cfg.get("inbounds", []) or []:
        if not isinstance(inbound, dict) or inbound.get("protocol") != "socks":
            continue
        port = inbound.get("port", 0)
        name = inbound.get("tag") or f"socks-{port}"
        result.append((name, {
            "name": name,
            "type": "socks",
            "listen": inbound.get("listen", "127.0.0.1"),
            "port": port,
        }))
    return result


def listeners_from_configs(configs: list[dict]) -> list[dict]:
    result = []
    seen: set[str] = set()
    for cfg in configs:
        for name, listener in _listeners_from_cfg(cfg):
            if name in seen:
                continue
            seen.add(name)
            result.append(listener)
    return result


def listeners() -> list[dict]:
    """SOCKS-inbound'ы Xray (WARP health-check) как mihomo listeners."""
    return listeners_from_configs(_listener_configs())


def state_from_configs(configs: list[dict]) -> tuple[list[dict], list[str], list[dict]]:
    px = _proxies_from(configs)
    tags = {p["name"] for p in px}
    return px, _rules_from(configs, tags), listeners_from_configs(configs)


def state() -> tuple[list[dict], list[str], list[dict]]:
    return state_from_configs(_configs())
