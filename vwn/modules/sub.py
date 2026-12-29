"""Генерация VLESS-ссылок, файлов подписок и HTML-страниц пользователей.

Зависит от vwn.conf (DOMAIN, UUID, GRPC_SERVICE, GRPC_MODE, XHTTP_PATH,
REALITY_DEST, REALITY_PORT, REALITY_PUBKEY, SHORT_ID, XHTTP_MODE) для построения URL.
"""

import base64
import json
import logging
import os
import re
import secrets
import string
import subprocess
import sys
from pathlib import Path

from vwn.core import config, render
from vwn.core.atomic import write_atomic
from vwn.core.validate import validate_domain
from vwn.modules import users

_logger = logging.getLogger(__name__)

SUB_DIR = "/usr/local/etc/xray/sub"


def ensure_sub_assets(output_dir: str) -> None:
    """Скопировать self-host ассеты шаблона (qrcode.min.js) в каталог подписок."""
    src = os.path.join(os.path.dirname(__file__), "..", "data", "qrcode.min.js")
    try:
        data = Path(src).read_bytes()
    except OSError:
        _logger.warning("qrcode.min.js не найден в пакете: %s", src)
        return
    os.makedirs(output_dir, exist_ok=True)
    dst = os.path.join(output_dir, "qrcode.min.js")
    try:
        if os.path.isfile(dst) and Path(dst).read_bytes() == data:
            return
    except OSError:
        pass
    write_atomic(dst, data.decode("utf-8"), mode=0o644)


def _resolve_conf_domain(raw: "str | None") -> str:
    """DOMAIN из vwn.conf: legacy-мусор → example.com с записью в conf."""
    if not raw:
        return ""
    try:
        return validate_domain(raw)
    except ValueError:
        _logger.warning("DOMAIN=%r некорректен — используется example.com", raw)
        config.vwn_conf_set("DOMAIN", "example.com")
        return "example.com"


def _reality_xhttp_mode(mode: str) -> str:
    # клиентский auto с Reality ломается в новых Xray (#5635); серверный
    # auto принимает stream-one, поэтому указываем его явно.
    return mode if mode and mode != "auto" else "stream-one"


_XHTTP_CLIENT_EXTRA_BASE = {
    "xmux": {
        "cMaxReuseTimes": 0,
        "maxConcurrency": "16-32",
        "hKeepAlivePeriod": 15,
        "hMaxRequestTimes": "600-900",
        "hMaxReusableSecs": "1800-3000",
    },
    "xPaddingBytes": "100-1000",
}


def _cdn_provider() -> str:
    from vwn.modules import cdn as _cdn
    return _cdn.provider()


def effective_xhttp_mode(mode: str, provider: str = "cloudflare") -> str:
    """Эффективный режим XHTTP: Gcore поддерживает только packet-up."""
    if provider == "gcore":
        return "packet-up"
    return mode or "auto"


def _require_gcore_domain(provider: str) -> str:
    if provider != "gcore":
        return ""
    raw = (config.vwn_conf_get("GCORE_DOMAIN") or "").strip()
    if not raw:
        raise RuntimeError(
            "GCORE_DOMAIN не задан — настройте Gcore CDN в мастере")
    try:
        return validate_domain(raw)
    except ValueError as exc:
        raise RuntimeError(f"GCORE_DOMAIN={raw!r} некорректен: {exc}") from exc


def _xhttp_client_extra(cdn: bool = False, provider: str = "cloudflare") -> dict:
    no_grpc = (not cdn) or provider == "gcore"
    return {**_XHTTP_CLIENT_EXTRA_BASE, "noGRPCHeader": no_grpc}


def _xhttp_client_extra_json(cdn: bool = False,
                             provider: str = "cloudflare") -> str:
    return json.dumps(_xhttp_client_extra(cdn, provider), separators=(",", ":"))


def generate_reality_url(
    uuid_val: str,
    server_ip: str,
    port: int,
    short_id: str,
    dest_host: str,
    pub_key: str,
    name: str,
    mode: str = "tcp",
    xhttp_path: str = "",
    xhttp_mode: str = "",
    extra_json: str | None = None,
    vless_encryption: str = "none",
) -> str:
    base = (
        f"vless://{uuid_val}@{_url_host(server_ip)}:{port}"
        f"?encryption={_urlencode(vless_encryption)}&security=reality"
        f"&sni={dest_host}&fp=chrome&pbk={pub_key}&sid={short_id}&support-x25519mlkem768=true"
    )
    if mode == "xhttp":
        path = xhttp_path or "/r"
        rmode = _reality_xhttp_mode(xhttp_mode)
        extra = f"&alpn=h2&path={_urlencode(path)}&mode={rmode}&host={dest_host}"
        if extra_json:
            extra += f"&extra={_urlencode(extra_json)}"
        return f"{base}&type=xhttp{extra}#{_urlencode(name)}"
    return f"{base}&type=tcp&flow=xtls-rprx-vision#{_urlencode(name)}"


def generate_grpc_url(
    uuid_val: str,
    connect_host: str,
    port: int,
    service_name: str,
    domain: str,
    name: str,
    mode: str = "gun",
    vless_encryption: str = "none",
) -> str:
    """VLESS+gRPC+TLS. gRPC работает только поверх h2 → alpn=h2 обязателен.

    mode: gun (одиночный стрим /Tun, совместим со всеми клиентами) или multi
    (/TunMulti, меньше соединений, не везде поддерживается). authority = домен:
    через CDN/чужой connect_host :authority иначе был бы IP.
    """
    return (
        f"vless://{uuid_val}@{_url_host(connect_host)}:{port}"
        f"?encryption={_urlencode(vless_encryption)}&security=tls"
        f"&sni={domain}&fp=chrome&alpn=h2"
        f"&type=grpc&path={_urlencode(service_name)}&serviceName={_urlencode(service_name)}"
        f"&mode={mode}&authority={domain}"
        f"#{_urlencode(name)}"
    )

def generate_xhttp_url(
    uuid_val: str,
    connect_host: str,
    port: int,
    xhttp_path: str,
    domain: str,
    name: str,
    mode: str = "auto",
    extra_json: str | None = None,
    vless_encryption: str = "none",
) -> str:
    encoded_path = _urlencode(xhttp_path)
    url = (
        f"vless://{uuid_val}@{_url_host(connect_host)}:{port}"
        f"?encryption={_urlencode(vless_encryption)}&security=tls&type=xhttp&path={encoded_path}"
        f"&mode={mode}&alpn=h2&host={domain}&sni={domain}"
        f"&fp=chrome"
    )
    if extra_json:
        url += f"&extra={_urlencode(extra_json)}"
    return f"{url}#{_urlencode(name)}"


def generate_ws_url(
    uuid_val: str,
    connect_host: str,
    port: int,
    ws_path: str,
    domain: str,
    name: str,
    vless_encryption: str = "none",
) -> str:
    return (
        f"vless://{uuid_val}@{_url_host(connect_host)}:{port}"
        f"?encryption={_urlencode(vless_encryption)}&security=tls"
        f"&sni={domain}&fp=chrome&alpn=http%2F1.1"
        f"&type=ws&path={_urlencode(ws_path)}&host={domain}"
        f"#{_urlencode(name)}"
    )


def _urlencode(val: str) -> str:
    """URL-кодирование для фрагмента vless://."""
    from urllib.parse import quote
    return quote(val, safe="")


def _url_host(host: str) -> str:
    """IPv6-хост в URL берётся в квадратные скобки."""
    h = (host or "").strip()
    if ":" in h and not h.startswith("["):
        return f"[{h}]"
    return h


def safe_label(label: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "", label)


def _cdn_name(base: str, i: int, host: str) -> str:
    return base if i == 1 else f"{base} #{i} {host}"


def sub_filename(label: str, token: str) -> str:
    return users._sub_path_name(label, token, "txt")


def html_filename(label: str, token: str) -> str:
    return users._sub_path_name(label, token, "html")


def generate_token(length: int = 32) -> str:
    return "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(length))


def write_sub_file(output_dir: str, label: str, token: str, lines: list[str]) -> str:
    filename = sub_filename(label, token)
    safe = users.validate_sub_label(label)
    os.makedirs(output_dir, exist_ok=True)
    if safe:
        for f in os.listdir(output_dir):
            if users.is_sub_file_for(f, safe):
                os.remove(os.path.join(output_dir, f))
    path = os.path.join(output_dir, filename)
    raw = "\n".join(lines)
    b64 = base64.b64encode(raw.encode()).decode()
    write_atomic(path, b64, mode=0o644)
    return path


def build_mihomo_proxies(
    uuid_val: str,
    label: str,
    domain: str,
    connect_host: str,
    server_ip: str,
    grpc_service: str,
    grpc_mode: str,
    xhttp_path: str,
    xhttp_mode: str,
    reality_port_str: str,
    reality_dest: str,
    pub_key: str,
    short_id: str,
    reality_mode: str,
    xhttp_path_reality: str,
    xhttp_extra_mode: str,
    disabled: set[str],
    ws_path: str = "",
    vless_encryption: str = "none",
    xhttp_cdn_mode: str = "auto",
    cdn_hosts: list[str] | None = None,
    flag: "str | None" = None,
    modes: "str | None" = None,
    provider: str = "cloudflare",
    gcore_domain: str = "",
) -> list[dict]:
    proxies: list[dict] = []
    enc = "" if vless_encryption in ("", "none") else vless_encryption
    cdn = connect_host != domain
    hosts = cdn_hosts or [connect_host]
    if provider == "gcore" and not gcore_domain:
        raise RuntimeError("GCORE_DOMAIN не задан — настройте Gcore CDN в мастере")
    cdn_domain = gcore_domain if provider == "gcore" else domain
    if flag is None:
        flag = users.get_cached_flag()
    if modes is None:
        modes = users.get_active_modes_suffix()

    # gRPC только через CDN (для Gcore недоступен: origin только HTTP/1.1)
    if cdn and provider != "gcore" and grpc_service and "grpc" not in disabled:
        proxies.append({
            "name": users.get_config_name("gRPC", label, flag=flag, modes=modes),
            "type": "vless",
            "server": connect_host,
            "port": 443,
            "uuid": uuid_val,
            "udp": True,
            "tls": True,
            "servername": domain,
            "client-fingerprint": "chrome",
            "network": "grpc",
            "encryption": enc,
            "grpc-opts": {
                "grpc-service-name": grpc_service,
                "ping-interval": 15,
            },
        })

    # XHTTP direct (можно скрыть при включённом CDN)
    if xhttp_path and "xhttp" not in disabled and xhttp_direct_enabled():
        proxies.append({
            "name": users.get_config_name("XHTTP", label, flag=flag, modes=modes),
            "type": "vless",
            "server": server_ip,
            "port": 443,
            "uuid": uuid_val,
            "udp": True,
            "tls": True,
            "servername": domain,
            "client-fingerprint": "chrome",
            "network": "xhttp",
            "encryption": enc,
            "alpn": ["h2"],
            "xhttp-opts": {
                "path": xhttp_path,
                "mode": effective_xhttp_mode(xhttp_mode, provider),
                "host": domain,
                "no-grpc-header": True,
                "x-padding-bytes": "100-1000",
                "reuse-settings": {
                    "max-concurrency": "16-32",
                    "c-max-reuse-times": 0,
                    "h-max-request-times": "600-900",
                    "h-max-reusable-secs": "1800-3000",
                    "h-keep-alive-period": 15,
                },
            },
        })

    # XHTTP через CDN
    if cdn and xhttp_path and "xhttp" not in disabled:
        name_base = users.get_config_name("XHTTP-CDN", label, flag=flag, modes=modes)
        for i, host in enumerate(hosts, 1):
            proxies.append({
                "name": _cdn_name(name_base, i, host),
                "type": "vless",
                "server": host,
                "port": 443,
                "uuid": uuid_val,
                "udp": True,
                "tls": True,
                "servername": cdn_domain,
                "client-fingerprint": "chrome",
                "network": "xhttp",
                "encryption": enc,
                "alpn": ["h2"],
                "xhttp-opts": {
                    "path": xhttp_path,
                    "mode": effective_xhttp_mode(xhttp_cdn_mode, provider),
                    "host": cdn_domain,
                    "no-grpc-header": provider == "gcore",
                    "x-padding-bytes": "100-1000",
                    "reuse-settings": {
                        "max-concurrency": "16-32",
                        "c-max-reuse-times": 0,
                        "h-max-request-times": "600-900",
                        "h-max-reusable-secs": "1800-3000",
                        "h-keep-alive-period": 15,
                    },
                },
            })

    # WS только через CDN
    if cdn and ws_path and "ws" not in disabled:
        name_base = users.get_config_name("WS", label, flag=flag, modes=modes)
        for i, host in enumerate(hosts, 1):
            proxies.append({
                "name": _cdn_name(name_base, i, host),
                "type": "vless",
                "server": host,
                "port": 443,
                "uuid": uuid_val,
                "udp": True,
                "tls": True,
                "servername": cdn_domain,
                "client-fingerprint": "chrome",
                "network": "ws",
                "encryption": enc,
                "ws-opts": {
                    "path": ws_path,
                    "headers": {"Host": cdn_domain},
                },
            })

    if pub_key and short_id and "reality" not in disabled:
        dest_host = reality_dest.split(":", 1)[0]
        if reality_mode == "xhttp":
            proxies.append({
                "name": users.get_config_name("Reality", label, flag=flag,
                                             modes=modes, reality_mode=reality_mode),
                "type": "vless",
                "server": server_ip,
                "port": int(reality_port_str),
                "uuid": uuid_val,
                "udp": True,
                "tls": True,
                "servername": dest_host,
                "client-fingerprint": "chrome",
                "reality-opts": {
                    "public-key": pub_key,
                    "short-id": short_id,
                    "support-x25519mlkem768": True,
                },
                "network": "xhttp",
                "encryption": "",
                "alpn": ["h2"],
                "xhttp-opts": {
                    "path": xhttp_path_reality or "/r",
                    "mode": _reality_xhttp_mode(xhttp_extra_mode),
                    "host": dest_host,
                    "no-grpc-header": True,
                    "x-padding-bytes": "100-1000",
                    "reuse-settings": {
                        "max-concurrency": "16-32",
                            "c-max-reuse-times": 0,
                        "h-max-request-times": "600-900",
                        "h-max-reusable-secs": "1800-3000",
                        "h-keep-alive-period": 15,
                    },
                },
            })
        else:
            proxies.append({
                "name": users.get_config_name("Reality", label, flag=flag,
                                             modes=modes, reality_mode=reality_mode),
                "type": "vless",
                "server": server_ip,
                "port": int(reality_port_str),
                "uuid": uuid_val,
                "udp": True,
                "flow": "xtls-rprx-vision",
                "encryption": "",
                "tls": True,
                "servername": dest_host,
                "client-fingerprint": "chrome",
                "reality-opts": {
                    "public-key": pub_key,
                    "short-id": short_id,
                    "support-x25519mlkem768": True,
                },
                "network": "tcp",
            })

    return proxies


def _yaml_str(val) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, list):
        return "[" + ", ".join(_yaml_str(v) for v in val) + "]"
    if isinstance(val, dict):
        lines = []
        for k, v in val.items():
            if isinstance(v, dict):
                lines.append(f"    {k}:")
                for kk, vv in v.items():
                    lines.append(f"      {kk}: {_yaml_str(vv)}")
            elif isinstance(v, list):
                lines.append(f"    {k}: {_yaml_str(v)}")
            else:
                lines.append(f"    {k}: {_yaml_str(v)}")
        return "\n".join(lines)
    s = str(val)
    reserved = {"y", "n", "yes", "no", "true", "false", "on", "off", "null", "~"}
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", s) or s.lower() in reserved:
        return json.dumps(s, ensure_ascii=False)
    return s


def generate_mihomo_yaml(proxies: list[dict]) -> str:
    if not proxies:
        return "proxies: []\n"
    lines = ["proxies:"]
    for p in proxies:
        lines.append(f"  - name: {_yaml_str(p['name'])}")
        lines.append(f"    type: {_yaml_str(p['type'])}")
        lines.append(f"    server: {_yaml_str(p['server'])}")
        lines.append(f"    port: {_yaml_str(p['port'])}")
        lines.append(f"    uuid: {_yaml_str(p['uuid'])}")
        lines.append(f"    udp: {str(p.get('udp', True)).lower()}")
        if "flow" in p:
            lines.append(f"    flow: {_yaml_str(p['flow'])}")
        if "encryption" in p:
            lines.append(f"    encryption: {_yaml_str(p['encryption'])}")
        lines.append(f"    tls: {str(p.get('tls', True)).lower()}")
        lines.append(f"    servername: {_yaml_str(p['servername'])}")
        lines.append(f"    client-fingerprint: {_yaml_str(p.get('client-fingerprint', 'chrome'))}")
        def _emit(key, value, indent):
            if isinstance(value, dict):
                lines.append(" " * indent + f"{key}:")
                for k, v in value.items():
                    _emit(k, v, indent + 2)
            else:
                lines.append(" " * indent + f"{key}: {_yaml_str(value)}")

        if "reality-opts" in p:
            lines.append("    reality-opts:")
            for k, v in p["reality-opts"].items():
                _emit(k, v, 6)
        if "network" in p:
            lines.append(f"    network: {p['network']}")
        if "alpn" in p:
            lines.append(f"    alpn: {_yaml_str(p['alpn'])}")
        if "grpc-opts" in p:
            lines.append("    grpc-opts:")
            for k, v in p["grpc-opts"].items():
                _emit(k, v, 6)
        if "xhttp-opts" in p:
            lines.append("    xhttp-opts:")
            for k, v in p["xhttp-opts"].items():
                _emit(k, v, 6)
        if "ws-opts" in p:
            lines.append("    ws-opts:")
            for k, v in p["ws-opts"].items():
                _emit(k, v, 6)
        lines.append("")
    return "\n".join(lines)


def write_sub_yaml(output_dir: str, label: str, token: str, proxies: list[dict]) -> str:
    filename = users._sub_path_name(label, token, "yaml")
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, filename)
    content = generate_mihomo_yaml(proxies)
    write_atomic(path, content, mode=0o644)
    return path


def build_user_html_page(
    template_path: str,
    output_path: str,
    uuid_val: str,
    label: str,
    sub_url: str,
    lines: list[str],
    sub_yaml_url: str = "",
    page_title: str = "",
    cdn_ip: str = "",
    connect_host: str = "",
    domain: str = "",
    server_ip: str = "",
    flag_cached: str = "",
    has_dns: bool = False,
    dns_data: "dict | None" = None,
    cdn_hosts: "set[str] | None" = None,
) -> str:
    import html as html_lib

    dns_data = dns_data or {}
    if cdn_hosts is None:
        cdn_hosts = {connect_host} if cdn_ip else set()
    configs = []
    for line in lines:
        if not line.strip():
            continue
        if "security=reality" in line:
            cfg_type = "reality"
            proto_label = "Reality"
            m = re.search(r"@(\[[^\]]+\]|[^:/]+)", line)
            host_disp = m.group(1) if m else (server_ip or "")
            cfg_cdn_ip = ""
        elif "type=grpc" in line:
            cfg_type = "grpc"
            proto_label = "gRPC + TLS"
            m = re.search(r"authority=([^&#]+)", line)
            host_disp = m.group(1) if m else (domain or "")
            cfg_cdn_ip = cdn_ip
        elif "type=xhttp" in line:
            cfg_type = "xhttp"
            proto_label = "XHTTP"
            m = re.search(r"host=([^&#]+)", line)
            host_disp = m.group(1) if m else (domain or "")
            sm = re.search(r"vless://[^@]+@(\[[^\]]+\]|[^:/]+)", line)
            host_ip = sm.group(1) if sm else ""
            cfg_cdn_ip = host_ip if (host_ip in cdn_hosts and cdn_ip) else ""
        elif "type=ws" in line:
            cfg_type = "ws"
            proto_label = "WS + TLS"
            m = re.search(r"host=([^&#]+)", line)
            host_disp = m.group(1) if m else (domain or "")
            sm = re.search(r"vless://[^@]+@(\[[^\]]+\]|[^:/]+)", line)
            host_ip = sm.group(1) if sm else ""
            cfg_cdn_ip = host_ip if (host_ip in cdn_hosts and cdn_ip) else ""
        else:
            cfg_type = "other"
            proto_label = "VLESS"
            host_disp = server_ip or ""
            cfg_cdn_ip = ""
        configs.append({
            "type": cfg_type,
            "proto_label": proto_label,
            "host": host_disp,
            "cdn_ip": cfg_cdn_ip,
            "url": line,
        })

    icons = {
        "grpc": '<svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
        "reality": '<svg viewBox="0 0 24 24"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>',
        "xhttp": '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>',
        "ws": '<svg viewBox="0 0 24 24"><path d="M4 12h16M4 6h16M4 18h16"/></svg>',
        "other": '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/></svg>',
    }
    proto_tag_labels = {
        "grpc": "gRPC",
        "reality": "Reality",
        "xhttp": "XHTTP",
        "ws": "WS",
    }

    def render_card(cfg, idx):
        t = cfg["type"]
        icon = icons.get(t, icons["other"])
        url_safe = cfg["url"].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        host_escaped = html_lib.escape(cfg["host"])
        if cfg["cdn_ip"]:
            host_html = f'{host_escaped}<span class="cfg-cdn-badge">CDN&nbsp;{html_lib.escape(cfg["cdn_ip"])}</span>'
        else:
            host_html = host_escaped
        return (
            f'<div class="cfg-card"><div class="cfg-icon {html_lib.escape(t)}">{icon}</div>'
            f'<div class="cfg-info"><div class="cfg-name">{html_lib.escape(cfg["proto_label"])}</div>'
            f'<div class="cfg-host">{host_html}</div></div>'
            f'<div class="cfg-btns"><div class="icon-btn" onclick="cp(\'cfg{idx}\',null)" title="Копировать">'
            f'<svg viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2"/>'
            f'<path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></div>'
            f'<div class="icon-btn" onclick="tqr(\'qr{idx}\',\'cfg{idx}\',\'qrc{idx}\')" title="QR Code">'
            f'<svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7"/>'
            f'<rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/>'
            f'<rect x="14" y="14" width="3" height="3"/></svg></div></div></div>'
            f'<div id="cfg{idx}" style="display:none"><!--email_off-->{url_safe}<!--/email_off--></div>'
            f'<div class="qr-wrap" id="qr{idx}"><div class="qr-inner" id="qrc{idx}"></div></div>'
        )

    configs_html = "".join(render_card(c, i) for i, c in enumerate(configs))

    seen_types: list[str] = []
    for c in configs:
        if c["type"] in proto_tag_labels and c["type"] not in seen_types:
            seen_types.append(c["type"])
    proto_tags = "".join(
        f'<span class="proto-tag">{proto_tag_labels[t]}</span>'
        for t in seen_types
    )
    if has_dns:
        proto_tags += '<span class="proto-tag">DNS</span>'

    all_configs_html = ""
    if len(configs) > 1:
        all_text = "\n".join(c["url"] for c in configs)
        all_safe = all_text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        all_configs_html = (
            f'<div class="sec-lbl" style="margin-top:8px">Все конфиги</div>'
            f'<div class="all-box"><div class="url-text" id="cfgall"><!--email_off-->{all_safe}<!--/email_off--></div>'
            f'<div class="btn-row"><button class="btn-primary" onclick="cp(\'cfgall\',this)" '
            f'style="font-size:11px;padding:8px 14px">Копировать всё</button></div></div>'
        )

    with open(template_path, encoding="utf-8") as f:
        page = f.read()

    dns = dns_data
    dns_tab_btn = '<button class="tab" onclick="switchTab(\'dns\',this)">DNS Конфиги</button>' if has_dns else ""

    page_title = page_title or f"{flag_cached} {label} · {domain}"

    replacements = {
        "{{PAGE_TITLE}}": html_lib.escape(page_title),
        "{{USER_LABEL}}": html_lib.escape(label),
        "{{PROTO_TAGS}}": proto_tags,
        "{{SUB_URL}}": html_lib.escape(sub_url),
        "{{SUB_YAML_URL}}": html_lib.escape(sub_yaml_url),
        "{{CONFIGS_HTML}}": configs_html,
        "{{ALL_CONFIGS_HTML}}": all_configs_html,
        "{{DNS_TAB_BTN}}": dns_tab_btn,

    }
    for placeholder, value in replacements.items():
        page = page.replace(placeholder, value)

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    write_atomic(output_path, page, mode=0o644)
    return output_path


def get_conf_or_none(key: str) -> "str | None":
    return config.vwn_conf_get(key)


def get_vless_encryption() -> str:
    return config.vwn_conf_get("VLESS_ENCRYPTION") or "none"


def get_disabled_protocols() -> set[str]:
    raw = config.vwn_conf_get("DISABLED_PROTOCOLS") or ""
    return {p.strip() for p in raw.split(",") if p.strip()}


def xhttp_direct_enabled() -> bool:
    """Публиковать ли direct-XHTTP в подписках (по умолчанию да)."""
    return (config.vwn_conf_get("XHTTP_DIRECT") or "on").lower() != "off"


def build_user_sub_file(
    uuid_val: str,
    label: str,
    token: str,
    domain: str,
    server_ip: str,
    output_dir: "str | None" = None,
    template_dir: "str | None" = None,
    flag: "str | None" = None,
    modes: "str | None" = None,
    connect_host: "str | None" = None,
    cdn_hosts: "list[str] | None" = None,
) -> None:
    """Сгенерировать .txt (base64) и .html для одного пользователя."""
    try:
        domain = validate_domain(domain or "")
    except ValueError:
        conf_domain = config.vwn_conf_get("DOMAIN") or ""
        if domain and domain == conf_domain:
            domain = _resolve_conf_domain(domain)
        else:
            raise
    txt_name = sub_filename(label, token)
    yaml_name = users._sub_path_name(label, token, "yaml")
    html_name = users._sub_path_name(label, token, "html")
    if output_dir is None:
        output_dir = SUB_DIR
    os.makedirs(output_dir, exist_ok=True)
    ensure_sub_assets(output_dir)
    if flag is None:
        flag = users.get_cached_flag()
    if modes is None:
        modes = users.get_active_modes_suffix()

    grpc_service = get_conf_or_none("GRPC_SERVICE") or ""
    grpc_mode = get_conf_or_none("GRPC_MODE") or "gun"
    xhttp_path = get_conf_or_none("XHTTP_PATH") or ""
    xhttp_mode = get_conf_or_none("XHTTP_MODE") or "auto"
    xhttp_cdn_mode = get_conf_or_none("XHTTP_CDN_MODE") or "auto"
    reality_port_str = get_conf_or_none("REALITY_PORT") or "443"
    reality_dest = get_conf_or_none("REALITY_DEST") or "microsoft.com:443"
    pub_key = get_conf_or_none("REALITY_PUBKEY") or ""
    short_id = get_conf_or_none("SHORT_ID") or ""
    reality_mode = get_conf_or_none("REALITY_MODE") or "tcp"
    xhttp_path_reality = get_conf_or_none("REALITY_XHTTP_PATH") or ""
    xhttp_extra_mode = get_conf_or_none("REALITY_XHTTP_MODE") or "auto"
    ws_path_conf = get_conf_or_none("WS_PATH") or ""

    if connect_host is None:
        connect_host = domain
        try:
            ch = Path(config.connect_host_file_path()).read_text().strip()
            if ch:
                connect_host = ch
        except (OSError, ValueError):
            pass
    cdn_ip = connect_host if connect_host != domain else ""
    if cdn_hosts is None:
        cdn_hosts = []
        if connect_host != domain:
            from vwn.modules import cdn as cdn_mod
            cdn_hosts = cdn_mod.top_ips(connect_host)

    hosts = cdn_hosts or [connect_host]
    provider = _cdn_provider()
    gcore_dom = _require_gcore_domain(provider)
    cdn_domain = gcore_dom if provider == "gcore" else domain
    lines: list[str] = []
    disabled = get_disabled_protocols()
    enc = get_vless_encryption()
    client_extra_direct = _xhttp_client_extra_json(cdn=False, provider=provider)
    client_extra_cdn = _xhttp_client_extra_json(cdn=True, provider=provider)

    # gRPC только через CDN (Gcore не поддерживает gRPC-CDN)
    if (connect_host != domain and provider != "gcore"
            and grpc_service and "grpc" not in disabled):
        name_grpc = users.get_config_name("gRPC", label, flag=flag, modes=modes)
        lines.append(generate_grpc_url(
            uuid_val, connect_host, 443, grpc_service, domain, name_grpc,
            mode=grpc_mode, vless_encryption=enc,
        ))

    # XHTTP direct (можно скрыть при включённом CDN)
    if xhttp_path and "xhttp" not in disabled and xhttp_direct_enabled():
        name_xhttp = users.get_config_name("XHTTP", label, flag=flag, modes=modes)
        lines.append(generate_xhttp_url(
            uuid_val, server_ip, 443, xhttp_path, domain, name_xhttp,
            mode=effective_xhttp_mode(xhttp_mode, provider),
            extra_json=client_extra_direct, vless_encryption=enc,
        ))

    # XHTTP через CDN
    if connect_host != domain and xhttp_path and "xhttp" not in disabled:
        name_xhttp_cdn = users.get_config_name("XHTTP-CDN", label, flag=flag, modes=modes)
        for i, host in enumerate(hosts, 1):
            name = _cdn_name(name_xhttp_cdn, i, host)
            lines.append(generate_xhttp_url(
                uuid_val, host, 443, xhttp_path, cdn_domain, name,
                mode=effective_xhttp_mode(xhttp_cdn_mode, provider),
                extra_json=client_extra_cdn, vless_encryption=enc,
            ))

    # WS только через CDN
    if connect_host != domain and ws_path_conf and "ws" not in disabled:
        name_ws = users.get_config_name("WS", label, flag=flag, modes=modes)
        for i, host in enumerate(hosts, 1):
            name = _cdn_name(name_ws, i, host)
            lines.append(generate_ws_url(
                uuid_val, host, 443, ws_path_conf, cdn_domain, name,
                vless_encryption=enc,
            ))

    if pub_key and short_id and "reality" not in disabled:
        dest_host = reality_dest.split(":", 1)[0]
        name_reality = users.get_config_name("Reality", label, flag=flag,
                                             modes=modes, reality_mode=reality_mode)
        lines.append(generate_reality_url(
            uuid_val, server_ip, int(reality_port_str),
            short_id, dest_host, pub_key, name_reality,
            mode=reality_mode, xhttp_path=xhttp_path_reality,
            xhttp_mode=xhttp_extra_mode, extra_json=client_extra_direct if reality_mode == "xhttp" else None,
            vless_encryption="none",
        ))

    write_sub_file(output_dir, label, token, lines)

    # YAML-подписка для mihomo (с ping-interval и т.д.)
    proxies = build_mihomo_proxies(
        uuid_val, label, domain, connect_host, server_ip,
        grpc_service, grpc_mode, xhttp_path, xhttp_mode,
        reality_port_str, reality_dest, pub_key, short_id,
        reality_mode, xhttp_path_reality, xhttp_extra_mode,
        disabled, ws_path=ws_path_conf, vless_encryption=enc,
        xhttp_cdn_mode=xhttp_cdn_mode, cdn_hosts=cdn_hosts,
        flag=flag, modes=modes, provider=provider, gcore_domain=gcore_dom,
    )
    write_sub_yaml(output_dir, label, token, proxies)

    sub_url = f"https://{domain}/sub/{txt_name}"
    sub_yaml_url = f"https://{domain}/sub/{yaml_name}"
    html_path = os.path.join(output_dir, html_name)

    template_path = template_dir or os.path.join(
        os.path.dirname(__file__), "..", "data", "user_page.html"
    )
    build_user_html_page(
        template_path, html_path, uuid_val, label, sub_url, lines,
        sub_yaml_url=sub_yaml_url,
        domain=domain, server_ip=server_ip, cdn_ip=cdn_ip,
        connect_host=connect_host, cdn_hosts=set(cdn_hosts),
    )


def write_sub_map(conf_dir: str, country: str = "RU") -> str:
    """Написать sub_map.conf в nginx conf.d для map $uri $sub_label."""
    content = (
        "# Cloudflare real IP restore\n"
        "map $uri $sub_label {\n"
        f'    ~^/sub/(?<label>[A-Za-z0-9_-]*)_[A-Za-z0-9]+\\.txt$  "{country} VLESS | $label";\n'
        f'    ~^/sub/(?<label>[A-Za-z0-9_-]*)_[A-Za-z0-9]+\\.yaml$ "{country} VLESS | $label";\n'
        f'    default                                                "{country} VLESS";\n'
        "}\n"
    )
    os.makedirs(conf_dir, exist_ok=True)
    path = os.path.join(conf_dir, "sub_map.conf")
    write_atomic(path, content, mode=0o644)
    return path


def build_qr_url(kind: str) -> str:
    """Собрать клиентскую ссылку для QR (без побочных эффектов)."""
    from vwn.modules import xray as _xray

    users_list = users.list_users()
    first = users_list[0] if users_list else {}
    uuid = first.get("uuid") or config.vwn_conf_get("UUID")
    label = first.get("label") or config.vwn_conf_get("USER_LABEL") or "default"
    ip = config.vwn_conf_get("SERVER_IP")
    domain = config.vwn_conf_get("DOMAIN")
    pubkey = config.vwn_conf_get("REALITY_PUBKEY")
    short_id = config.vwn_conf_get("SHORT_ID")
    grpc_service = config.vwn_conf_get("GRPC_SERVICE")
    grpc_mode = config.vwn_conf_get("GRPC_MODE") or "gun"
    xhttp_path = config.vwn_conf_get("XHTTP_PATH")
    xhttp_mode = config.vwn_conf_get("XHTTP_MODE") or "auto"
    xhttp_cdn_mode = config.vwn_conf_get("XHTTP_CDN_MODE") or "auto"
    _ve = _xray.read_vless_encryption()
    enc = _ve["encryption"] if _ve["enabled"] else "none"
    if not all([uuid, ip, domain]):
        raise ValueError("Конфиг не полный (запустите vwn install)")
    dest_host = (config.vwn_conf_get("REALITY_DEST")
                 or config.vwn_conf_get("DOMAIN")
                 or "example.com").split(":")[0]

    if kind == "reality":
        reality_mode = config.vwn_conf_get("REALITY_MODE") or "tcp"
        xhttp_path_reality = config.vwn_conf_get("REALITY_XHTTP_PATH") or ""
        xhttp_extra_mode = config.vwn_conf_get("REALITY_XHTTP_MODE") or "auto"
        return generate_reality_url(
            uuid, ip, 443, short_id or "", dest_host, pubkey or "",
            users.get_config_name("Reality", label), mode=reality_mode,
            xhttp_path=xhttp_path_reality, xhttp_mode=xhttp_extra_mode,
            extra_json=_xhttp_client_extra_json(),
        )
    provider = _cdn_provider()
    if kind == "grpc":
        if provider == "gcore":
            raise ValueError("gRPC-CDN недоступен для Gcore")
        if not grpc_service:
            raise ValueError("gRPC не настроен (GRPC_SERVICE пуст) — выполните vwn rebuild")
        connect_host = config.connect_host() or domain
        if connect_host == domain:
            raise ValueError("gRPC публикуется только через CDN (CDN не включён)")
        return generate_grpc_url(
            uuid, connect_host, 443, grpc_service, domain,
            users.get_config_name("gRPC", label), mode=grpc_mode,
            vless_encryption=enc,
        )
    gcore_dom = _require_gcore_domain(provider)
    cdn_domain = gcore_dom if provider == "gcore" else domain
    if kind == "xhttp":
        if not xhttp_direct_enabled():
            raise ValueError(
                "XHTTP direct скрыт (XHTTP_DIRECT=off) — используйте --type xhttp-cdn"
            )
        return generate_xhttp_url(
            uuid, ip, 443, xhttp_path or "/xhttp", domain,
            users.get_config_name("XHTTP", label),
            mode=effective_xhttp_mode(xhttp_mode, provider),
            extra_json=_xhttp_client_extra_json(cdn=False, provider=provider),
            vless_encryption=enc,
        )
    if kind == "xhttp-cdn":
        connect_host = config.connect_host() or domain
        if connect_host == domain:
            raise ValueError("CDN не включён (connect_host == domain)")
        return generate_xhttp_url(
            uuid, connect_host, 443, xhttp_path or "/xhttp", cdn_domain,
            users.get_config_name("XHTTP-CDN", label),
            mode=effective_xhttp_mode(xhttp_cdn_mode, provider),
            extra_json=_xhttp_client_extra_json(cdn=True, provider=provider),
            vless_encryption=enc,
        )
    if kind == "ws":
        ws_path = config.vwn_conf_get("WS_PATH")
        if not ws_path:
            raise ValueError("WS не настроен (WS_PATH пуст) — выполните vwn rebuild")
        connect_host = config.connect_host() or domain
        if connect_host == domain:
            raise ValueError("WS публикуется только через CDN (CDN не включён)")
        return generate_ws_url(
            uuid, connect_host, 443, ws_path, cdn_domain,
            users.get_config_name("WS", label), vless_encryption=enc,
        )
    raise ValueError(f"Неизвестный тип QR: {kind}")


def render_qr(url: str) -> str:
    """Вернуть ASCII QR из qrencode, либо саму ссылку при ошибке."""
    try:
        r = subprocess.run(["qrencode", "-t", "ANSIUTF8"], input=url,
                           capture_output=True, text=True)
    except OSError:
        r = None
    if r is not None and r.returncode == 0 and r.stdout:
        return r.stdout
    return url


def rebuild_all_sub_files(
    output_dir: str = SUB_DIR,
    template_dir: "str | None" = None,
    refresh_ip: bool = False,
    strict: bool = False,
) -> int:
    """Пересобрать подписки для всех пользователей из users.conf.

    При refresh_ip=True заново определяет внешний IP и флаг страны.
    Возвращает количество обработанных пользователей.
    strict=True: отсутствие DOMAIN/SERVER_IP/users.conf → RuntimeError;
    strict=False (внутренние вызовы): warning в stderr и 0.
    users.conf не создаётся неявно: 0 при существующем файле без пользователей.
    """
    domain = _resolve_conf_domain(get_conf_or_none("DOMAIN"))
    server_ip = get_conf_or_none("SERVER_IP")
    if refresh_ip:
        try:
            from vwn.core import system
            current = system.get_server_ip()
            if current and current != "UNKNOWN" and current != server_ip:
                config.vwn_conf_set("SERVER_IP", current)
                server_ip = current
        except Exception:
            pass
        users.get_cached_flag(force_refresh=True)
    if not domain or not server_ip:
        msg = "Подписки не пересобраны: нет DOMAIN или SERVER_IP"
        if strict:
            raise RuntimeError(msg)
        print(msg, file=sys.stderr)
        return 0

    if not os.path.isfile(users.USERS_FILE):
        msg = "Подписки не пересобраны: нет users.conf"
        if strict:
            raise RuntimeError(msg)
        print(msg, file=sys.stderr)
        return 0

    write_sub_map(config.NGINX_CONF_DIR)
    ensure_sub_assets(output_dir)
    flag = users.get_cached_flag()
    modes = users.get_active_modes_suffix()
    connect_host = domain
    try:
        ch = Path(config.connect_host_file_path()).read_text().strip()
        if ch:
            connect_host = ch
    except (OSError, ValueError):
        pass
    cdn_hosts: list[str] = []
    if connect_host != domain:
        from vwn.modules import cdn as cdn_mod
        cdn_hosts = cdn_mod.top_ips(connect_host, files=cdn_mod.read_top_files())
    count = 0
    for u in users.list_users():
        try:
            users.sub_filename(u["label"], u["token"])
        except ValueError as exc:
            print(f"Подписки: пользователь {u['label']!r} пропущен: {exc}",
                  file=sys.stderr)
            continue
        build_user_sub_file(u["uuid"], u["label"], u["token"],
                            domain, server_ip,
                            output_dir=output_dir, template_dir=template_dir,
                            flag=flag, modes=modes,
                            connect_host=connect_host, cdn_hosts=cdn_hosts)
        count += 1
    if count == 0:
        _logger.warning("Подписки: пользователей нет — пересобирать нечего")
    return count


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "rebuild":
        rebuild_all_sub_files()
