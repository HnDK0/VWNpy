"""Диагностика стека VWNpy."""

import datetime
import os
import subprocess
import sys

from vwn.core import config, shell
from vwn.core.color import C, console


def _ok(tag: str, val: str = "") -> str:
    return f"{C['green']}{tag}{C['reset']} {val}"


def _fail(tag: str, val: str = "") -> str:
    return f"{C['red']}{tag}{C['reset']} {val}"


def _warn(tag: str, val: str = "") -> str:
    return f"{C['yellow']}{tag}{C['reset']} {val}"


def _skip(tag: str) -> str:
    return f"{C['cyan']}{tag}{C['reset']}"


def _check_service(label: str, svc: str) -> str:
    r = shell.run(["systemctl", "is-active", "--quiet", svc], check=False, timeout=5)
    if r.returncode == 0:
        return f"  {label:16} {_ok('RUNNING')}"
    return f"  {label:16} {_fail('STOPPED')}"


def _cert_info() -> str:
    cert = os.path.join(config.CERT_DIR, "cert.pem")
    if not os.path.exists(cert):
        return _fail("NO CERT")
    try:
        r = subprocess.run(["openssl", "x509", "-in", cert, "-noout",
                            "-subject", "-dates", "-issuer"],
                           capture_output=True, text=True, timeout=5)
        if r.returncode != 0:
            return _fail("CANT READ")
        lines = r.stdout.strip().splitlines()
        subject = ""
        issuer = ""
        dates = []
        for l in lines:
            if l.startswith("subject="): subject = l.split("=", 1)[1]
            if l.startswith("issuer="): issuer = l.split("=", 1)[1]
            if l.startswith("notBefore="): dates.append(l.split("=", 1)[1])
            if l.startswith("notAfter="): dates.append(l.split("=", 1)[1])
        cn = subject.split("=")[-1] if "=" in subject else subject
        ca = "LE" if "Let's Encrypt" in issuer else issuer.split("=")[-1] if "=" in issuer else issuer[:20]
        expire = datetime.datetime.strptime(dates[-1], "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc) if dates else None
        days = (expire - datetime.datetime.now(datetime.timezone.utc)).days if expire else -1
        if expire and days < 0:
            expiry_str = _fail(f"EXPIRED ({-days}d ago)")
        elif expire and days < 15:
            expiry_str = _warn(f"{days}d left")
        elif expire:
            expiry_str = _ok(f"OK ({days}d)")
        else:
            expiry_str = "?"
        lines_out = [f"  Cert: CN={cn}, CA={ca}  {expiry_str}"]
        return "\n".join(lines_out)
    except Exception:
        return _fail("CHECK FAILED")


def _config_summary() -> str:
    from vwn.modules import users as _usr
    from vwn.modules import xray
    users_list = _usr.list_users()
    users_info = f"{len(users_list)} user(s)"
    if users_list:
        users_info += ": " + ", ".join(f"{_usr.get_cached_flag()} {u['label']}" for u in users_list)
    from vwn.modules import cdn as _cdn
    pairs = [
        ("Domain", config.vwn_conf_get("DOMAIN") or "-"),
        ("CDN provider", _cdn.provider()),
        ("Gcore domain", config.vwn_conf_get("GCORE_DOMAIN") or "-"),
        ("Reality SNI (домен)", config.vwn_conf_get("REALITY_DEST") or "-"),
        ("Reality port", config.vwn_conf_get("REALITY_PORT") or "443"),
        ("VLESS Encryption", ("on (XHTTP/gRPC/WS), Reality none"
                              if xray.read_vless_encryption()["enabled"] else "off")),
        ("Users", users_info),
        ("Server IP", config.vwn_conf_get("SERVER_IP") or "-"),
    ]
    return "\n".join(f"  {k:14} {v}" for k, v in pairs)


def _sub_info() -> str:
    sub_dir = "/usr/local/etc/xray/sub"
    if not os.path.isdir(sub_dir):
        return _fail("NO SUB DIR")
    txts = sorted(f for f in os.listdir(sub_dir) if f.endswith(".txt"))
    htmls = [f for f in os.listdir(sub_dir) if f.endswith(".html")]
    yamls = [f for f in os.listdir(sub_dir) if f.endswith(".yaml")]
    if not txts and not yamls:
        return _fail("NO SUB FILES")
    domain = config.vwn_conf_get("DOMAIN") or "?"
    lines = [f"  TXT: {len(txts)}, HTML: {len(htmls)}, YAML: {len(yamls)}"]
    for t in txts[:5]:
        lines.append(f"    https://{domain}/sub/{t}")
    if len(txts) > 5:
        lines.append(f"    ... +{len(txts)-5} more")
    return "\n".join(lines)


def _diag_network() -> None:
    console.print("--- Network ---")
    domain = config.vwn_conf_get("DOMAIN")
    if domain:
        r = shell.run(["dig", "+short", "A", domain, "@8.8.8.8"],
                       capture=True, check=False, timeout=5)
        dns_ip = r.stdout.strip() if r.returncode == 0 else ""
        server_ip = config.vwn_conf_get("SERVER_IP") or ""
        if dns_ip and dns_ip == server_ip:
            console.print(f"  DNS: {_ok(domain)} -> {dns_ip}")
        elif dns_ip:
            console.print(f"  DNS: {_warn(domain)} -> {dns_ip} (server: {server_ip})")
        else:
            console.print(f"  DNS: {_fail(domain)} (unresolved)")
    ss_out = ""
    r = shell.run(["ss", "-tlnp"], capture=True, check=False, timeout=5)
    if r is not None:
        ss_out = r.stdout or ""
    for port, label in [(443, "HTTPS"), (80, "HTTP")]:
        if f":{port} " in ss_out:
            console.print(f"  Port {port} ({label}): {_ok('LISTEN')}")
        else:
            console.print(f"  Port {port} ({label}): {_fail('NOT LISTEN')}")
    console.print()


def _diag_connectivity() -> None:
    console.print("--- Connectivity ---")
    r = shell.run(["curl", "-fL", "--connect-timeout", "8", "--max-time", "15",
                    "https://api.ipify.org"], capture=True, check=False, timeout=25)
    if r.returncode == 0 and r.stdout:
        console.print(f"  Internet: {_ok(r.stdout.strip())}")
    else:
        console.print(f"  Internet: {_fail('UNAVAILABLE')}")
    domain = config.vwn_conf_get("DOMAIN")
    if domain:
        r = shell.run(["curl", "-fL", "--connect-timeout", "8", "--max-time", "15",
                        "-o", "/dev/null", "-w", "%{http_code}",
                        f"https://{domain}/"], capture=True, check=False, timeout=25)
        code = r.stdout.strip() if r.returncode == 0 else "000"
        if code in ("200", "301", "302"):
            console.print(f"  Domain {domain}: {_ok(f'HTTP {code}')}")
        elif code == "000":
            console.print(f"  Domain {domain}: {_fail('UNREACHABLE')}")
        else:
            console.print(f"  Domain {domain}: {_warn(f'HTTP {code}')}")
    console.print()


def _diag_geoip() -> None:
    console.print("--- GeoIP / GeoSite ---")
    for f in ["/usr/local/share/xray/geoip.dat",
              "/usr/local/share/xray/geosite.dat"]:
        if os.path.isfile(f):
            size = os.path.getsize(f)
            console.print(f"  {os.path.basename(f)}: {_ok(f'{size/1024:.0f} KB')}")
        else:
            console.print(f"  {os.path.basename(f) if '/' not in f else os.path.basename(f)}: {_fail('MISSING')}")
    console.print()


def _diag_xray_test() -> None:
    from vwn.cores import registry

    backend = registry.get_core()
    console.print(f"--- {backend.name} Config Tests ---")
    if backend.name == "xray":
        paths = [("Reality", os.path.join(config.XRAY_DIR, "xray-reality.json")),
                 ("gRPC", os.path.join(config.XRAY_DIR, "grpc.json")),
                 ("XHTTP", os.path.join(config.XRAY_DIR, "xhttp.json")),
                 ("WS", os.path.join(config.XRAY_DIR, "ws.json"))]
    else:
        paths = [
            (key.title(), os.path.join(config.MIHOMO_DIR, key, name))
            for key, name in zip(("reality", "grpc", "xhttp", "ws"),
                                 backend.config_files)
        ]
    for label, path in paths:
        if not os.path.isfile(path):
            console.print(f"  {label:7}: {_skip('no config')}")
            continue
        try:
            backend.validate(path)
            console.print(f"  {label:7}: {_ok('OK')}")
        except Exception as exc:
            console.print(f"  {label:7}: {_fail('FAIL')}")
            console.print(f"          {str(exc)[-200:]}")
    console.print()


def _diag_transports() -> None:
    """Проверка связки nginx→xray для gRPC/XHTTP и совместимости sockopt с ядром."""
    domain = config.vwn_conf_get("DOMAIN") or ""
    if not domain:
        console.print(f"  {_skip('нет DOMAIN — пропуск')}")
        return
    from vwn.modules.sub import get_disabled_protocols
    disabled = get_disabled_protocols()
    port = str(443 if "reality" in disabled else config.NGINX_LOOPBACK_PORT)
    svc = config.vwn_conf_get("GRPC_SERVICE") or ""
    xh = config.vwn_conf_get("XHTTP_PATH") or "/xhttp"
    resolve = f"{domain}:{port}:127.0.0.1"

    from vwn.cores import registry
    core_name = registry.get_core().name
    cc_path = "/proc/sys/net/ipv4/tcp_available_congestion_control"
    cc = []
    if os.path.exists(cc_path):
        with open(cc_path) as fh:
            cc = fh.read().split()
    if core_name == "xray":
        rp = os.path.join(config.XRAY_DIR, "xray-reality.json")
        rcfg = ""
        if os.path.exists(rp):
            with open(rp) as fh:
                rcfg = fh.read()
        if '"tcpCongestion"' in rcfg and "bbr" not in cc:
            console.print(f"  BBR: {_fail('в конфиге есть, в ядре нет', '→ vwn rebuild')}")
        else:
            console.print(f"  BBR/sockopt: {_ok('OK')}")
    else:
        console.print(f"  BBR/sockopt: {_skip('mihomo: системный BBR')}")

    def _code(args: list) -> str:
        r = shell.run(["curl", "-sk", "-o", "/dev/null", "-m", "8", "-w", "%{http_code}",
                       "--resolve", resolve, *args],
                      check=False, capture=True, timeout=12)
        return (r.stdout or "").strip()

    ve = config.vwn_conf_get("VLESS_DECRYPTION") or "none"
    ve_on = ve and ve != "none"

    if "grpc" in disabled:
        console.print(f"  gRPC (nginx→{core_name}): {_skip('отключён')}")
    elif ve_on:
        console.print("  gRPC (nginx→" + core_name + "): VLESS Encryption включён — probe без handshake невозможен (ожидаемо)")
    elif not svc:
        console.print(f"  gRPC (nginx→{core_name}): {_fail('нет GRPC_SERVICE', '→ vwn rebuild')}")
    else:
        pad = "X" * 500
        c = _code(["--http2", "-X", "POST", "-H", "content-type: application/grpc",
                   "-H", "Referer: https://%s/?x_padding=%s" % (domain, pad),
                   "--data-binary", "", f"https://{domain}:{port}/{svc}/Tun"])
        console.print(f"  gRPC (nginx→{core_name}): "
                      + (_ok(c) if c == "200" else _fail(c or "нет ответа", "ожидается 200")))
        c = _code(["--http2", f"https://{domain}:{port}/{svc}/Tun"])
        console.print(f"  gRPC (проба 404):  "
                      + (_ok(c) if c == "404" else _fail(c or "нет ответа", "ожидается 404")))

    if "xhttp" in disabled:
        console.print(f"  XHTTP (grpc_pass): {_skip('отключён')}")
    elif ve_on:
        console.print("  XHTTP (grpc_pass): VLESS Encryption включён — probe без handshake невозможен (ожидаемо)")
    else:
        pad = "X" * 500
        c = _code(["--http2", "-H", "Referer: https://%s/?x_padding=%s" % (domain, pad),
                   f"https://{domain}:{port}{xh}/"])
        bad = c in ("", "000", "502", "503", "504")
        console.print(f"  XHTTP (grpc_pass): "
                      + (_fail(c or "нет ответа", "upstream недоступен") if bad else _ok(c)))


def _diag_nginx_test() -> None:
    console.print("--- Nginx Config Test ---")
    r = shell.run(["nginx", "-t"], capture=True, check=False, timeout=5)
    if r.returncode == 0:
        console.print(f"  {_ok('OK')}")
    else:
        console.print(f"  {_fail('FAIL')}")
        for line in (r.stderr or "").splitlines():
            console.print(f"  {line}")
    console.print()


def run_full_diag() -> None:
    sys.stdout.reconfigure(line_buffering=True)
    console.print(f"{C['cyan']}=== Диагностика VWNpy ==={C['reset']}")
    console.print()

    console.print("--- Services ---")
    from vwn.cores import registry
    service_pairs = [(s, s + ".service") for s in registry.get_core().services]
    service_pairs += [("nginx", "nginx.service"),
                      ("warp-svc", "warp-svc.service"),
                      ("fail2ban", "fail2ban.service")]
    for label, svc in service_pairs:
        console.print(_check_service(label, svc))
    console.print()

    console.print("--- Tunnels ---")
    for label, svc in [("Psiphon", "psiphon.service"),
                        ("Tor", "tor.service")]:
        console.print(_check_service(label, svc))
    from vwn.modules.relay import status as _relay_status
    rs = _relay_status()
    console.print(f"  {'Relay':16} {_ok('ON') if rs.get('configured') else _fail('OFF')}")
    console.print()

    console.print("--- Transports ---")
    _diag_transports()
    console.print()

    console.print("--- Certificate ---")
    console.print(_cert_info())
    console.print()

    console.print("--- Config ---")
    console.print(_config_summary())
    console.print()

    console.print("--- Subscriptions ---")
    console.print(_sub_info())
    console.print()

    console.print("--- CDN ---")
    from vwn.modules.cdn import status as _cdn_status
    cdn = _cdn_status()
    mode = cdn["mode"]
    ip = cdn["ip"] or "-"
    watcher = "ON" if cdn["watcher"] else "OFF"
    found = cdn["found_count"]
    provider = cdn.get("provider", "cloudflare")
    console.print(f"  Provider: {provider}  Mode: {mode}  IP: {ip}"
                  f"  Watcher: {watcher}  Cached: {found}")
    if provider == "gcore":
        gdom = config.vwn_conf_get("GCORE_DOMAIN") or "-"
        console.print(f"  Gcore domain: {gdom}")
        try:
            from vwn.modules import gcore_cdn as _gc
            gst = _gc.status()
            rec = gst.get("record_type") or "cname"
            if rec == "a":
                dns_txt = f"A {gst.get('managed_ip') or '-'}"
            else:
                dns_txt = f"CNAME {gst.get('dns_target') or '-'}"
            console.print(f"  Gcore DNS: {dns_txt}")
        except Exception as exc:
            console.print(f"  Gcore DNS: ошибка ({exc})", markup=False)
    console.print()

    console.print("--- Security ---")
    from vwn.modules.security import bbr_status, fail2ban_status, webjail_status, ipv6_status, ssh_password_auth_status
    bbr = bbr_status()
    f2b = fail2ban_status()
    wj = webjail_status()
    ipv6 = ipv6_status()
    sh = ssh_password_auth_status()
    console.print(f"  BBR: {'ON' if bbr['enabled'] else 'OFF'} ({bbr['algo']})")
    console.print(f"  Fail2Ban: {'ON' if f2b['active'] else 'OFF'} (jailed: {f2b['jailed']})")
    console.print(f"  WebJail: {'ON' if wj['enabled'] else 'OFF'} (banned: {wj['banned']})")
    console.print(f"  IPv6: {'OFF (disabled)' if ipv6['disabled'] else 'ON'}")
    if sh['password_auth']:
        console.print(f"  SSH password auth: {_fail('ON')}")
    else:
        console.print(f"  SSH password auth: {_ok('OFF')}")
    if sh['root_password_login']:
        console.print(f"  SSH root login: {_fail('YES (password allowed)')}")
    else:
        console.print(f"  SSH root login: {_ok('prohibit-password')}")
    console.print()

    console.print("--- System ---")
    try:
        r = subprocess.run(["uptime", "-p"], capture_output=True, text=True, timeout=3)
        console.print(f"  Uptime: {r.stdout.strip()}")
    except Exception:
        pass
    try:
        r = subprocess.run(["df", "-h", "/", "--output=pcent"], capture_output=True, text=True, timeout=3)
        disk = r.stdout.strip().splitlines()[-1].strip() if r.returncode == 0 else "?"
        console.print(f"  Disk: {disk} used")
    except Exception:
        pass
    try:
        r = subprocess.run(["free", "-m"], capture_output=True, text=True, timeout=3)
        if r.returncode == 0:
            for l in r.stdout.splitlines():
                if l.startswith("Mem:"):
                    parts = l.split()
                    console.print(f"  RAM: {parts[2]}MB / {parts[1]}MB used")
                    break
        else:
            console.print("  RAM: ?")
    except Exception:
        console.print("  RAM: ?")
    console.print()

    _diag_network()
    _diag_connectivity()
    _diag_geoip()
    _diag_xray_test()
    _diag_nginx_test()
