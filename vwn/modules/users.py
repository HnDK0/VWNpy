"""Многопользовательский менеджер: users.conf, apply, подписки, имена.

Формат users.conf: UUID|LABEL|TOKEN (построчно, без заголовков).
Sub URL: https://<domain>/sub/<label>_<token>.txt
"""

import json
import os
import re
import secrets
import string
import subprocess
import urllib.request
import uuid as uuid_mod

from vwn.core import config, shell
from vwn.core.atomic import write_atomic

USERS_FILE = "/usr/local/etc/xray/users.conf"
SUB_DIR = "/usr/local/etc/xray/sub"

_VWN_FLAG_CACHE: str | None = None


# ── helpers ─────────────────────────────────────────────────────

def _read_lines(path: str) -> list[str]:
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [l.rstrip("\n") for l in f if l.strip()]


def _write_lines(path: str, lines: list[str]) -> None:
    write_atomic(path, "".join(l + "\n" for l in lines))


def safe_label(label: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "", label)


def sub_filename(label: str, token: str) -> str:
    return f"{safe_label(label)}_{token}.txt"


_SUB_FILE_RE = re.compile(r"^_[A-Za-z0-9]+\.(?:txt|html|yaml)$")


def is_sub_file_for(fname: str, safe: str) -> bool:
    """Файл подписки именно этого label (токен не даёт зацепить чужой префикс)."""
    return fname.startswith(safe) and bool(_SUB_FILE_RE.match(fname[len(safe):]))


def _remove_user_sub_files(safe: str, token: str) -> None:
    """Удалить файлы подписок конкретного пользователя.

    Для легаси-label с пустым safe (кириллица) нельзя матчить по префиксу:
    иначе сносятся подписки остальных легаси-пользователей. Используем токен.
    """
    if not os.path.isdir(SUB_DIR):
        return
    if safe:
        names = {f for f in os.listdir(SUB_DIR)
                 if is_sub_file_for(f, safe)}
    elif token:
        names = {f"_{token}.{ext}" for ext in ("txt", "html", "yaml")}
    else:
        return
    for f in os.listdir(SUB_DIR):
        if f in names:
            try:
                os.remove(os.path.join(SUB_DIR, f))
            except OSError:
                pass


def generate_token(length: int = 32) -> str:
    return "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(length))


def users_count() -> int:
    return len(_read_lines(USERS_FILE))


def list_users() -> list[dict]:
    """Вернуть [{uuid, label, token}, ...] из users.conf."""
    result = []
    for line in _read_lines(USERS_FILE):
        parts = line.split("|", 2)
        if len(parts) >= 2:
            result.append({
                "uuid": parts[0],
                "label": parts[1],
                "token": parts[2] if len(parts) > 2 else "",
            })
    return result


def _validate_new_label(label: str, exclude_line: "int | None" = None) -> str:
    """Нормализовать и проверить новый label (только новый ввод)."""
    if not label or re.search(r"[\x00-\x1f\x7f]", label):
        raise ValueError("Некорректное имя пользователя")
    safe = safe_label(label)
    if not safe:
        raise ValueError(
            "Имя должно содержать латиницу, цифры, '_' или '-'"
        )
    for i, u in enumerate(list_users(), 1):
        if exclude_line is not None and i == exclude_line:
            continue
        if safe_label(u["label"]) == safe:
            raise ValueError(f"Имя '{safe}' уже занято")
    return safe


# ── флаги и имена конфигов ─────────────────────────────────────

def _country_code_to_flag(code: str) -> str:
    if len(code) == 2 and code.isalpha():
        return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in code.upper())
    return "\U0001f310"


def get_country_flag(ip: str) -> str:
    try:
        url = f"https://ip-api.com/line/{ip}?fields=countryCode"
        with urllib.request.urlopen(url, timeout=5) as resp:
            code = resp.read().decode().strip()
        if len(code) == 2 and code.isalpha():
            return _country_code_to_flag(code)
    except Exception:
        pass
    try:
        r = subprocess.run(
            ["mmdblookup", "--file", "/usr/local/share/GeoLite2-Country.mmdb", "--ip", ip],
            capture_output=True, text=True, check=False, timeout=5,
        )
        m = re.search(r'"iso_code":\s+"([A-Z]{2})"', r.stdout or "")
        if m:
            return _country_code_to_flag(m.group(1))
    except Exception:
        pass
    return "\U0001f310"


def get_cached_flag(force_refresh: bool = False) -> str:
    global _VWN_FLAG_CACHE
    if force_refresh or _VWN_FLAG_CACHE is None:
        ip = config.vwn_conf_get("SERVER_IP") or ""
        _VWN_FLAG_CACHE = get_country_flag(ip) if ip else "\U0001f310"
    return _VWN_FLAG_CACHE


def _read_json(path: str) -> dict | None:
    if not os.path.isfile(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _xray_rule_is_global(rules: list, tag: str) -> bool:
    for r in rules:
        if not isinstance(r, dict):
            continue
        otag = r.get("outboundTag", "")
        if tag == "warp":
            match = otag.startswith("warp-") or otag == "warp"
        else:
            match = otag == tag
        if match and not r.get("inboundTag") and r.get("port") == "0-65535":
            return True
    return False


def _active_routing_rules() -> "list | None":
    """Правила маршрутизации из первого существующего Xray-JSON (кроме grpc.json)."""
    for name in config.XRAY_CONFIG_FILES:
        if name == "grpc.json":
            continue
        cfg = _read_json(os.path.join(config.XRAY_DIR, name))
        if cfg is not None:
            return (cfg.get("routing") or {}).get("rules") or []
    return None


def get_active_modes_suffix() -> str:
    suffix = ""
    if config.core_name() == "mihomo":
        from vwn.cores import mihomo_tunnels
        _, mrules, _ = mihomo_tunnels.state()
        tags = [r.split(",", 1)[1] for r in mrules if r.startswith("MATCH,")]

        def is_global(tag: str) -> bool:
            for otag in tags:
                if tag == "warp":
                    if otag.startswith("warp-") or otag == "warp":
                        return True
                elif otag == tag:
                    return True
            return False
    else:
        grpc_cfg = _read_json(os.path.join(config.XRAY_DIR, "grpc.json"))
        rules = None
        if grpc_cfg is not None:
            rules = (grpc_cfg.get("routing") or {}).get("rules") or []
        else:
            rules = _active_routing_rules()
            if rules is None:
                from vwn.core import tunnel_state
                rules = (tunnel_state.load_effective().get("routing")
                         or {}).get("rules") or []

        def is_global(tag: str) -> bool:
            return _xray_rule_is_global(rules, tag)

    warp_g = is_global("warp")
    psiphon_g = is_global("psiphon")
    relay_g = is_global("relay")
    tor_g = is_global("tor")

    if not any([warp_g, psiphon_g, relay_g, tor_g]):
        return ""

    suffix = " \U0001f310"

    if warp_g:
        # Страна выхода WARP из конфигурации не известна; без лишнего HTTP
        # (запрос без IP возвращал страну хоста, а не WARP).
        suffix += " \u2601\ufe0f"

    if psiphon_g:
        ps_country = ""
        try:
            from vwn.modules import psiphon as _psiphon
            with open(_psiphon.COUNTRY_FILE, encoding="utf-8") as fh:
                ps_country = fh.read().strip()[:2].upper()
        except OSError:
            pass
        if ps_country:
            suffix += " \U0001f531" + _country_code_to_flag(ps_country)
        else:
            suffix += " \U0001f531"

    if relay_g:
        relay_cfg = _read_json(os.path.join(config.XRAY_DIR, "relay.json"))
        relay_host = relay_cfg.get("host", "") if isinstance(relay_cfg, dict) else ""
        if relay_host:
            try:
                url = f"https://ip-api.com/line/{relay_host}?fields=countryCode"
                with urllib.request.urlopen(url, timeout=5) as resp:
                    code = resp.read().decode().strip()
                suffix += " \U0001f309" + _country_code_to_flag(code) if len(code) == 2 and code.isalpha() else " \U0001f309"
            except Exception:
                suffix += " \U0001f309"
        else:
            suffix += " \U0001f309"

    if tor_g:
        tor_cfg = "/etc/tor/torrc"
        tor_country = ""
        if os.path.isfile(tor_cfg):
            with open(tor_cfg) as f:
                m = re.search(r"ExitNodes\s+\{([A-Z]+)\}", f.read())
                if m:
                    tor_country = m.group(1)
        if tor_country:
            suffix += " \U0001f9c5" + _country_code_to_flag(tor_country)
        else:
            suffix += " \U0001f9c5"

    return suffix.strip()


def get_config_name(type_: str, label: str, flag: "str | None" = None,
                    modes: "str | None" = None,
                    reality_mode: "str | None" = None) -> str:
    if flag is None:
        flag = get_cached_flag()
    if modes is None:
        modes = get_active_modes_suffix()
    if type_ == "gRPC":
        return f"{flag} VL-gRPC | {label} {flag}{modes}"
    elif type_ == "Reality":
        if reality_mode is None:
            reality_mode = config.vwn_conf_get("REALITY_MODE") or "tcp"
        if reality_mode == "xhttp":
            return f"{flag} VL-Reality-XHTTP | {label} {flag}{modes}"
        return f"{flag} VL-Reality | {label} {flag}{modes}"
    elif type_ == "XHTTP":
        return f"{flag} VL-XHTTP | {label} {flag}{modes}"
    return f"{flag} VL-{type_} | {label} {flag}{modes}"


# ── CRUD ────────────────────────────────────────────────────────

def init_users_file() -> None:
    if os.path.isfile(USERS_FILE):
        return
    os.makedirs(os.path.dirname(USERS_FILE), exist_ok=True)
    existing_uuid = config.vwn_conf_get("UUID") or ""
    if not existing_uuid:
        return
    token = generate_token()
    suffix = secrets.token_hex(3)
    label = f"default_{suffix}"
    _write_lines(USERS_FILE, [f"{existing_uuid}|{label}|{token}"])
    apply_users_to_configs()
    from vwn.modules.sub import build_user_sub_file
    domain = config.vwn_conf_get("DOMAIN") or ""
    server_ip = config.vwn_conf_get("SERVER_IP") or ""
    build_user_sub_file(existing_uuid, label, token, domain, server_ip)


def add_user(label: str | None = None) -> dict:
    init_users_file()
    if not label:
        n = users_count() + 1
        label = f"user{n}"
        while any(safe_label(u["label"]) == label for u in list_users()):
            n += 1
            label = f"user{n}"
    label = _validate_new_label(label)
    uuid_val = str(uuid_mod.uuid4())
    token = generate_token()
    lines = _read_lines(USERS_FILE)
    lines.append(f"{uuid_val}|{label}|{token}")
    _write_lines(USERS_FILE, lines)
    apply_users_to_configs()
    from vwn.modules.sub import build_user_sub_file
    domain = config.vwn_conf_get("DOMAIN") or ""
    server_ip = config.vwn_conf_get("SERVER_IP") or ""
    build_user_sub_file(uuid_val, label, token, domain, server_ip)
    return {"uuid": uuid_val, "label": label, "token": token}


def remove_user(line_no: int) -> bool:
    lines = _read_lines(USERS_FILE)
    if line_no < 1 or line_no > len(lines):
        return False
    parts = lines[line_no - 1].split("|")
    label = parts[1] if len(parts) > 1 else ""
    token = parts[2] if len(parts) > 2 else ""
    safe = safe_label(label)
    _remove_user_sub_files(safe, token)
    lines.pop(line_no - 1)
    _write_lines(USERS_FILE, lines)
    apply_users_to_configs()
    return True


def rename_user(line_no: int, new_label: str) -> bool:
    lines = _read_lines(USERS_FILE)
    if line_no < 1 or line_no > len(lines):
        return False
    try:
        new_label = _validate_new_label(new_label, exclude_line=line_no)
    except ValueError:
        return False
    parts = lines[line_no - 1].split("|")
    old_safe = safe_label(parts[1]) if len(parts) > 1 else ""
    parts[1] = new_label
    uuid_val = parts[0]
    token = parts[2] if len(parts) > 2 else ""
    lines[line_no - 1] = "|".join(parts)
    _write_lines(USERS_FILE, lines)
    _remove_user_sub_files(old_safe, token)
    apply_users_to_configs()
    from vwn.modules.sub import build_user_sub_file
    domain = config.vwn_conf_get("DOMAIN") or ""
    server_ip = config.vwn_conf_get("SERVER_IP") or ""
    build_user_sub_file(uuid_val, new_label, token, domain, server_ip)
    return True


def rekey_user(line_no: int) -> str | None:
    lines = _read_lines(USERS_FILE)
    if line_no < 1 or line_no > len(lines):
        return None
    new_uuid = str(uuid_mod.uuid4())
    parts = lines[line_no - 1].split("|")
    parts[0] = new_uuid
    label = parts[1] if len(parts) > 1 else ""
    token = parts[2] if len(parts) > 2 else ""
    lines[line_no - 1] = "|".join(parts)
    _write_lines(USERS_FILE, lines)
    apply_users_to_configs()
    from vwn.modules.sub import build_user_sub_file
    domain = config.vwn_conf_get("DOMAIN") or ""
    server_ip = config.vwn_conf_get("SERVER_IP") or ""
    build_user_sub_file(new_uuid, label, token, domain, server_ip)
    return new_uuid


def reissue_token(line_no: int) -> str | None:
    lines = _read_lines(USERS_FILE)
    if line_no < 1 or line_no > len(lines):
        return None
    parts = lines[line_no - 1].split("|")
    old_token = parts[2] if len(parts) > 2 else ""
    new_token = generate_token()
    if len(parts) < 3:
        parts.append(new_token)
    else:
        parts[2] = new_token
    lines[line_no - 1] = "|".join(parts)
    _write_lines(USERS_FILE, lines)
    # удалить старые файлы подписки (для legacy safe="" — по старому токену)
    _remove_user_sub_files(safe_label(parts[1]), old_token)
    from vwn.modules.sub import build_user_sub_file
    domain = config.vwn_conf_get("DOMAIN") or ""
    server_ip = config.vwn_conf_get("SERVER_IP") or ""
    build_user_sub_file(parts[0], parts[1], new_token, domain, server_ip)
    return new_token


# ── apply / rebuild ─────────────────────────────────────────────

def _apply_users_to_xray(users_list: list[dict], restart: bool = True) -> None:
    reality_mode = config.vwn_conf_get("REALITY_MODE") or "tcp"
    if reality_mode == "xhttp":
        clients_r = [{"id": u["uuid"], "email": u["label"]} for u in users_list]
    else:
        clients_r = [{"id": u["uuid"], "flow": "xtls-rprx-vision", "email": u["label"]}
                     for u in users_list]
    clients_x = [{"id": u["uuid"], "email": u["label"]} for u in users_list]

    grpc_path = os.path.join(config.XRAY_DIR, "grpc.json")
    grpc_cfg = _read_json(grpc_path)
    if grpc_cfg:
        grpc_cfg["inbounds"][0]["settings"]["clients"] = clients_x
        _write_json(grpc_path, grpc_cfg)

    xh_path = os.path.join(config.XRAY_DIR, "xhttp.json")
    xh_cfg = _read_json(xh_path)
    if xh_cfg:
        xh_cfg["inbounds"][0]["settings"]["clients"] = clients_x
        _write_json(xh_path, xh_cfg)

    ws_path = os.path.join(config.XRAY_DIR, "ws.json")
    ws_cfg = _read_json(ws_path)
    if ws_cfg:
        ws_cfg["inbounds"][0]["settings"]["clients"] = clients_x
        _write_json(ws_path, ws_cfg)

    reality_path = os.path.join(config.XRAY_DIR, "xray-reality.json")
    for rp in (reality_path, reality_path + ".disabled"):
        r_cfg = _read_json(rp)
        if r_cfg:
            r_cfg["inbounds"][0]["settings"]["clients"] = clients_r
            _write_json(rp, r_cfg)

    if restart:
        from vwn.cores import refresh
        refresh.restart_active_services()


def apply_users_to_configs(restart: bool = True, backend: "str | None" = None) -> None:
    users_list = list_users()
    if not users_list and not os.path.isfile(USERS_FILE):
        return
    from vwn.cores import registry
    core = registry.get_core(backend)
    if core.name != "xray":
        core.apply_users(users_list, restart=restart)
        return
    _apply_users_to_xray(users_list, restart=restart)


def _write_json(path: str, data: dict) -> None:
    write_atomic(path, json.dumps(data, indent=2, ensure_ascii=False))


def get_sub_url(label: str, token: str) -> str | None:
    domain = config.vwn_conf_get("DOMAIN")
    if not domain:
        return None
    return f"https://{domain}/sub/{sub_filename(label, token)}"


def get_sub_yaml_url(label: str, token: str) -> str | None:
    domain = config.vwn_conf_get("DOMAIN")
    if not domain:
        return None
    return f"https://{domain}/sub/{safe_label(label)}_{token}.yaml"
