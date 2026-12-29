"""Состояние туннелей в vwn.conf.

Старые модули (WARP/Relay/Tor/Psiphon/_domains) умеют работать только с
Xray-JSON. Для mihomo-only установки держим это состояние в vwn.conf
(TUNNELS_STATE), а модулям даём runtime-файл, который синхронизируется обратно.

Единственный писатель: указан single-writer assumption — параллельная запись
нескольких процессов не координируется. При первом обращении процесс
пересоздаёт runtime из vwn.conf (источник истины), поэтому устаревший runtime
не может перезаписать conf. Наличие ключа ``listeners`` (даже ``[]``) —
маркер завершённой миграции socks-listener'ов.
"""

from __future__ import annotations

import json
import os

from vwn.core import config
from vwn.core.color import _err
from vwn.core.atomic import write_atomic

_KEY = "TUNNELS_STATE"
_RUNTIME_NAME = "vwn-tunnels.json"
_runtime_file: "str | None" = None
_runtime_sig: "tuple | None" = None


def _empty() -> dict:
    return {"outbounds": [], "routing": {"rules": []}}


def _socks_listener_from_inbound(inbound) -> "dict | None":
    if not isinstance(inbound, dict) or inbound.get("protocol") != "socks":
        return None
    port = inbound.get("port", 0)
    tag = inbound.get("tag") or f"socks-{port}"
    return {
        "tag": tag,
        "protocol": "socks",
        "listen": inbound.get("listen") or "127.0.0.1",
        "port": port,
    }


def _normalize_listeners(entries) -> list[dict]:
    result: list[dict] = []
    seen: set[str] = set()
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        if entry.get("protocol", "socks") != "socks":
            continue
        port = entry.get("port", 0)
        tag = entry.get("tag") or entry.get("name") or f"socks-{port}"
        if tag in seen:
            continue
        seen.add(tag)
        result.append({
            "tag": tag,
            "protocol": "socks",
            "listen": entry.get("listen") or "127.0.0.1",
            "port": port,
        })
    return result


def _merge_listeners(listeners, inbounds) -> list[dict]:
    entries = list(listeners or []) + list(inbounds or [])
    return _normalize_listeners(entries)


def _listeners_from_configs(configs: "list[dict]") -> list[dict]:
    entries: list = []
    for cfg in configs:
        for inbound in cfg.get("inbounds", []) or []:
            listener = _socks_listener_from_inbound(inbound)
            if listener is not None:
                entries.append(listener)
    return _normalize_listeners(entries)


def _normalize_state(data: dict) -> dict:
    """Оставить только outbounds/routing/listeners (без inbounds и секретов)."""
    out = {
        "outbounds": data.get("outbounds", []) or [],
        "routing": {"rules": (data.get("routing") or {}).get("rules", []) or []},
    }
    if "listeners" in data or data.get("inbounds") is not None:
        out["listeners"] = _merge_listeners(
            data.get("listeners"), data.get("inbounds"))
    return out


def load() -> dict:
    raw = config.vwn_conf_get(_KEY)
    if not raw:
        return _empty()
    try:
        data = json.loads(raw)
    except ValueError:
        return _empty()
    if not isinstance(data, dict):
        return _empty()
    data.setdefault("outbounds", [])
    data.setdefault("routing", {}).setdefault("rules", [])
    return data


def _stat_sig(path: str) -> "tuple | None":
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_ino, st.st_mtime_ns, st.st_size)


def _read_runtime(path: str) -> "dict | None":
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def save(data: dict) -> None:
    global _runtime_file, _runtime_sig
    data = _normalize_state(data)
    config.vwn_conf_set(_KEY, json.dumps(data, separators=(",", ":"), ensure_ascii=False))
    path = _runtime_path()
    try:
        _write_runtime(path, data)
        _runtime_file = path
        _runtime_sig = _stat_sig(path)
    except OSError as exc:
        _err.print(f"tunnel_state: не удалось записать {path}: {exc}")
        _runtime_file = None
        _runtime_sig = None


def _runtime_path() -> str:
    return os.path.join(config.XRAY_DIR, _RUNTIME_NAME)


def runtime_file() -> str:
    """Путь runtime-проекции без создания файла."""
    return _runtime_path()


def _write_runtime(path: str, data: dict) -> None:
    write_atomic(path, json.dumps(data, separators=(",", ":"), ensure_ascii=False))


def runtime_path() -> str:
    global _runtime_file, _runtime_sig
    path = _runtime_path()
    if _runtime_file != path or _runtime_sig is None or not os.path.exists(path):
        # Первое обращение процесса (или runtime удалён): conf — источник
        # истины, устаревший runtime не должен становиться базой для записи.
        _write_runtime(path, load())
        _runtime_file = path
        _runtime_sig = _stat_sig(path)
    return path


def load_effective() -> dict:
    """Данные состояния: свежая запись runtime этого процесса или vwn.conf."""
    path = _runtime_path()
    sig = _stat_sig(path)
    if (_runtime_file == path and sig is not None and _runtime_sig is not None
            and sig != _runtime_sig):
        data = _read_runtime(path)
        if data is not None:
            data.setdefault("outbounds", [])
            data.setdefault("routing", {}).setdefault("rules", [])
            return _normalize_state(data)
    return _normalize_state(load())


def _read_configs(suffix: str = "") -> "tuple[bool, list[dict]]":
    exists = False
    configs: list[dict] = []
    for name in config.XRAY_CONFIG_FILES:
        path = os.path.join(config.XRAY_DIR, name + suffix)
        if not os.path.isfile(path):
            continue
        exists = True
        try:
            with open(path, encoding="utf-8") as fh:
                cfg = json.load(fh)
        except (OSError, ValueError) as exc:
            _err.print(f"tunnel_state: пропущен битый конфиг {path}: {exc}")
            continue
        if isinstance(cfg, dict):
            configs.append(cfg)
    return exists, configs


def _read_xray_configs() -> "tuple[bool, list[dict]]":
    return _read_configs("")


def _read_disabled_configs() -> "tuple[bool, list[dict]]":
    return _read_configs(".disabled")


def _from_xray_configs(configs: "list[dict] | None" = None) -> dict:
    if configs is None:
        _, configs = _read_xray_configs()
    outbounds: list = []
    by_tag: dict = {}
    untagged: list = []
    seen_untagged: set[str] = set()
    rules: list = []
    seen_rules: set[str] = set()
    for cfg in configs:
        for outbound in cfg.get("outbounds", []) or []:
            if not isinstance(outbound, dict):
                continue
            tag = outbound.get("tag")
            if tag:
                if tag not in by_tag:
                    outbounds.append(tag)
                by_tag[tag] = outbound
            else:
                key = json.dumps(outbound, sort_keys=True, ensure_ascii=False)
                if key not in seen_untagged:
                    seen_untagged.add(key)
                    untagged.append(outbound)
        for rule in cfg.get("routing", {}).get("rules", []) or []:
            key = json.dumps(rule, sort_keys=True, ensure_ascii=False)
            if key in seen_rules:
                continue
            seen_rules.add(key)
            rules.append(rule)
    return {
        "outbounds": [by_tag[tag] for tag in outbounds] + untagged,
        "routing": {"rules": rules},
        "listeners": _listeners_from_configs(configs),
    }


def migrate_listeners_from_xray() -> bool:
    """Одноразово перенести socks-listener'ы из Xray-JSON в TUNNELS_STATE.

    Вызывать только из явных мутирующих точек. Наличие ключа ``listeners``
    (даже пустого) блокирует повторную миграцию.
    """
    data = load()
    if "listeners" in data:
        return False
    exists, configs = _read_xray_configs()
    if not exists:
        _, configs = _read_disabled_configs()
    data["listeners"] = _listeners_from_configs(configs)
    save(data)
    return True


def ensure_listeners_marker() -> None:
    """Проставить маркер listeners без чтения старых Xray-JSON (provision)."""
    data = load()
    if "listeners" in data and "inbounds" not in data:
        return
    data.setdefault("listeners", [])
    save(data)


def sync() -> None:
    global _runtime_file, _runtime_sig
    path = _runtime_path()
    if config.core_name() == "mihomo":
        # Авторитетны vwn.conf и запись runtime этого процесса.
        sig = _stat_sig(path)
        if (_runtime_file == path and sig is not None and _runtime_sig is not None
                and sig != _runtime_sig):
            data = _read_runtime(path)
            if data is not None:
                save(data)
                return
        # Новый процесс / runtime не менялся — conf источник истины.
        try:
            _write_runtime(path, load())
            _runtime_file = path
            _runtime_sig = _stat_sig(path)
        except OSError as exc:
            _err.print(f"tunnel_state: не удалось записать {path}: {exc}")
        return

    exists, configs = _read_xray_configs()
    if exists:
        if not configs:
            # Все файлы битые: не затираем состояние пустотой.
            return
        save(_from_xray_configs(configs))
        return

    sig = _stat_sig(path)
    if (_runtime_file == path and sig is not None and _runtime_sig is not None
            and sig != _runtime_sig):
        data = _read_runtime(path)
        if data is not None:
            save(data)
            return

    disabled_exists, disabled_configs = _read_disabled_configs()
    if disabled_exists and disabled_configs:
        save(_from_xray_configs(disabled_configs))
