"""Состояние туннелей в vwn.conf.

Старые модули (WARP/Relay/Tor/Psiphon/_domains) умеют работать только с
Xray-JSON. Для mihomo-only установки держим это состояние в vwn.conf
(TUNNELS_STATE), а модулям даём runtime-файл, который синхронизируется обратно.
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
    if not os.path.exists(path):
        _write_runtime(path, load())
        _runtime_file = path
        _runtime_sig = _stat_sig(path)
    elif _runtime_file != path or _runtime_sig is None:
        # Новая сессия/процесс: запоминаем исходную сигнатуру, чтобы sync()
        # читал runtime только после записи этого процесса.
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
            return data
    return load()


def _read_xray_configs() -> "tuple[bool, list[dict]]":
    exists = False
    configs: list[dict] = []
    for name in config.XRAY_CONFIG_FILES:
        path = os.path.join(config.XRAY_DIR, name)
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
    }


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
