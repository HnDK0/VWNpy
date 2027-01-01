"""Общие помощники для динамических списков стран (Psiphon/Tor)."""

import json
import os
import re
import time

from vwn.core import config
from vwn.core.atomic import write_atomic
from vwn.core.color import console

TTL_COUNTRY_CACHE = 24 * 60 * 60
ISO3166_FILE = "/usr/share/zoneinfo/iso3166.tab"

_CODE_RE = re.compile(r"^[A-Z]{2}$")
_names_by_path: dict[str, dict[str, str]] = {}
_warned_paths: set[str] = set()


def _load_names(path: str) -> dict[str, str]:
    if path in _names_by_path:
        return _names_by_path[path]
    names: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.rstrip("\n")
                if not line or line.startswith("#") or "\t" not in line:
                    continue
                code, name = line.split("\t", 1)
                names[code.strip()] = name.strip()
    except (OSError, UnicodeDecodeError) as exc:
        if path not in _warned_paths:
            _warned_paths.add(path)
            console.print(
                f"Не удалось прочитать названия стран из {path}: {exc}; "
                "использую коды",
                style="yellow", markup=False)
        return {}
    _names_by_path[path] = names
    return names


def country_name(code: str) -> str:
    """Английское название страны по коду из iso3166.tab (или сам код)."""
    code = code.upper()
    return _load_names(ISO3166_FILE).get(code, code)


def countries_from_codes(codes) -> list[tuple[str, str]]:
    """Нормализовать коды стран в отсортированный список (CODE, name)."""
    normalized = set()
    for code in codes:
        code = str(code).strip().upper()
        if _CODE_RE.fullmatch(code):
            normalized.add(code)
    return [(code, country_name(code)) for code in sorted(normalized)]


def cache_path(filename: str) -> str:
    return os.path.join(config.XRAY_DIR, filename)


def _valid_codes(codes) -> bool:
    return isinstance(codes, list) and all(
        isinstance(c, str) and _CODE_RE.fullmatch(c) for c in codes)


def read_country_cache(path: str) -> tuple["list[str] | None", bool]:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None, False
    if not isinstance(data, dict):
        return None, False
    updated = data.get("updated")
    codes = data.get("codes")
    if isinstance(updated, bool) or not isinstance(updated, (int, float)):
        return None, False
    if not _valid_codes(codes):
        return None, False
    age = time.time() - updated
    fresh = 0 <= age < TTL_COUNTRY_CACHE
    return list(codes), fresh


def write_country_cache(path: str, codes) -> None:
    normalized = sorted({
        str(c).strip().upper() for c in codes
        if _CODE_RE.fullmatch(str(c).strip().upper())
    })
    payload = json.dumps({"updated": time.time(), "codes": normalized})
    write_atomic(path, payload, mode=0o644)
