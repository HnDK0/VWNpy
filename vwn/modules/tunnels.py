"""Общая логика туннелей исходящего трафика (warp/psiphon/tor/relay).

ИСПРАВЛЕНИЕ бага 1.3: вместо копипасты определения режима в каждом
модуле — одна функция get_tunnel_mode(), переиспользуемая всеми.
"""

import json
import logging

from vwn.core import shell
from vwn.core.color import C, _err

_logger = logging.getLogger(__name__)

_TUNNEL_TAGS = {"warp", "psiphon", "tor", "relay"}
_TUNNEL_PRIORITY = ("warp", "psiphon", "tor", "relay")


def _is_any_tunnel_tag(tag: str) -> bool:
    return tag in _TUNNEL_TAGS or tag.startswith("warp-")


def tunnel_family(outbound_tag: str) -> str:
    """Семейство туннеля по outboundTag (warp-native → warp и т.п.)."""
    if outbound_tag == "warp" or outbound_tag.startswith("warp-"):
        return "warp"
    if outbound_tag in _TUNNEL_TAGS:
        return outbound_tag
    return ""


def _is_global_rule(rule: dict) -> bool:
    return (not rule.get("inboundTag")
            and rule.get("port") == "0-65535")


def insert_before_catchall(rules: list, rule: dict) -> None:
    """Вставить routing rule перед catch-all и чужим Global.

    Xray: first-match. Catch-all должен быть последним.
    DNS, ads, private, bittorrent — ДО туннеля.
    Split-правило должно матчиться раньше чужого Global, иначе недостижимо.
    """
    own_global = _is_global_rule(rule)
    for i, r in enumerate(rules):
        if not _is_global_rule(r):
            continue
        tag = r.get("outboundTag", "")
        if own_global:
            # Global другого туннеля не является catch-all: вставляем перед
            # финальным catch-all (non-tunnel), как и раньше.
            barrier = not _is_any_tunnel_tag(tag)
        else:
            # Split обязан матчиться раньше любого чужого Global.
            barrier = True
        if barrier:
            rules.insert(i, rule)
            return
    rules.append(rule)


def _tunnel_stopped(tag: str) -> bool:
    if tag != "warp":
        return False
    from vwn.core import config

    return (config.vwn_conf_get("WARP_STOPPED") or "") == "1"


def normalize_tunnel_conflicts() -> str:
    """Оставить один Global-туннель (приоритет warp→psiphon→tor→relay).

    Возвращает семейство победителя ("" если Global нет).
    """
    import os

    from vwn.core import config
    from vwn.core.atomic import write_atomic
    from vwn.modules._outbound import _paths, read_cfg

    cfgs: list[tuple[str, dict]] = []
    for path in _paths():
        if not os.path.isfile(path):
            continue
        cfg = read_cfg(path)
        if cfg is not None:
            cfgs.append((path, cfg))
    candidates: set[str] = set()
    for tag in _TUNNEL_PRIORITY:
        if _tunnel_stopped(tag):
            continue
        if (config.vwn_conf_get(f"{tag.upper()}_TUNNEL_MODE") or "") == "Global":
            candidates.add(tag)
    for _, cfg in cfgs:
        for rule in (cfg.get("routing", {}) or {}).get("rules", []) or []:
            family = tunnel_family(rule.get("outboundTag", ""))
            if family and not _tunnel_stopped(family) and _is_global_rule(rule):
                candidates.add(family)
    winner = next((tag for tag in _TUNNEL_PRIORITY if tag in candidates), "")
    losers = candidates - {winner}
    if not losers:
        return winner
    for tag in _TUNNEL_PRIORITY:
        if tag not in losers:
            continue
        key = f"{tag.upper()}_TUNNEL_MODE"
        if (config.vwn_conf_get(key) or "") == "Global":
            config.vwn_conf_del(key)
            _logger.warning("конфликт Global-туннелей: сброшен %s", key)
            _err.print(
                f"туннели: конфликт Global — {key} сброшен "
                f"(приоритет: {' → '.join(_TUNNEL_PRIORITY)})")
    for path, cfg in cfgs:
        routing = cfg.get("routing")
        if not isinstance(routing, dict):
            continue
        rules = routing.get("rules", []) or []
        new_rules = [
            r for r in rules
            if not (_is_global_rule(r)
                    and tunnel_family(r.get("outboundTag", "")) in losers)
        ]
        if new_rules != rules:
            routing["rules"] = new_rules
            write_atomic(path, json.dumps(cfg, indent=2, ensure_ascii=False))
    return winner


def _match_tunnel_tag(outbound_tag: str, tag: str) -> bool:
    if tag == "warp":
        return outbound_tag.startswith("warp-") or outbound_tag == "warp"
    return outbound_tag == tag


def get_tunnel_mode(cfg: dict, tag: str) -> str:
    """Определить режим туннеля по конфигу Xray (dict).

    Global — правило с port="0-65535"; Split — правило с доменами;
    иначе OFF.
    """
    rules = (cfg.get("routing", {}) or {}).get("rules", []) or []
    for rule in rules:
        if not _match_tunnel_tag(rule.get("outboundTag", ""), tag):
            continue
        if rule.get("inboundTag"):
            continue
        if rule.get("port") == "0-65535":
            return "Global"
        if len(rule.get("domain", []) or []) > 0:
            return "Split"
        return "OFF"
    return "OFF"


def get_tunnel_mode_from_file(path: str, tag: str) -> str:
    try:
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (OSError, ValueError):
        return "OFF"
    return get_tunnel_mode(cfg, tag)


def get_tunnel_mode_current(tag: str) -> str:
    """Режим туннеля: первый существующий Xray-JSON или runtime/state."""
    import os

    from vwn.core import config, tunnel_state

    if config.core_name() != "mihomo":
        for name in config.XRAY_CONFIG_FILES:
            path = os.path.join(config.XRAY_DIR, name)
            if not os.path.isfile(path):
                continue
            try:
                with open(path, encoding="utf-8") as fh:
                    cfg = json.load(fh)
            except (OSError, ValueError):
                continue
            return get_tunnel_mode(cfg, tag)
    return get_tunnel_mode(tunnel_state.load_effective(), tag)


def render_tunnel_status(name: str, mode: str, active: bool, country: str = "",
                         method: str = "", stopped: bool = False) -> str:
    if stopped:
        state = C["yellow"] + "STOPPED" + C["reset"]
        if method:
            state += f" ({method})"
        if country:
            state += f" ({country})"
        return f"{name:10} : {state}"
    if not active:
        state = C["red"] + "OFF" + C["reset"]
    elif mode == "Global":
        state = C["green"] + "ACTIVE | Global" + C["reset"]
    elif mode == "Split":
        state = C["green"] + "ACTIVE | Split" + C["reset"]
    else:
        state = C["yellow"] + "ACTIVE | OFF" + C["reset"]
    if method:
        state = state.replace("ACTIVE", f"ACTIVE | {method}", 1)
    if country:
        state += f" ({country})"
    return f"{name:10} : {state}"


def service_active(service: str) -> bool:
    return shell.service_active(service)
