"""Shared domain list helpers for tunnel Split-routing."""
import json
import os
from vwn.core import config
from vwn.core.atomic import write_atomic
from vwn.core.color import _err
from vwn.core.validate import validate_domain

from vwn.modules._outbound import _paths


def _file(tag: str) -> str:
    return os.path.join(config.XRAY_DIR, f"{tag}_domains.txt")


def list_domains(tag: str) -> list[str]:
    p = _file(tag)
    if not os.path.isfile(p):
        return []
    with open(p, encoding="utf-8") as f:
        return [l.strip() for l in f if l.strip()]


def _has_outbound(tag: str) -> bool:
    for path in _paths():
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                cfg = json.load(f)
        except (OSError, ValueError):
            continue
        if any(o.get("tag") == tag for o in cfg.get("outbounds", []) or []):
            return True
    return False


def add_domain(tag: str, domain: str, routing_tag: str | None = None) -> bool:
    """Добавить домен в список. Возвращает False если туннель в Global/не установлен."""
    from vwn.modules.tunnels import get_tunnel_mode

    validate_domain(domain)
    rt = routing_tag or tag
    for path in _paths():
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                cfg = json.load(f)
        except (OSError, ValueError):
            continue
        if get_tunnel_mode(cfg, rt) == "Global":
            _err.print(f"_domains: туннель {tag} в режиме Global — домен не добавлен")
            return False
    if not _has_outbound(rt):
        _err.print(f"_domains: outbound {rt} не найден — домен не добавлен")
        return False
    p = _file(tag)
    lines = sorted(set(list_domains(tag) + [domain]))
    write_atomic(p, "\n".join(lines) + "\n")
    _apply(tag, routing_tag)
    return True


def remove_domain(tag: str, index: int, routing_tag: str | None = None) -> None:
    p = _file(tag)
    if not os.path.isfile(p):
        return
    with open(p, encoding="utf-8") as f:
        lines = [l.strip() for l in f if l.strip()]
    if 0 <= index < len(lines):
        lines.pop(index)
        write_atomic(p, "\n".join(lines) + "\n" if lines else "")
        _apply(tag, routing_tag)


def remove_file(tag: str) -> None:
    p = _file(tag)
    if os.path.isfile(p):
        os.remove(p)


def _is_global(rules: list, tag: str) -> bool:
    """Проверить, есть ли Global rule для tag (port: 0-65535)."""
    for r in rules:
        if (r.get("outboundTag") == tag
                and not r.get("inboundTag")
                and r.get("port") == "0-65535"):
            return True
    return False


def _apply(tag: str, routing_tag: str | None = None) -> bool:
    from vwn.modules.tunnels import get_tunnel_mode, insert_before_catchall

    domains = list_domains(tag)
    rt = routing_tag or tag
    if not domains and config.vwn_conf_get(f"{tag.upper()}_TUNNEL_MODE") == "Split":
        config.vwn_conf_del(f"{tag.upper()}_TUNNEL_MODE")
    has_outbound = False
    global_blocked = False
    for path in _paths():
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                cfg = json.load(f)
        except (OSError, ValueError):
            continue
        if not any(o.get("tag") == rt for o in cfg.get("outbounds", []) or []):
            continue
        has_outbound = True
        if get_tunnel_mode(cfg, rt) == "Global":
            global_blocked = True
            continue
        routing = cfg.get("routing")
        if not isinstance(routing, dict):
            routing = {}
            cfg["routing"] = routing
        rules = routing.setdefault("rules", [])
        if not domains:
            # Удаляем только Split routing rule, outbound оставляем
            new_rules = [
                r for r in rules
                if not (r.get("outboundTag") == rt
                        and not r.get("inboundTag")
                        and "domain" in r)]
            changed = new_rules != rules
            rules = new_rules
            routing["rules"] = rules
        else:
            domains_json = [f"domain:{d}" for d in domains]
            updated = False
            changed = False
            for r in rules:
                if (r.get("outboundTag") == rt
                        and not r.get("inboundTag")
                        and r.get("port") != "0-65535"):
                    if r.get("domain") != domains_json or "port" in r:
                        r["domain"] = domains_json
                        r.pop("port", None)
                        changed = True
                    updated = True
            if not updated:
                insert_before_catchall(
                    rules, {"type": "field", "domain": domains_json, "outboundTag": rt})
                changed = True
        if changed:
            write_atomic(path, json.dumps(cfg, indent=2, ensure_ascii=False))
    if domains and has_outbound and not global_blocked:
        config.vwn_conf_set(f"{tag.upper()}_TUNNEL_MODE", "Split")
    if not has_outbound:
        _err.print(f"_domains: outbound {rt} не найден — правило не обновлено")
    from vwn.core import tunnel_state
    tunnel_state.sync()
    from vwn.cores.refresh import apply_tunnel_change
    apply_tunnel_change()
    return has_outbound
