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
    validate_domain(domain)
    rt = routing_tag or tag
    rules: list = []
    for path in _paths():
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                cfg = json.load(f)
        except (OSError, ValueError):
            continue
        rules.extend(cfg.get("routing", {}).get("rules", []))
    if _is_global(rules, rt):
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
    from vwn.modules.tunnels import insert_before_catchall

    domains = list_domains(tag)
    rt = routing_tag or tag
    has_outbound = False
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
        rules = cfg.setdefault("routing", {}).setdefault("rules", [])
        if _is_global(rules, rt):
            continue
        if not domains:
            # Удаляем только Split routing rule, outbound оставляем
            cfg["routing"]["rules"] = [
                r for r in rules
                if not (r.get("outboundTag") == rt
                        and not r.get("inboundTag")
                        and "domain" in r)]
        else:
            domains_json = [f"domain:{d}" for d in domains]
            updated = False
            for r in rules:
                if (r.get("outboundTag") == rt
                        and not r.get("inboundTag")
                        and r.get("port") != "0-65535"):
                    r["domain"] = domains_json
                    r.pop("port", None)
                    updated = True
            if not updated:
                insert_before_catchall(
                    rules, {"type": "field", "domain": domains_json, "outboundTag": rt})
        write_atomic(path, json.dumps(cfg, indent=2, ensure_ascii=False))
    if not has_outbound:
        _err.print(f"_domains: outbound {rt} не найден — правило не обновлено")
    from vwn.core import tunnel_state
    tunnel_state.sync()
    from vwn.cores.refresh import apply_tunnel_change
    apply_tunnel_change()
    return has_outbound
