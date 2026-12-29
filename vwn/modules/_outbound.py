"""Shared helpers for adding/removing tunnel outbounds to xray configs."""

import json
import os

from vwn.core import config
from vwn.core.atomic import write_atomic


def read_cfg(path: str) -> "dict | None":
    """Прочитать JSON-конфиг; битый/отсутствующий — предупреждение и None."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        from vwn.core.color import _err
        _err.print(f"пропущен битый конфиг {path}: {exc}")
        return None
    return data if isinstance(data, dict) else None


def _active_paths() -> list[str]:
    """Существующие активные Xray-JSON (без .disabled); под mihomo — runtime."""
    if config.core_name() == "mihomo":
        from vwn.core import tunnel_state
        return [tunnel_state.runtime_path()]
    paths = [os.path.join(config.XRAY_DIR, p)
             for p in config.XRAY_CONFIG_FILES]
    return [p for p in paths if os.path.isfile(p)]


def _paths() -> list[str]:
    # Под mihomo (включая смешанные установки со старыми Xray-JSON) и при
    # отсутствии Xray-JSON модули пишут в runtime-проекцию.
    if config.core_name() == "mihomo":
        from vwn.core import tunnel_state
        return [tunnel_state.runtime_path()]
    paths: list[str] = []
    for name in config.XRAY_CONFIG_FILES:
        active = os.path.join(config.XRAY_DIR, name)
        disabled = active + ".disabled"
        if os.path.isfile(active):
            paths.append(active)
        if os.path.isfile(disabled):
            paths.append(disabled)
    if not paths:
        from vwn.core import tunnel_state
        return [tunnel_state.runtime_path()]
    return paths


def add_outbound(tag: str, protocol: str, port: int) -> None:
    if protocol == "socks":
        # Xray 26.12.22 удалил settings.servers у SOCKS; плоский settings
        # принимают и 26.10.31, и 26.12.22.
        settings = {"address": "127.0.0.1", "port": port}
    else:
        settings = {"servers": [{"address": "127.0.0.1", "port": port}]}
    outbound = {"tag": tag, "protocol": protocol, "settings": settings}
    for path in _paths():
        if not os.path.isfile(path):
            continue
        cfg = read_cfg(path)
        if cfg is None:
            continue
        obs = cfg.setdefault("outbounds", [])
        for i, o in enumerate(obs):
            if o.get("tag") == tag:
                obs[i] = outbound
                break
        else:
            obs.insert(-1, outbound)
        write_atomic(path, json.dumps(cfg, indent=2, ensure_ascii=False))
    from vwn.cores.refresh import after_xray_config_change
    after_xray_config_change()


def remove_outbound(tag: str) -> None:
    for path in _paths():
        if not os.path.isfile(path):
            continue
        cfg = read_cfg(path)
        if cfg is None:
            continue
        cfg["outbounds"] = [o for o in cfg.get("outbounds", [])
                            if o.get("tag") != tag]
        cfg.setdefault("routing", {}).setdefault("rules", [])
        cfg["routing"]["rules"] = [r for r in cfg["routing"]["rules"]
                                   if r.get("outboundTag") != tag]
        write_atomic(path, json.dumps(cfg, indent=2, ensure_ascii=False))
    from vwn.cores.refresh import after_xray_config_change
    after_xray_config_change()


def has_outbound(tag: str) -> bool:
    """Есть ли outbound с данным тегом в текущих конфигах/состоянии."""
    found_file = False
    for path in _paths():
        if not os.path.isfile(path):
            continue
        found_file = True
        cfg = read_cfg(path)
        if cfg is None:
            continue
        if any(o.get("tag") == tag for o in cfg.get("outbounds", []) or []):
            return True
    if found_file:
        return False
    from vwn.core import tunnel_state
    return any(o.get("tag") == tag
               for o in tunnel_state.load().get("outbounds", []) or [])


def is_installed(tag: str) -> bool:
    """Установлен ли туннель (файлы/бинарь/настройки или следы в состоянии)."""
    if tag == "tor":
        from vwn.modules import tor
        if os.path.isfile(tor.CONFIG):
            return True
        if any(os.path.isfile(p) for p in
               ("/usr/bin/tor", "/usr/sbin/tor", "/usr/local/bin/tor")):
            return True
    elif tag == "psiphon":
        from vwn.modules import psiphon
        if os.path.isfile(psiphon.BIN):
            return True
    elif tag == "relay":
        from vwn.modules import relay
        if os.path.isfile(relay.CONFIG):
            return True
    elif tag == "warp":
        if config.vwn_conf_get("WARP_METHOD"):
            return True
    if config.vwn_conf_get(f"{tag.upper()}_TUNNEL_MODE"):
        return True
    if tag == "warp":
        from vwn.modules.warp import WARP_TAGS
        return any(has_outbound(t) for t in WARP_TAGS.values()) or has_outbound("warp")
    return has_outbound(tag)
