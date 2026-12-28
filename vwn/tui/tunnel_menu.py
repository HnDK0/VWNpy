"""Подменю туннелей (WARP, Psiphon, Tor, Relay)."""

import collections.abc
import json
import os
from collections.abc import Callable

from vwn.core import config
from vwn.core.color import console
from vwn.modules.tunnels import _is_any_tunnel_tag, insert_before_catchall
from vwn.tui.helpers import (confirm, ensure_working_country, menu_loop, pick_country,
                             run_cmd, run_task, wait_key)


def _ensure_tunnel_outbound(tag: str, actual_tag: str) -> None:
    from vwn.modules import _outbound
    if _outbound.has_outbound(actual_tag):
        return
    if not _outbound.is_installed(tag):
        raise RuntimeError(f"Туннель {tag} не установлен — сначала установите его")
    if tag == "warp":
        from vwn.modules.warp import reapply_warp
        reapply_warp()
    elif tag == "psiphon":
        from vwn.modules.psiphon import reapply_routing
        reapply_routing()
    elif tag == "tor":
        from vwn.modules.tor import reapply_routing
        reapply_routing()
    elif tag == "relay":
        from vwn.modules.relay import reapply_routing
        reapply_routing()
    if not _outbound.has_outbound(actual_tag):
        raise RuntimeError(
            f"Не удалось создать outbound для {tag}: туннель не установлен или конфиг повреждён")


def _switch_tunnel_mode(tag: str, mode: str) -> str:
    from vwn.core.atomic import write_atomic
    from vwn.modules._outbound import _paths, read_cfg
    from vwn.modules.tunnels import _match_tunnel_tag
    actual_tag = _resolve_actual_tag(tag)
    if mode in ("Global", "Split"):
        _ensure_tunnel_outbound(tag, actual_tag)
    paths = [p for p in _paths() if os.path.isfile(p)]
    if not paths:
        return tag
    for path in paths:
        cfg = read_cfg(path)
        if cfg is None:
            continue
        rules = cfg.setdefault("routing", {}).setdefault("rules", [])
        rules = [r for r in rules if not (_match_tunnel_tag(r.get("outboundTag", ""), tag) and "inboundTag" not in r)]
        if mode == "Global":
            rules = [r for r in rules
                     if not (_is_any_tunnel_tag(r.get("outboundTag", ""))
                             and r.get("port") == "0-65535")]
            insert_before_catchall(rules, {"type": "field", "port": "0-65535", "outboundTag": actual_tag})
        elif mode == "Split":
            from vwn.modules._domains import list_domains
            domains = list_domains(tag)
            if not domains:
                domains = ["whoer.net"]
            domains_json = [f"domain:{d}" for d in domains]
            insert_before_catchall(rules, {"type": "field", "domain": domains_json, "outboundTag": actual_tag})
        cfg["routing"]["rules"] = rules
        write_atomic(path, json.dumps(cfg, indent=2, ensure_ascii=False))
    from vwn.core import config as _cfg
    conf_key = f"{tag.upper()}_TUNNEL_MODE"
    if mode != "OFF":
        _cfg.vwn_conf_set(conf_key, mode)
    else:
        _cfg.vwn_conf_del(conf_key)
    from vwn.cores.refresh import after_xray_config_change, restart_active_services
    if not after_xray_config_change():
        restart_active_services()
    # имена конфигов/прокси в подписках содержат суффикс режимов туннелей
    from vwn.modules.sub import rebuild_all_sub_files
    rebuild_all_sub_files()
    return actual_tag


def _resolve_actual_tag(tag: str) -> str:
    """Определить реальный outbound tag для туннеля.

    Для warp: читаем WARP_METHOD из vwn.conf и резолвим через _tag_for_method().
    Для остальных: tag используется напрямую.
    """
    if tag == "warp":
        from vwn.modules.warp import _tag_for_method
        method = config.vwn_conf_get("WARP_METHOD") or ""
        if method:
            return _tag_for_method(method)
    return tag


def manage_tunnel(name: str, svc: str, tag: str, has_install: bool = False,
                  has_configure: bool = False,
                  extra: dict[str, collections.abc.Callable[[], None]] | None = None) -> None:
    from vwn.modules.tunnels import get_tunnel_mode_current, render_tunnel_status

    def state() -> tuple[str, bool, str, str]:
        mode = get_tunnel_mode_current(tag)
        active = False
        country = ""
        method = ""
        if tag == "warp":
            from vwn.modules.warp import status as warp_st
            ws = warp_st()
            active = bool(ws["method"])
            method = ws.get("method", "")
        elif tag == "psiphon":
            from vwn.modules.psiphon import status as ps_st
            ps = ps_st()
            active = ps["active"]
            country = ps.get("country", "")
        elif tag == "tor":
            from vwn.modules.tor import status as tor_st
            ts = tor_st()
            active = ts["active"]
            country = ts.get("country", "")
        elif svc:
            from vwn.core import shell
            active = shell.service_active(svc)
        return mode, active, country, method

    def render() -> None:
        mode, active, country, method = state()
        console.print(f"\n[bold]{name}[/]")
        console.print(f"  Статус: {render_tunnel_status(name, mode, active, country, method)}")

    def install_action() -> None:
        if tag == "warp":
            console.print("  Выберите метод:")
            console.print("    1. native (wgcf→WireGuard, ~0 MB)")
            console.print("    2. amnezia (AmneziaWG, ~20 MB)")
            console.print("    3. warp-svc (legacy, ~200 MB)")
            m = input("> ").strip()
            selected = {"1": "native", "2": "amnezia", "3": "warp-svc"}.get(m, "native")
            from vwn.modules.warp import install as warp_install
            run_task("Установка WARP", lambda: warp_install(selected))
        elif tag == "psiphon":
            from vwn.modules.psiphon import COUNTRIES as PS_COUNTRIES, PORT as PS_PORT
            from vwn.modules.psiphon import change_country as ps_cc, install as ps_install
            country = pick_country(PS_COUNTRIES)
            console.print("  Режим туннеля:")
            console.print("    1. Plain  — прямое подключение к Psiphon")
            console.print("    2. Warp   — Psiphon поверх WARP")
            tm = input("> ").strip()
            tmode = "warp" if tm == "2" else "plain"
            run_task("Установка Psiphon", lambda: ps_install(country, tmode))
            ensure_working_country("Psiphon", PS_COUNTRIES, PS_PORT, ps_cc, country, timeout=60)
        elif tag == "tor":
            from vwn.modules.tor import COUNTRIES as TOR_COUNTRIES, PORT as TOR_PORT
            from vwn.modules.tor import change_country as tor_cc, install as tor_install
            country = pick_country(TOR_COUNTRIES)
            run_task("Установка Tor", lambda: tor_install(country))
            ensure_working_country("Tor", TOR_COUNTRIES, TOR_PORT, tor_cc, country, timeout=60)
        wait_key()

    def remove_action() -> None:
        if not confirm(f"Удалить {name}?"):
            return
        if tag == "warp":
            from vwn.modules.warp import remove as warp_remove
            run_task("Удаление WARP", warp_remove)
        elif tag == "psiphon":
            from vwn.modules.psiphon import remove as ps_remove
            run_task("Удаление Psiphon", ps_remove)
        elif tag == "tor":
            from vwn.modules.tor import remove as tor_remove
            run_task("Удаление Tor", tor_remove)
        wait_key()

    def configure_action() -> None:
        console.print("  URL релея (vless:// vmess:// trojan:// socks5://):")
        url = input("> ").strip()
        if url:
            from vwn.modules.relay import configure as relay_cfg
            run_task("Настройка релея", lambda: relay_cfg(url))
            wait_key()

    def set_mode(mode: str):
        def _do() -> None:
            try:
                _switch_tunnel_mode(tag, mode)
            except Exception as exc:  # показать ошибку, остаться в меню
                console.print(f"  Ошибка: {exc}", style="red", markup=False)
            wait_key()
        return _do

    def restart_action() -> None:
        run_cmd(["systemctl", "restart", svc])
        wait_key()

    def logs_action() -> None:
        if svc == "psiphon.service":
            log = "/var/log/psiphon/psiphon.log"
            if os.path.isfile(log):
                run_cmd(["tail", "-n", "50", log])
            else:
                run_cmd(["journalctl", "-u", svc, "-n", "50", "--no-pager"])
        else:
            run_cmd(["journalctl", "-u", svc, "-n", "50", "--no-pager"])
        wait_key()

    def build() -> list[tuple[str, Callable[[], object]]]:
        items: list[tuple[str, Callable[[], object]]] = []
        if has_install:
            items.append(("Установить", install_action))
            items.append(("Удалить", remove_action))
        if has_configure:
            items.append(("Настроить", configure_action))
        items.append(("Глобальный режим", set_mode("Global")))
        items.append(("Раздельный режим", set_mode("Split")))
        items.append(("Выключить", set_mode("OFF")))
        if extra:
            def _with_wait(fn):
                def _do() -> None:
                    fn()
                    wait_key()
                return _do
            for label, fn in extra.items():
                items.append((label, _with_wait(fn)))
        if svc:
            items.append(("Перезапустить", restart_action))
            items.append(("Показать логи", logs_action))
        return items

    menu_loop(build, render)
