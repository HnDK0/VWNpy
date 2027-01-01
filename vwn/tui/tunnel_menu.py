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
    from vwn.core import config as _cfg
    from vwn.core.atomic import write_atomic
    from vwn.modules._outbound import _paths, read_cfg
    from vwn.modules.tunnels import _match_tunnel_tag, tunnel_family
    if (tag == "warp" and mode in ("Global", "Split")
            and (_cfg.vwn_conf_get("WARP_STOPPED") or "") == "1"):
        raise RuntimeError(
            "WARP остановлен — сначала запустите WARP "
            "(«Остановить/Запустить WARP» или warp start)")
    actual_tag = _resolve_actual_tag(tag)
    if mode in ("Global", "Split"):
        _ensure_tunnel_outbound(tag, actual_tag)
    if mode == "Global":
        for other in ("warp", "psiphon", "tor", "relay"):
            if other != tag:
                _cfg.vwn_conf_del(f"{other.upper()}_TUNNEL_MODE")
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
                     if not (tunnel_family(r.get("outboundTag", "")) not in ("", tag)
                             and "inboundTag" not in r)]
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


def _ensure_warp_ready() -> bool:
    """Убедиться, что WARP установлен и слушает свой SOCKS-порт."""
    from vwn.core import shell
    from vwn.modules import psiphon, warp

    ws = warp.status()
    if not ws.get("method"):
        if not confirm("WARP не установлен. Установить WARP (native)?"):
            console.print("  WARP не установлен — установка Psiphon поверх WARP отменена",
                          style="red", markup=False)
            return False
        run_task("Установка WARP", lambda: warp.install("native"))
        if not warp.status().get("method"):
            console.print("  WARP не установлен после установки — отмена",
                          style="red", markup=False)
            return False
    elif ws.get("stopped"):
        if not confirm("WARP остановлен. Запустить WARP?"):
            console.print("  WARP остановлен — установка Psiphon поверх WARP отменена",
                          style="red", markup=False)
            return False
        run_task("Запуск WARP", warp.start)
        if (not warp.status().get("active", True)
                or warp.status().get("stopped")):
            console.print("  WARP не запустился — отмена",
                          style="red", markup=False)
            return False
    port = psiphon._warp_port()
    if not shell.port_listening(port):
        console.print(f"  WARP не слушает 127.0.0.1:{port} — установка Psiphon отменена",
                      style="red", markup=False)
        return False
    console.print(f"  WARP: {warp.status().get('method', '')}, порт {port}")
    return True


def manage_tunnel(name: str, svc: str, tag: str, has_install: bool = False,
                  has_configure: bool = False,
                  extra: dict[str, collections.abc.Callable[[], None]] | None = None) -> None:
    from vwn.modules.tunnels import get_tunnel_mode_current, render_tunnel_status

    def state() -> tuple[str, bool, str, str, bool]:
        mode = get_tunnel_mode_current(tag)
        active = False
        country = ""
        method = ""
        stopped = False
        if tag == "warp":
            from vwn.modules.warp import status as warp_st
            ws = warp_st()
            method = ws.get("method", "")
            stopped = bool(ws.get("stopped", False))
            active = bool(ws.get("active", bool(method))) and not stopped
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
        elif tag == "relay":
            from vwn.modules.relay import status as relay_st
            active = bool(relay_st().get("configured"))
        elif svc:
            from vwn.core import shell
            active = shell.service_active(svc)
        return mode, active, country, method, stopped

    def render() -> None:
        mode, active, country, method, stopped = state()
        console.print(f"\n[bold]{name}[/]")
        console.print(f"  Статус: {render_tunnel_status(name, mode, active, country, method, stopped=stopped)}")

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
            from vwn.modules.psiphon import PORT as PS_PORT, list_countries
            from vwn.modules.psiphon import change_country as ps_cc, install as ps_install
            with console.status("Получение списка стран…", spinner="dots"):
                countries = list_countries()
            country = pick_country(countries)
            console.print("  Режим туннеля:")
            console.print("    1. Plain  — прямое подключение к Psiphon")
            console.print("    2. Warp   — Psiphon поверх WARP")
            tm = input("> ").strip()
            tmode = "warp" if tm == "2" else "plain"
            if tmode == "warp" and not _ensure_warp_ready():
                wait_key()
                return
            run_task("Установка Psiphon", lambda: ps_install(country, tmode))
            ensure_working_country("Psiphon", countries, PS_PORT, ps_cc, country, timeout=60)
        elif tag == "tor":
            from vwn.modules.tor import PORT as TOR_PORT, list_countries
            from vwn.modules.tor import change_country as tor_cc, install as tor_install
            with console.status("Получение списка стран…", spinner="dots"):
                countries = list_countries()
            country = pick_country(countries)
            run_task("Установка Tor", lambda: tor_install(country))
            ensure_working_country("Tor", countries, TOR_PORT, tor_cc, country, timeout=60)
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
        elif tag == "relay":
            from vwn.modules.relay import remove as relay_remove
            run_task("Удаление Relay", relay_remove)
        wait_key()

    def configure_action() -> None:
        try:
            console.print("  URL релея (vless:// vmess:// trojan:// socks5://):")
            url = input("> ").strip()
            if url:
                from vwn.modules import relay as relay_mod
                if (os.path.isfile(relay_mod.CONFIG)
                        or relay_mod.status().get("configured")):
                    if not confirm("Relay уже настроен. Перезаписать relay.json?"):
                        wait_key()
                        return
                run_task("Настройка релея", lambda: relay_mod.configure(url))
            wait_key()
        except Exception as exc:  # ошибка не должна выходить из меню
            console.print(f"  Ошибка: {exc}", style="red", markup=False)
            wait_key()

    def set_mode(mode: str):
        def _do() -> None:
            try:
                _switch_tunnel_mode(tag, mode)
            except Exception as exc:  # показать ошибку, остаться в меню
                console.print(f"  Ошибка: {exc}", style="red", markup=False)
            wait_key()
        return _do

    def _safe(action: Callable[[], object]) -> Callable[[], None]:
        def _do() -> None:
            try:
                action()
            except Exception as exc:  # ошибки не должны выходить из меню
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
            items.append(("Установить", _safe(install_action)))
            items.append(("Удалить", _safe(remove_action)))
        if has_configure:
            items.append(("Настроить", configure_action))
        if tag == "relay":
            items.append(("Удалить", _safe(remove_action)))
        items.append(("Глобальный режим", set_mode("Global")))
        items.append(("Раздельный режим", set_mode("Split")))
        items.append(("Выключить", set_mode("OFF")))
        if extra:
            def _with_wait(fn):
                def _do() -> None:
                    try:
                        fn()
                    except Exception as exc:  # ошибка не выходит из меню
                        console.print(f"  Ошибка: {exc}",
                                      style="red", markup=False)
                    wait_key()
                return _do
            for label, fn in extra.items():
                items.append((label, _with_wait(fn)))
        if svc:
            items.append(("Перезапустить", restart_action))
            items.append(("Показать логи", logs_action))
        return items

    menu_loop(build, render)
