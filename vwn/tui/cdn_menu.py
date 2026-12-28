"""Подменю CDN."""

from collections.abc import Callable

from vwn.core import config
from vwn.core.color import console
from vwn.tui.helpers import (ask_index, confirm, edit_list_in_editor, menu_loop,
                             run_task, wait_key)


def _conf_int(key: str, default: int) -> int:
    """Прочитать число из vwn.conf; при мусоре вернуть default (меню не падает)."""
    try:
        v = int(str(config.vwn_conf_get(key) or "").strip())
        return v if v > 0 else default
    except ValueError:
        return default


def _cdn_menu_scanner_settings() -> None:
    items = [
        ("CDN_AUTOSCAN_COUNT", "Выборка (кол-во IP)", 200, 1, 100000),
        ("CDN_SCAN_PARALLEL", "Воркеры", 40, 1, 100000),
        ("CDN_SCAN_TIMEOUT", "Таймаут (сек)", 3, 1, 100000),
        ("CDN_TOP_COUNT", "Показывать IP XHTTP/WS", 1, 1, 10),
    ]
    vals = {key: str(_conf_int(key, default)) for key, _, default, _, _ in items}

    def render() -> None:
        console.print("\n[bold]Настройки сканера[/]")

    def change(key: str, label: str, lo: int, hi: int):
        def _do() -> None:
            new_v = input(f"  {label} [{vals[key]}]: ").strip()
            if not new_v:
                return
            if not (new_v.isdigit() and lo <= int(new_v) <= hi):
                console.print(f"  [red]Нужно целое число от {lo} до {hi}[/]")
                return
            config.vwn_conf_set(key, str(int(new_v)))
            vals[key] = str(int(new_v))
            console.print("  [bright_green]Сохранено[/]")
        return _do

    def build() -> list[tuple[str, Callable[[], object]]]:
        return [(f"{label}: {vals[key]}", change(key, label, lo, hi))
                for key, label, _, lo, hi in items]

    menu_loop(build, render)


def manage_cdn() -> None:
    from vwn.modules.cdn import (status, set_mode, scan,
                                  find_best, apply_ip, ping,
                                  blacklist_add, blacklist_list, blacklist_clear,
                                  domains_list, domains_add, domains_remove,
                                  init_sources, install_watcher, remove_watcher)
    init_sources()

    def render() -> None:
        s = status()
        mode_str = s["mode"]
        ip_str = s["ip"] or "нет"
        ping_str = f" ({s['ping_ms']}ms)" if s["ping_ms"] else ""
        w_str = "[bright_green]вкл[/]" if s["watcher"] else "[red]выкл[/]"
        cnt = _conf_int("CDN_AUTOSCAN_COUNT", 200)
        wk = _conf_int("CDN_SCAN_PARALLEL", 40)
        to = _conf_int("CDN_SCAN_TIMEOUT", 3)
        top = _conf_int("CDN_TOP_COUNT", 1)
        console.print("\n[bold]CDN[/]")
        console.print(f"  Режим: {mode_str}  |  Активный IP: {ip_str}{ping_str}")
        console.print(f"  Вотчер: {w_str}  |  Кэш: {s['found_count']} IP  |  Скан: {cnt}×{wk}w/{to}s  |  top={top}")

    def off() -> None:
        if not confirm("Выключить CDN (основной домен)?"):
            return
        run_task("CDN выкл", lambda: set_mode("off"))
        wait_key()

    def manual() -> None:
        ip = input("  IP или домен: ").strip()
        if ip:
            def _apply() -> bool:
                set_mode("manual")
                return apply_ip(ip)
            run_task("Применить ручной", _apply)
            wait_key()

    def auto_resolve() -> None:
        run_task("Авто-резолв", lambda: set_mode("auto_resolve"))
        wait_key()

    def auto_scan() -> None:
        run_task("Авто-сканер", lambda: set_mode("auto_scan"))
        wait_key()

    def scan_now() -> None:
        run_task("Сканирование", lambda: scan(foreground=True) == 0)
        wait_key()

    def best_from_cache() -> None:
        ip = find_best((config.vwn_conf_get("CDN_MODE") or ""))
        if ip:
            run_task("Применить лучший", lambda: apply_ip(ip))
        else:
            console.print("  [yellow]Нет кандидатов[/]")
        wait_key()

    def add_domain() -> None:
        d = input("  Домен: ").strip()
        if d:
            run_task("Добавление домена", lambda: domains_add(d))
            wait_key()

    def remove_domain() -> None:
        doms = domains_list()
        if not doms:
            console.print("  [yellow]Нет доменов[/]")
            wait_key()
            return
        for i, d in enumerate(doms, 1):
            console.print(f"  {i}. {d}")
        n = ask_index("Номер домена", len(doms))
        if n is None:
            return
        run_task("Удаление домена", lambda: domains_remove(n - 1))
        wait_key()

    def edit_domains() -> None:
        from vwn.modules.cdn import DOMAINS_FILE
        edit_list_in_editor(DOMAINS_FILE)
        wait_key()

    def blacklist_current() -> None:
        ip = status()["ip"]
        if not ip:
            console.print("  [yellow]Нет активного IP[/]")
            wait_key()
            return
        run_task("Чёрный список", lambda: blacklist_add(ip))
        best = find_best((config.vwn_conf_get("CDN_MODE") or ""), ip)
        if best:
            run_task("Применение нового IP", lambda: apply_ip(best))
        else:
            console.print("  [yellow]Нет доступных IP для замены[/]")
        wait_key()

    def blacklist_show() -> None:
        bl = blacklist_list()
        if not bl:
            console.print("  [yellow]Пусто[/]")
            wait_key()
            return
        for ip in bl:
            console.print(f"  {ip}")
        if confirm("Очистить чёрный список?"):
            blacklist_clear()
            console.print("  [bright_green]Очищен[/]")
        wait_key()

    def toggle_watcher() -> None:
        if status()["watcher"]:
            run_task("Удаление вотчера", remove_watcher)
        else:
            run_task("Установка вотчера", install_watcher)
        wait_key()

    def check_ip() -> None:
        ip = input("  IP для проверки: ").strip()
        if not ip:
            return
        ms = ping(ip)
        if ms < 9999:
            console.print(f"  [bright_green]ДОСТУПЕН[/] ({ms}ms)")
        else:
            console.print("  [red]Недоступен[/]")
        wait_key()

    def edit_ips() -> None:
        from vwn.modules.cdn import IPS_FILE
        edit_list_in_editor(IPS_FILE)
        wait_key()

    def edit_found() -> None:
        from vwn.modules.cdn import FOUND_FILE
        edit_list_in_editor(FOUND_FILE)
        wait_key()

    def build() -> list[tuple[str, Callable[[], object]]]:
        return [
            ("Выключить (основной домен)", off),
            ("Ручной (фикс. IP/домен)", manual),
            ("Авто — резолв доменов", auto_resolve),
            ("Авто — сканер (кэш)", auto_scan),
            ("Сканировать новые IP", scan_now),
            ("Выбрать лучший из кэша", best_from_cache),
            ("Добавить домен в список", add_domain),
            ("Удалить домен из списка", remove_domain),
            ("Редактировать список доменов", edit_domains),
            ("Заблокировать текущий IP", blacklist_current),
            ("Показать/очистить чёрный список", blacklist_show),
            ("Установить/удалить вотчер", toggle_watcher),
            ("Проверить IP", check_ip),
            ("Настройки сканера", _cdn_menu_scanner_settings),
            ("Редактировать список IP (cdn_ips.txt)", edit_ips),
            ("Редактировать кэш сканера (cdn_found.txt)", edit_found),
        ]

    menu_loop(build, render)
