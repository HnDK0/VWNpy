"""Подменю логов."""

import os
from collections.abc import Callable

from vwn.core.color import console
from vwn.tui.helpers import confirm, menu_loop, run_cmd, run_task, wait_key


def _log_entries() -> list[tuple[str, list[str]]]:
    """Команды просмотра логов активного ядра (без shell-пайплайнов)."""
    from vwn.cores import registry
    entries: list[tuple[str, list[str]]] = []
    try:
        backend = registry.get_core()
    except Exception:  # меню не должно падать из-за реестра ядер
        backend = None
    if backend is not None:
        for svc in backend.services:
            entries.append((f"{svc} (journal)",
                            ["journalctl", "-u", svc, "-n", "50", "--no-pager"]))
        if backend.name == "xray":
            for title, path in (("Xray error.log", "/var/log/xray/error.log"),
                                ("Xray reality-error.log", "/var/log/xray/reality-error.log")):
                if os.path.isfile(path):
                    entries.append((title, ["tail", "-n", "50", path]))
    for title, path in (("Nginx error.log", "/var/log/nginx/error.log"),
                        ("Nginx access.log", "/var/log/nginx/access.log")):
        if os.path.isfile(path):
            entries.append((title, ["tail", "-n", "50", path]))
    entries.append(("Nginx (journal)",
                    ["journalctl", "-u", "nginx", "-n", "50", "--no-pager"]))
    return entries


def show_logs() -> None:
    entries = _log_entries()

    def _run(cmd: list[str]):
        def _do() -> None:
            run_cmd(cmd)
            wait_key()
        return _do

    menu_loop(lambda: [(name, _run(cmd)) for name, cmd in entries])


def manage_logs() -> None:
    from vwn.modules.logs import (clear, setup_logrotate, logrotate_status,
                                   setup_ssl_cron, remove_ssl_cron, ssl_cron_status,
                                   setup_clear_cron, remove_clear_cron, clear_cron_status)

    def render() -> None:
        lr = "активна" if logrotate_status() else "неактивна"
        sc = "активна" if ssl_cron_status() else "неактивна"
        cc = "активна" if clear_cron_status() else "неактивна"
        console.print("\n[bold]Логи[/]")
        console.print(f"  Логротация: {lr}")
        console.print(f"  Автообновление SSL: {sc}")
        console.print(f"  Автоочистка: {cc}")

    def clear_now() -> None:
        if not confirm("Очистить все логи сейчас?"):
            return
        r = run_task("Очистка логов", clear)
        if r:
            console.print(f"  Освобождено: {r['freed_kb']} КБ")
        wait_key()

    def action(title: str, fn):
        def _do() -> None:
            run_task(title, fn)
            wait_key()
        return _do

    def remove_ssl() -> None:
        if confirm("Удалить автообновление SSL?"):
            action("Удаление автообновления SSL", remove_ssl_cron)()

    def remove_clear() -> None:
        if confirm("Удалить автоочистку?"):
            action("Удаление автоочистки", remove_clear_cron)()

    def build() -> list[tuple[str, Callable[[], object]]]:
        return [
            ("Очистить все логи сейчас", clear_now),
            ("Настроить logrotate", action("Настройка logrotate", setup_logrotate)),
            ("Настроить автообновление SSL (acme.sh)",
             action("Настройка автообновления SSL", setup_ssl_cron)),
            ("Удалить автообновление SSL", remove_ssl),
            ("Настроить автоочистку (еженедельно)",
             action("Настройка автоочистки", setup_clear_cron)),
            ("Удалить автоочистку", remove_clear),
            ("Просмотр логов", show_logs),
        ]

    menu_loop(build, render)
