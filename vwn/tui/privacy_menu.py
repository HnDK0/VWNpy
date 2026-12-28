"""Подменю приватности."""

from collections.abc import Callable

from vwn.core.color import console
from vwn.tui.helpers import confirm, menu_loop, run_task, wait_key


def manage_privacy() -> None:
    from vwn.modules.privacy import status, enable, disable, shred

    def render() -> None:
        s = status()
        console.print("\n[bold]Приватность[/]")
        console.print(f"  Режим: {'[bright_green]ВКЛ[/]' if s['enabled'] else '[red]ВЫКЛ[/]'} (компонентов: {s['score']}/4)")

    def enable_action() -> None:
        if not confirm("Включить приватность? Логи будут уничтожены"):
            return
        run_task("Включение приватности", enable)
        wait_key()

    def disable_action() -> None:
        run_task("Выключение приватности", disable)
        wait_key()

    def shred_action() -> None:
        if not confirm("Уничтожить логи сейчас?"):
            return
        run_task("Уничтожение логов", shred)
        wait_key()

    def build() -> list[tuple[str, Callable[[], object]]]:
        return [
            ("Включить (откл. логи, tmpfs, shred)", enable_action),
            ("Выключить (восстановить логи)", disable_action),
            ("Уничтожить логи сейчас", shred_action),
        ]

    menu_loop(build, render)
