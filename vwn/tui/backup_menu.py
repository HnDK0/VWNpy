"""Подменю бэкапов."""

import os
from collections.abc import Callable

from vwn.core.color import console
from vwn.tui.helpers import ask_index, confirm, menu_loop, wait_key


def _list_with_sizes() -> list[tuple[str, int]]:
    from vwn.modules import backup
    out: list[tuple[str, int]] = []
    for fname in backup.list_backups():
        try:
            size = os.path.getsize(os.path.join(backup.BACKUP_DIR, fname)) // 1024
        except OSError:
            size = 0
        out.append((fname, size))
    return out


def manage_backup() -> None:
    from vwn.modules import backup

    def render() -> None:
        paths = backup.expand_paths()
        files = backup.list_backups()
        console.print("\n[bold]Бэкап / Восстановление[/]")
        console.print(f"  Директория: {backup.BACKUP_DIR}")
        console.print(f"  Бэкапов:    {len(files)}  |  Компонентов: {len(paths)}")

    def create() -> None:
        ok, res = backup.create_backup()
        if ok:
            try:
                size = os.path.getsize(res) // 1024
            except OSError:
                size = 0
            console.print(f"[bright_green]Бэкап: {os.path.basename(res)} ({size} KB)[/]")
        else:
            console.print(f"  {res}", style="red", markup=False)
        wait_key()

    def show_list() -> None:
        files = _list_with_sizes()
        if not files:
            console.print("  [yellow]Нет бэкапов[/]")
        else:
            for i, (fname, size) in enumerate(files, 1):
                console.print(f"  {i}. {fname}  ({size} KB)")
        wait_key()

    def pick_backup(title: str) -> "str | None":
        files = _list_with_sizes()
        if not files:
            console.print("  [yellow]Нет бэкапов[/]")
            wait_key()
            return None
        for i, (fname, size) in enumerate(files, 1):
            console.print(f"  {i}. {fname}  ({size} KB)")
        n = ask_index(title, len(files))
        if n is None:
            return None
        return files[n - 1][0]

    def restore() -> None:
        fname = pick_backup("Номер бэкапа")
        if fname is None:
            return
        if not confirm(f"Восстановить {fname}?"):
            return
        ok, msg = backup.restore_backup(fname)
        console.print(f"  {msg}", style="bright_green" if ok else "red", markup=False)
        wait_key()

    def delete() -> None:
        fname = pick_backup("Номер бэкапа")
        if fname is None:
            return
        if not confirm(f"Удалить {fname}?"):
            return
        if backup.delete_backup(fname):
            console.print("  [bright_green]Удалён[/]")
        else:
            console.print("  [red]Не удалось удалить[/]")
        wait_key()

    def build() -> list[tuple[str, Callable[[], object]]]:
        return [
            ("Создать бэкап", create),
            ("Список бэкапов", show_list),
            ("Восстановить", restore),
            ("Удалить бэкап", delete),
        ]

    menu_loop(build, render)
