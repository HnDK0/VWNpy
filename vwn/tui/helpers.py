"""Общие хелперы для TUI-меню (форматеры, ввод, исполнение, утилиты)."""

import datetime
import os
import re
import shlex
import subprocess
from collections.abc import Callable
from pathlib import Path

from vwn.core import config, shell
from vwn.core.color import console


def b(success: bool, text: str = "") -> str:
    mark = "[bright_green]✓[/]" if success else "[red]✗[/]"
    return f"{mark} {text}"


def core_unit(suffix: str) -> str:
    """Юнит активного ядра по суффиксу: reality/grpc/xhttp/ws."""
    from vwn.cores import registry
    try:
        services = registry.get_core().services
    except Exception:  # меню не должно падать из-за реестра ядер
        return f"xray-{suffix}"
    for svc in services:
        if svc.endswith(f"-{suffix}"):
            return svc
    return f"xray-{suffix}"


_CERT_CACHE: "tuple[tuple, str] | None" = None


def cert_days() -> str:
    global _CERT_CACHE
    cert = os.path.join(config.CERT_DIR, "cert.pem")
    try:
        st = os.stat(cert)
    except OSError:
        return "[red]MISSING[/]"
    key = (cert, st.st_ino, st.st_mtime_ns, st.st_size)
    if _CERT_CACHE is not None and _CERT_CACHE[0] == key:
        return _CERT_CACHE[1]
    try:
        r = subprocess.run(["openssl", "x509", "-in", cert, "-noout",
                            "-enddate"], capture_output=True, text=True, timeout=3)
        if r.returncode != 0:
            result = "[red]ERR[/]"
        else:
            end_date = r.stdout.strip().replace("notAfter=", "")
            # notAfter всегда в GMT/UTC.
            expire = datetime.datetime.strptime(
                end_date, "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=datetime.timezone.utc)
            days = (expire - datetime.datetime.now(datetime.timezone.utc)).days
            if days < 0:
                result = f"[red]EXPIRED ({-days}d ago)[/]"
            elif days < 15:
                result = f"[red]{days}d[/]"
            else:
                result = f"[bright_green]OK ({days}d)[/]"
    except (OSError, ValueError, subprocess.SubprocessError):
        result = "[yellow]?[/]"
    _CERT_CACHE = (key, result)
    return result


def sub_status() -> str:
    from vwn.modules.sub import SUB_DIR
    if not os.path.isdir(SUB_DIR):
        return "[red]НЕТ ПОДП[/]"
    bases = {os.path.splitext(f)[0] for f in os.listdir(SUB_DIR)
             if f.endswith((".txt", ".yaml"))}
    return f"[bright_green]{len(bases)} подп[/]" if bases else "[yellow]0 подп[/]"


def onoff(active: bool) -> str:
    return "[bright_green]ON[/]" if active else "[red]OFF[/]"


def confirm(text: str) -> bool:
    """Единое подтверждение (y/N): да только на y/yes."""
    try:
        return input(f"  {text} (y/N): ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def wait_key() -> None:
    input("\nНажмите Enter для продолжения...")


def menu_loop(build: Callable[[], list[tuple[str, Callable[[], object]]]],
              render: Callable[[], object] | None = None) -> None:
    """Единый цикл подменю: build() -> [(label, action)], 0 — назад.

    render() печатает текущий статус перед списком. Неверный (в т.ч. пустой)
    ввод: сообщение и пауза, меню остаётся.
    """
    while True:
        if render is not None:
            render()
        items = build()
        for i, (label, _) in enumerate(items, 1):
            console.print(f"  {i}. {label}")
        console.print("  0. Назад")
        val = input("> ").strip()
        if val == "0":
            return
        if not val.isdigit() or not (1 <= int(val) <= len(items)):
            console.print("  [red]Неверный пункт[/]")
            wait_key()
            continue
        items[int(val) - 1][1]()


def ask_list(title: str, choices: list[str]) -> "str | None":
    """Выбор из списка: нумерация с 1, 0 — отмена (None)."""
    console.print(f"\n[bold]{title}[/]")
    for i, c in enumerate(choices, 1):
        console.print(f"  {i}. {c}")
    console.print("  0. Отмена")
    while True:
        val = input("> ").strip()
        if val == "0":
            return None
        if val.isdigit() and 1 <= int(val) <= len(choices):
            return choices[int(val) - 1]
        console.print("  [red]Неверный пункт[/]")


def ask_index(title: str, count: int) -> "int | None":
    """Номер из 1..count; 0 — отмена (None), неверный ввод переспрашивается."""
    while True:
        val = input(f"  {title} (1-{count}, 0 — отмена): ").strip()
        if val == "0":
            return None
        if val.isdigit() and 1 <= int(val) <= count:
            return int(val)
        console.print(f"  [red]Неверный номер: нужно 1-{count} (0 — отмена)[/]")


def run_task(title: str, fn):
    """Выполнить fn с индикацией >>> / DONE / FAIL (вывод без rich-разметки)."""
    console.print(f">>> {title}", style="yellow", markup=False)
    try:
        result = fn()
    except subprocess.CalledProcessError as e:
        detail = e.stderr or e.output or ""
        if isinstance(detail, bytes):
            detail = detail.decode(errors="replace")
        msg = f"FAIL {title}: {e}"
        if detail:
            msg += f"\n{str(detail).strip()[:500]}"
        console.print(msg, style="red", markup=False)
        return None
    except Exception as e:  # ошибка действия не должна ронять TUI
        console.print(f"FAIL {title}: ошибка — {e}", style="red", markup=False)
        return None
    if result is False:
        console.print(f"FAIL {title}: операция не выполнена", style="red", markup=False)
        return None
    console.print(f"DONE {title}", style="bright_green", markup=False)
    return result


def run_cmd(cmd: "str | list[str]") -> None:
    shown = cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd)
    console.print(f"\n> {shown}", style="dim", markup=False)
    r = shell.run(cmd, capture=True, check=False)
    if r.stdout:
        console.print(r.stdout[:2000], markup=False)
    if r.stderr:
        console.print(r.stderr[:500], style="red", markup=False)


def ask_port(prompt: str = "Порт") -> "int | None":
    try:
        port = int(input(f"  {prompt}: ").strip())
    except (ValueError, EOFError):
        console.print("  [red]Порт должен быть числом от 1 до 65535[/]")
        return None
    if not 1 <= port <= 65535:
        console.print("  [red]Порт должен быть в диапазоне 1..65535[/]")
        return None
    return port


def show_ufw_status(ufw: dict) -> None:
    if not ufw.get("installed"):
        console.print("  UFW не установлен")
        return
    console.print(f"  Активен: {ufw['active']}")
    for r in ufw.get("rules", []):
        console.print(f"    {r}")


def pick_country(countries: list[tuple[str, str]]) -> str:
    for i, (code, name) in enumerate(countries, 1):
        console.print(f"    {i:>2}. {code} — {name}")
    codes = {c[0].upper() for c in countries}
    while True:
        console.print("  Номер страны или код (пусто=авто):")
        cn = input("> ").strip()
        if not cn:
            return ""
        if cn.isdigit():
            n = int(cn)
            if 1 <= n <= len(countries):
                return countries[n - 1][0]
        elif re.fullmatch(r"[A-Za-z]{2}", cn) and cn.upper() in codes:
            return cn.upper()
        console.print("  [red]Неверный номер или код страны[/]")


def ensure_working_country(name: str, countries: list[tuple[str, str]], port: int,
                           apply_fn, current: str, timeout: int = 30) -> str:
    """Пингануть туннель; если за timeout секунд не ответил — предложить другую страну.

    Достаточно одного успешного пинга. Во время ожидания виден спиннер и счётчик,
    отменить можно в любой момент: Enter или Ctrl+C. current — уже применённая
    страна; apply_fn(country) применяет новую. Возвращает итоговую страну ('' = авто).
    """
    from vwn.modules.tunnel_probe import enter_pressed, wait_alive
    country = current
    while True:
        label = country or "авто"
        console.print(f"\n  Проверка {name} (страна: {label}) — Enter или Ctrl+C: отмена")
        with console.status(f"{name}: подключаемся…", spinner="dots") as st:
            res = wait_alive(port, timeout=timeout, progress=st.update,
                             should_stop=enter_pressed)
        if res.alive:
            console.print(f"  [bright_green]{name} жив[/]: ответ за {res.latency_ms} мс "
                          f"(через {res.elapsed:.0f} с)")
            return country
        if res.cancelled:
            console.print(f"  [yellow]Проверка прервана[/] через {res.elapsed:.0f} с "
                          f"(страна: {label}, туннель пока не ответил)")
        else:
            console.print(f"  [red]{name} не отвечает[/] {timeout} с (страна: {label})")
        console.print("  Enter — выбрать другую страну, 1 — оставить эту, 0 — отмена")
        ans = input("> ").strip()
        if ans in ("1", "0"):
            return country
        country = pick_country(countries)
        run_task(f"Применение страны {country or 'авто'}", lambda c=country: apply_fn(c))


def add_domain_flow(tag: str) -> None:
    console.print("  Домен для добавления:")
    d = input("> ").strip()
    if d:
        from vwn.modules._domains import add_domain
        try:
            ok = add_domain(tag, d)
        except ValueError as exc:
            console.print(f"  Ошибка: {exc}", style="red", markup=False)
            return
        if ok:
            console.print(f"  [bright_green]Добавлен: {d}[/]")
        else:
            console.print("  [yellow]Туннель в режиме Global — домены не применяются. Переключитесь на Split.[/]")


def remove_domain_flow(tag: str) -> None:
    from vwn.modules._domains import list_domains, remove_domain
    doms = list_domains(tag)
    if not doms:
        console.print("  [yellow]Нет доменов[/]")
        return
    for i, d in enumerate(doms, 1):
        console.print(f"  {i}. {d}")
    n = ask_index("Номер домена", len(doms))
    if n is None:
        return
    remove_domain(tag, n - 1)
    console.print("  [bright_green]Удалён[/]")


def restart_xray_services() -> None:
    from vwn.cores import refresh
    refresh.restart_active_services()


def edit_list_in_editor(file_path: str) -> bool:
    """Открыть файл списка в $EDITOR (с аргументами). True — файл изменён."""
    path = Path(file_path)
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("")
    before = path.read_text()
    editor = os.environ.get("EDITOR") or "nano"
    argv = shlex.split(editor) + [str(path)]
    console.print(f"  Открываю {editor}...", style="dim", markup=False)
    try:
        result = subprocess.run(argv)
    except FileNotFoundError:
        console.print(f"  {editor} не найден", style="red", markup=False)
        return False
    if result.returncode != 0:
        console.print("  [yellow]Редактирование отменено[/]")
        return False
    # Файл правится на месте: права/владелец и inode сохраняются.
    return path.read_text() != before
