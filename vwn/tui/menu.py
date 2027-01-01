"""Главное меню TUI и подменю обслуживания."""

import os
import subprocess
from collections.abc import Callable

from vwn.core import config, shell
from vwn.core.color import console
from vwn.tui.backup_menu import manage_backup
from vwn.tui.cdn_menu import manage_cdn
from vwn.tui.dashboard import dashboard
from vwn.tui.helpers import (add_domain_flow, ask_index, confirm, core_unit,
                             edit_list_in_editor, ensure_working_country, menu_loop,
                             pick_country, remove_domain_flow, run_cmd, run_task, wait_key)
from vwn.tui.logs_menu import manage_logs
from vwn.tui.privacy_menu import manage_privacy
from vwn.tui.protocols_menu import manage_grpc_xhttp, manage_reality
from vwn.tui.security_menu import security_menu
from vwn.tui.tunnel_menu import manage_tunnel
from vwn.tui.users_menu import manage_users


def full_remove() -> None:
    from vwn.cores import registry
    from vwn.modules import backup
    console.print("[red]ВНИМАНИЕ: Это удалит ВСЕ компоненты VWN![/]")
    if input('Введите "yes" для подтверждения: ').strip() != "yes":
        return
    remove_cert = confirm("Удалить SSL сертификат?")
    core_services: list[str] = []
    for name in config.CORE_NAMES:
        try:
            core_services.extend(
                f"{svc}.service" for svc in registry.get_core(name).services)
        except ValueError:
            continue
    for svc in backup.full_remove_services(core_services):
        shell.run(["systemctl", "stop", svc], check=False)
        shell.run(["systemctl", "disable", svc], check=False)
    paths = backup.full_remove_paths()
    if not remove_cert:
        paths = [p for p in paths if p != config.CERT_DIR]
    if paths:
        subprocess.run(["rm", "-rf", *paths], check=False)
    shell.run(["systemctl", "daemon-reload"], check=False)
    if remove_cert:
        console.print("[bright_green]VWNpy удалён[/]")
    else:
        console.print("[bright_green]VWNpy удалён (сертификат сохранён)[/]")
    wait_key()


def _rebuild_configs() -> None:
    """Пересобрать все конфиги активного ядра."""
    from vwn.cores import refresh, registry
    backend = registry.get_core()
    try:
        backend.rebuild(refresh_ip=True)
    except (RuntimeError, subprocess.CalledProcessError) as e:
        console.print(f"Ошибка: {e}", style="red", markup=False)
        wait_key()
        return
    run_cmd(["systemctl", "daemon-reload"])
    if backend.name == "mihomo":
        # MihomoBackend.rebuild() уже перезапустил активные сервисы mihomo.
        run_cmd(["nginx", "-t"])
        run_cmd(["systemctl", "reload", config.NGINX_SERVICE])
    else:
        refresh.restart_active_services()
        run_cmd(["systemctl", "restart", config.NGINX_SERVICE])
    console.print("[bright_green]Конфиги пересобраны из текущих параметров[/]")
    wait_key()


def _core_version(name: str) -> str:
    version = config.vwn_conf_get("MIHOMO_VERSION" if name == "mihomo" else "XRAY_VERSION") or ""
    if not version and name == "mihomo":
        from vwn.cores import versions
        version = versions.current_version()
    return version


def _manage_core() -> None:
    """Экран выбора/обновления ядра."""
    from vwn.cores import registry, switch

    def render() -> None:
        backend = registry.get_core()
        version = _core_version(backend.name)
        console.print("\n[bold]Ядро[/]")
        console.print(f"  Активное: {backend.name} ({version or 'версия неизвестна'})")
        console.print(f"  Бинарь: {backend.bin}  "
                      f"{'[green]есть[/]' if backend.available() else '[red]нет[/]'}")

    def do_switch(name: str) -> None:
        run_task(f"Переключение на {name}", lambda: switch.switch_to(name))
        wait_key()

    def do_update() -> None:
        def _update() -> None:
            backend = registry.get_core()
            if backend.name == "mihomo":
                backend.install(latest=True)
                backend.restart_services()
            else:
                backend.install()
        run_task("Обновление ядра", _update)
        wait_key()

    def build() -> list[tuple[str, Callable[[], object]]]:
        return [
            ("Переключить на xray", lambda: do_switch("xray")),
            ("Переключить на mihomo", lambda: do_switch("mihomo")),
            ("Обновить текущее ядро", do_update),
        ]

    menu_loop(build, render)


def _manage_configs() -> None:
    """Открыть актуальные конфиги активного ядра в $EDITOR."""
    from vwn.cores import registry

    def _files() -> list[tuple[str, str]]:
        backend = registry.get_core()
        result: list[tuple[str, str]] = []
        if backend.name == "mihomo":
            for key in ("reality", "grpc", "xhttp", "ws"):
                result.append((f"mihomo {key}",
                               os.path.join(config.MIHOMO_DIR, key, f"{key}.yaml")))
        else:
            for name in config.XRAY_CONFIG_FILES:
                result.append((f"xray {name}", os.path.join(config.XRAY_DIR, name)))
        result.extend([
            ("vwn.conf", config.vwn_conf_path()),
            ("nginx loopback", config.NGINX_LOOPBACK_CONF),
            ("nginx main", config.NGINX_MAIN_CONF),
        ])
        return result

    def edit(path: str):
        def _do() -> None:
            if not os.path.isfile(path):
                console.print(f"  Файл не найден: {path}", style="red", markup=False)
                wait_key()
                return
            if edit_list_in_editor(path):
                console.print("  После изменений перезапустите сервис "
                              "(Обслуживание и обновления → Перезапустить все сервисы)",
                              style="yellow", markup=False)
            wait_key()
        return _do

    def build() -> list[tuple[str, Callable[[], object]]]:
        return [
            (f"{label}: {path}{'' if os.path.isfile(path) else ' (нет)'}", edit(path))
            for label, path in _files()
        ]

    menu_loop(build)


def _manage_warp() -> None:
    def add_domain() -> None:
        from vwn.modules.warp import add_domain as _ad
        console.print("  Домен для добавления:")
        d = input("> ").strip()
        if d:
            try:
                ok = _ad(d)
            except ValueError as exc:
                console.print(f"  Ошибка: {exc}", style="red", markup=False)
                return
            if ok:
                console.print(f"  [bright_green]Добавлен: {d}[/]")
            else:
                console.print("  [yellow]Туннель в режиме Global — домены не применяются. Переключитесь на Split.[/]")

    def remove_domain() -> None:
        from vwn.modules.warp import list_domains as _ld, remove_domain as _rd
        doms = _ld()
        if not doms:
            console.print("  [yellow]Нет доменов[/]")
            return
        for i, d in enumerate(doms, 1):
            console.print(f"  {i}. {d}")
        n = ask_index("Номер домена", len(doms))
        if n is not None:
            _rd(n - 1)
            console.print("  [bright_green]Удалён[/]")

    def check_ip() -> None:
        from vwn.modules.warp import check_ip as _ci
        r = _ci()
        console.print(f"  Прямой IP: {r['direct'] or 'N/A'}")
        console.print(f"  WARP IP:   {r['warp'] or 'N/A'}")
        console.print(f"  Выход geo: {r['country'] or 'N/A'}")
        if not r["warp"] and r.get("error"):
            console.print(f"  Ошибка: {r['error']}", style="red", markup=False)

    def change_method() -> None:
        from vwn.modules.warp import status as _st, remove as _rm, install as _ins
        cur = _st()
        console.print(f"  Текущий метод: {cur['method'] or 'не установлен'}")
        console.print("  Новый метод:")
        console.print("    1. native (wgcf→WireGuard, ~0 MB)")
        console.print("    2. amnezia (AmneziaWG, ~20 MB)")
        console.print("    3. warp-svc (legacy, ~200 MB)")
        m = input("> ").strip()
        method = {"1": "native", "2": "amnezia", "3": "warp-svc"}.get(m)
        if not method:
            console.print("  [red]Неверный выбор[/]")
            return
        if cur["method"] and not confirm("Удалить текущий WARP и установить новый?"):
            return
        if cur["method"]:
            run_task("Удаление текущего WARP", _rm)
        run_task("Установка WARP", lambda: _ins(method))

    def logs() -> None:
        method = config.vwn_conf_get("WARP_METHOD") or ""
        if method == "amnezia":
            run_cmd(["journalctl", "-u", "amnezia-warp", "-n", "50", "--no-pager"])
        elif method == "warp-svc":
            run_cmd(["journalctl", "-u", "warp-svc", "-n", "50", "--no-pager"])
        else:
            run_cmd(["journalctl", "-u", core_unit("reality"), "-n", "50", "--no-pager"])

    def edit_domains() -> None:
        from vwn.modules.warp import status as _st, _tag_for_method
        from vwn.modules._domains import _file, _apply
        method = _st()["method"]
        if not method:
            console.print("  [yellow]WARP не установлен[/]")
            return
        if edit_list_in_editor(_file("warp")):
            _apply("warp", routing_tag=_tag_for_method(method))

    def toggle() -> None:
        from vwn.modules.warp import status as _st, stop as _stop, start as _start
        from vwn.modules.tunnels import get_tunnel_mode_current
        st = _st()
        if not st["method"]:
            console.print("  [yellow]WARP не установлен[/]")
            return
        mode = get_tunnel_mode_current("warp")
        if not st.get("stopped") and mode != "OFF":
            run_task("Остановка WARP", _stop)
        else:
            run_task("Запуск WARP", _start)

    manage_tunnel("WARP", "", "warp", has_install=True,
                  extra={
                      "Сменить метод": change_method,
                      "Добавить домен": add_domain,
                      "Удалить домен": remove_domain,
                      "Редактировать файл domains": edit_domains,
                      "Проверить IP через WARP": check_ip,
                      "Остановить/Запустить WARP": toggle,
                      "Показать логи": logs,
                  })


def _manage_psiphon() -> None:
    def change_country() -> None:
        from vwn.modules.psiphon import PORT as PS_PORT, list_countries
        from vwn.modules.psiphon import change_country as _cc
        with console.status("Получение списка стран…", spinner="dots"):
            countries = list_countries()
        c = pick_country(countries)
        run_task(f"Применение страны {c or 'авто'}", lambda: _cc(c))
        ensure_working_country("Psiphon", countries, PS_PORT, _cc, c, timeout=30)

    def check_ip() -> None:
        import re
        from vwn.core.system import get_server_ip
        server_ip = get_server_ip()
        console.print(f"  Сервер IP: {server_ip or 'N/A'}")
        r = subprocess.run(["curl", "-fL", "--max-time", "15",
                            "--socks5-hostname", "127.0.0.1:40002",
                            "https://api.ipify.org"],
                           capture_output=True, text=True, timeout=20)
        ip = r.stdout.strip() if r.returncode == 0 else "N/A"
        console.print(f"  Psiphon IP: {ip}")
        if r.returncode != 0:
            err = r.stderr.strip()[:200] if r.stderr.strip() else f"curl exit {r.returncode}"
            console.print(f"  Ошибка: {err}", style="red", markup=False)
        if r.returncode == 0 and ip:
            try:
                r2 = subprocess.run(["mmdblookup", "--file", "/usr/local/share/GeoLite2-Country.mmdb",
                                     "--ip", ip],
                                    capture_output=True, text=True, check=False)
            except FileNotFoundError:
                return
            m = re.search(r'"iso_code":\s+"([A-Z]{2})"', r2.stdout or "")
            country = m.group(1) if m else "N/A"
            console.print(f"  Выход geo: {country}")

    def edit_domains() -> None:
        from vwn.modules._domains import _file, _apply
        if edit_list_in_editor(_file("psiphon")):
            _apply("psiphon")

    manage_tunnel("Psiphon", "psiphon.service", "psiphon", has_install=True,
                  extra={
                      "Сменить страну": change_country,
                      "Добавить домен": lambda: add_domain_flow("psiphon"),
                      "Удалить домен": lambda: remove_domain_flow("psiphon"),
                      "Редактировать файл domains": edit_domains,
                      "Проверить IP через Psiphon": check_ip,
                  })


def _manage_tor() -> None:
    def change_country() -> None:
        from vwn.modules.tor import PORT as TOR_PORT, list_countries
        from vwn.modules.tor import change_country as _cc
        with console.status("Получение списка стран…", spinner="dots"):
            countries = list_countries()
        c = pick_country(countries)
        run_task(f"Применение страны {c or 'авто'}", lambda: _cc(c))
        ensure_working_country("Tor", countries, TOR_PORT, _cc, c, timeout=30)

    def check_ip() -> None:
        from vwn.modules.tor import check_ip as _ci
        r = _ci()
        console.print(f"  Прямой IP: {r['direct']}")
        console.print(f"  Tor IP:    {r['tor'] or 'N/A'}")
        if r.get("error"):
            console.print(f"  Ошибка: {r['error']}", style="red", markup=False)
        console.print(f"  Выход geo: {r['country'] or 'N/A'}")

    def renew() -> None:
        from vwn.modules.tor import renew_circuit as _rc
        _rc()
        console.print("  [bright_green]Цепь обновлена[/]")

    def bridges() -> None:
        from vwn.modules.tor import add_bridges as _ab, remove_bridges as _rb

        def add_bridges() -> None:
            console.print("  Тип моста:")
            console.print("    1. obfs4 (рекомендуется)")
            console.print("    2. snowflake (WebRTC)")
            console.print("    3. meek_lite (Azure CDN)")
            console.print("    4. Ручной ввод")
            bt = input("> ").strip()
            btype = {"1": "obfs4", "2": "snowflake", "3": "meek_lite", "4": ""}.get(bt, "")
            console.print("  Вставьте строки мостов (по одной, пустая = готово):")
            lines = []
            while True:
                line = input("> ").strip()
                if not line:
                    break
                lines.append(line)
            if lines:
                _ab(btype, lines)
                console.print("  [bright_green]Мосты добавлены, tor перезапущен[/]")

        def remove_bridges() -> None:
            if confirm("Удалить все мосты?"):
                _rb()
                console.print("  [bright_green]Мосты удалены, tor перезапущен[/]")

        def build() -> list[tuple[str, Callable[[], object]]]:
            return [("Добавить мосты", add_bridges), ("Удалить мосты", remove_bridges)]

        menu_loop(build)

    def upgrade() -> None:
        from vwn.modules.tor import upgrade as _up
        _up()
        console.print("  [bright_green]Tor обновлён[/]")

    def edit_domains() -> None:
        from vwn.modules.tor import DOMAINS_FILE, _apply_domains
        if edit_list_in_editor(DOMAINS_FILE):
            _apply_domains()

    manage_tunnel("Tor", "tor.service", "tor", has_install=True,
                  extra={
                      "Сменить страну": change_country,
                      "Добавить домен": lambda: add_domain_flow("tor"),
                      "Удалить домен": lambda: remove_domain_flow("tor"),
                      "Редактировать файл domains": edit_domains,
                      "Проверить IP через Tor": check_ip,
                      "Обновить цепь (новый IP)": renew,
                      "Управление мостами": bridges,
                      "Обновить Tor": upgrade,
                  })


def _free_local_port(preferred: int = 19999) -> int:
    """Свободный локальный TCP-порт (19999, если свободен)."""
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _manage_relay() -> None:
    def check_ip() -> None:
        import json
        import tempfile
        import time
        from vwn.modules.relay import status as _st
        s = _st()
        if not s.get("configured"):
            console.print("  [yellow]Relay не настроен[/]")
            return
        proto = s.get("protocol", "")
        host = s.get("host", "")
        port = s.get("port", 0)
        if proto in ("socks", "socks5"):
            try:
                r = subprocess.run(["curl", "-fL", "--max-time", "15",
                                    "--socks5-hostname", f"{host}:{port}",
                                    "https://api.ipify.org"],
                                   capture_output=True, text=True, timeout=20)
            except (OSError, subprocess.TimeoutExpired) as exc:
                console.print(f"  Ошибка: {exc}", style="red", markup=False)
                return
            ip = r.stdout.strip() if r.returncode == 0 else "N/A"
            console.print(f"  Relay IP: {ip}")
            if r.returncode != 0:
                err = r.stderr.strip()[:200] if r.stderr.strip() else f"curl exit {r.returncode}"
                console.print(f"  Ошибка: {err}", style="red", markup=False)
            return
        if not os.path.isfile(config.XRAY_BIN):
            console.print(
                f"  [red]xray не найден ({config.XRAY_BIN}) — "
                "проверка Relay недоступна[/]", markup=False)
            return
        from vwn.modules.relay import _build_outbound as _bo
        ob = _bo(s)
        local_port = _free_local_port()
        tmp_cfg = {"log": {"loglevel": "none"},
                   "inbounds": [{"port": local_port, "listen": "127.0.0.1",
                                 "protocol": "socks",
                                 "settings": {"auth": "noauth", "udp": False}}],
                   "outbounds": [ob]}
        proc = None
        r = None
        err = ""
        try:
            os.makedirs(config.XRAY_DIR, exist_ok=True)
            fd, p = tempfile.mkstemp(prefix="relay_test_", suffix=".json",
                                     dir=config.XRAY_DIR)
            os.close(fd)
        except OSError as exc:
            console.print(f"  Ошибка: не удалось создать временный конфиг: {exc}",
                          style="red", markup=False)
            return
        try:
            os.chmod(p, 0o600)
            with open(p, "w") as f:
                json.dump(tmp_cfg, f)
            proc = subprocess.Popen(
                [config.XRAY_BIN, "run", "-config", p],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 5.0
            ready = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    err = f"xray завершился с кодом {proc.returncode}"
                    break
                if shell.port_listening(local_port, timeout=0.5):
                    ready = True
                    break
                time.sleep(0.2)
            if not ready:
                err = err or f"xray не открыл порт 127.0.0.1:{local_port}"
            else:
                r = subprocess.run(["curl", "-fL", "--max-time", "15",
                                    "--socks5-hostname", f"127.0.0.1:{local_port}",
                                    "https://api.ipify.org"],
                                   capture_output=True, text=True, timeout=20)
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            err = str(exc)
        finally:
            if proc is not None:
                try:
                    proc.kill()
                    proc.wait()
                except OSError:
                    pass
            try:
                os.remove(p)
            except OSError:
                pass
        ip = r.stdout.strip() if r is not None and r.returncode == 0 else "N/A"
        console.print(f"  Relay IP: {ip}")
        if r is None or r.returncode != 0:
            if not err:
                if r is not None:
                    err = (r.stderr.strip()[:200] if r.stderr.strip()
                           else f"curl exit {r.returncode}")
                else:
                    err = "проверка не выполнена"
            console.print(f"  Ошибка: {err}", style="red", markup=False)

    def edit_domains() -> None:
        from vwn.modules._domains import _file, _apply
        if edit_list_in_editor(_file("relay")):
            _apply("relay")

    manage_tunnel("Relay", "", "relay", has_configure=True,
                  extra={
                      "Добавить домен": lambda: add_domain_flow("relay"),
                      "Удалить домен": lambda: remove_domain_flow("relay"),
                      "Редактировать файл domains": edit_domains,
                      "Проверить IP через Relay": check_ip,
                  })


def _open_protocols() -> None:
    menu_loop(lambda: [
        ("Reality", manage_reality),
        ("gRPC / XHTTP / WS", manage_grpc_xhttp),
    ])


def _open_tunnels() -> None:
    menu_loop(lambda: [
        ("WARP", _manage_warp),
        ("Psiphon", _manage_psiphon),
        ("Tor", _manage_tor),
        ("Relay", _manage_relay),
    ])


def _open_security() -> None:
    menu_loop(lambda: [
        ("Безопасность (файрвол, SSH, BBR)", security_menu),
        ("Приватность", manage_privacy),
    ])


def _open_logs_diag() -> None:
    def diag() -> None:
        from vwn.modules.diag import run_full_diag
        run_full_diag()
        wait_key()

    menu_loop(lambda: [
        ("Диагностика (полная)", diag),
        ("Логи", manage_logs),
    ])


def _update_nginx() -> None:
    from vwn.core import system as _sys
    cur = _sys.nginx_version()
    console.print(f"  Установлена: {'.'.join(map(str, cur)) if cur else 'нет'}")
    box: dict = {}

    def _upd() -> None:
        box["changed"] = _sys.update_nginx()

    res = run_task("Обновление nginx", _upd)
    if res is None and "changed" in box:
        if box["changed"] is True:
            console.print("  [bright_green]Nginx обновлён[/]")
        else:
            console.print("  [yellow]Обновлять нечего (уже последняя версия)[/]")
    wait_key()


def _restart_all() -> None:
    from vwn.cores import registry
    if not confirm("Перезапустить все сервисы?"):
        return
    for svc in list(registry.active_services(registry.get_core())) + [config.NGINX_SERVICE]:
        run_cmd(["systemctl", "restart", svc])
    wait_key()


def _open_maintenance() -> None:
    def rebuild() -> None:
        if not confirm("Пересобрать все конфиги? Ручные правки конфигов будут перезаписаны"):
            return
        _rebuild_configs()

    menu_loop(lambda: [
        ("Ядро (xray / mihomo)", _manage_core),
        ("Обновить nginx", _update_nginx),
        ("Пересобрать все конфиги", rebuild),
        ("Перезапустить все сервисы", _restart_all),
        ("Открыть конфиги (nano)", _manage_configs),
    ])


def _main_items() -> list[tuple[str, Callable[[], object]]]:
    """Пункты главного меню (имена функций ищутся в globals при вызове)."""
    return [
        ("Пользователи и подписки", manage_users),
        ("Протоколы (Reality, gRPC/XHTTP/WS)", _open_protocols),
        ("Туннели (WARP, Psiphon, Tor, Relay)", _open_tunnels),
        ("CDN", manage_cdn),
        ("Безопасность и приватность", _open_security),
        ("Логи и диагностика", _open_logs_diag),
        ("Обслуживание и обновления", _open_maintenance),
        ("Бэкап / Восстановление", manage_backup),
        ("Полное удаление", full_remove),
    ]


def run_menu() -> None:
    from vwn.cores import switch

    try:
        switch.recover_pending()
    except Exception as exc:
        console.print(f"Восстановление после переключения ядра: {exc}",
                      style="yellow", markup=False)
    while True:
        console.clear()
        try:
            dashboard()
        except Exception as exc:  # ошибка панели не должна ронять TUI
            console.print(f"Панель статуса недоступна: {exc}", style="yellow", markup=False)
        console.print("\n[bold]Главное меню[/]")
        items = _main_items()
        for i, (label, _) in enumerate(items, 1):
            console.print(f"  {i}. {label}")
        console.print("  0. Выход")
        try:
            val = input("> ").strip()
        except EOFError:
            break
        if val == "0":
            break
        if not val.isdigit() or not (1 <= int(val) <= len(items)):
            console.print("  [red]Неверный пункт[/]")
            try:
                wait_key()
            except (EOFError, KeyboardInterrupt):
                break
            continue
        try:
            items[int(val) - 1][1]()
        except KeyboardInterrupt:
            console.print("\n[yellow]Прервано[/]")
        except EOFError:
            break
        except Exception as e:  # меню не должно падать с traceback
            console.print(f"Ошибка: {e}", style="red", markup=False)
            try:
                wait_key()
            except (EOFError, KeyboardInterrupt):
                break
