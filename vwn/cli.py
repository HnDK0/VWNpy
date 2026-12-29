"""CLI-диспетчер VWNpy (click)."""

import sys

import click

from vwn import __version__


@click.group()
@click.version_option(__version__, prog_name="vwn")
@click.pass_context
def cli(ctx) -> None:
    """VWNpy — управление Xray-стеком."""
    if any(a in ("-h", "--help") for a in sys.argv[1:]):
        return
    if ctx.invoked_subcommand in ("open-80", "close-80", "cdn-watch",
                                  "qr", "status", "report", "logs"):
        return
    from vwn.core import config

    if not (config.vwn_conf_get("CORE_SWITCH_PENDING")
            or config.vwn_conf_get("CORE_SWITCH_STAGE")):
        return
    from vwn.cores import switch

    try:
        switch.recover_pending()
    except Exception as exc:
        click.echo(f"Восстановление после переключения ядра: {exc}", err=True)


@cli.group()
def core():
    """Управление ядром: xray или mihomo."""


@core.command("status")
def core_status():
    """Показать активное ядро, версию и ограничения."""
    from vwn.core import config
    from vwn.cores import registry

    backend = registry.get_core()
    from vwn.cores import versions
    version = config.vwn_conf_get(
        "MIHOMO_VERSION" if backend.name == "mihomo" else "XRAY_VERSION"
    ) or (versions.current_version() if backend.name == "mihomo" else "")
    click.echo(f"Ядро:       {backend.name}")
    click.echo(f"Версия:     {version or 'не пиннингована'}")
    click.echo(f"Бинарь:     {backend.bin} ({'есть' if backend.available() else 'нет'})")
    click.echo(f"Сервисы:    {', '.join(backend.services)}")
    click.echo(f"Возможности: {', '.join(sorted(backend.capabilities))}")
    if "bt-rule" not in backend.capabilities:
        click.echo("Ограничение: нет правила BitTorrent (риск для публичного сервера)")
    click.echo("Доступные:  " + ", ".join(registry.CORE_NAMES))


@core.command("list")
def core_list():
    """Список ядер и статус установки."""
    from vwn.core import config
    from vwn.cores import registry

    current = config.core_name()
    for name, backend in registry.available_cores().items():
        mark = "*" if name == current else " "
        state = "установлено" if backend.available() else "не установлено"
        click.echo(f"{mark} {name:8} {state}")


@core.command("set")
@click.argument("name", type=click.Choice(["xray", "mihomo"]))
def core_set(name):
    """Переключить активное ядро (xray/mihomo) с откатом при ошибке."""
    from vwn.core import config
    from vwn.cores import switch

    same = name == config.core_name()
    try:
        switch.switch_to(name)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc
    if same:
        click.echo(f"Ядро {name} уже активно; конфиги пересобраны.")
    else:
        click.echo(f"Активное ядро: {name}.")



@core.command("rollback")
def core_rollback():
    """Откатить бинарь активного ядра на предыдущий."""
    import os
    import re
    import shutil
    import subprocess
    import tempfile
    from vwn.core import config, shell
    from vwn.cores import registry, versions

    backend = registry.get_core()
    active = [svc for svc in registry.active_services(backend)
              if shell.service_active(svc)]
    for svc in active:
        shell.run(["systemctl", "stop", svc], check=False)
    try:
        if backend.name == "mihomo":
            version = versions.rollback_mihomo()
            click.echo(f"mihomo откатан на {version}")
        else:
            old = backend.bin + ".old"
            if not os.path.isfile(old):
                raise RuntimeError("xray.old не найден — откатывать нечего")
            fd, tmp = tempfile.mkstemp(prefix="xray.",
                                       dir=os.path.dirname(backend.bin))
            try:
                with open(old, "rb") as src, os.fdopen(fd, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                os.chmod(tmp, 0o755)
                os.replace(tmp, backend.bin)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            r = subprocess.run([backend.bin, "version"],
                               capture_output=True, text=True)
            match = re.search(r"Xray\s+v?([0-9][^\s]*)", r.stdout + r.stderr)
            if match:
                config.vwn_conf_set("XRAY_VERSION", match.group(1))
            click.echo("Xray откатан на предыдущий бинарь")
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        for svc in active:
            shell.run(["systemctl", "start", svc], check=False)


@core.command("recover")
def core_recover():
    """Завершить прерванный switch ядра (используется guard-юнитом)."""
    from vwn.cores import switch

    switch.recover_pending()
    click.echo("Состояние ядра проверено.")


@core.command("update")
@click.option("--version", default=None, help="Версия для установки")
@click.option("--check", is_flag=True, help="Только проверить доступную версию")
def core_update(version, check):
    """Обновить/установить активное ядро."""
    from vwn.cores import registry

    import subprocess

    backend = registry.get_core()
    if check:
        if backend.name == "mihomo":
            from vwn.cores import versions
            click.echo(f"Установлена: {versions.current_version()}")
            if version:
                click.echo(f"Latest:      {version}")
            else:
                try:
                    latest = versions.latest_version()
                except (RuntimeError, OSError, ValueError, KeyError) as exc:
                    raise click.ClickException(
                        f"не удалось узнать последнюю версию mihomo: {exc}") from exc
                click.echo(f"Latest:      {latest}")
        else:
            from vwn.core import config
            click.echo(f"Установлена: {config.vwn_conf_get('XRAY_VERSION') or 'неизвестна'}")
        return
    try:
        if backend.name == "mihomo":
            backend.install(version, latest=version is None)
        else:
            backend.install(version)
    except (RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        raise click.ClickException(str(exc)) from exc
    if backend.name == "mihomo":
        backend.restart_services()
    click.echo(f"Ядро {backend.name} установлено.")


@cli.command(context_settings={"ignore_unknown_options": True})
@click.argument("args", nargs=-1)
def install(args):
    """Установка VPN-стека (логика в vwn.install).

    Все аргументы после подкоманды (--domain ...) прокидываются
    в run_install как есть.
    """
    from vwn.install import run_install
    run_install(list(args))


@cli.command()
def status():
    """Полная диагностика стека."""
    from vwn.modules.diag import run_full_diag
    run_full_diag()


@cli.command()
@click.argument("out", required=False)
def report(out):
    """Собрать диагностику сервера в файл (секреты маскируются).

    Для разбора проблем gRPC/XHTTP: версии, ядро/BBR, сервисы, конфиги,
    проверки цепочки xray→nginx→443, DNS/исходящая сеть, логи.
    """
    import os
    import subprocess
    script = os.path.join(os.path.dirname(__file__), "data", "collect_report.sh")
    sys.exit(subprocess.call(["bash", script] + ([out] if out else [])))


@cli.command()
def menu():
    """Интерактивное TUI-меню (Rich)."""
    from vwn.tui.menu import run_menu
    try:
        run_menu()
    except (KeyboardInterrupt, EOFError):
        click.echo()


@cli.command(name="cdn-watch")
def cdn_watch():
    """Один проход CDN-вотчера (вызывается таймером vwn-cdn-watch)."""
    from vwn.modules.cdn import watch
    sys.exit(watch())


@cli.command()
@click.option("--type", default="reality", show_default=True,
              type=click.Choice(["reality", "grpc", "xhttp", "xhttp-cdn", "ws"]),
              help="Тип конфига: reality, grpc, xhttp, xhttp-cdn, ws")
def qr(type):
    """Показать QR-код первого конфига (Reality, gRPC, XHTTP, WS)."""
    from vwn.modules import sub

    try:
        url = sub.build_qr_url(type)
    except (ValueError, RuntimeError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(sub.render_qr(url))

@cli.command()
@click.option("--domain", required=True, help="Домен сервера")
@click.option("--stub", default="https://httpbin.org/", show_default=True, help="URL заглушки")
@click.option("--xhttp-mode", default="auto", show_default=True)
def provision(domain, stub, xhttp_mode):
    """Сгенерировать все конфиги (Reality + gRPC + XHTTP + loopback-nginx).

    SNI Reality всегда равен домену (self-steal); отдельный reality-dest
    больше не используется.
    """
    import subprocess
    from vwn.core import config as vwn_cfg
    from vwn.install import InstallOptions, _provision_core
    provisioned = False
    try:
        _provision_core(InstallOptions(
            domain=domain, stub=stub, core=vwn_cfg.core_name(),
            xhttp_mode=xhttp_mode, preserve_existing=True,
        ))
        provisioned = True
        from vwn.modules.sub import rebuild_all_sub_files
        rebuild_all_sub_files()
        from vwn.core import shell
        from vwn.cores import refresh
        shell.nginx_reload()
        refresh.restart_active_services()
    except (RuntimeError, ValueError, OSError, subprocess.CalledProcessError) as exc:
        if provisioned:
            try:
                from vwn.cores import refresh
                refresh.restart_active_services()
            except Exception as restart_exc:
                click.echo(
                    f"warn: не удалось запустить сервисы ядра после ошибки provision: {restart_exc}",
                    err=True)
        raise click.ClickException(str(exc)) from exc
    click.echo("Конфиги записаны.")


@cli.command()
def rebuild():
    """Пересобрать конфиги из vwn.conf (UUID/ключи сохраняются).

    Для установок на WebSocket выполняет и переход на gRPC: удаляет xray-ws,
    заводит GRPC_SERVICE, обновляет nginx и подписки.
    """
    import subprocess
    from vwn.core import config
    from vwn.cores import registry
    from vwn.modules.xray import legacy_ws_present
    backend = registry.get_core()
    was_ws = legacy_ws_present() if backend.name == "xray" else False
    try:
        backend.rebuild(refresh_ip=True)
    except (RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        click.echo(f"Ошибка: {exc}", err=True)
        sys.exit(1)
    subprocess.run(["systemctl", "daemon-reload"], check=False)
    if backend.name == "mihomo":
        # MihomoBackend.rebuild() уже перезапустил активные сервисы mihomo.
        subprocess.run(["nginx", "-t"], check=False)
        subprocess.run(["systemctl", "reload", config.NGINX_SERVICE], check=False)
    else:
        for svc in list(registry.active_services(backend)) + [config.NGINX_SERVICE]:
            subprocess.run(["systemctl", "restart", svc], check=False)
    click.echo("Конфиги пересобраны." + (" Переход WS → gRPC выполнен; "
               "новые ссылки — в подписках (старые WS-ссылки перестали работать)."
               if was_ws else ""))


@cli.group()
def sub():
    """Управление подписками."""


@sub.command(name="rebuild")
def sub_rebuild():
    """Пересобрать подписки из vwn.conf."""
    from vwn.modules.sub import rebuild_all_sub_files, SUB_DIR
    try:
        count = rebuild_all_sub_files(refresh_ip=True, strict=True)
    except RuntimeError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Подписки пересобраны: {count} пользователей в {SUB_DIR}")


@sub.command(name="xhttp-direct")
@click.argument("action", type=click.Choice(["on", "off"]))
def sub_xhttp_direct(action):
    """Публиковать ли direct-XHTTP (без CDN) в подписках."""
    from pathlib import Path
    from vwn.core import config as vwn_cfg
    from vwn.modules import sub as sub_mod

    if action == "off":
        domain = vwn_cfg.vwn_conf_get("DOMAIN") or ""
        connect_host = ""
        try:
            connect_host = Path(vwn_cfg.connect_host_file_path()).read_text().strip()
        except OSError:
            pass
        if not connect_host or connect_host == domain:
            raise click.ClickException(
                "CDN не включён: выключение direct-XHTTP оставит подписку без XHTTP"
            )
    old_direct = vwn_cfg.vwn_conf_get("XHTTP_DIRECT")
    vwn_cfg.vwn_conf_set("XHTTP_DIRECT", action)
    try:
        sub_mod.rebuild_all_sub_files()
    except RuntimeError as exc:
        if old_direct is None:
            vwn_cfg.vwn_conf_del("XHTTP_DIRECT")
        else:
            vwn_cfg.vwn_conf_set("XHTTP_DIRECT", old_direct)
        raise click.ClickException(str(exc)) from exc
    click.echo(f"XHTTP direct: {action}")


@cli.command()
def update():
    """Обновить VWNpy из GitHub Releases (скачать wheel)."""
    import glob
    import os
    import shutil
    import subprocess
    import sys
    import tempfile
    import zipfile
    from urllib.request import urlopen

    REPO = "https://github.com/HnDK0/VWNpy"
    tmpdir = tempfile.mkdtemp()
    try:
        click.echo("Скачивание обновления...")
        try:
            with urlopen(f"{REPO}/releases/latest/download/vwnpy-wheel.zip",
                         timeout=60) as resp, \
                    open(os.path.join(tmpdir, "wheel.zip"), "wb") as fh:
                shutil.copyfileobj(resp, fh)
        except OSError as exc:
            raise click.ClickException(f"Ошибка скачивания: {exc}") from exc
        wheel_dir = os.path.join(tmpdir, "wheel")
        try:
            with zipfile.ZipFile(os.path.join(tmpdir, "wheel.zip")) as zf:
                zf.extractall(wheel_dir)
        except (zipfile.BadZipFile, OSError) as exc:
            raise click.ClickException(
                f"Ошибка архива обновления: {exc}") from exc
        whls = glob.glob(os.path.join(wheel_dir, "*.whl"))
        if not whls:
            raise click.ClickException("wheel не найден в архиве")
        r = subprocess.run([sys.executable, "-m", "pip", "install",
                            "--force-reinstall", whls[0]],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise click.ClickException(
                f"pip install ошибка: {r.stderr.strip()}")
        click.echo("Готово. vwnpy обновлена.")
        # свежий процесс: этот ещё держит старые модули в памяти
        try:
            chk = subprocess.run(
                [sys.executable, "-c",
                 "from vwn.modules.xray import legacy_ws_present;"
                 "print(int(legacy_ws_present()))"],
                capture_output=True, text=True)
            if chk.stdout.strip() == "1":
                click.echo("Сервер ещё на WebSocket. Выполните «vwn rebuild» — "
                           "переход на gRPC (UUID и ключи сохранятся, ссылки в "
                           "подписках обновятся).")
        except OSError:
            pass
    except click.ClickException:
        raise
    except Exception as exc:
        raise click.ClickException(f"Ошибка обновления: {exc}") from exc
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


@cli.command(name="update-xray")
def update_xray():
    """Обновить Xray-core до последней версии."""
    import subprocess
    from vwn.core.system import install_xray
    click.echo("Обновление Xray-core...")
    try:
        install_xray()
    except (RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo("Готово.")


@cli.command(name="update-mihomo")
@click.option("--version", default=None, help="Версия (по умолчанию latest)")
@click.option("--check", is_flag=True, help="Только показать версии")
def update_mihomo(version, check):
    """Обновить mihomo до последней версии."""
    import subprocess
    from vwn.core import config as vwn_cfg
    from vwn.cores import registry, versions

    latest = None
    if not version:
        try:
            latest = versions.latest_version()
        except (RuntimeError, OSError, ValueError, KeyError) as exc:
            raise click.ClickException(
                f"не удалось узнать последнюю версию mihomo: {exc}") from exc
    target = version or latest
    if check:
        click.echo(f"Установлена: {versions.current_version()}")
        click.echo(f"Latest:      {latest or target}")
        return
    click.echo(f"Обновление mihomo: {versions.current_version()} → {target}")
    try:
        versions.install_mihomo(target)
        if vwn_cfg.core_name() == "mihomo":
            registry.get_core("mihomo").rebuild(refresh_ip=False)
    except (RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo("Готово.")


@cli.command(name="update-nginx")
@click.option("--version", default=None, help="Версия (по умолчанию latest)")
@click.option("--check", is_flag=True, help="Только показать версии")
def update_nginx(version, check):
    """Обновить nginx (сборка из исходников nginx.org)."""
    from vwn.core import system

    import subprocess
    try:
        latest = version or system.latest_nginx_version()
    except (RuntimeError, OSError, ValueError,
            subprocess.CalledProcessError) as exc:
        raise click.ClickException(str(exc)) from exc
    if check:
        cur = system.nginx_version()
        click.echo(f"Установлена: {'.'.join(map(str, cur)) if cur else 'нет'}")
        click.echo(f"Latest:      {latest}")
        return
    click.echo(f"Обновление nginx → {latest}")
    import subprocess
    try:
        changed = system.update_nginx(latest)
    except (RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo("Готово." if changed else "Уже актуальная версия.")


@cli.command()
def backup():
    """Создать резервную копию конфигов."""
    import os
    from vwn.modules import backup as backup_mod
    ok, res = backup_mod.create_backup()
    if not ok:
        raise click.ClickException(res)
    size = os.path.getsize(res) // 1024 if os.path.isfile(res) else 0
    click.echo(f"Бэкап: {res} ({size} KB)")


@cli.command()
@click.argument("file", required=False)
def restore(file):
    """Восстановить конфиги из бэкапа (последний или указанный)."""
    from vwn.modules import backup as backup_mod
    files = backup_mod.list_backups()
    if not files:
        raise click.ClickException("Нет бэкапов.")
    if file:
        fname = file if file.endswith(".tar.gz") else file + ".tar.gz"
        if fname not in files:
            raise click.ClickException(f"Файл {fname} не найден.")
    else:
        fname = files[0]
        click.echo(f"Использую последний: {fname}")
    ok, msg = backup_mod.restore_backup(fname)
    if not ok:
        raise click.ClickException(msg)
    click.echo(msg)


@cli.command(name="open-80")
def open_80():
    """Открыть порт 80 в UFW (хук acme.sh)."""
    from vwn.core import shell
    if shell.run(["ufw", "status"], check=False).returncode == 0:
        shell.run(["ufw", "allow", "from", "any", "to", "any", "port", "80",
                   "proto", "tcp", "comment", "ACME temp"], check=False)


@cli.command(name="close-80")
def close_80():
    """Закрыть порт 80 в UFW (хук acme.sh)."""
    from vwn.modules.security import _ufw_delete_commented
    _ufw_delete_commented(80, "tcp", "ACME temp")


@cli.group(name="vless-enc")
def vless_enc():
    """Управление VLESS Encryption (mlkem768x25519plus)."""
    pass


@vless_enc.command(name="status")
def vless_enc_status():
    from vwn.modules import xray
    info = xray.read_vless_encryption()
    click.echo("VLESS Encryption: %s" % ("on" if info["enabled"] else "off"))
    click.echo("  XHTTP/gRPC/WS: %s" % ("on" if info["enabled"] else "off"))
    click.echo("  Reality:       none")
    if info["enabled"]:
        click.echo("  decryption: %s" % info["decryption"][:24] + "...")
        click.echo("  encryption: %s" % info["encryption"][:24] + "...")


@vless_enc.command(name="on")
@click.option("--force-new-keys", is_flag=True, default=False)
def vless_enc_on(force_new_keys):
    import subprocess
    from vwn.modules import xray
    try:
        xray.enable_vless_encryption(force_new_keys=force_new_keys)
    except (RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        click.echo("Ошибка: %s" % exc, err=True)
        sys.exit(1)
    click.echo("VLESS Encryption включена.")


@vless_enc.command(name="off")
def vless_enc_off():
    from vwn.modules import xray
    xray.disable_vless_encryption()
    click.echo("VLESS Encryption выключена.")


if __name__ == "__main__":
    cli()
