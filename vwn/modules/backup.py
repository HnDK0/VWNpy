"""Backup / restore / full-remove путей VWNpy.

Единый источник списков путей для CLI и TUI. Глобы раскрываются через
glob.glob (юниты xray-*.service и т.п. реально попадают в архив и удаляются).
"""

import glob
import os
import time

from vwn.core import config, shell

BACKUP_DIR = "/root/vwn_backups"

BACKUP_PATHS = [
    "/usr/local/etc/xray",
    "/usr/local/etc/mihomo",
    "/etc/nginx/conf.d",
    "/etc/nginx/cert",
    "/etc/nginx/nginx.conf",
    "/etc/cron.d/acme-renew",
    "/etc/cron.d/clear-logs",
    "/usr/local/bin/clear-logs.sh",
    "/etc/logrotate.d/xray",
    "/etc/fail2ban/jail.local",
    "/etc/fail2ban/filter.d/nginx-probe.conf",
    "/etc/systemd/system/xray-*.service",
    "/etc/systemd/system/xray-*.service.d",
    "/etc/systemd/system/mihomo-*.service",
    "/etc/systemd/system/mihomo-*.service.d",
    "/etc/systemd/system/vwn-core-guard.service",
    "/etc/systemd/system/vwn-cdn-watch.service",
    "/etc/systemd/system/vwn-cdn-watch.timer",
    "/etc/systemd/system/var-log-xray.mount",
    "/etc/systemd/system/psiphon.service",
    "/etc/systemd/system/amnezia-warp.service",
    "/usr/local/bin/xray",
    "/usr/local/bin/mihomo",
    "/usr/local/bin/mihomo.prev",
    "/root/.cloudflare_api",
    "/etc/ssh/sshd_config.d/00-vwn.conf",
    "/etc/sysctl.d/99-vwn-ipv6.conf",
]

FULL_REMOVE_PATHS = [
    "/usr/local/etc/xray",
    "/usr/local/etc/mihomo",
    "/etc/nginx/conf.d/xray.conf",
    "/etc/nginx/conf.d/sub_map.conf",
    "/etc/nginx/cert",
    "/etc/cron.d/acme-renew",
    "/etc/cron.d/clear-logs",
    "/usr/local/bin/clear-logs.sh",
    "/etc/logrotate.d/xray",
    "/etc/fail2ban/jail.local",
    "/etc/fail2ban/filter.d/nginx-probe.conf",
    "/etc/systemd/system/xray-*",
    "/etc/systemd/system/mihomo-*",
    "/etc/systemd/system/vwn-core-guard.service",
    "/etc/systemd/system/vwn-cdn-watch.service",
    "/etc/systemd/system/vwn-cdn-watch.timer",
    "/etc/systemd/system/var-log-xray.mount",
    "/etc/systemd/system/psiphon.service",
    "/etc/systemd/system/amnezia-warp.service",
    "/etc/systemd/system/user.slice.d/cpuguard.conf",
    "/usr/local/lib/vwn",
    "/usr/local/share/xray",
    "/usr/local/share/GeoLite2-Country.mmdb",
    "/usr/local/bin/xray",
    "/usr/local/bin/xray.old",
    "/usr/local/bin/mihomo",
    "/usr/local/bin/mihomo.prev",
    "/usr/local/bin/psiphon-tunnel-core",
    "/usr/local/bin/wgcf",
    "/usr/local/bin/amneziawg-go",
    "/usr/local/bin/awg-quick",
    "/root/.cloudflare_api",
    "/etc/ssh/sshd_config.d/00-vwn.conf",
    "/etc/sysctl.d/99-vwn-ipv6.conf",
    "/etc/systemd/resolved.conf.d/99-vwn-dns.conf",
    "/etc/vwn",
    "/etc/wgcf",
    "/etc/amnezia",
    "/etc/tor/torrc",
    "/usr/share/keyrings/tor-archive-keyring.gpg",
    "/etc/apt/sources.list.d/tor.list",
    "/var/lib/psiphon",
]


def expand_paths(patterns: "list[str] | None" = None) -> list[str]:
    """Раскрыть глобы в существующие пути (sorted/dedup)."""
    found: set[str] = set()
    for pattern in (BACKUP_PATHS if patterns is None else patterns):
        for path in glob.glob(pattern):
            if os.path.exists(path):
                found.add(path)
    return sorted(found)


def full_remove_paths() -> list[str]:
    """Существующие пути для полного удаления VWNpy."""
    return expand_paths(FULL_REMOVE_PATHS)


def list_backups() -> list[str]:
    """Имена архивов из BACKUP_DIR, новые первыми."""
    try:
        names = [f for f in os.listdir(BACKUP_DIR)
                 if f.endswith(".tar.gz")
                 and os.path.isfile(os.path.join(BACKUP_DIR, f))]
    except OSError:
        return []
    return sorted(names, reverse=True)


def _valid_name(fname: str) -> bool:
    return (bool(fname) and os.path.basename(fname) == fname
            and fname.endswith(".tar.gz") and ".." not in fname)


def create_backup() -> "tuple[bool, str]":
    """Создать tar.gz из BACKUP_PATHS. Возвращает (ok, путь|ошибка)."""
    paths = expand_paths()
    if not paths:
        return False, "Нечего бэкапить."
    try:
        os.makedirs(BACKUP_DIR, exist_ok=True)
        os.chmod(BACKUP_DIR, 0o700)
    except OSError as exc:
        return False, f"Не удалось создать {BACKUP_DIR}: {exc}"
    ts = time.strftime("%Y%m%d_%H%M%S")
    archive = os.path.join(BACKUP_DIR, f"vwn_{ts}.tar.gz")
    try:
        fd = os.open(archive, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
    except FileExistsError:
        archive = os.path.join(BACKUP_DIR, f"vwn_{ts}_{os.getpid()}.tar.gz")
        try:
            fd = os.open(archive, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        except OSError as exc:
            return False, f"Не удалось создать архив: {exc}"
    except OSError as exc:
        return False, f"Не удалось создать архив: {exc}"
    r = shell.run(["tar", "-czf", archive, *paths],
                  capture=True, check=False)
    if r is None or getattr(r, "returncode", 1) != 0:
        detail = ((getattr(r, "stderr", None) or getattr(r, "stdout", None)
                   or "").strip() or "ошибка tar")
        try:
            os.remove(archive)
        except OSError:
            pass
        return False, f"Ошибка бэкапа: {detail[:200]}"
    try:
        os.chmod(archive, 0o600)
    except OSError:
        pass
    return True, archive


def delete_backup(fname: str) -> bool:
    """Удалить архив из BACKUP_DIR."""
    if not _valid_name(fname):
        return False
    path = os.path.join(BACKUP_DIR, fname)
    if not os.path.isfile(path):
        return False
    try:
        os.remove(path)
        return True
    except OSError:
        return False


def _unit_exists(svc: str) -> bool:
    for directory in (config.SYSTEMD_DIR, "/lib/systemd/system",
                      "/usr/lib/systemd/system"):
        if os.path.isfile(os.path.join(directory, f"{svc}.service")):
            return True
    return False


def _append_msg(base: str, extra: str) -> str:
    if not extra:
        return base
    return f"{base}; {extra}" if base else extra


def restore_backup(fname: str) -> "tuple[bool, str]":
    """Восстановить конфиги из архива. Возвращает (ok, сообщение)."""
    if not _valid_name(fname):
        return False, f"Некорректное имя бэкапа: {fname!r}"
    archive = os.path.join(BACKUP_DIR, fname)
    if not os.path.isfile(archive):
        return False, f"Файл {fname} не найден."
    chk = shell.run(["tar", "-tzf", archive], capture=True, check=False)
    if chk is None or getattr(chk, "returncode", 1) != 0:
        detail = ((getattr(chk, "stderr", None) or getattr(chk, "stdout", None)
                   or "").strip() or "архив повреждён")
        return False, f"Ошибка распаковки: {detail[:200]}"
    from vwn.cores import registry

    # Остановить все существующие сервисы ядер и nginx перед заменой файлов.
    stopped: set[str] = set()
    for name in config.CORE_NAMES:
        try:
            backend = registry.get_core(name)
        except ValueError:
            continue
        for svc in backend.services:
            if svc not in stopped and _unit_exists(svc):
                stopped.add(svc)
                shell.run(["systemctl", "stop", svc], check=False)
    if _unit_exists(config.NGINX_SERVICE):
        shell.run(["systemctl", "stop", config.NGINX_SERVICE], check=False)

    ok = False
    message = ""
    try:
        r = shell.run(["tar", "-xzf", archive, "-C", "/"],
                      capture=True, check=False)
        if r is not None and getattr(r, "returncode", 1) == 0:
            ok = True
        else:
            detail = ((getattr(r, "stderr", None) or getattr(r, "stdout", None)
                       or "").strip() or "tar завершился с ошибкой")
            message = f"Ошибка распаковки: {detail[:200]}"
    finally:
        shell.run(["systemctl", "daemon-reload"], check=False)
        warning = registry.sanitize()
        active = registry.get_core()
        for name in config.CORE_NAMES:
            if name == active.name:
                continue
            try:
                other = registry.get_core(name)
            except ValueError:
                continue
            for svc in other.services:
                if _unit_exists(svc):
                    shell.run(["systemctl", "disable", svc], check=False)
        for svc in list(registry.active_services(active)) + [config.NGINX_SERVICE]:
            if not _unit_exists(svc):
                continue
            if svc == config.NGINX_SERVICE:
                nr = shell.run(["nginx", "-t"], capture=True, check=False,
                               timeout=15)
                if nr is not None and getattr(nr, "returncode", 1) != 0:
                    detail = ((getattr(nr, "stderr", None)
                               or getattr(nr, "stdout", None) or "").strip())
                    message = _append_msg(
                        message, f"nginx -t: {detail[-200:] or 'ошибка'}")
                    continue
            shell.run(["systemctl", "restart", svc], check=False)
        if warning:
            message = _append_msg(message, warning)
    if ok:
        return True, message or "Восстановлено."
    return False, message
