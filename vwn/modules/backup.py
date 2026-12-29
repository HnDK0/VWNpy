"""Backup / restore / full-remove путей VWNpy.

Единый источник списков путей для CLI и TUI. Глобы раскрываются через
glob.glob (юниты xray-*.service и т.п. реально попадают в архив и удаляются).
"""

import fnmatch
import glob
import logging
import os
import time

from vwn.core import config, shell

_logger = logging.getLogger(__name__)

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
    "/usr/local/lib/vwnpy/venv",
    "/usr/local/share/xray",
    "/usr/local/share/GeoLite2-Country.mmdb",
    "/usr/local/bin/xray",
    "/usr/local/bin/vwn",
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


def full_remove_services(core_services: "list[str] | tuple[str, ...]" = ()) -> list[str]:
    """Юниты для stop/disable при полном удалении: nginx → ядро → туннели/watcher."""
    return [
        "nginx.service",
        *core_services,
        "psiphon.service",
        "tor.service",
        "amnezia-warp.service",
        "vwn-cdn-watch.timer",
        "vwn-cdn-watch.service",
        "vwn-core-guard.service",
        "var-log-xray.mount",
    ]


def list_backups() -> list[str]:
    """Имена архивов из BACKUP_DIR, новые первыми."""
    try:
        names = [f for f in os.listdir(BACKUP_DIR)
                 if f.endswith(".tar.gz") and not f.startswith(".")
                 and os.path.isfile(os.path.join(BACKUP_DIR, f))]
    except OSError:
        return []
    return sorted(names, reverse=True)


def _valid_name(fname: str) -> bool:
    return (bool(fname) and not fname.startswith(".")
            and os.path.basename(fname) == fname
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
        except OSError as exc:
            _logger.warning("не удалось удалить частичный архив %s: %s",
                            archive, exc)
        return False, f"Ошибка бэкапа: {detail[:200]}"
    try:
        os.chmod(archive, 0o600)
    except OSError as exc:
        _logger.warning("не удалось выставить права 0600 на %s: %s",
                        archive, exc)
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
    except OSError as exc:
        _logger.warning("не удалось удалить бэкап %s: %s", path, exc)
        return False


def _unit_exists(svc: str) -> bool:
    # VWN ставит свои юниты только в SYSTEMD_DIR; системный nginx.service из
    # /lib (дистрибутивный) не должен считаться управляемым VWN юнитом.
    return os.path.isfile(os.path.join(config.SYSTEMD_DIR, f"{svc}.service"))


def _append_msg(base: str, extra: str) -> str:
    if not extra:
        return base
    return f"{base}; {extra}" if base else extra


def _is_managed_path(path: str) -> bool:
    for pattern in BACKUP_PATHS:
        if glob.has_magic(pattern):
            if fnmatch.fnmatch(path, pattern):
                return True
            parent = os.path.dirname(path)
            while parent and parent != "/":
                if fnmatch.fnmatch(parent, pattern):
                    return True
                parent = os.path.dirname(parent)
        elif path == pattern or path.startswith(pattern.rstrip("/") + "/"):
            return True
    return False


def _archive_managed_paths(listing: str) -> list[str]:
    """Пути из листинга архива, относящиеся к управляемым VWN путям."""
    found: list[str] = []
    seen: set[str] = set()
    for line in (listing or "").splitlines():
        raw = line.strip()
        if not raw:
            continue
        if raw.startswith("./"):
            raw = raw[2:]
        if not raw.startswith("/"):
            raw = "/" + raw
        norm = os.path.normpath(raw)
        if norm == "/" or ".." in norm.split("/"):
            continue
        if norm not in seen and _is_managed_path(norm):
            seen.add(norm)
            found.append(norm)
    return found


def _create_restore_snapshot() -> "tuple[bool, str | None, str]":
    """Снимок текущих BACKUP_PATHS до восстановления (tar.gz 0600)."""
    paths = expand_paths()
    if not paths:
        return True, None, ""
    try:
        os.makedirs(BACKUP_DIR, exist_ok=True)
        os.chmod(BACKUP_DIR, 0o700)
    except OSError as exc:
        return False, None, f"Не удалось создать снимок: {exc}"
    snapshot = os.path.join(
        BACKUP_DIR,
        f".restore_{time.strftime('%Y%m%d_%H%M%S')}_{os.getpid()}.tar.gz")
    try:
        fd = os.open(snapshot, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
    except OSError as exc:
        return False, None, f"Не удалось создать снимок: {exc}"
    r = shell.run(["tar", "-czf", snapshot, *paths],
                  capture=True, check=False)
    if r is None or getattr(r, "returncode", 1) != 0:
        detail = ((getattr(r, "stderr", None) or getattr(r, "stdout", None)
                   or "").strip() or "ошибка tar")
        try:
            os.remove(snapshot)
        except OSError as exc:
            _logger.warning("не удалось удалить снимок %s: %s",
                            snapshot, exc)
        return False, None, f"Ошибка снимка: {detail[:200]}"
    try:
        os.chmod(snapshot, 0o600)
    except OSError as exc:
        _logger.warning("не удалось выставить права 0600 на %s: %s",
                        snapshot, exc)
    return True, snapshot, ""


def _remove_new_paths(paths: list[str], existed_before: set[str]) -> None:
    for path in sorted(paths, key=lambda p: p.count("/"), reverse=True):
        if path in existed_before:
            continue
        try:
            if os.path.islink(path) or os.path.isfile(path):
                os.remove(path)
            elif os.path.isdir(path):
                os.rmdir(path)
        except OSError as exc:
            _logger.warning("не удалось удалить %s: %s", path, exc)


def _activate_restored(registry, strict: bool) -> "tuple[bool, str]":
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
    good = True
    message = ""
    for svc in list(registry.active_services(active)) + [config.NGINX_SERVICE]:
        if not _unit_exists(svc):
            continue
        if svc == config.NGINX_SERVICE:
            nr = shell.run(["nginx", "-t"], capture=True, check=False,
                           timeout=15)
            if nr is None or getattr(nr, "returncode", 1) != 0:
                detail = ((getattr(nr, "stderr", None)
                           or getattr(nr, "stdout", None) or "").strip())
                message = _append_msg(
                    message, f"nginx -t: {detail[-200:] or 'ошибка'}")
                good = False
                continue
        rr = shell.run(["systemctl", "restart", svc], check=False)
        if rr is None or getattr(rr, "returncode", 1) != 0:
            detail = ((getattr(rr, "stderr", None)
                       or getattr(rr, "stdout", None) or "").strip())
            message = _append_msg(
                message, f"restart {svc}: {detail[-200:] or 'ошибка'}")
            good = False
    if warning:
        message = _append_msg(message, warning)
    return good, message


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
    archive_paths = _archive_managed_paths(getattr(chk, "stdout", "") or "")
    existed_before = {p for p in archive_paths if os.path.lexists(p)}
    snap_ok, snapshot, snap_msg = _create_restore_snapshot()
    if not snap_ok:
        return False, snap_msg
    from vwn.cores import registry

    rollback_failed = False
    try:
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
        except Exception as exc:
            message = f"Ошибка распаковки: {exc}"

        if ok:
            good, extra = _activate_restored(registry, strict=True)
            message = _append_msg(message, extra)
            if not good:
                ok = False
        if not ok:
            _remove_new_paths(archive_paths, existed_before)
            if snapshot:
                rb = shell.run(["tar", "-xzf", snapshot, "-C", "/"],
                               capture=True, check=False)
                if rb is None or getattr(rb, "returncode", 1) != 0:
                    rollback_failed = True
                    detail = ((getattr(rb, "stderr", None)
                               or getattr(rb, "stdout", None)
                               or "").strip() or "ошибка tar")
                    message = _append_msg(
                        message,
                        f"откат снимка не удался ({detail[:200]}); "
                        f"снимок сохранён: {snapshot}")
            _, extra = _activate_restored(registry, strict=False)
            message = _append_msg(message, extra)
        if ok:
            return True, message or "Восстановлено."
        return False, message
    except BaseException:
        try:
            _remove_new_paths(archive_paths, existed_before)
            if snapshot:
                rb = shell.run(["tar", "-xzf", snapshot, "-C", "/"],
                               capture=True, check=False)
                if rb is None or getattr(rb, "returncode", 1) != 0:
                    rollback_failed = True
                    detail = ((getattr(rb, "stderr", None)
                               or getattr(rb, "stdout", None)
                               or "").strip() or "ошибка tar")
                    _logger.warning(
                        "откат снимка после исключения не удался (%s); "
                        "снимок сохранён: %s", detail[:200], snapshot)
            _activate_restored(registry, strict=False)
        except BaseException as rb_exc:
            rollback_failed = True
            _logger.warning("не удалось выполнить откат после исключения: %s",
                            rb_exc)
        raise
    finally:
        if snapshot and not rollback_failed:
            try:
                os.remove(snapshot)
            except OSError as exc:
                _logger.warning("не удалось удалить снимок %s: %s",
                                snapshot, exc)
