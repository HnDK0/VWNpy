"""Staged switch между ядрами."""

from __future__ import annotations

import os
import shutil
import subprocess
import time

from vwn.core import config, shell

from . import keystore, refresh, registry

_PENDING = "CORE_SWITCH_PENDING"
_FROM = "CORE_SWITCH_FROM"
_STAGE = "CORE_SWITCH_STAGE"
_STAGE_STARTED = "started"
_KEY_NAMES = ("REALITY_PRIVKEY", "REALITY_PUBKEY", "SHORT_ID",
              "VLESS_ENCRYPTION", "VLESS_DECRYPTION")


def _units_reload() -> None:
    shell.run(["systemctl", "daemon-reload"], check=False)


def _systemctl_units(action: str, services) -> None:
    units = tuple(dict.fromkeys(services))
    if not units:
        return
    r = shell.run(["systemctl", action, *units], check=False, capture=True)
    if (r is not None and getattr(r, "returncode", 0) != 0
            and len(units) > 1):
        # Батч с отсутствующим unit'ом может не применить остальные:
        # добиваем по одному (отсутствующие юниты просто пропустятся).
        for svc in units:
            shell.run(["systemctl", action, svc], check=False, capture=True)


def _stop_services(services) -> None:
    _systemctl_units("stop", services)


def _disable_services(services) -> None:
    _systemctl_units("disable", services)


def _enable_services(services) -> None:
    _systemctl_units("enable", services)


def _start_services(services) -> list[str]:
    failed: list[str] = []
    for svc in services:
        r = shell.run(["systemctl", "start", svc], capture=True, check=False)
        if r is not None and r.returncode != 0:
            detail = (r.stderr or r.stdout or "").strip()
            failed.append(f"{svc}: {detail[:200]}" if detail else svc)
    return failed


def _wait_ports_free(services: tuple[str, ...], timeout: float = 10.0) -> list[int]:
    """Дождаться, пока порты target-сервисов освободятся после stop."""
    ports = [p for p in (_port_for(svc) for svc in services) if p]
    if not ports:
        return []
    deadline = time.monotonic() + timeout
    while True:
        busy = [p for p in ports if shell.port_listening(p, timeout=0.25)]
        if not busy:
            return []
        if time.monotonic() >= deadline:
            return busy
        time.sleep(0.25)


def _active_services(backend) -> tuple[str, ...]:
    return registry.active_services(backend)


def _port_for(service: str) -> "int | None":
    suffix = service.rsplit("-", 1)[-1]
    if suffix == "reality":
        try:
            return int(config.vwn_conf_get("REALITY_PORT") or config.REALITY_PUBLIC_PORT)
        except ValueError:
            return config.REALITY_PUBLIC_PORT
    if suffix == "grpc":
        return config.XRAY_GRPC_PORT
    if suffix == "xhttp":
        return config.XRAY_XHTTP_PORT
    if suffix == "ws":
        return config.XRAY_WS_PORT
    return None


def _port_listening(port: int) -> bool:
    """Проверить, слушает ли порт (сокет, без `ss` и без «нет данных = True»)."""
    return shell.port_listening(port, timeout=0.25)


def _reality_tls_ok() -> bool:
    domain = config.vwn_conf_get("DOMAIN")
    if not domain:
        return True
    port = _port_for("reality") or config.REALITY_PUBLIC_PORT
    r = shell.run(
        ["openssl", "s_client", "-connect", f"127.0.0.1:{port}",
         "-servername", domain, "-tls1_3", "-brief"],
        capture=True, check=False, timeout=10,
        stdin=subprocess.DEVNULL,
    )
    return True if r is None or r.returncode == 127 else r.returncode == 0


def _transport_ok() -> bool:
    """Проверить nginx→core для gRPC/XHTTP без полного VLESS-клиента."""
    if (config.vwn_conf_get("VLESS_DECRYPTION") or "none") != "none":
        return True
    domain = config.vwn_conf_get("DOMAIN") or ""
    if not domain:
        return True
    disabled = _disabled_protocols()
    port = 443 if "reality" in disabled else config.NGINX_LOOPBACK_PORT
    resolve = f"{domain}:{port}:127.0.0.1"

    def code(args: list[str]) -> str:
        r = shell.run(
            ["curl", "-sk", "-o", "/dev/null", "-m", "8", "-w", "%{http_code}",
             "--resolve", resolve, *args],
            capture=True, check=False, timeout=12,
        )
        if r is None or r.returncode == 127:
            return "200"
        return (r.stdout or "").strip()

    svc = config.vwn_conf_get("GRPC_SERVICE") or ""
    if "grpc" not in disabled and svc:
        c = code(["--http2", "-X", "POST", "-H", "content-type: application/grpc",
                  "--data-binary", "", f"https://{domain}:{port}/{svc}/Tun"])
        if c != "200":
            return False

    path = config.vwn_conf_get("XHTTP_PATH") or ""
    if "xhttp" not in disabled and path:
        c = code(["--http2", f"https://{domain}:{port}{path}/"])
        if c in ("", "000", "502", "503", "504"):
            return False
    return True


def _wait_services_ready(services: tuple[str, ...], timeout: float = 12.0) -> None:
    """Дождаться активности сервисов и открытия их портов до таймаута."""
    if not services:
        return
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if all(shell.service_active(svc) for svc in services):
            break
        time.sleep(0.25)
    else:
        return
    ports = [p for p in (_port_for(svc) for svc in services) if p]
    if not ports:
        return
    while time.monotonic() < deadline:
        if all(_port_listening(p) for p in ports):
            return
        time.sleep(0.25)


def _healthy(services: tuple[str, ...]) -> list[str]:
    failed = [svc for svc in services if not shell.service_active(svc)]
    if failed:
        return failed
    for svc in services:
        port = _port_for(svc)
        if port and not _port_listening(port):
            failed.append(svc)
    if not failed and "reality" not in _disabled_protocols():
        reality = [svc for svc in services if svc.endswith("-reality")]
        if reality and not _reality_tls_ok():
            failed.extend(reality)
    if not failed and not _transport_ok():
        failed.append("transport")
    return failed


def _disabled_protocols() -> set[str]:
    from vwn.modules.sub import get_disabled_protocols

    return get_disabled_protocols()


def _clear_pending() -> None:
    for key in (_PENDING, _FROM, _STAGE):
        config.vwn_conf_del(key)


def _snapshot_keys() -> dict[str, "str | None"]:
    return {key: config.vwn_conf_get(key) for key in _KEY_NAMES}


def _keys_changed(before: dict[str, "str | None"]) -> bool:
    return any(config.vwn_conf_get(key) != value for key, value in before.items())


def _backup_core(old) -> None:
    if os.geteuid() != 0:
        return
    dest = os.path.join("/root", "vwn_backups",
                        time.strftime("%Y%m%d-%H%M%S") + "-" + old.name)
    try:
        os.makedirs(dest, exist_ok=True)
        for name in getattr(old, "config_files", ()):
            src = os.path.join(getattr(old, "config_dir", ""), name)
            if os.path.isfile(src):
                shutil.copy2(src, dest)
        conf = config.vwn_conf_path()
        if os.path.isfile(conf):
            shutil.copy2(conf, dest)
    except OSError:
        pass


def ensure_guard_unit() -> None:
    if os.geteuid() != 0:
        return
    path = os.path.join(config.SYSTEMD_DIR, "vwn-core-guard.service")
    unit = ("[Unit]\nDescription=VWN core switch recovery\n"
            "After=network-online.target\nWants=network-online.target\n\n"
            "[Service]\nType=oneshot\n"
            "ExecStart=/usr/local/bin/vwn core recover\n\n"
            "[Install]\nWantedBy=multi-user.target\n")
    try:
        os.makedirs(config.SYSTEMD_DIR, exist_ok=True)
        try:
            with open(path, encoding="utf-8") as fh:
                current = fh.read()
        except OSError:
            current = None
        if current == unit:
            return
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(unit)
    except OSError:
        return
    _units_reload()
    shell.run(["systemctl", "enable", "vwn-core-guard.service"], check=False)


def _read_nginx_conf() -> "str | None":
    try:
        with open(config.NGINX_LOOPBACK_CONF, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


def _restore_nginx_conf(old: "str | None") -> None:
    if old is None:
        return
    try:
        with open(config.NGINX_LOOPBACK_CONF, "w", encoding="utf-8") as fh:
            fh.write(old)
    except OSError as exc:
        from vwn.core.color import _err

        _err.print(f"switch: не удалось восстановить "
                   f"{config.NGINX_LOOPBACK_CONF}: {exc}")


def _restart_nginx(backup: "str | None" = None) -> None:
    try:
        shell.run(["nginx", "-t"], check=True, capture=True, timeout=15)
    except subprocess.CalledProcessError as exc:
        _restore_nginx_conf(backup)
        detail = ((getattr(exc, "stderr", None)
                   or getattr(exc, "output", None) or "") or "").strip()[-500:]
        raise RuntimeError(f"nginx -t не прошёл: {detail}") from exc
    except Exception:
        _restore_nginx_conf(backup)
        raise
    shell.run(["systemctl", "restart", config.NGINX_SERVICE], check=False)


def _restore_old(old) -> None:
    config.vwn_conf_set("CORE", old.name)
    old.rebuild(refresh_ip=False)
    _units_reload()
    active = _active_services(old)
    _enable_services(active)
    _start_services(active)
    _restart_nginx()


def recover_pending() -> None:
    """Завершить прерванный switch после падения/перезагрузки."""
    pending = config.vwn_conf_get(_PENDING)
    if not pending:
        return
    from_name = config.vwn_conf_get(_FROM) or config.CORE_DEFAULT
    stage = config.vwn_conf_get(_STAGE)
    try:
        target = registry.get_core(pending)
        old = registry.get_core(from_name)
    except ValueError:
        _clear_pending()
        return

    target_services = _active_services(target)
    if (stage == _STAGE_STARTED and target_services
            and all(shell.service_active(svc) for svc in target_services)):
        _stop_services(old.services)
        _disable_services(old.services)
        config.vwn_conf_set("CORE", target.name)
        _clear_pending()
        return

    _stop_services(target.services)
    _disable_services(target.services)
    _restore_old(old)
    _clear_pending()


def switch_to(name: str) -> None:
    """Переключить активное ядро с откатом при неудачном старте."""
    target = registry.get_core(name)
    old = registry.get_core()
    if target.name == old.name:
        target.rebuild(refresh_ip=True)
        shell.nginx_reload()
        if target.name != "mihomo":
            # MihomoBackend.rebuild уже перезапускает активные сервисы
            refresh.restart_active_services()
        return

    if not target.available():
        target.install()
    keystore.migrate_from_xray_configs()
    keystore.repair_reality_pubkey()
    # Xray-JSON -> TUNNELS_STATE до смены CORE (старые установки без state).
    from vwn.core import tunnel_state
    tunnel_state.sync()
    if target.name == "xray":
        # VE по умолчанию: если ключей нет, сгенерировать их до снапшота
        # key-guard, иначе rebuild изменит ключи и переключение откатится.
        from vwn.modules import xray as _xray
        _xray.resolve_vless_policy()
    _backup_core(old)
    ensure_guard_unit()

    old_name = old.name
    nginx_backup = _read_nginx_conf()
    config.vwn_conf_set(_PENDING, target.name)
    config.vwn_conf_set(_FROM, old_name)
    try:
        # CORE переключаем на время rebuild: apply_users/_paths должны
        # попасть в target backend. После rebuild возвращаем old до health-gate.
        config.vwn_conf_set("CORE", target.name)
        before = _snapshot_keys()
        target.rebuild(refresh_ip=False)
        target.write_units()
        _units_reload()
        if _keys_changed(before):
            raise RuntimeError("Ключи изменились при переключении ядра")
        config.vwn_conf_set("CORE", old_name)

        target_services = _active_services(target)
        # Останавливаем ВСЕ сервисы старого и целевого ядра, включая выключенные
        # протоколы: иначе старый процесс может держать порт и новый не забиндится.
        _stop_services(tuple(old.services) + tuple(target.services))
        # nginx должен освободить 443 до старта mihomo-reality. При reality on
        # новый конфиг слушает 127.0.0.1:8443, при reality off — 443.
        _restart_nginx(nginx_backup)
        busy = _wait_ports_free(target_services)
        if busy:
            raise RuntimeError(
                "Порты не освободились: %s. Выполнен откат на %s."
                % (", ".join(str(p) for p in busy), old.name)
            )
        start_errors = _start_services(target_services)
        _wait_services_ready(target_services)
        failed = _healthy(target_services)
        if failed:
            detail = ""
            if start_errors:
                detail = " Ошибки запуска: " + "; ".join(start_errors)
            raise RuntimeError(
                "Не удалось запустить %s: %s.%s Выполнен откат на %s."
                % (target.name, ", ".join(failed), detail, old.name)
            )

        # health-gate пройден: включаем target, фиксируем стадию и коммитим.
        _enable_services(target_services)
        config.vwn_conf_set(_STAGE, _STAGE_STARTED)
        _disable_services(old.services)
        config.vwn_conf_set("CORE", target.name)
        _clear_pending()
    except Exception:
        _stop_services(target.services)
        _disable_services(target.services)
        try:
            _restore_old(old)
        except Exception:
            # откат не удался: оставляем PENDING, чтобы recover повторил его
            raise
        _clear_pending()
        raise
