"""Privacy mode: disable logging across Xray, Nginx, journald, tmpfs."""

import json
import logging
import os
import re
import time

from vwn.core import config, shell
from vwn.core.atomic import write_atomic

_PRIVACY_FLAG = "PRIVACY_MODE"
_XRAY_LOG_DIR = "/var/log/xray"
_XRAY_LOGS = [os.path.join(_XRAY_LOG_DIR, f) for f in
              ("access.log", "error.log", "reality-error.log")]
_NGINX_LOG = "/var/log/nginx/access.log"
_NGINX_MAIN_LOG_LINE = "access_log /var/log/nginx/access.log main_safe;"


def _tmpfs_mount() -> str:
    return os.path.join(config.SYSTEMD_DIR, "var-log-xray.mount")


def _dropin(svc: str) -> str:
    return os.path.join(config.SYSTEMD_DIR, f"{svc}.service.d", "no-journal.conf")


def _xray_configs() -> list[str]:
    d = config.XRAY_DIR
    paths = []
    for f in config.XRAY_CONFIG_FILES:
        for name in (f, f + ".disabled"):
            p = os.path.join(d, name)
            if os.path.isfile(p):
                paths.append(p)
    return paths


def _mihomo_effective_log_level() -> str:
    if flag_enabled():
        return "silent"
    return config.vwn_conf_get("MIHOMO_LOG_LEVEL") or "warning"


def _mihomo_set_log(level: str) -> None:
    config.vwn_conf_set("MIHOMO_LOG_LEVEL", level)
    from vwn.cores import registry
    if registry.get_core().name == "mihomo":
        registry.get_core("mihomo").refresh(restart=False)


def _services() -> tuple[str, ...]:
    from vwn.cores import registry
    return registry.active_services(registry.get_core())


def _set_xray_log_level(cfg: str, access: str, level: str) -> None:
    if not os.path.isfile(cfg):
        return
    with open(cfg) as f:
        c = json.load(f)
    log = c.setdefault("log", {})
    log["access"] = access
    log["loglevel"] = level
    write_atomic(cfg, json.dumps(c, indent=2, ensure_ascii=False))


def _xray_disable_log() -> None:
    for c in _xray_configs():
        _set_xray_log_level(c, "none", "none")


def _xray_restore_log() -> None:
    for c in _xray_configs():
        if not os.path.isfile(c):
            continue
        with open(c) as f:
            cfg = json.load(f)
        log = cfg.setdefault("log", {})
        log.pop("access", None)
        log["loglevel"] = "warning"
        write_atomic(c, json.dumps(cfg, indent=2, ensure_ascii=False))


def _rewrite_nginx_conf(path: str, state: str) -> bool:
    if not os.path.isfile(path):
        return False
    with open(path) as f:
        t = f.read()
    if state == "off":
        new = re.sub(r'(?m)^([ \t]*)access_log\s+(?!off\b)[^;\n]*;',
                     r'\1access_log off;', t)
    elif path == config.NGINX_LOOPBACK_CONF:
        # В server-блоке off заменяем только строку перед error_log:
        # в location'ах access_log off; должен остаться.
        new = re.sub(
            r'(?m)^([ \t]*)access_log[ \t]+off[ \t]*;[ \t]*\n'
            r'([ \t]*error_log[ \t]+/var/log/nginx/error\.log)',
            rf'\1{_NGINX_MAIN_LOG_LINE}\n\2', t)
    else:
        new = re.sub(r'(?m)^([ \t]*)access_log\s+off\s*;',
                     rf'\1access_log {_NGINX_LOG};', t)
    if new == t:
        return False
    write_atomic(path, new, mode=0o644)
    return True


def _rewrite_nginx_access(state: str) -> bool:
    changed = False
    for p in (config.NGINX_LOOPBACK_CONF, config.NGINX_MAIN_CONF):
        if _rewrite_nginx_conf(p, state):
            changed = True
    return changed


def _nginx_set_access_log(state: str) -> None:
    changed = _rewrite_nginx_access(state)
    if not (changed or state == "on"):
        return
    res = shell.run(["nginx", "-t"], check=False)
    if res is None or getattr(res, "returncode", 1) == 0:
        shell.run(["systemctl", "reload", "nginx"], check=False)


def _apply_privacy_to_configs() -> None:
    """Идемпотентно применить privacy-настройки к конфигам.

    Не перезапускает сервисы, не делает nginx -t/reload и не вызывает
    refresh ядра.
    """
    if not flag_enabled():
        return
    if config.vwn_conf_get("MIHOMO_LOG_LEVEL") != "silent":
        config.vwn_conf_set("MIHOMO_LOG_LEVEL", "silent")
    _xray_disable_log()
    _rewrite_nginx_access("off")


def _nginx_access_log_off() -> bool:
    p = config.NGINX_LOOPBACK_CONF
    if os.path.isfile(p):
        with open(p) as f:
            t = f.read()
        if re.search(r'(?m)^[ \t]*access_log\s+(?!off\b)', t):
            return False
        if re.search(r'(?m)^[ \t]*access_log\s+off\s*;', t):
            return True
    p = config.NGINX_MAIN_CONF
    if os.path.isfile(p):
        with open(p) as f:
            t = f.read()
        dirs = re.findall(r'(?m)^[ \t]*access_log\s+([^;\n]*);', t)
        if dirs:
            return all(v.strip().startswith("off") for v in dirs)
    return False


def _systemd_output(svc: str, action: str) -> None:
    d = os.path.join(config.SYSTEMD_DIR, f"{svc}.service.d")
    f = _dropin(svc)
    if action == "disable":
        os.makedirs(d, exist_ok=True)
        write_atomic(f, "[Service]\nStandardOutput=null\n"
                        "StandardError=null\n", mode=0o644)
    else:
        if os.path.isfile(f):
            os.remove(f)
        if os.path.isdir(d) and not os.listdir(d):
            os.rmdir(d)


def _chown_xray_logs() -> None:
    import pwd
    try:
        pwd.getpwnam("xray")
    except KeyError:
        return
    shell.run(["chown", "-R", "xray:xray", _XRAY_LOG_DIR], check=False)


def _force_remove(path: str) -> None:
    try:
        if os.path.isfile(path):
            with open(path, "wb") as fh:
                fh.truncate(0)
            os.remove(path)
    except OSError as exc:
        logging.warning("не удалось удалить лог %s: %s", path, exc)


def _shred_file(path: str) -> bool:
    if not os.path.isfile(path):
        return False
    shell.run(["shred", "-u", path], check=False)
    if path in _XRAY_LOGS:
        _force_remove(path)
    shell.run(["touch", path], check=False)
    return True


def _ensure_log_files() -> None:
    os.makedirs(_XRAY_LOG_DIR, exist_ok=True)
    for f in _XRAY_LOGS:
        try:
            d = os.path.dirname(f)
            if d:
                os.makedirs(d, exist_ok=True)
            with open(f, "ab"):
                pass
        except OSError as exc:
            logging.warning("не удалось создать лог %s: %s", f, exc)
        shell.run(["touch", f], check=False)
    _chown_xray_logs()


def _enable_tmpfs() -> None:
    os.makedirs(_XRAY_LOG_DIR, exist_ok=True)
    unit = (
        "[Unit]\nDescription=tmpfs for xray logs (privacy mode)\n"
        "Before=xray-reality.service\n\n"
        "[Mount]\nWhat=tmpfs\nWhere=/var/log/xray\nType=tmpfs\n"
        "Options=defaults,noatime,size=32m,mode=750\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )
    write_atomic(_tmpfs_mount(), unit, mode=0o644)
    shell.run(["systemctl", "daemon-reload"], check=False)
    shell.run(["systemctl", "enable", "--now", "var-log-xray.mount"], check=False)
    _ensure_log_files()


def _unmount_tmpfs() -> None:
    shell.run(["systemctl", "disable", "--now", "var-log-xray.mount"], check=False)
    if os.path.isfile(_tmpfs_mount()):
        os.remove(_tmpfs_mount())
    os.makedirs(_XRAY_LOG_DIR, exist_ok=True)


def _disable_tmpfs() -> None:
    _unmount_tmpfs()
    _ensure_log_files()


def _clear_tmpfs_logs() -> None:
    for f in _XRAY_LOGS:
        _force_remove(f)


def _shred_lower_logs() -> None:
    for f in _XRAY_LOGS:
        shell.run(["shred", "-u", f], check=False)
        _force_remove(f)
    for f in (_NGINX_LOG, "/var/log/nginx/error.log"):
        if os.path.isfile(f):
            shell.run(["shred", "-u", f], check=False)
            shell.run(["touch", f], check=False)
    _chown_xray_logs()


def _shred_logs() -> None:
    for f in _XRAY_LOGS + [_NGINX_LOG, "/var/log/nginx/error.log"]:
        _shred_file(f)
    # touch от root создаёт root-owned файлы: User=xray не сможет их открыть
    _chown_xray_logs()
    shell.run(["journalctl", "--rotate"], check=False)
    shell.run(["journalctl", "--vacuum-time=1s"], check=False)


def _mihomo_yaml_files() -> list[str]:
    from vwn.cores import mihomo as mihomo_mod
    files = []
    for key in ("reality", "grpc", "xhttp", "ws"):
        p = os.path.join(config.MIHOMO_DIR, key,
                         mihomo_mod._CONFIG_NAMES[key])
        if os.path.isfile(p):
            files.append(p)
    return files


def _yaml_silent(path: str) -> bool:
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return False
    vals = re.findall(r'(?m)^\s*log-level:\s*(.+?)\s*$', text)
    if not vals:
        return False
    for raw in vals:
        value = raw.strip()
        if value.startswith('"'):
            try:
                value = json.loads(value)
            except ValueError:
                value = value.strip('"')
        elif value.startswith("'"):
            value = value.strip("'")
        if value != "silent":
            return False
    return True


def _core_log_off() -> bool:
    if config.core_name() == "mihomo":
        files = _mihomo_yaml_files()
        if not files:
            return config.vwn_conf_get("MIHOMO_LOG_LEVEL") == "silent"
        return all(_yaml_silent(p) for p in files)
    cfgs = _xray_configs()
    if not cfgs:
        return False
    for cfg in cfgs:
        try:
            with open(cfg) as f:
                c = json.load(f)
        except (OSError, ValueError):
            return False
        if c.get("log", {}).get("loglevel") != "none":
            return False
    return True


def _real_score() -> int:
    score = 1 if _core_log_off() else 0
    if _nginx_access_log_off():
        score += 1
    services = _services()
    if services and all(os.path.isfile(_dropin(svc)) for svc in services):
        score += 1
    if shell.service_active("var-log-xray.mount"):
        score += 1
    return score


def flag_enabled() -> bool:
    """Лёгкая проверка без подсчёта score (для webjail_status)."""
    return config.vwn_conf_get(_PRIVACY_FLAG) == "1"


def status() -> dict:
    score = _real_score()
    return {"enabled": score >= 3, "score": score}


def _set_flag_by_score() -> None:
    config.vwn_conf_set(_PRIVACY_FLAG, "1" if _real_score() >= 3 else "0")


def enable() -> None:
    if status()["score"] >= 4:
        config.vwn_conf_set(_PRIVACY_FLAG, "1")
        _apply_privacy_to_configs()
        return
    try:
        _xray_disable_log()
        _mihomo_set_log("silent")
        _nginx_set_access_log("off")
        try:
            from vwn.modules.security import webjail_disable
            webjail_disable()
        except Exception as exc:
            logging.debug("webjail_disable during privacy enable failed: %s", exc)
        services = _services()
        for svc in services:
            _systemd_output(svc, "disable")
        shell.run(["systemctl", "daemon-reload"], check=False)
        _shred_logs()
        _enable_tmpfs()
        for svc in services:
            shell.run(["systemctl", "restart", svc], check=False)
    except BaseException:
        try:
            _set_flag_by_score()
        except Exception:
            config.vwn_conf_set(_PRIVACY_FLAG, "0")
        raise
    _set_flag_by_score()


def disable() -> None:
    if status()["score"] == 0:
        config.vwn_conf_set(_PRIVACY_FLAG, "0")
        return
    config.vwn_conf_set(_PRIVACY_FLAG, "0")
    services = _services()
    active_before = [svc for svc in services if shell.service_active(svc)]
    for svc in services:
        shell.run(["systemctl", "stop", svc], check=False)
    failed = False
    try:
        _clear_tmpfs_logs()
        _unmount_tmpfs()
        _shred_lower_logs()
        _xray_restore_log()
        _mihomo_set_log("warning")
        _nginx_set_access_log("on")
        for svc in services:
            _systemd_output(svc, "restore")
        shell.run(["systemctl", "daemon-reload"], check=False)
        _ensure_log_files()
    except BaseException:
        failed = True
        raise
    finally:
        if failed:
            try:
                for svc in services:
                    _systemd_output(svc, "restore")
                shell.run(["systemctl", "daemon-reload"], check=False)
                _ensure_log_files()
            except Exception as exc:
                logging.warning(
                    "privacy disable cleanup failed: %s", exc)
        for svc in active_before:
            shell.run(["systemctl", "start", svc], check=False)


def shred() -> None:
    _shred_logs()
