"""Privacy mode: disable logging across Xray, Nginx, journald, tmpfs."""

import logging
import os
import re
import time

from vwn.core import config, shell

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
    return [os.path.join(d, f) for f in config.XRAY_CONFIG_FILES
            if os.path.isfile(os.path.join(d, f))]


def _mihomo_set_log(level: str) -> None:
    config.vwn_conf_set("MIHOMO_LOG_LEVEL", level)
    from vwn.cores import registry
    try:
        if registry.get_core().name == "mihomo":
            registry.get_core("mihomo").refresh(restart=False)
    except Exception as exc:
        logging.debug("mihomo refresh during privacy log change failed: %s", exc)


def _services() -> tuple[str, ...]:
    from vwn.cores import registry
    return registry.active_services(registry.get_core())


def _set_xray_log_level(cfg: str, access: str, level: str) -> None:
    if not os.path.isfile(cfg):
        return
    import json
    with open(cfg) as f:
        c = json.load(f)
    c.setdefault("log", {})
    c["log"]["access"] = access
    c["log"]["loglevel"] = level
    with open(cfg, "w") as f:
        json.dump(c, f, indent=2, ensure_ascii=False)


def _xray_disable_log() -> None:
    for c in _xray_configs():
        _set_xray_log_level(c, "none", "none")


def _xray_restore_log() -> None:
    for c in _xray_configs():
        if not os.path.isfile(c):
            continue
        import json
        with open(c) as f:
            cfg = json.load(f)
        cfg.setdefault("log", {})
        cfg["log"].pop("access", None)
        cfg["log"]["loglevel"] = "warning"
        with open(c, "w") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)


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
    with open(path, "w") as f:
        f.write(new)
    return True


def _nginx_set_access_log(state: str) -> None:
    changed = False
    for p in (config.NGINX_LOOPBACK_CONF, config.NGINX_MAIN_CONF):
        if _rewrite_nginx_conf(p, state):
            changed = True
    if changed and shell.run(["nginx", "-t"], check=False).returncode == 0:
        shell.run(["systemctl", "reload", "nginx"], check=False)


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
        with open(f, "w") as fp:
            fp.write("[Service]\nStandardOutput=null\nStandardError=null\n")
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


def _enable_tmpfs() -> None:
    os.makedirs(_XRAY_LOG_DIR, exist_ok=True)
    unit = (
        "[Unit]\nDescription=tmpfs for xray logs (privacy mode)\n"
        "Before=xray-reality.service\n\n"
        "[Mount]\nWhat=tmpfs\nWhere=/var/log/xray\nType=tmpfs\n"
        "Options=defaults,noatime,size=32m,mode=750\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )
    with open(_tmpfs_mount(), "w") as f:
        f.write(unit)
    shell.run(["systemctl", "daemon-reload"], check=False)
    shell.run(["systemctl", "enable", "--now", "var-log-xray.mount"], check=False)
    for f in _XRAY_LOGS:
        shell.run(["touch", f], check=False)
    _chown_xray_logs()


def _disable_tmpfs() -> None:
    shell.run(["systemctl", "disable", "--now", "var-log-xray.mount"], check=False)
    if os.path.isfile(_tmpfs_mount()):
        os.remove(_tmpfs_mount())
    shell.run(["systemctl", "daemon-reload"], check=False)
    os.makedirs(_XRAY_LOG_DIR, exist_ok=True)
    for f in _XRAY_LOGS:
        shell.run(["touch", f], check=False)
    _chown_xray_logs()


def _shred_logs() -> None:
    for f in _XRAY_LOGS + [_NGINX_LOG, "/var/log/nginx/error.log"]:
        if os.path.isfile(f):
            shell.run(["shred", "-u", f], check=False)
            shell.run(["touch", f], check=False)
    # touch от root создаёт root-owned файлы: User=xray не сможет их открыть
    _chown_xray_logs()
    shell.run(["journalctl", "--rotate"], check=False)
    shell.run(["journalctl", "--vacuum-time=1s"], check=False)


def _core_log_off() -> bool:
    if config.core_name() == "mihomo":
        return config.vwn_conf_get("MIHOMO_LOG_LEVEL") == "silent"
    cfgs = _xray_configs()
    if not cfgs:
        return False
    import json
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


def enable() -> None:
    if status()["score"] >= 4:
        config.vwn_conf_set(_PRIVACY_FLAG, "1")
        return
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
    for svc in services:
        shell.run(["systemctl", "restart", svc], check=False)
    _enable_tmpfs()
    _shred_logs()
    config.vwn_conf_set(_PRIVACY_FLAG, "1" if _real_score() >= 3 else "0")


def disable() -> None:
    if status()["score"] == 0:
        config.vwn_conf_set(_PRIVACY_FLAG, "0")
        return
    _xray_restore_log()
    _mihomo_set_log("warning")
    _nginx_set_access_log("on")
    services = _services()
    for svc in services:
        _systemd_output(svc, "restore")
    shell.run(["systemctl", "daemon-reload"], check=False)
    for svc in services:
        shell.run(["systemctl", "stop", svc], check=False)
    _disable_tmpfs()
    for svc in services:
        shell.run(["systemctl", "start", svc], check=False)
    config.vwn_conf_set(_PRIVACY_FLAG, "0")


def shred() -> None:
    _shred_logs()
