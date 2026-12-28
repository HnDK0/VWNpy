"""Security: BBR, Fail2Ban, UFW, SSH port."""

import os
import re
import shutil
import time

from vwn.core import config, shell


# ── BBR ────────────────────────────────────────────────────────────

def bbr_status() -> dict:
    r = shell.run(["sysctl", "net.ipv4.tcp_congestion_control"],
                   capture=True, check=False)
    algo = ""
    if r.returncode == 0:
        m = re.search(r"= (\S+)", r.stdout or "")
        if m:
            algo = m.group(1)
    return {"enabled": algo == "bbr", "algo": algo or "unknown"}


def bbr_enable() -> None:
    if bbr_status()["enabled"]:
        return
    for param, val in [("net.core.default_qdisc", "fq"),
                       ("net.ipv4.tcp_congestion_control", "bbr")]:
        shell.run(["sysctl", "-w", f"{param}={val}"], check=False)
    _append_if_missing("/etc/sysctl.conf",
                       "net.core.default_qdisc = fq\n"
                       "net.ipv4.tcp_congestion_control = bbr\n")


# ── Fail2Ban ───────────────────────────────────────────────────────

_F2B_JAIL_LOCAL = "/etc/fail2ban/jail.local"

_F2B_CONFIG = """[DEFAULT]
ignoreip = 127.0.0.1/8 ::1
bantime = 3600
findtime = 600
maxretry = 5

[sshd]
enabled = true
port = ssh
logpath = %(sshd_log)s
backend = systemd
"""


def fail2ban_install() -> None:
    if shell.service_active("fail2ban"):
        return
    shell.run(["apt-get", "install", "-y", "fail2ban"], timeout=60, check=False)
    os.makedirs(os.path.dirname(_F2B_JAIL_LOCAL), exist_ok=True)
    _append_if_missing(_F2B_JAIL_LOCAL, _F2B_CONFIG)
    shell.run(["systemctl", "enable", "--now", "fail2ban"], check=False)
    time.sleep(2)


def fail2ban_status(active: "bool | None" = None) -> dict:
    if active is None:
        active = shell.service_active("fail2ban")
    jailed = 0
    if active:
        r = shell.run(["fail2ban-client", "status", "sshd"],
                       capture=True, check=False)
        if r.returncode == 0:
            m = re.search(r"Currently banned:\s*(\d+)", r.stdout or "")
            if m:
                jailed = int(m.group(1))
    return {"active": active, "jailed": jailed}


def fail2ban_start() -> None:
    shell.run(["systemctl", "start", "fail2ban"], check=False)


def fail2ban_stop() -> None:
    shell.run(["systemctl", "stop", "fail2ban"], check=False)


# ── UFW ────────────────────────────────────────────────────────────

def ufw_installed() -> bool:
    return shutil.which("ufw") is not None


def ufw_status() -> dict:
    if not ufw_installed():
        return {"active": False, "installed": False, "rules": []}
    r = shell.run(["ufw", "status", "numbered"], capture=True, check=False)
    text = r.stdout or ""
    is_active = "Status: active" in text
    rules = []
    if r.returncode == 0:
        for line in text.splitlines():
            line = line.strip()
            if line and (line[0].isdigit() or line[0] == "["):
                rules.append(line)
    return {"active": is_active, "installed": True, "rules": rules}


def ufw_allow(port: int, proto: str = "tcp", comment: str = "") -> None:
    if not ufw_installed():
        shell.run(["apt-get", "install", "-y", "ufw"], timeout=60, check=False)
    args = ["ufw", "allow", f"{port}/{proto}"]
    if comment:
        args += ["comment", comment]
    shell.run(args, check=False)


def ufw_deny(port: int, proto: str = "tcp") -> None:
    if not ufw_installed():
        return
    shell.run(["ufw", "delete", "allow", f"{port}/{proto}"], check=False)


# ── SSH port ───────────────────────────────────────────────────────

def _sshd_config_path() -> str:
    return "/etc/ssh/sshd_config"


def _sshd_dropin_path() -> str:
    return "/etc/ssh/sshd_config.d/00-vwn.conf"


def _run_ok(r) -> bool:
    return r is not None and getattr(r, "returncode", 1) == 0


def _parse_ssh_port() -> int:
    """Прочитать текущий порт SSH из sshd_config."""
    path = _sshd_config_path()
    if not os.path.isfile(path):
        return 22
    with open(path) as f:
        for line in f:
            line = line.strip()
            # Port 22 (без #), игнорируем закомментированные
            m = re.match(r"^Port\s+(\d+)$", line)
            if m:
                return int(m.group(1))
    return 22


# ponytail: ss -tlnp не кросс-платформенный (нет на минимальных установках),
# используем /proc/net/tcp как fallback. Если и его нет — ошибка.
def _port_in_use(port: int) -> bool:
    r = shell.run(["ss", "-tlnp"], capture=True, check=False)
    if _run_ok(r):
        ports = set()
        for line in (r.stdout or "").splitlines():
            parts = line.split()
            if len(parts) < 4 or parts[0] != "LISTEN":
                continue
            local = parts[3]
            if ":" in local:
                ports.add(local.rsplit(":", 1)[1])
        if str(port) in ports:
            return True
        return False
    # fallback: /proc/net/tcp{,6} (только LISTEN, state 0A)
    for proc in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(proc) as f:
                next(f, None)
                for line in f:
                    parts = line.strip().split()
                    if len(parts) >= 4 and parts[3] == "0A":
                        local = parts[1]
                        if ":" not in local:
                            continue
                        hex_port = local.rsplit(":", 1)[1]
                        try:
                            if int(hex_port, 16) == port:
                                return True
                        except ValueError:
                            continue
        except OSError:
            continue
    return False


def _ensure_sshd_include() -> None:
    """Добавить Include sshd_config.d, если основной конфиг его не подключает."""
    path = _sshd_config_path()
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8") as f:
        content = f.read()
    if re.search(r"(?im)^\s*Include\s+\S*sshd_config\.d", content):
        return
    new = "Include /etc/ssh/sshd_config.d/*.conf\n" + content
    with open(path, "w", encoding="utf-8") as f:
        f.write(new)


def _sshd_set(key: str, value: str) -> None:
    """Записать параметр в высокоприоритетный drop-in 00-vwn.conf."""
    path = _sshd_dropin_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    lines: list[str] = []
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    out: list[str] = []
    found = False
    for line in lines:
        if re.match(rf"^\s*{re.escape(key)}\s+", line, re.I):
            if not found:
                out.append(f"{key} {value}")
                found = True
            continue
        out.append(line)
    if not found:
        out.append(f"{key} {value}")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")


def ssh_disable_password_auth() -> None:
    dropin = _sshd_dropin_path()
    main = _sshd_config_path()
    old_dropin = None
    if os.path.isfile(dropin):
        with open(dropin, encoding="utf-8") as f:
            old_dropin = f.read()
    old_main = None
    if os.path.isfile(main):
        with open(main, encoding="utf-8") as f:
            old_main = f.read()

    def _restore() -> None:
        if old_dropin is None:
            if os.path.isfile(dropin):
                os.remove(dropin)
        else:
            os.makedirs(os.path.dirname(dropin), exist_ok=True)
            with open(dropin, "w", encoding="utf-8") as f:
                f.write(old_dropin)
        if old_main is not None:
            with open(main, "w", encoding="utf-8") as f:
                f.write(old_main)

    try:
        _ensure_sshd_include()
        _sshd_set("PasswordAuthentication", "no")
        _sshd_set("ChallengeResponseAuthentication", "no")
        _sshd_set("PermitRootLogin", "prohibit-password")
        v = shell.run(["sshd", "-t"], capture=True, check=False)
    except Exception:
        _restore()
        raise
    if not _run_ok(v):
        _restore()
        detail = ((getattr(v, "stderr", None) or getattr(v, "stdout", None)
                   or "").strip() or "sshd -t failed")
        raise RuntimeError(f"sshd -t failed: {detail}")
    for svc in ("sshd", "ssh"):
        if _run_ok(shell.run(["systemctl", "restart", svc], check=False)):
            return


def _ssh_parse_main() -> dict:
    # sshd применяет первое встреченное значение; drop-in 00-vwn.conf
    # (если подключён) имеет приоритет над основной строкой.
    pw = True
    root = False
    seen_pw = seen_root = False
    for path in (_sshd_dropin_path(), _sshd_config_path()):
        try:
            with open(path) as f:
                in_match = False
                for line in f:
                    line = line.strip()
                    if line.startswith("#") or not line:
                        continue
                    if re.match(r"(?i)^Match\b", line):
                        in_match = True
                    if in_match:
                        continue
                    m = re.match(r"(?i)PasswordAuthentication\s+(\S+)", line)
                    if m and not seen_pw:
                        pw = m.group(1).lower() == "yes"
                        seen_pw = True
                    m = re.match(r"(?i)PermitRootLogin\s+(\S+)", line)
                    if m and not seen_root:
                        root = m.group(1).lower() == "yes"
                        seen_root = True
        except OSError:
            continue
    return {"password_auth": pw, "root_password_login": root}


def ssh_password_auth_status() -> dict:
    r = shell.run(["sshd", "-T"], capture=True, check=False)
    if _run_ok(r) and (r.stdout or "").strip():
        pw = True
        root = False
        for line in r.stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) != 2:
                continue
            key, val = parts[0].lower(), parts[1].strip().lower()
            if key == "passwordauthentication":
                pw = val == "yes"
            elif key == "permitrootlogin":
                root = val == "yes"
        return {"password_auth": pw, "root_password_login": root}
    return _ssh_parse_main()


def change_ssh_port(new_port: int) -> None:
    """Сменить SSH порт с rollback при ошибке."""
    if new_port < 1 or new_port > 65535:
        raise ValueError(f"Port out of range: {new_port}")
    old_port = _parse_ssh_port()
    if new_port == old_port:
        return
    if _port_in_use(new_port):
        raise RuntimeError(f"Port {new_port} already in use")

    path = _sshd_config_path()
    ufw_allow(new_port, "tcp", "SSH")

    old_content = ""
    with open(path) as f:
        old_content = f.read()

    match = re.search(r"(?im)^\s*Match\s+", old_content)
    head = old_content[:match.start()] if match else old_content
    tail = old_content[match.start():] if match else ""
    if re.search(r"(?im)^#?\s*Port\s+\d+", head):
        head = re.sub(r"(?im)^#?\s*Port\s+\d+", f"Port {new_port}", head)
    else:
        head = head.rstrip() + f"\nPort {new_port}\n"
    new_content = head + tail

    with open(path, "w") as f:
        f.write(new_content)

    # ponytail: ssh.socket (Ubuntu 22.10+/Debian 12+) игнорирует Port в sshd_config
    socket_was_active = shell.service_active("ssh.socket")
    if socket_was_active:
        shell.run(["systemctl", "disable", "--now", "ssh.socket"], check=False)
        shell.run(["systemctl", "daemon-reload"], check=False)

    # валидация конфига перед рестартом
    v = shell.run(["sshd", "-t"], capture=True, check=False)
    if not _run_ok(v):
        with open(path, "w") as f:
            f.write(old_content)
        ufw_deny(new_port, "tcp")
        if socket_was_active:
            shell.run(["systemctl", "enable", "--now", "ssh.socket"], check=False)
            shell.run(["systemctl", "daemon-reload"], check=False)
        detail = ((getattr(v, "stderr", None) or getattr(v, "stdout", None)
                   or "").strip() or "sshd -t failed")
        raise RuntimeError(f"sshd -t failed: {detail}")

    def _rollback(svc: str) -> None:
        with open(path, "w") as f:
            f.write(old_content)
        shell.run(["systemctl", "restart", svc], check=False)
        ufw_deny(new_port, "tcp")
        if socket_was_active:
            shell.run(["systemctl", "enable", "--now", "ssh.socket"], check=False)
            shell.run(["systemctl", "daemon-reload"], check=False)

    # restart и проверка
    for svc in ("sshd", "ssh"):
        if _run_ok(shell.run(["systemctl", "restart", svc], check=False)):
            time.sleep(2)
            if shell.service_active(svc):
                # проверить что sshd реально слушает на новом порту через sshd -T
                eff = shell.run(["sshd", "-T"], capture=True, check=False)
                eff_ports = set()
                if _run_ok(eff):
                    for ln in (eff.stdout or "").splitlines():
                        if ln.lower().startswith("port "):
                            eff_ports.add(ln.split()[1])
                if str(new_port) in eff_ports and str(old_port) not in eff_ports:
                    # старый порт больше не нужен
                    ufw_deny(old_port, "tcp")
                    return
                _rollback(svc)
                raise RuntimeError(
                    f"SSHd started but not listening on {new_port}, rolled back to {old_port}")
            _rollback(svc)
            raise RuntimeError(
                f"SSHd failed to start on {new_port}, rolled back to {old_port}")

    raise RuntimeError("No sshd/ssh service found")


# ── BBR disable ────────────────────────────────────────────────────

def bbr_disable() -> None:
    for param, val in [("net.core.default_qdisc", "pfifo_fast"),
                       ("net.ipv4.tcp_congestion_control", "cubic")]:
        shell.run(["sysctl", "-w", f"{param}={val}"], check=False)
    _remove_line("/etc/sysctl.conf",
                 "net.core.default_qdisc|net.ipv4.tcp_congestion_control")


# ── Fail2Ban remove ────────────────────────────────────────────────

def fail2ban_remove() -> None:
    shell.run(["systemctl", "stop", "fail2ban"], check=False)
    shell.run(["systemctl", "disable", "fail2ban"], check=False)
    shell.run(["apt-get", "remove", "-y", "fail2ban"], timeout=60, check=False)


# ── WebJail (nginx-probe fail2ban jail) ────────────────────────────

_WEBJAIL_FILTER = "/etc/fail2ban/filter.d/nginx-probe.conf"
_WEBJAIL_FILTER_CONF = """[Definition]
failregex = ^<HOST> -.*(?:404|400|403|444|405|500|502|503).*
ignoreregex =
"""


def webjail_enable() -> None:
    """Включить nginx-probe jail (fail2ban filter для сканеров)."""
    from vwn.modules import privacy
    if privacy.status()["enabled"]:
        raise RuntimeError("Privacy mode включён — логи отключены, WebJail бессмысленен")
    import glob as _glob
    if not shell.service_active("fail2ban"):
        fail2ban_install()
    if not _glob.glob("/var/log/nginx/access.log*"):
        raise RuntimeError("nginx access log не найден — WebJail не запустится")
    os.makedirs(os.path.dirname(_WEBJAIL_FILTER), exist_ok=True)
    with open(_WEBJAIL_FILTER, "w") as f:
        f.write(_WEBJAIL_FILTER_CONF)
    # добавить секцию в jail.local
    jail_section = "\n[nginx-probe]\nenabled = true\nport = http,https\nfilter = nginx-probe\nlogpath = /var/log/nginx/access.log\nmaxretry = 10\nfindtime = 600\nbantime = 3600\n"
    _append_if_missing(_F2B_JAIL_LOCAL, jail_section)
    shell.run(["systemctl", "restart", "fail2ban"], check=False)


def webjail_disable() -> None:
    """Отключить nginx-probe jail."""
    if os.path.isfile(_F2B_JAIL_LOCAL):
        with open(_F2B_JAIL_LOCAL) as f:
            lines = f.readlines()
        with open(_F2B_JAIL_LOCAL, "w") as f:
            skip = False
            for line in lines:
                if line.strip() == "[nginx-probe]":
                    skip = True
                elif skip and line.startswith("["):
                    skip = False
                elif not skip:
                    f.write(line)
    if os.path.isfile(_WEBJAIL_FILTER):
        os.remove(_WEBJAIL_FILTER)
    shell.run(["systemctl", "restart", "fail2ban"], check=False)


def webjail_status(active: "bool | None" = None) -> dict:
    if active is None:
        active = shell.service_active("fail2ban")
    if not active:
        return {"enabled": False, "banned": 0}
    from vwn.modules import privacy
    if privacy.flag_enabled():
        return {"enabled": False, "banned": 0}
    import subprocess as _sp
    r = shell.run(["fail2ban-client", "status", "nginx-probe"],
                   capture=True, check=False, stderr=_sp.DEVNULL)
    if r.returncode != 0:
        return {"enabled": False, "banned": 0}
    m = re.search(r"Currently banned:\s*(\d+)", r.stdout or "")
    banned = int(m.group(1)) if m else 0
    return {"enabled": True, "banned": banned}


# ── IPv6 toggle ────────────────────────────────────────────────────

_IPV6_SYSCTL = "/etc/sysctl.d/99-vwn-ipv6.conf"


def ipv6_status() -> dict:
    r = shell.run(["sysctl", "-n", "net.ipv6.conf.all.disable_ipv6"],
                   capture=True, check=False)
    disabled = r.stdout.strip() == "1" if r.returncode == 0 else False
    return {"disabled": disabled}


def ipv6_disable() -> None:
    for iface in ("all", "default", "lo"):
        shell.run(["sysctl", "-w", f"net.ipv6.conf.{iface}.disable_ipv6=1"],
                  check=False)
    shell.run(["sysctl", "-w", "net.ipv6.icmp.echo_ignore_all=1"], check=False)
    _append_if_missing(_IPV6_SYSCTL,
                       "net.ipv6.conf.all.disable_ipv6 = 1\n"
                       "net.ipv6.conf.default.disable_ipv6 = 1\n"
                       "net.ipv6.conf.lo.disable_ipv6 = 1\n"
                       "net.ipv6.icmp.echo_ignore_all = 1\n")


def ipv6_enable() -> None:
    for iface in ("all", "default", "lo"):
        shell.run(["sysctl", "-w", f"net.ipv6.conf.{iface}.disable_ipv6=0"],
                  check=False)
    shell.run(["sysctl", "-w", "net.ipv6.icmp.echo_ignore_all=0"], check=False)
    if os.path.isfile(_IPV6_SYSCTL):
        os.remove(_IPV6_SYSCTL)


# ── Helpers ────────────────────────────────────────────────────────

def _remove_line(path: str, pattern: str) -> None:
    if not os.path.isfile(path):
        return
    with open(path) as f:
        lines = f.readlines()
    kept = [l for l in lines if not re.search(pattern, l)]
    if len(kept) != len(lines):
        with open(path, "w") as f:
            f.writelines(kept)


def _append_if_missing(path: str, text: str) -> None:
    if not os.path.isfile(path):
        with open(path, "w") as f:
            f.write(text)
        return
    with open(path) as f:
        content = f.read()
    if text.strip() not in content:
        with open(path, "a") as f:
            f.write("\n" + text)


# ── CPU Guard (systemd cgroup priority) ─────────────────────────────

def _cpu_guard_units() -> list[str]:
    from vwn.cores import registry
    return list(registry.get_core().services) + [config.NGINX_SERVICE]


def _cpu_guard_services() -> list[str]:
    return [f"{s}.service" for s in _cpu_guard_units()]


def cpu_guard_status() -> bool:
    return any(
        os.path.isfile(f"/etc/systemd/system/{s}.service.d/cpuguard.conf")
        for s in _cpu_guard_units()
    )


def cpu_guard_enable() -> None:
    for svc in _cpu_guard_services():
        shell.run(["systemctl", "set-property", svc, "CPUWeight=200"], check=False)
    shell.run(["systemctl", "set-property", "user.slice", "CPUWeight=20"], check=False)
    for svc_name in _cpu_guard_units():
        drop_in = f"/etc/systemd/system/{svc_name}.service.d"
        os.makedirs(drop_in, exist_ok=True)
        with open(os.path.join(drop_in, "cpuguard.conf"), "w") as f:
            f.write("[Service]\nCPUWeight=200\nNice=-10\n")
    os.makedirs("/etc/systemd/system/user.slice.d", exist_ok=True)
    with open("/etc/systemd/system/user.slice.d/cpuguard.conf", "w") as f:
        f.write("[Slice]\nCPUWeight=20\n")
    shell.run(["systemctl", "daemon-reload"], check=False)


def cpu_guard_disable() -> None:
    for svc_name in _cpu_guard_units():
        p = f"/etc/systemd/system/{svc_name}.service.d/cpuguard.conf"
        if os.path.isfile(p):
            os.remove(p)
        try:
            os.rmdir(f"/etc/systemd/system/{svc_name}.service.d")
        except OSError:
            pass
    p = "/etc/systemd/system/user.slice.d/cpuguard.conf"
    if os.path.isfile(p):
        os.remove(p)
    try:
        os.rmdir("/etc/systemd/system/user.slice.d")
    except OSError:
        pass
    shell.run(["systemctl", "daemon-reload"], check=False)
    shell.run(["systemctl", "set-property", "user.slice", "CPUWeight=100"], check=False)
    for svc in _cpu_guard_services():
        shell.run(["systemctl", "set-property", svc, "CPUWeight=100"], check=False)
