"""Security: BBR, Fail2Ban, UFW, SSH port."""

import os
import re
import shlex
import shutil
import time
from collections import namedtuple

from vwn.core import config, shell
from vwn.core.atomic import write_atomic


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

_F2B_SECTIONS = {
    "DEFAULT": {
        "ignoreip": "127.0.0.1/8 ::1",
        "bantime": "3600",
        "findtime": "600",
        "maxretry": "5",
    },
    "sshd": {
        "enabled": "true",
        "port": "ssh",
        "logpath": "%(sshd_log)s",
        "backend": "systemd",
    },
}

_WEBJAIL_SECTIONS = {
    "nginx-probe": {
        "enabled": "true",
        "port": "http,https",
        "filter": "nginx-probe",
        "logpath": "/var/log/nginx/access.log",
        "maxretry": "10",
        "findtime": "600",
        "bantime": "3600",
    },
}

_JAIL_HEADER_RE = re.compile(r"^\s*\[([^\[\]]+)\]\s*$")
_JAIL_KEY_RE = re.compile(r"^\s*([^=:#;\s]+)\s*[=:]")


def _ensure_jail_sections(
    path: str, sections: "dict[str, dict[str, str]]"
) -> bool:
    """Добавить/обновить секции jail.local, сохранив остальной текст."""
    old = ""
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            old = fh.read()
    lines = old.splitlines()
    for name, kv in sections.items():
        header_idxs = []
        for i, line in enumerate(lines):
            m = _JAIL_HEADER_RE.match(line)
            if m and m.group(1).strip() == name:
                header_idxs.append(i)
        if not header_idxs:
            if lines and lines[-1].strip():
                lines.append("")
            lines.append(f"[{name}]")
            lines.extend(f"{k} = {v}" for k, v in kv.items())
            continue
        header_idx = header_idxs[0]
        # старый _append_if_missing мог оставить дубли секций — убираем их
        for dup_idx in reversed(header_idxs[1:]):
            end = len(lines)
            for j in range(dup_idx + 1, len(lines)):
                if _JAIL_HEADER_RE.match(lines[j]):
                    end = j
                    break
            del lines[dup_idx:end]
        end = len(lines)
        for j in range(header_idx + 1, len(lines)):
            if _JAIL_HEADER_RE.match(lines[j]):
                end = j
                break
        remaining = dict(kv)
        body = []
        for line in lines[header_idx + 1:end]:
            m = _JAIL_KEY_RE.match(line)
            if m and m.group(1) in kv:
                key = m.group(1)
                if key in remaining:
                    body.append(f"{key} = {remaining.pop(key)}")
                continue
            body.append(line)
        trailing = []
        while body and not body[-1].strip():
            trailing.insert(0, body.pop())
        body.extend(f"{k} = {v}" for k, v in remaining.items())
        body.extend(trailing)
        lines[header_idx + 1:end] = body
    new = "\n".join(lines) + ("\n" if lines else "")
    if new == old:
        return False
    write_atomic(path, new, mode=0o600)
    return True


def _remove_jail_section(path: str, name: str) -> bool:
    if not os.path.isfile(path):
        return False
    with open(path, encoding="utf-8") as fh:
        old = fh.read()
    out = []
    skipping = False
    changed = False
    for line in old.splitlines():
        m = _JAIL_HEADER_RE.match(line)
        if m:
            if m.group(1).strip() == name:
                skipping = True
                changed = True
                continue
            skipping = False
        if not skipping:
            out.append(line)
    if not changed:
        return False
    write_atomic(path, "\n".join(out) + ("\n" if out else ""), mode=0o600)
    return True


def fail2ban_install() -> None:
    active = shell.service_active("fail2ban")
    if shutil.which("fail2ban-server") is None:
        shell.run(["apt-get", "install", "-y", "fail2ban"], timeout=60, check=False)
    changed = _ensure_jail_sections(_F2B_JAIL_LOCAL, _F2B_SECTIONS)
    if not active:
        shell.run(["systemctl", "enable", "--now", "fail2ban"], check=False)
        time.sleep(2)
    elif changed:
        shell.run(["systemctl", "restart", "fail2ban"], check=False)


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


_UfwRule = namedtuple(
    "_UfwRule", "num port proto comment action source family")
_UfwAddition = namedtuple(
    "_UfwAddition", "port proto comment raw action source family")
_UFW_NUMBERED_RE = re.compile(r"^\s*\[\s*(\d+)\]\s+(.*)$")
_UFW_PORT_SPEC_RE = re.compile(r"^(\d+)(?:/(\w+))?$")
_UFW_ACTIONS = ("ALLOW", "DENY", "REJECT", "LIMIT")


def _ufw_capture(args: list[str]) -> str:
    r = shell.run(["ufw"] + args, capture=True, check=False)
    if r is None:
        return ""
    return getattr(r, "stdout", None) or ""


def _parse_ufw_numbered(text: str) -> list:
    rules = []
    for line in (text or "").splitlines():
        m = _UFW_NUMBERED_RE.match(line)
        if not m:
            continue
        rest = m.group(2)
        comment = None
        if "#" in rest:
            rest, comment = rest.split("#", 1)
            comment = comment.strip()
        parts = rest.split()
        if not parts:
            continue
        pm = _UFW_PORT_SPEC_RE.match(parts[0])
        if not pm:
            continue
        idx = 1
        family = "v4"
        if idx < len(parts) and parts[idx] == "(v6)":
            family = "v6"
            idx += 1
        action = ""
        if idx < len(parts) and parts[idx].upper() in _UFW_ACTIONS:
            action = parts[idx].upper()
            idx += 1
        direction = ""
        if idx < len(parts) and parts[idx].upper() in ("IN", "OUT", "FWD"):
            direction = parts[idx].upper()
            idx += 1
        if direction and direction != "IN":
            action = f"{action} {direction}"
        source_toks = parts[idx:]
        if source_toks and source_toks[-1] == "(v6)":
            family = "v6"
            source_toks = source_toks[:-1]
        source = " ".join(source_toks)
        if source.lower() in ("", "any", "anywhere"):
            source = "Anywhere" + (" (v6)" if family == "v6" else "")
        rules.append(_UfwRule(
            int(m.group(1)), int(pm.group(1)),
            (pm.group(2) or "tcp").lower(), comment,
            action, source, family,
        ))
    return rules


def _parse_ufw_added(text: str) -> list:
    rules = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line.startswith("ufw "):
            continue
        try:
            parts = shlex.split(line)
        except ValueError:
            continue
        if len(parts) < 3 or parts[1] == "delete":
            continue
        action = parts[1].upper()
        if action not in _UFW_ACTIONS:
            continue
        source = "Anywhere"
        family = "any"
        for i, tok in enumerate(parts):
            if tok == "from" and i + 1 < len(parts):
                src = parts[i + 1]
                if src.lower() in ("any", "anywhere", "0.0.0.0/0"):
                    source = "Anywhere"
                    family = "v4"
                elif src == "::/0":
                    source = "Anywhere (v6)"
                    family = "v6"
                else:
                    source = src
                    family = "v6" if ":" in src else "v4"
                break
        port = proto = None
        for i, tok in enumerate(parts):
            if tok == "port" and i + 1 < len(parts) and parts[i + 1].isdigit():
                port = int(parts[i + 1])
                if i + 3 < len(parts) and parts[i + 2] == "proto":
                    proto = parts[i + 3]
                break
        if port is None:
            for i, tok in enumerate(parts):
                if tok.upper() in _UFW_ACTIONS:
                    nxt = parts[i + 1] if i + 1 < len(parts) else ""
                    pm = _UFW_PORT_SPEC_RE.match(nxt)
                    if pm:
                        port = int(pm.group(1))
                        proto = pm.group(2)
                    break
        if port is None:
            continue
        comment = None
        for i, tok in enumerate(parts):
            if tok == "comment" and i + 1 < len(parts):
                comment = " ".join(parts[i + 1:])
                break
        rules.append(_UfwAddition(
            port, (proto or "tcp").lower(), comment, line,
            action, source, family,
        ))
    return rules


def _ufw_unrestricted_allow(action: str, source: str, family: str) -> bool:
    return (action == "ALLOW"
            and source.lower() in ("anywhere", "anywhere (v6)")
            and family in ("v4", "any"))


def _ufw_rule_state(port: int, proto: str) -> "tuple[bool, set[str]]":
    numbered = [r for r in _parse_ufw_numbered(
        _ufw_capture(["status", "numbered"]))
        if r.port == port and r.proto == proto]
    added = [a for a in _parse_ufw_added(_ufw_capture(["show", "added"]))
             if a.port == port and a.proto == proto]
    numbered_allow = any(
        _ufw_unrestricted_allow(r.action, r.source, r.family)
        for r in numbered)
    added_allow = any(
        _ufw_unrestricted_allow(a.action, a.source, a.family)
        for a in added)
    # status numbered — основной источник: v6-only или source-limited
    # правило не означает, что unrestricted v4 allow уже есть.
    exists = numbered_allow if numbered else added_allow
    comments = {r.comment for r in numbered if r.comment}
    comments |= {a.comment for a in added if a.comment}
    return exists, comments


def _ufw_add_rule(port: int, proto: str, comment: str = "") -> bool:
    if not ufw_installed():
        shell.run(["apt-get", "install", "-y", "ufw"], timeout=60, check=False)
    exists, _ = _ufw_rule_state(port, proto)
    if exists:
        return False
    args = ["ufw", "allow", f"{port}/{proto}"]
    if comment:
        args += ["comment", comment]
    return _run_ok(shell.run(args, check=False))


def ufw_allow(port: int, proto: str = "tcp", comment: str = "") -> None:
    _ufw_add_rule(port, proto, comment)


def _ufw_add_owned_rule(port: int, proto: str = "tcp",
                        comment: str = "") -> bool:
    """Добавить правило; True только если оно реально добавлено нами."""
    return _ufw_add_rule(port, proto, comment)


def _ufw_delete_commented(port: int, proto: str, comment: str) -> None:
    """Удалить только правила port/proto с указанным comment, перечитывая вывод."""
    while True:
        before = _ufw_capture(["status", "numbered"])
        matches = [r for r in _parse_ufw_numbered(before)
                   if r.port == port and r.proto == proto]
        commented = [r for r in matches if r.comment is not None]
        if commented:
            target = [r for r in commented if r.comment == comment]
            if not target:
                return
            victim = max(target, key=lambda r: r.num)
            shell.run(["ufw", "--force", "delete", str(victim.num)],
                      check=False)
            if _ufw_capture(["status", "numbered"]) == before:
                return
            continue
        # В некоторых версиях ufw comment не виден в numbered, а при
        # неактивном ufw status numbered вообще пуст — используем show added.
        added_before = _ufw_capture(["show", "added"])
        added = [a for a in _parse_ufw_added(added_before)
                 if a.port == port and a.proto == proto
                 and a.comment == comment]
        if not added:
            return
        parts = shlex.split(added[0].raw)
        if len(parts) >= 3 and parts[0] == "ufw":
            shell.run([parts[0], "delete"] + parts[1:], check=False)
        else:
            shell.run(["ufw", "delete", "allow", f"{port}/{proto}",
                       "comment", comment], check=False)
        if _ufw_capture(["show", "added"]) == added_before:
            return


def ufw_deny(port: int, proto: str = "tcp",
             comment: "str | None" = None) -> None:
    if not ufw_installed():
        return
    if not comment:
        shell.run(["ufw", "delete", "allow", f"{port}/{proto}"], check=False)
        return
    _ufw_delete_commented(port, proto, comment)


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
    write_atomic(path, new, mode=0o644)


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
    write_atomic(path, "\n".join(out) + "\n", mode=0o644)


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
            write_atomic(dropin, old_dropin, mode=0o644)
        if old_main is not None:
            write_atomic(main, old_main, mode=0o644)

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

    def _restart_ssh() -> "str | None":
        for svc in ("sshd", "ssh"):
            if _run_ok(shell.run(["systemctl", "restart", svc], check=False)):
                return svc
        return None

    svc = _restart_ssh()
    if svc is None:
        _restore()
        _restart_ssh()
        raise RuntimeError(
            "sshd: не удалось перезапустить сервис, конфиг восстановлен")
    eff = shell.run(["sshd", "-T"], capture=True, check=False)
    pw = None
    if _run_ok(eff) and (eff.stdout or "").strip():
        for line in eff.stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "passwordauthentication":
                pw = parts[1].strip().lower()
    if pw != "no":
        _restore()
        shell.run(["systemctl", "restart", svc], check=False)
        raise RuntimeError(
            "sshd -T: passwordauthentication не отключён, "
            "drop-in восстановлен")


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
    new_exists, _ = _ufw_rule_state(new_port, "tcp")
    _, old_comments = _ufw_rule_state(old_port, "tcp")
    old_rule_owned = "SSH" in old_comments
    added_rule = False
    if not new_exists:
        added_rule = _ufw_add_owned_rule(new_port, "tcp", "SSH")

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

    write_atomic(path, new_content, mode=0o644)

    # ponytail: ssh.socket (Ubuntu 22.10+/Debian 12+) игнорирует Port в sshd_config
    socket_was_active = shell.service_active("ssh.socket")
    if socket_was_active:
        shell.run(["systemctl", "disable", "--now", "ssh.socket"], check=False)
        shell.run(["systemctl", "daemon-reload"], check=False)

    # валидация конфига перед рестартом
    v = shell.run(["sshd", "-t"], capture=True, check=False)
    def _remove_added_rule() -> None:
        if added_rule:
            ufw_deny(new_port, "tcp", "SSH")

    if not _run_ok(v):
        write_atomic(path, old_content, mode=0o644)
        _remove_added_rule()
        if socket_was_active:
            shell.run(["systemctl", "enable", "--now", "ssh.socket"], check=False)
            shell.run(["systemctl", "daemon-reload"], check=False)
        detail = ((getattr(v, "stderr", None) or getattr(v, "stdout", None)
                   or "").strip() or "sshd -t failed")
        raise RuntimeError(f"sshd -t failed: {detail}")

    def _rollback(svc: "str | None" = None) -> None:
        write_atomic(path, old_content, mode=0o644)
        if svc:
            shell.run(["systemctl", "restart", svc], check=False)
        _remove_added_rule()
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
                    # старый порт больше не нужен; чужое правило не трогаем
                    if old_rule_owned:
                        ufw_deny(old_port, "tcp", "SSH")
                    return
                _rollback(svc)
                raise RuntimeError(
                    f"SSHd started but not listening on {new_port}, rolled back to {old_port}")
            _rollback(svc)
            raise RuntimeError(
                f"SSHd failed to start on {new_port}, rolled back to {old_port}")

    _rollback()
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
    if not shell.service_active("fail2ban"):
        raise RuntimeError("fail2ban не запущен — WebJail не запустится")
    logpath = "/var/log/nginx/access.log"
    if not _glob.glob(logpath + "*"):
        # nginx мог ещё не успеть открыть лог сразу после старта
        if os.path.isdir(os.path.dirname(logpath)):
            try:
                open(logpath, "a").close()
            except OSError:
                pass
        if not _glob.glob(logpath + "*"):
            raise RuntimeError("nginx access log не найден — WebJail не запустится")
    write_atomic(_WEBJAIL_FILTER, _WEBJAIL_FILTER_CONF, mode=0o644)
    sections = {**_F2B_SECTIONS, **_WEBJAIL_SECTIONS}
    if _ensure_jail_sections(_F2B_JAIL_LOCAL, sections):
        shell.run(["systemctl", "restart", "fail2ban"], check=False)


def webjail_disable() -> None:
    """Отключить nginx-probe jail."""
    section_removed = _remove_jail_section(_F2B_JAIL_LOCAL, "nginx-probe")
    filter_removed = False
    if os.path.isfile(_WEBJAIL_FILTER):
        os.remove(_WEBJAIL_FILTER)
        filter_removed = True
    if section_removed or filter_removed:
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
        write_atomic(os.path.join(drop_in, "cpuguard.conf"),
                     "[Service]\nCPUWeight=200\nNice=-10\n", mode=0o644)
    write_atomic("/etc/systemd/system/user.slice.d/cpuguard.conf",
                 "[Slice]\nCPUWeight=20\n", mode=0o644)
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
