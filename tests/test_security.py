"""Тесты security.py (BBR, Fail2Ban, UFW, SSH port)."""

import configparser
import glob
import os
import re
import stat

import pytest

from vwn.modules import security


# ── BBR ────────────────────────────────────────────────────────────

def test_bbr_status_disabled(monkeypatch):
    class R:
        returncode = 0
        stdout = "net.ipv4.tcp_congestion_control = cubic"
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: R())
    assert security.bbr_status() == {"enabled": False, "algo": "cubic"}


def test_bbr_status_enabled(monkeypatch):
    class R:
        returncode = 0
        stdout = "net.ipv4.tcp_congestion_control = bbr"
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: R())
    assert security.bbr_status() == {"enabled": True, "algo": "bbr"}


def test_bbr_status_error(monkeypatch):
    class R:
        returncode = 1
        stdout = ""
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: R())
    assert security.bbr_status() == {"enabled": False, "algo": "unknown"}


def test_bbr_enable_already_enabled(monkeypatch):
    class R:
        returncode = 0
        stdout = "net.ipv4.tcp_congestion_control = bbr"
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: R())
    # should not call sysctl -w
    security.bbr_enable()


def test_bbr_enable_sets_params(monkeypatch, tmp_path):
    monkeypatch.setattr(security, "bbr_status",
                        lambda: {"enabled": False, "algo": "cubic"})
    monkeypatch.setattr(security, "_append_if_missing", lambda p, t: None)
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(security.shell, "run", fake_run)
    security.bbr_enable()
    sysctl_w = [c for c in calls if c[0:2] == ["sysctl", "-w"]]
    assert len(sysctl_w) == 2
    assert any("fq" in str(c) for c in sysctl_w)
    assert any("bbr" in str(c) for c in sysctl_w)


def test_mihomo_log_level_is_persisted(monkeypatch):
    from vwn.modules import privacy

    values = {}
    monkeypatch.setattr(privacy.config, "vwn_conf_set",
                        lambda k, v: values.__setitem__(k, v))

    class B:
        name = "xray"
    from vwn.cores import registry
    monkeypatch.setattr(registry, "get_core", lambda name=None: B())
    privacy._mihomo_set_log("silent")
    assert values["MIHOMO_LOG_LEVEL"] == "silent"


def test_cpu_guard_unit_names_are_not_doubled(monkeypatch):
    from vwn.cores import registry

    class B:
        services = ("xray-reality", "xray-grpc")
    monkeypatch.setattr(registry, "get_core", lambda name=None: B())
    assert security._cpu_guard_units() == ["xray-reality", "xray-grpc", "nginx"]
    assert security._cpu_guard_services() == [
        "xray-reality.service", "xray-grpc.service", "nginx.service",
    ]


# ── Fail2Ban ───────────────────────────────────────────────────────

def test_fail2ban_install_already_active(monkeypatch, tmp_path):
    jail = tmp_path / "f2b" / "jail.local"
    monkeypatch.setattr(security, "_F2B_JAIL_LOCAL", str(jail))
    monkeypatch.setattr(security.shell, "service_active", lambda s: True)
    monkeypatch.setattr(security.shutil, "which",
                        lambda name: "/usr/bin/fail2ban-server")
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(security.shell, "run", fake_run)
    security.fail2ban_install()
    assert jail.is_file()
    assert any("restart" in " ".join(c) for c in calls)
    calls.clear()
    security.fail2ban_install()
    assert calls == []


def test_fail2ban_install(monkeypatch, tmp_path):
    jail = tmp_path / "nested" / "fail2ban" / "jail.local"
    monkeypatch.setattr(security, "_F2B_JAIL_LOCAL", str(jail))
    monkeypatch.setattr(security.shell, "service_active", lambda s: False)
    monkeypatch.setattr(security.shutil, "which", lambda name: None)
    monkeypatch.setattr(security.time, "sleep", lambda s: None)
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(security.shell, "run", fake_run)
    security.fail2ban_install()
    apt_calls = [c for c in calls if "apt-get" in str(c)]
    assert any("fail2ban" in str(c) for c in apt_calls)
    assert jail.is_file()
    assert "[DEFAULT]" in jail.read_text(encoding="utf-8")
    assert "[sshd]" in jail.read_text(encoding="utf-8")


def test_fail2ban_install_skips_apt_when_package_present(monkeypatch, tmp_path):
    jail = tmp_path / "jail.local"
    monkeypatch.setattr(security, "_F2B_JAIL_LOCAL", str(jail))
    monkeypatch.setattr(security.shell, "service_active", lambda s: False)
    monkeypatch.setattr(security.shutil, "which",
                        lambda name: "/usr/bin/fail2ban-server")
    monkeypatch.setattr(security.time, "sleep", lambda s: None)
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(security.shell, "run", fake_run)
    security.fail2ban_install()
    assert not any("apt-get" in str(c) for c in calls)


def test_fail2ban_status_inactive(monkeypatch):
    monkeypatch.setattr(security.shell, "service_active", lambda s: False)
    assert security.fail2ban_status() == {"active": False, "jailed": 0}


def test_fail2ban_status_active(monkeypatch):
    monkeypatch.setattr(security.shell, "service_active", lambda s: True)
    class R:
        returncode = 0
        stdout = "Status for the jail: sshd\n|- Currently banned: 3\n|`- Total banned: 10\n`- Banned IP list: ..."
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: R())
    assert security.fail2ban_status()["active"] is True
    assert security.fail2ban_status()["jailed"] == 3


# ── UFW ────────────────────────────────────────────────────────────

class _R:
    def __init__(self, rc=0, out=""):
        self.returncode = rc
        self.stdout = out
        self.stderr = ""


class _FakeUfw:
    """Stateful ufw mock: numbered (with/without comments) + show added."""

    def __init__(self, rules=(), comments_in_numbered=True):
        self.rules = [list(r) for r in rules]  # [port, proto, comment]
        self.comments_in_numbered = comments_in_numbered
        self.calls = []

    def _numbered(self):
        lines = ["Status: active", "", "     To Action From",
                 "     -- ------ ----"]
        for i, (port, proto, comment) in enumerate(self.rules, 1):
            line = f"[{i:2d}] {port}/{proto}  ALLOW IN  Anywhere"
            if comment and self.comments_in_numbered:
                line += f"  # {comment}"
            lines.append(line)
        return "\n".join(lines) + "\n"

    def _added(self):
        lines = ["Added user rules (see 'ufw status' for running firewall):"]
        for port, proto, comment in self.rules:
            line = f"ufw allow {port}/{proto}"
            if comment:
                line += f" comment '{comment}'"
            lines.append(line)
        return "\n".join(lines) + "\n"

    def run(self, cmd, *a, **kw):
        cmd = list(cmd)
        self.calls.append(cmd)
        if cmd[:3] == ["ufw", "status", "numbered"]:
            return _R(out=self._numbered())
        if cmd[:3] == ["ufw", "show", "added"]:
            return _R(out=self._added())
        if cmd[:2] == ["ufw", "allow"]:
            rest = cmd[2:]
            if rest and rest[0].startswith("from "):
                return _R()
            spec = rest[0]
            p_s, _, proto = spec.partition("/")
            if not p_s.isdigit():
                return _R(1, "")
            port = int(p_s)
            proto = proto or "tcp"
            comment = None
            if len(rest) >= 3 and rest[1] == "comment":
                comment = " ".join(rest[2:])
            self.rules.append([port, proto, comment])
            return _R()
        if len(cmd) >= 4 and cmd[1] == "--force" and cmd[2] == "delete":
            idx = int(cmd[3]) - 1
            if 0 <= idx < len(self.rules):
                self.rules.pop(idx)
            return _R()
        if cmd[:3] == ["ufw", "delete", "allow"]:
            p_s, _, proto = cmd[3].partition("/")
            port = int(p_s)
            proto = proto or "tcp"
            comment = None
            if len(cmd) >= 6 and cmd[4] == "comment":
                comment = " ".join(cmd[5:])
            for i, (rp, rpr, rc) in enumerate(self.rules):
                if rp != port or rpr != proto:
                    continue
                if comment is not None and rc != comment:
                    continue
                self.rules.pop(i)
                break
            return _R()
        return _R()


class _ActionUfw:
    """Stateful ufw mock with action/source/family for numbered and added."""

    def __init__(self, rules=(), comments_in_numbered=True):
        self.rules = [list(r) for r in rules]
        self.comments_in_numbered = comments_in_numbered
        self.calls = []

    def _numbered(self):
        lines = ["Status: active", "", "     To Action From",
                 "     -- ------ ----"]
        for i, (port, proto, comment, action, source, family) in enumerate(
                self.rules, 1):
            to = f"{port}/{proto}" + (" (v6)" if family == "v6" else "")
            src = source + (" (v6)" if family == "v6"
                            and source == "Anywhere" else "")
            line = f"[{i:2d}] {to}  {action} IN  {src}"
            if comment and self.comments_in_numbered:
                line += f"  # {comment}"
            lines.append(line)
        return "\n".join(lines) + "\n"

    def _added(self):
        lines = ["Added user rules (see 'ufw status' for running firewall):"]
        for port, proto, comment, action, source, family in self.rules:
            verb = action.lower()
            if source == "Anywhere" and family == "v6":
                body = f"ufw {verb} from ::/0 to any port {port} proto {proto}"
            elif source == "Anywhere":
                body = f"ufw {verb} {port}/{proto}"
            else:
                body = (f"ufw {verb} from {source} to any port {port} "
                        f"proto {proto}")
            if comment:
                body += f" comment '{comment}'"
            lines.append(body)
        return "\n".join(lines) + "\n"

    def run(self, cmd, *a, **kw):
        cmd = list(cmd)
        self.calls.append(cmd)
        if cmd[:3] == ["ufw", "status", "numbered"]:
            return _R(out=self._numbered())
        if cmd[:3] == ["ufw", "show", "added"]:
            return _R(out=self._added())
        if cmd[:2] == ["ufw", "allow"]:
            rest = cmd[2:]
            spec = rest[0]
            p_s, _, proto = spec.partition("/")
            if not p_s.isdigit():
                return _R(1, "")
            port = int(p_s)
            proto = proto or "tcp"
            comment = None
            if len(rest) >= 3 and rest[1] == "comment":
                comment = " ".join(rest[2:])
            self.rules.append(
                [port, proto, comment, "ALLOW", "Anywhere", "v4"])
            return _R()
        if len(cmd) >= 4 and cmd[1] == "--force" and cmd[2] == "delete":
            idx = int(cmd[3]) - 1
            if 0 <= idx < len(self.rules):
                self.rules.pop(idx)
            return _R()
        if cmd[:3] == ["ufw", "delete", "allow"]:
            p_s, _, proto = cmd[3].partition("/")
            port = int(p_s)
            proto = proto or "tcp"
            comment = None
            if len(cmd) >= 6 and cmd[4] == "comment":
                comment = " ".join(cmd[5:])
            for i, r in enumerate(self.rules):
                if r[0] != port or r[1] != proto or r[3] != "ALLOW":
                    continue
                if comment is not None and r[2] != comment:
                    continue
                self.rules.pop(i)
                break
            return _R()
        return _R()


def test_ufw_parsers_support_both_formats():
    numbered = (
        "Status: active\n"
        "[ 1] 22/tcp ALLOW IN Anywhere\n"
        "[ 2] 80/tcp ALLOW IN Anywhere # ACME temp\n"
        "[ 3] 80/tcp (v6) ALLOW IN Anywhere (v6)\n"
    )
    rules = security._parse_ufw_numbered(numbered)
    assert [(r.num, r.port, r.proto, r.comment) for r in rules] == [
        (1, 22, "tcp", None), (2, 80, "tcp", "ACME temp"),
        (3, 80, "tcp", None),
    ]
    added = (
        "Added user rules (see 'ufw status' for running firewall):\n"
        "ufw allow 22/tcp\n"
        "ufw allow 80/tcp comment 'ACME temp'\n"
        "ufw allow from any to any port 443 proto tcp comment \"web\"\n"
    )
    adds = security._parse_ufw_added(added)
    assert [(a.port, a.proto, a.comment) for a in adds] == [
        (22, "tcp", None), (80, "tcp", "ACME temp"), (443, "tcp", "web"),
    ]


def test_ufw_parsers_record_action_source_and_family():
    numbered = (
        "Status: active\n"
        "[ 1] 443/tcp DENY IN Anywhere\n"
        "[ 2] 443/tcp ALLOW IN 10.0.0.0/24\n"
        "[ 3] 22/tcp (v6) ALLOW IN Anywhere (v6) # SSH\n"
        "[ 4] 22/tcp ALLOW IN Anywhere # SSH\n"
        "[ 5] 80/tcp LIMIT IN Anywhere\n"
    )
    rules = security._parse_ufw_numbered(numbered)
    assert [(r.port, r.action, r.source, r.family) for r in rules] == [
        (443, "DENY", "Anywhere", "v4"),
        (443, "ALLOW", "10.0.0.0/24", "v4"),
        (22, "ALLOW", "Anywhere (v6)", "v6"),
        (22, "ALLOW", "Anywhere", "v4"),
        (80, "LIMIT", "Anywhere", "v4"),
    ]
    added = (
        "Added user rules (see 'ufw status' for running firewall):\n"
        "ufw deny 443/tcp\n"
        "ufw allow from 10.0.0.0/24 to any port 443 proto tcp\n"
        "ufw allow 80/tcp\n"
        "ufw limit 22/tcp\n"
        "ufw reject 8443/tcp\n"
    )
    adds = security._parse_ufw_added(added)
    assert [(a.port, a.action, a.source, a.family) for a in adds] == [
        (443, "DENY", "Anywhere", "any"),
        (443, "ALLOW", "10.0.0.0/24", "v4"),
        (80, "ALLOW", "Anywhere", "any"),
        (22, "LIMIT", "Anywhere", "any"),
        (8443, "REJECT", "Anywhere", "any"),
    ]


def test_ufw_allow_adds_despite_deny_rule(monkeypatch):
    ufw = _ActionUfw([
        [443, "tcp", None, "DENY", "Anywhere", "v4"],
    ])
    monkeypatch.setattr(security, "ufw_installed", lambda: True)
    monkeypatch.setattr(security.shell, "run", ufw.run)

    security.ufw_allow(443, "tcp", "HTTPS/Reality")

    assert ["ufw", "allow", "443/tcp", "comment", "HTTPS/Reality"] in ufw.calls
    assert any(r[0] == 443 and r[3] == "ALLOW" and r[2] == "HTTPS/Reality"
               for r in ufw.rules)


def test_ufw_allow_adds_despite_source_limited_allow(monkeypatch):
    ufw = _ActionUfw([
        [443, "tcp", None, "ALLOW", "10.0.0.0/24", "v4"],
    ])
    monkeypatch.setattr(security, "ufw_installed", lambda: True)
    monkeypatch.setattr(security.shell, "run", ufw.run)

    security.ufw_allow(443, "tcp", "HTTPS/Reality")

    assert ["ufw", "allow", "443/tcp", "comment", "HTTPS/Reality"] in ufw.calls


def test_ufw_allow_adds_despite_v6_only_allow(monkeypatch):
    ufw = _ActionUfw([
        [443, "tcp", None, "ALLOW", "Anywhere", "v6"],
    ])
    monkeypatch.setattr(security, "ufw_installed", lambda: True)
    monkeypatch.setattr(security.shell, "run", ufw.run)

    security.ufw_allow(443, "tcp", "HTTPS/Reality")

    assert ["ufw", "allow", "443/tcp", "comment", "HTTPS/Reality"] in ufw.calls


def test_ufw_rule_state_show_added_only(monkeypatch):
    def fake_capture(args):
        if args == ["status", "numbered"]:
            return "Status: inactive\n"
        return (
            "Added user rules (see 'ufw status' for running firewall):\n"
            "ufw allow 443/tcp\n"
            "ufw allow from 10.0.0.0/24 to any port 8443 proto tcp\n"
        )
    monkeypatch.setattr(security, "_ufw_capture", fake_capture)
    assert security._ufw_rule_state(443, "tcp")[0] is True
    assert security._ufw_rule_state(8443, "tcp")[0] is False


def test_ufw_add_owned_rule_with_deny_and_restricted(monkeypatch):
    ufw = _ActionUfw([
        [443, "tcp", None, "DENY", "Anywhere", "v4"],
        [80, "tcp", None, "ALLOW", "10.0.0.0/24", "v4"],
    ])
    monkeypatch.setattr(security, "ufw_installed", lambda: True)
    monkeypatch.setattr(security.shell, "run", ufw.run)

    assert security._ufw_add_owned_rule(443, "tcp", "HTTPS/Reality") is True
    assert security._ufw_add_owned_rule(80, "tcp", "acme.sh standalone") is True
    assert security._ufw_add_owned_rule(443, "tcp", "HTTPS/Reality") is False


@pytest.mark.parametrize("comments_in_numbered", [True, False])
def test_ufw_deny_with_comment_removes_only_matching(
        monkeypatch, comments_in_numbered):
    ufw = _FakeUfw([
        (443, "tcp", None),
        (80, "tcp", "ACME temp"),
        (22, "tcp", "other"),
        (80, "tcp", "ACME temp"),
    ], comments_in_numbered)
    monkeypatch.setattr(security, "ufw_installed", lambda: True)
    monkeypatch.setattr(security.shell, "run", ufw.run)

    security.ufw_deny(80, "tcp", "ACME temp")

    assert ufw.rules == [[443, "tcp", None], [22, "tcp", "other"]]


@pytest.mark.parametrize("comments_in_numbered", [True, False])
def test_ufw_deny_with_comment_keeps_foreign_rules(
        monkeypatch, comments_in_numbered):
    ufw = _FakeUfw([
        (80, "tcp", None),
        (80, "tcp", "user rule"),
        (22, "tcp", "SSH"),
    ], comments_in_numbered)
    monkeypatch.setattr(security, "ufw_installed", lambda: True)
    monkeypatch.setattr(security.shell, "run", ufw.run)

    security.ufw_deny(80, "tcp", "ACME temp")

    assert ufw.rules == [[80, "tcp", None], [80, "tcp", "user rule"],
                         [22, "tcp", "SSH"]]
    assert not any(c[:3] == ["ufw", "--force", "delete"] for c in ufw.calls)
    assert not any(c[:3] == ["ufw", "delete", "allow"] for c in ufw.calls)


def test_ufw_deny_without_comment_keeps_legacy_behavior(monkeypatch):
    ufw = _FakeUfw([(22, "tcp", None)])
    monkeypatch.setattr(security, "ufw_installed", lambda: True)
    monkeypatch.setattr(security.shell, "run", ufw.run)

    security.ufw_deny(22, "tcp")

    assert ["ufw", "delete", "allow", "22/tcp"] in ufw.calls
    assert ufw.rules == []


def test_ufw_allow_preserves_foreign_comment_and_returns_none(monkeypatch):
    ufw = _FakeUfw([(80, "tcp", "foreign")])
    monkeypatch.setattr(security, "ufw_installed", lambda: True)
    monkeypatch.setattr(security.shell, "run", ufw.run)

    assert security.ufw_allow(80, "tcp", "ACME temp") is None
    assert ufw.rules == [[80, "tcp", "foreign"]]
    assert not any(c[:2] == ["ufw", "allow"] for c in ufw.calls)


def test_ufw_add_owned_rule_reports_whether_added(monkeypatch):
    ufw = _FakeUfw([])
    monkeypatch.setattr(security, "ufw_installed", lambda: True)
    monkeypatch.setattr(security.shell, "run", ufw.run)

    assert security._ufw_add_owned_rule(80, "tcp", "acme.sh standalone") is True
    assert ufw.rules == [[80, "tcp", "acme.sh standalone"]]
    assert ["ufw", "allow", "80/tcp", "comment",
            "acme.sh standalone"] in ufw.calls

    ufw = _FakeUfw([(80, "tcp", "foreign")])
    monkeypatch.setattr(security.shell, "run", ufw.run)
    assert security._ufw_add_owned_rule(80, "tcp", "acme.sh standalone") is False
    assert ufw.rules == [[80, "tcp", "foreign"]]
    assert not any(c[:2] == ["ufw", "allow"] for c in ufw.calls)


@pytest.mark.parametrize("comments_in_numbered", [True, False])
def test_cli_close_80_removes_only_acme_temp(monkeypatch, comments_in_numbered):
    from vwn import cli

    ufw = _FakeUfw([
        (80, "tcp", "ACME temp"),
        (443, "tcp", "HTTPS/Reality"),
        (80, "tcp", "user rule"),
        (80, "tcp", "ACME temp"),
    ], comments_in_numbered)
    monkeypatch.setattr(security.shell, "run", ufw.run)

    cli.close_80.callback()

    assert ufw.rules == [[443, "tcp", "HTTPS/Reality"],
                         [80, "tcp", "user rule"]]

def test_ufw_status_not_installed(monkeypatch):
    monkeypatch.setattr(security, "ufw_installed", lambda: False)
    assert security.ufw_status() == {"active": False, "installed": False, "rules": []}


def test_ufw_status_inactive(monkeypatch):
    monkeypatch.setattr(security, "ufw_installed", lambda: True)
    class R:
        returncode = 0
        stdout = "Status: inactive\n"
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: R())
    r = security.ufw_status()
    assert r["active"] is False


def test_ufw_allow_install_if_missing(monkeypatch):
    monkeypatch.setattr(security, "ufw_installed", lambda: False)
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(security.shell, "run", fake_run)
    security.ufw_allow(80, "tcp")
    assert any("ufw" in str(c) for c in calls)


# ── SSH port ───────────────────────────────────────────────────────

def test_parse_ssh_port_default(tmp_path):
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(security, "_sshd_config_path", lambda: str(tmp_path / "nonexist"))
    assert security._parse_ssh_port() == 22


def test_parse_ssh_port_from_file(tmp_path, monkeypatch):
    cfg = tmp_path / "sshd_config"
    cfg.write_text("#Port 22\nPort 2222\n")
    monkeypatch.setattr(security, "_sshd_config_path", lambda: str(cfg))
    assert security._parse_ssh_port() == 2222


def test_change_ssh_port_invalid():
    with pytest.raises(ValueError):
        security.change_ssh_port(0)
    with pytest.raises(ValueError):
        security.change_ssh_port(70000)


def test_change_ssh_port_port_in_use(monkeypatch):
    monkeypatch.setattr(security, "_parse_ssh_port", lambda: 22)
    monkeypatch.setattr(security, "_port_in_use", lambda p: p == 2222)
    with pytest.raises(RuntimeError, match="already in use"):
        security.change_ssh_port(2222)


def test_change_ssh_port_same_port_ignores_listener(monkeypatch, tmp_path):
    monkeypatch.setattr(security, "_parse_ssh_port", lambda: 2222)
    monkeypatch.setattr(security, "_port_in_use", lambda p: p == 2222)
    security.change_ssh_port(2222)  # no-op even though ss shows it listening


def test_change_ssh_port_same_port(monkeypatch, tmp_path):
    monkeypatch.setattr(security, "_port_in_use", lambda p: False)
    monkeypatch.setattr(security, "_parse_ssh_port", lambda: 22)
    monkeypatch.setattr(security, "_sshd_config_path", lambda: str(tmp_path / "sshd_config"))
    security.change_ssh_port(22)  # no-op


# ── _port_in_use ───────────────────────────────────────────────────

def test_port_in_use_ss(monkeypatch):
    class R:
        returncode = 0
        stdout = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*"
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: R())
    assert security._port_in_use(22) is True
    assert security._port_in_use(2222) is False


def test_port_in_use_proc_net_fallback(monkeypatch, tmp_path):
    """ss fails, _port_in_use реально парсит /proc/net/tcp{,6} (LISTEN 0A)."""
    class FailR:
        returncode = 1
        stdout = ""
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: FailR())
    proc_net = tmp_path / "proc_net_tcp"
    proc_net.write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 00000000 100 0 0 10 0\n"
        "   1: 00000000:08AE 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 00000000 100 0 0 10 0\n"
        "   2: 00000000:08AE 0100007F:1F90 01 00000000:00000000 00:00000000 00000000     0        0 12345 1 00000000 100 0 0 10 0\n"
    )
    import builtins
    real_open = builtins.open

    def fake_open(path, *a, **k):
        if str(path) == "/proc/net/tcp":
            return real_open(str(proc_net), *a, **k)
        if str(path) == "/proc/net/tcp6":
            raise OSError("no tcp6")
        return real_open(path, *a, **k)

    monkeypatch.setattr(builtins, "open", fake_open)
    assert security._port_in_use(22) is True      # 0x0016 = 22 (LISTEN)
    assert security._port_in_use(2222) is True    # 0x08AE = 2222 (LISTEN)
    assert security._port_in_use(222) is False
    assert security._port_in_use(8080) is False


# ── BBR disable ────────────────────────────────────────────────────

def test_bbr_disable(monkeypatch):
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(security.shell, "run", fake_run)
    monkeypatch.setattr(security, "_remove_line", lambda p, t: None)
    security.bbr_disable()
    sysctl_w = [c for c in calls if c[0:2] == ["sysctl", "-w"]]
    assert len(sysctl_w) == 2
    assert any("cubic" in str(c) for c in sysctl_w)


# ── Fail2Ban remove ────────────────────────────────────────────────

def test_fail2ban_remove(monkeypatch):
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(security.shell, "run", fake_run)
    security.fail2ban_remove()
    flat = [" ".join(c) for c in calls]
    assert any("apt-get remove" in c for c in flat)


def test_fail2ban_remove_then_install_preserves_jail(monkeypatch, tmp_path):
    jail = tmp_path / "jail.local"
    original = (
        "[custom]\n"
        "enabled = true\n"
        "\n"
        "[sshd]\n"
        "enabled = true\n"
        "port = 2222\n"
        "logpath = %(sshd_log)s\n"
        "backend = systemd\n"
    )
    jail.write_text(original, encoding="utf-8")
    monkeypatch.setattr(security, "_F2B_JAIL_LOCAL", str(jail))
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(security.shell, "run", fake_run)

    security.fail2ban_remove()
    assert jail.read_text(encoding="utf-8") == original
    flat = [" ".join(c) for c in calls]
    assert any("systemctl stop fail2ban" in c for c in flat)
    assert any("systemctl disable fail2ban" in c for c in flat)
    assert any("apt-get remove" in c for c in flat)

    monkeypatch.setattr(security.shell, "service_active", lambda s: False)
    monkeypatch.setattr(security.shutil, "which", lambda name: None)
    monkeypatch.setattr(security.time, "sleep", lambda s: None)
    calls.clear()
    security.fail2ban_install()
    text = jail.read_text(encoding="utf-8")
    assert text.count("[custom]") == 1
    assert text.count("[sshd]") == 1
    assert text.count("[DEFAULT]") == 1
    assert "[custom]" in text and "enabled = true" in text
    cp = configparser.ConfigParser(interpolation=None)
    cp.read_string(text)
    assert cp["custom"]["enabled"] == "true"
    assert cp["sshd"]["port"] == "ssh"


# ── WebJail ─────────────────────────────────────────────────────────

def test_webjail_status_disabled(monkeypatch):
    monkeypatch.setattr(security.shell, "service_active", lambda s: False)
    assert security.webjail_status() == {"enabled": False, "banned": 0}


def test_webjail_status_active(monkeypatch):
    monkeypatch.setattr(security.shell, "service_active", lambda s: True)
    class R:
        returncode = 0
        stdout = "Status for the jail: nginx-probe\n|- Currently banned: 5\n"
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: R())
    s = security.webjail_status()
    assert s["enabled"] is True
    assert s["banned"] == 5


def test_webjail_status_jail_not_exist(monkeypatch):
    """Джейл не создан — должен вернуть enabled=False без краша."""
    monkeypatch.setattr(security.shell, "service_active", lambda s: True)
    from vwn.modules import privacy
    monkeypatch.setattr(privacy, "status", lambda: {"enabled": False, "score": 0})
    class R:
        returncode = 1
        stdout = ""
        stderr = "Sorry but the jail 'nginx-probe' does not exist"
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: R())
    assert security.webjail_status() == {"enabled": False, "banned": 0}


def test_webjail_status_privacy_enabled(monkeypatch):
    """Privacy mode включён — WebJail не запрашивается."""
    monkeypatch.setattr(security.shell, "service_active", lambda s: True)
    from vwn.modules import privacy
    monkeypatch.setattr(privacy, "flag_enabled", lambda: True)
    def boom():
        raise AssertionError("полный privacy.status не должен вызываться")
    monkeypatch.setattr(privacy, "status", boom)
    called = []
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: called.append(1) or type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})())
    assert security.webjail_status() == {"enabled": False, "banned": 0}
    assert not called, "fail2ban-client не должен вызываться при privacy mode"


def test_webjail_enable_privacy_raises(monkeypatch):
    """Включить WebJail при privacy mode — RuntimeError."""
    from vwn.modules import privacy
    monkeypatch.setattr(privacy, "status", lambda: {"enabled": True, "score": 4})
    import pytest
    with pytest.raises(RuntimeError, match="Privacy"):
        security.webjail_enable()


# ── IPv6 ────────────────────────────────────────────────────────────

def test_ipv6_status(monkeypatch):
    class R:
        returncode = 0
        stdout = "1\n"
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: R())
    assert security.ipv6_status() == {"disabled": True}


def test_ipv6_disable(monkeypatch):
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(security.shell, "run", fake_run)
    monkeypatch.setattr(security, "_append_if_missing", lambda p, t: None)
    security.ipv6_disable()
    dis = [c for c in calls if "disable_ipv6=1" in str(c)]
    assert len(dis) >= 3  # all, default, lo


def test_ipv6_enable(monkeypatch):
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(security.shell, "run", fake_run)
    security.ipv6_enable()
    en = [c for c in calls if "disable_ipv6=0" in str(c)]
    assert len(en) >= 3


# ── SSH drop-in / fail2ban append / точный порт ────────────────────

def test_fail2ban_install_appends_without_overwriting(monkeypatch, tmp_path):
    jail = tmp_path / "jail.local"
    jail.write_text("[custom]\nenabled = true\n", encoding="utf-8")
    monkeypatch.setattr(security, "_F2B_JAIL_LOCAL", str(jail))
    monkeypatch.setattr(security.shell, "service_active", lambda s: False)
    monkeypatch.setattr(security.shutil, "which", lambda name: None)
    monkeypatch.setattr(security.time, "sleep", lambda s: None)

    class R:
        returncode = 0
        stdout = ""
        stderr = ""
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: R())

    security.fail2ban_install()
    text = jail.read_text(encoding="utf-8")
    assert "[custom]" in text and "enabled = true" in text
    assert "[sshd]" in text and "ignoreip = 127.0.0.1/8" in text
    security.fail2ban_install()
    assert jail.read_text(encoding="utf-8").count("ignoreip = 127.0.0.1/8") == 1


def test_fail2ban_install_preserves_comments_and_updates_sections(
        monkeypatch, tmp_path):
    jail = tmp_path / "jail.local"
    jail.write_text(
        "# user header\n"
        "[custom]\n"
        "enabled = true\n"
        "note = keep me\n"
        "\n"
        "[DEFAULT]\n"
        "# keep comment\n"
        "bantime = 999\n"
        "ignoreip = 127.0.0.1/8 ::1\n"
        "\n"
        "[sshd]\n"
        "enabled = true\n"
        "bantime = 111\n"
        "# sshd comment\n"
        "port = ssh\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(security, "_F2B_JAIL_LOCAL", str(jail))
    monkeypatch.setattr(security.shell, "service_active", lambda s: False)
    monkeypatch.setattr(security.shutil, "which",
                        lambda name: "/usr/bin/fail2ban-server")
    monkeypatch.setattr(security.time, "sleep", lambda s: None)
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(security.shell, "run", fake_run)

    security.fail2ban_install()
    text = jail.read_text(encoding="utf-8")
    assert text.count("[custom]") == 1
    assert text.count("[DEFAULT]") == 1
    assert text.count("[sshd]") == 1
    assert "# user header" in text
    assert "# keep comment" in text and "# sshd comment" in text
    cp = configparser.ConfigParser(interpolation=None)
    cp.read_string(text)
    assert cp["custom"]["enabled"] == "true"
    assert cp["custom"]["note"] == "keep me"
    assert cp["DEFAULT"]["bantime"] == "3600"
    assert cp["DEFAULT"]["findtime"] == "600"
    assert cp["DEFAULT"]["maxretry"] == "5"
    assert cp["sshd"]["bantime"] == "111"
    assert cp["sshd"]["enabled"] == "true"


def test_fail2ban_install_tmp_jail_creates_dir_file_0600(monkeypatch, tmp_path):
    jail = tmp_path / "deep" / "fail2ban" / "jail.local"
    monkeypatch.setattr(security, "_F2B_JAIL_LOCAL", str(jail))
    monkeypatch.setattr(security.shutil, "which",
                        lambda name: "/usr/bin/fail2ban-server")
    monkeypatch.setattr(security.shell, "service_active", lambda s: True)
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: type(
        "R", (), {"returncode": 0, "stdout": ""})())
    changed = security._ensure_jail_sections(str(jail), security._F2B_SECTIONS)
    assert changed is True
    assert jail.is_file()
    assert stat.S_IMODE(jail.stat().st_mode) == 0o600
    assert security._ensure_jail_sections(
        str(jail), security._F2B_SECTIONS) is False


def _webjail_env(monkeypatch, tmp_path, jail_text):
    jail = tmp_path / "jail.local"
    jail.write_text(jail_text, encoding="utf-8")
    filt = tmp_path / "filter.d" / "nginx-probe.conf"
    monkeypatch.setattr(security, "_F2B_JAIL_LOCAL", str(jail))
    monkeypatch.setattr(security, "_WEBJAIL_FILTER", str(filt))
    monkeypatch.setattr(security.shell, "service_active", lambda s: True)
    monkeypatch.setattr(glob, "glob", lambda p: ["/var/log/nginx/access.log"])
    from vwn.modules import privacy
    monkeypatch.setattr(privacy, "status", lambda: {"enabled": False})
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(security.shell, "run", fake_run)
    return jail, filt, calls


def test_webjail_enable_disable_roundtrip_preserves_custom(
        monkeypatch, tmp_path):
    jail_text = (
        "# header\n"
        "[custom]\n"
        "enabled = true\n"
        "\n"
        "[DEFAULT]\n"
        "bantime = 999\n"
        "\n"
        "[sshd]\n"
        "enabled = true\n"
        "port = ssh\n"
        "logpath = %(sshd_log)s\n"
        "backend = systemd\n"
    )
    jail, filt, calls = _webjail_env(monkeypatch, tmp_path, jail_text)
    security.webjail_enable()
    text = jail.read_text(encoding="utf-8")
    assert text.count("[nginx-probe]") == 1
    assert text.count("[custom]") == 1
    assert text.count("[DEFAULT]") == 1
    assert text.count("[sshd]") == 1
    assert "# header" in text
    assert filt.is_file()
    cp = configparser.ConfigParser(interpolation=None)
    cp.read_string(text)
    assert cp["nginx-probe"]["filter"] == "nginx-probe"
    assert cp["nginx-probe"]["enabled"] == "true"
    assert cp["custom"]["enabled"] == "true"
    assert cp["DEFAULT"]["bantime"] == "3600"
    assert any("restart" in c for c in calls)

    calls.clear()
    security.webjail_enable()  # повторный enable — без изменений и рестарта
    assert jail.read_text(encoding="utf-8").count("[nginx-probe]") == 1
    assert calls == []

    calls.clear()
    security.webjail_disable()
    text = jail.read_text(encoding="utf-8")
    assert "[nginx-probe]" not in text
    assert "[custom]" in text and "[sshd]" in text
    assert "enabled = true" in text and "# header" in text
    assert not filt.exists()
    assert any("restart" in c for c in calls)
    cp = configparser.ConfigParser(interpolation=None)
    cp.read_string(text)
    assert cp["custom"]["enabled"] == "true"
    assert cp["sshd"]["port"] == "ssh"

    calls.clear()
    security.webjail_disable()
    assert calls == []


def test_webjail_disable_keeps_following_sections(monkeypatch, tmp_path):
    jail_text = (
        "[recidive]\n"
        "enabled = true\n"
        "maxretry = 5\n"
        "\n"
        "[nginx-probe]\n"
        "enabled = true\n"
        "port = http,https\n"
        "filter = nginx-probe\n"
        "\n"
        "[custom]\n"
        "enabled = true\n"
        "keep = yes\n"
    )
    jail, filt, calls = _webjail_env(monkeypatch, tmp_path, jail_text)
    filt.parent.mkdir(parents=True, exist_ok=True)
    filt.write_text("filter\n", encoding="utf-8")
    security.webjail_disable()
    text = jail.read_text(encoding="utf-8")
    assert "[nginx-probe]" not in text
    assert "[recidive]" in text
    assert "[custom]" in text
    assert "maxretry = 5" in text
    assert "keep = yes" in text
    cp = configparser.ConfigParser(interpolation=None)
    cp.read_string(text)
    assert cp["recidive"]["maxretry"] == "5"
    assert cp["custom"]["keep"] == "yes"
    assert not filt.exists()


def _ssh_env(tmp_path, monkeypatch, main_text):
    main = tmp_path / "sshd_config"
    main.write_text(main_text, encoding="utf-8")
    dropin = tmp_path / "sshd_config.d" / "00-vwn.conf"
    monkeypatch.setattr(security, "_sshd_config_path", lambda: str(main))
    monkeypatch.setattr(security, "_sshd_dropin_path", lambda: str(dropin))
    return main, dropin


def test_ssh_hardening_uses_dropin_and_preserves_match(monkeypatch, tmp_path):
    main_text = (
        "Include /etc/ssh/sshd_config.d/*.conf\n"
        "PasswordAuthentication yes\n"
        "Match User backup\n"
        "    PasswordAuthentication yes\n"
    )
    main, dropin = _ssh_env(tmp_path, monkeypatch, main_text)
    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        if list(cmd) == ["sshd", "-T"]:
            return _R(0, "passwordauthentication no\n"
                          "permitrootlogin prohibit-password\n")
        return _R(0, "")
    monkeypatch.setattr(security.shell, "run", fake_run)

    security.ssh_disable_password_auth()

    text = dropin.read_text(encoding="utf-8")
    assert "PasswordAuthentication no" in text
    assert "PermitRootLogin prohibit-password" in text
    assert main.read_text(encoding="utf-8") == main_text
    assert ["sshd", "-t"] in calls
    assert calls.index(["sshd", "-t"]) < calls.index(["systemctl", "restart", "sshd"])
    assert ["sshd", "-T"] in calls
    assert calls.index(["systemctl", "restart", "sshd"]) < calls.index(["sshd", "-T"])


def test_ssh_hardening_restart_failure_restores_dropin(monkeypatch, tmp_path):
    main, dropin = _ssh_env(tmp_path, monkeypatch,
                            "Include /etc/ssh/sshd_config.d/*.conf\n")
    dropin.parent.mkdir(parents=True, exist_ok=True)
    dropin.write_text("PasswordAuthentication yes\n", encoding="utf-8")
    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        if list(cmd)[:2] == ["systemctl", "restart"]:
            return _R(1, "")
        return _R(0, "")
    monkeypatch.setattr(security.shell, "run", fake_run)

    with pytest.raises(RuntimeError, match="перезапустить"):
        security.ssh_disable_password_auth()
    assert dropin.read_text(encoding="utf-8") == "PasswordAuthentication yes\n"
    restarts = [c for c in calls if c[:2] == ["systemctl", "restart"]]
    assert restarts  # была попытка поднять сервис с восстановленным drop-in


def test_ssh_hardening_not_effective_restores_dropin(monkeypatch, tmp_path):
    main, dropin = _ssh_env(tmp_path, monkeypatch,
                            "Include /etc/ssh/sshd_config.d/*.conf\n")
    dropin.parent.mkdir(parents=True, exist_ok=True)
    dropin.write_text("PasswordAuthentication yes\n", encoding="utf-8")
    calls = []
    restart_snapshots = []

    def fake_run(cmd, *a, **kw):
        cmd = list(cmd)
        calls.append(cmd)
        if cmd[:2] == ["systemctl", "restart"]:
            restart_snapshots.append(dropin.read_text(encoding="utf-8"))
            return _R(0, "")
        if cmd == ["sshd", "-T"]:
            return _R(0, "passwordauthentication yes\n")
        return _R(0, "")
    monkeypatch.setattr(security.shell, "run", fake_run)

    with pytest.raises(RuntimeError, match="passwordauthentication"):
        security.ssh_disable_password_auth()
    assert dropin.read_text(encoding="utf-8") == "PasswordAuthentication yes\n"
    assert len(restart_snapshots) == 2
    assert "PasswordAuthentication no" in restart_snapshots[0]
    assert restart_snapshots[1] == "PasswordAuthentication yes\n"


def test_ssh_hardening_rolls_back_on_sshd_t_failure(monkeypatch, tmp_path):
    main, dropin = _ssh_env(tmp_path, monkeypatch,
                            "Include /etc/ssh/sshd_config.d/*.conf\n")
    dropin.parent.mkdir(parents=True, exist_ok=True)
    dropin.write_text("PasswordAuthentication yes\n", encoding="utf-8")

    class FailR:
        returncode = 1
        stdout = ""
        stderr = "bad config"
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: FailR())

    with pytest.raises(RuntimeError, match="sshd -t"):
        security.ssh_disable_password_auth()
    assert dropin.read_text(encoding="utf-8") == "PasswordAuthentication yes\n"


def test_ssh_status_from_sshd_T(monkeypatch):
    class R:
        returncode = 0
        stdout = "passwordauthentication no\npermitrootlogin prohibit-password\n"
        stderr = ""
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: R())
    assert security.ssh_password_auth_status() == {
        "password_auth": False, "root_password_login": False}
    R.stdout = "passwordauthentication yes\npermitrootlogin yes\n"
    assert security.ssh_password_auth_status() == {
        "password_auth": True, "root_password_login": True}


def test_ssh_status_fallback_ignores_match(monkeypatch, tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text(
        "PasswordAuthentication no\n"
        "PermitRootLogin no\n"
        "Match User x\n"
        "    PasswordAuthentication yes\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(security, "_sshd_config_path", lambda: str(main))

    class FailR:
        returncode = 1
        stdout = ""
        stderr = ""
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: FailR())
    assert security.ssh_password_auth_status() == {
        "password_auth": False, "root_password_login": False}


def _ssh_port_run(ufw, new_port, *, sshd_t_ok=True, sshd_T_ok=True,
                  restart_ok=True):
    def fake_run(cmd, *a, **kw):
        cmd = list(cmd)
        if cmd[:1] == ["ufw"]:
            return ufw.run(cmd, *a, **kw)
        if cmd == ["sshd", "-t"]:
            return _R(0 if sshd_t_ok else 1, "" if sshd_t_ok else "bad port")
        if cmd == ["sshd", "-T"]:
            return _R(0 if sshd_T_ok else 1,
                      f"port {new_port}\n" if sshd_T_ok else "")
        if cmd[:2] == ["systemctl", "restart"]:
            return _R(0 if restart_ok else 1, "")
        return _R(0, "")
    return fake_run


def _ssh_port_setup(monkeypatch, tmp_path, old_port):
    main = tmp_path / "sshd_config"
    main.write_text(f"Port {old_port}\n", encoding="utf-8")
    monkeypatch.setattr(security, "_sshd_config_path", lambda: str(main))
    monkeypatch.setattr(security, "_port_in_use", lambda p: False)
    monkeypatch.setattr(security.shell, "service_active",
                        lambda s: s in ("sshd", "ssh"))
    monkeypatch.setattr(security, "ufw_installed", lambda: True)
    monkeypatch.setattr(security.time, "sleep", lambda s: None)
    return main


def test_change_ssh_port_sshd_t_failure_rolls_back_ufw(monkeypatch, tmp_path):
    main = _ssh_port_setup(monkeypatch, tmp_path, 22)
    ufw = _FakeUfw([(22, "tcp", None)])
    monkeypatch.setattr(security.shell, "run",
                        _ssh_port_run(ufw, 2222, sshd_t_ok=False))

    with pytest.raises(RuntimeError, match="sshd -t"):
        security.change_ssh_port(2222)
    assert main.read_text(encoding="utf-8") == "Port 22\n"
    assert ["ufw", "allow", "2222/tcp", "comment", "SSH"] in ufw.calls
    assert ufw.rules == [[22, "tcp", None]]


def test_change_ssh_port_adds_allow_when_deny_on_new_port(monkeypatch, tmp_path):
    main = _ssh_port_setup(monkeypatch, tmp_path, 22)
    ufw = _ActionUfw([
        [22, "tcp", None, "ALLOW", "Anywhere", "v4"],
        [2222, "tcp", None, "DENY", "Anywhere", "v4"],
    ])
    monkeypatch.setattr(security.shell, "run",
                        _ssh_port_run(ufw, 2222))

    security.change_ssh_port(2222)
    assert "Port 2222" in main.read_text(encoding="utf-8")
    assert ["ufw", "allow", "2222/tcp", "comment", "SSH"] in ufw.calls
    assert any(r[0] == 2222 and r[3] == "ALLOW" and r[2] == "SSH"
               for r in ufw.rules)
    assert any(r[0] == 2222 and r[3] == "DENY" for r in ufw.rules)


@pytest.mark.parametrize("comments_in_numbered", [True, False])
def test_change_ssh_port_rollback_with_deny_keeps_deny(
        monkeypatch, tmp_path, comments_in_numbered):
    main = _ssh_port_setup(monkeypatch, tmp_path, 22)
    ufw = _ActionUfw([
        [22, "tcp", None, "ALLOW", "Anywhere", "v4"],
        [2222, "tcp", None, "DENY", "Anywhere", "v4"],
    ], comments_in_numbered)
    monkeypatch.setattr(security.shell, "run",
                        _ssh_port_run(ufw, 2222, sshd_t_ok=False))

    with pytest.raises(RuntimeError, match="sshd -t"):
        security.change_ssh_port(2222)
    assert main.read_text(encoding="utf-8") == "Port 22\n"
    assert ["ufw", "allow", "2222/tcp", "comment", "SSH"] in ufw.calls
    assert any(r[0] == 2222 and r[3] == "DENY" for r in ufw.rules)
    assert not any(r[0] == 2222 and r[3] == "ALLOW" for r in ufw.rules)


def test_change_ssh_port_removes_old_non22_rule(monkeypatch, tmp_path):
    main = _ssh_port_setup(monkeypatch, tmp_path, 2222)
    ufw = _FakeUfw([(2222, "tcp", "SSH")])
    monkeypatch.setattr(security.shell, "run",
                        _ssh_port_run(ufw, 2223))

    security.change_ssh_port(2223)
    assert "Port 2223" in main.read_text(encoding="utf-8")
    assert ["ufw", "allow", "2223/tcp", "comment", "SSH"] in ufw.calls
    assert ufw.rules == [[2223, "tcp", "SSH"]]


def test_change_ssh_port_preserves_foreign_rules_on_success(monkeypatch, tmp_path):
    main = _ssh_port_setup(monkeypatch, tmp_path, 2222)
    ufw = _FakeUfw([(2222, "tcp", "custom"), (2223, "tcp", "my app")])
    monkeypatch.setattr(security.shell, "run",
                        _ssh_port_run(ufw, 2223))

    security.change_ssh_port(2223)
    assert ufw.rules == [[2222, "tcp", "custom"], [2223, "tcp", "my app"]]
    assert not any(c[:2] == ["ufw", "allow"] for c in ufw.calls)
    assert not any("delete" in c for c in ufw.calls)


def test_change_ssh_port_rollback_keeps_foreign_rule(monkeypatch, tmp_path):
    main = _ssh_port_setup(monkeypatch, tmp_path, 2222)
    ufw = _FakeUfw([(2222, "tcp", "custom")])
    monkeypatch.setattr(security.shell, "run",
                        _ssh_port_run(ufw, 2223, restart_ok=False))

    with pytest.raises(RuntimeError, match="No sshd/ssh service found"):
        security.change_ssh_port(2223)
    assert main.read_text(encoding="utf-8") == "Port 2222\n"
    assert ufw.rules == [[2222, "tcp", "custom"]]


def test_change_ssh_port_rollback_without_adding_when_foreign_exists(
        monkeypatch, tmp_path):
    main = _ssh_port_setup(monkeypatch, tmp_path, 2222)
    ufw = _FakeUfw([(2222, "tcp", "custom"), (2223, "tcp", "my app")])
    monkeypatch.setattr(security.shell, "run",
                        _ssh_port_run(ufw, 2223, sshd_t_ok=False))

    with pytest.raises(RuntimeError, match="sshd -t"):
        security.change_ssh_port(2223)
    assert ufw.rules == [[2222, "tcp", "custom"], [2223, "tcp", "my app"]]
    assert not any("delete" in c for c in ufw.calls)


def test_port_in_use_exact_match_ipv4_ipv6(monkeypatch):
    class R:
        returncode = 0
        stdout = (
            'State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
            'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
            'LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=1,fd=4))\n'
        )
        stderr = ""
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: R())
    assert security._port_in_use(2222) is True
    assert security._port_in_use(22) is True
    assert security._port_in_use(2) is False
    assert security._port_in_use(222) is False


def test_sshd_files_explicit_modes_and_atomic_on_enospc(tmp_path, monkeypatch):
    main, dropin = _ssh_env(tmp_path, monkeypatch, "PasswordAuthentication yes\n")
    security._sshd_set("PasswordAuthentication", "no")
    assert stat.S_IMODE(dropin.stat().st_mode) == 0o644
    security._ensure_sshd_include()
    assert stat.S_IMODE(main.stat().st_mode) == 0o644
    assert main.read_text(encoding="utf-8").startswith(
        "Include /etc/ssh/sshd_config.d/*.conf\n")
    before = dropin.read_text(encoding="utf-8")

    def fail_replace(src, dst):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as m:
        m.setattr(security.os, "replace", fail_replace)
        with pytest.raises(OSError):
            security._sshd_set("PermitRootLogin", "no")
    assert dropin.read_text(encoding="utf-8") == before
    assert not list(dropin.parent.glob(".00-vwn.conf.*.tmp"))


def test_jail_local_enospc_keeps_old(tmp_path, monkeypatch):
    jail = tmp_path / "jail.local"
    jail.write_text("[DEFAULT]\nbantime = 1\n", encoding="utf-8")

    def fail_replace(src, dst):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as m:
        m.setattr(security.os, "replace", fail_replace)
        with pytest.raises(OSError):
            security._ensure_jail_sections(str(jail), security._F2B_SECTIONS)
    assert jail.read_text(encoding="utf-8") == "[DEFAULT]\nbantime = 1\n"
    assert not list(tmp_path.glob(".jail.local.*.tmp"))


def test_webjail_filter_mode_0644(monkeypatch, tmp_path):
    jail, filt, _ = _webjail_env(monkeypatch, tmp_path, "[DEFAULT]\n")
    security.webjail_enable()
    assert filt.is_file()
    assert stat.S_IMODE(filt.stat().st_mode) == 0o644


def test_cpu_guard_dropins_mode_0644(tmp_path, monkeypatch):
    real = security.write_atomic
    written = {}

    def fake_write(path, content, mode=None):
        dest = tmp_path / path.lstrip("/")
        real(str(dest), content, mode=mode)
        written[path] = dest

    monkeypatch.setattr(security, "write_atomic", fake_write)
    monkeypatch.setattr(security, "_cpu_guard_units", lambda: ["xray-grpc"])
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: _R(0, ""))

    security.cpu_guard_enable()

    assert written
    for p in written.values():
        assert stat.S_IMODE(p.stat().st_mode) == 0o644


def test_ensure_jail_sections_deduplicates_existing_sections(tmp_path):
    jail = tmp_path / "jail.local"
    jail.write_text(
        "[DEFAULT]\nbantime = 99\n\n"
        "[sshd]\nenabled = false\nbantime = 111\n\n"
        "[custom]\nenabled = true\n\n"
        "[sshd]\nenabled = true\nmaxretry = 9\n",
        encoding="utf-8")
    changed = security._ensure_jail_sections(str(jail),
                                             security._F2B_SECTIONS)
    assert changed is True
    text = jail.read_text(encoding="utf-8")
    assert text.count("[sshd]") == 1
    assert text.count("[DEFAULT]") == 1
    cp = configparser.ConfigParser(interpolation=None)
    cp.read_string(text)
    assert cp["sshd"]["enabled"] == "true"
    assert cp["sshd"]["bantime"] == "111"
    assert cp["custom"]["enabled"] == "true"


def test_ufw_deny_commented_inactive_falls_back_to_show_added(monkeypatch):
    from vwn.modules import security

    added = {"text": "Added user rules:\n"
                     "ufw allow 80/tcp comment 'acme.sh standalone'\n"}
    calls = []

    class R:
        def __init__(self, out=""):
            self.returncode = 0
            self.stdout = out
            self.stderr = ""

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        if cmd[:2] == ["ufw", "status"]:
            return R("Status: inactive\n")
        if cmd[:2] == ["ufw", "show"]:
            return R(added["text"])
        if cmd[:3] == ["ufw", "delete", "allow"]:
            added["text"] = "Added user rules:\n"
            return R()
        return R()

    monkeypatch.setattr(security, "ufw_installed", lambda: True)
    monkeypatch.setattr(security.shell, "run", fake_run)
    security.ufw_deny(80, "tcp", "acme.sh standalone")
    assert ["ufw", "delete", "allow", "80/tcp", "comment",
            "acme.sh standalone"] in calls
    assert "80/tcp" not in added["text"]
