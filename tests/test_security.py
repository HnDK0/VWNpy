"""Тесты security.py (BBR, Fail2Ban, UFW, SSH port)."""

import os
import re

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

def test_fail2ban_install_already_active(monkeypatch):
    monkeypatch.setattr(security.shell, "service_active", lambda s: True)
    security.fail2ban_install()  # no-op


def test_fail2ban_install(monkeypatch):
    monkeypatch.setattr(security.shell, "service_active", lambda s: False)
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(security.shell, "run", fake_run)
    # mock jail.local write
    monkeypatch.setattr(security, "_F2B_JAIL_LOCAL", "/tmp/nonexist/jail.local")
    security.fail2ban_install()
    apt_calls = [c for c in calls if "apt-get" in str(c)]
    assert any("fail2ban" in str(c) for c in apt_calls)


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

    class R:
        returncode = 0
        stdout = ""
        stderr = ""
    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        return R()
    monkeypatch.setattr(security.shell, "run", fake_run)

    security.ssh_disable_password_auth()

    text = dropin.read_text(encoding="utf-8")
    assert "PasswordAuthentication no" in text
    assert "PermitRootLogin prohibit-password" in text
    assert main.read_text(encoding="utf-8") == main_text
    assert ["sshd", "-t"] in calls
    assert calls.index(["sshd", "-t"]) < calls.index(["systemctl", "restart", "sshd"])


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


def test_change_ssh_port_sshd_t_failure_rolls_back_ufw(monkeypatch, tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("Port 22\n", encoding="utf-8")
    monkeypatch.setattr(security, "_sshd_config_path", lambda: str(main))
    monkeypatch.setattr(security, "_port_in_use", lambda p: False)
    monkeypatch.setattr(security.shell, "service_active", lambda s: False)
    monkeypatch.setattr(security, "ufw_installed", lambda: True)
    calls = []

    class R:
        returncode = 0
        stdout = ""
        stderr = ""
    class FailR:
        returncode = 1
        stdout = ""
        stderr = "bad port"
    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        if cmd[:2] == ["sshd", "-t"]:
            return FailR()
        return R()
    monkeypatch.setattr(security.shell, "run", fake_run)

    with pytest.raises(RuntimeError, match="sshd -t"):
        security.change_ssh_port(2222)
    assert main.read_text(encoding="utf-8") == "Port 22\n"
    assert ["ufw", "allow", "2222/tcp", "comment", "SSH"] in calls
    assert ["ufw", "delete", "allow", "2222/tcp"] in calls


def test_change_ssh_port_removes_old_non22_rule(monkeypatch, tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("Port 2222\n", encoding="utf-8")
    monkeypatch.setattr(security, "_sshd_config_path", lambda: str(main))
    monkeypatch.setattr(security, "_port_in_use", lambda p: False)
    monkeypatch.setattr(security.shell, "service_active", lambda s: True)
    monkeypatch.setattr(security, "ufw_installed", lambda: True)
    monkeypatch.setattr(security.time, "sleep", lambda s: None)
    calls = []

    class R:
        returncode = 0
        stdout = ""
        stderr = ""
    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        if cmd[:2] == ["sshd", "-T"]:
            r = R()
            r.stdout = "port 2223\n"
            return r
        return R()
    monkeypatch.setattr(security.shell, "run", fake_run)

    security.change_ssh_port(2223)
    assert "Port 2223" in main.read_text(encoding="utf-8")
    assert ["ufw", "allow", "2223/tcp", "comment", "SSH"] in calls
    assert ["ufw", "delete", "allow", "2222/tcp"] in calls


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
