"""TUI: навигация, ввод, подтверждения, вывод без разметки, логи, бэкапы."""

import builtins
import io
import os
import stat
import subprocess
import sys

import pytest
from rich.console import Console

from vwn.tui import helpers


def _console_buf(monkeypatch, module):
    buf = io.StringIO()
    monkeypatch.setattr(module, "console", Console(file=buf, width=200,
                                                  force_terminal=False))
    return buf


# ── Главное меню: все старые пункты достижимы ──────────────────────

LEAVES = {
    "user": "manage_users",
    "reality": "manage_reality",
    "grpc": "manage_grpc_xhttp",
    "warp": "_manage_warp",
    "psiphon": "_manage_psiphon",
    "tor": "_manage_tor",
    "relay": "_manage_relay",
    "cdn": "manage_cdn",
    "security": "security_menu",
    "privacy": "manage_privacy",
    "logs": "manage_logs",
    "backup": "manage_backup",
    "remove": "full_remove",
    "core": "_manage_core",
    "nginx": "_update_nginx",
    "rebuild": "_rebuild_configs",
    "restart": "_restart_all",
    "configs": "_manage_configs",
}


@pytest.mark.parametrize("inputs,expected", [
    (["1", "0"], "user"),
    (["2", "1", "0", "0"], "reality"),
    (["2", "2", "0", "0"], "grpc"),
    (["3", "1", "0", "0"], "warp"),
    (["3", "2", "0", "0"], "psiphon"),
    (["3", "3", "0", "0"], "tor"),
    (["3", "4", "0", "0"], "relay"),
    (["4", "0"], "cdn"),
    (["5", "1", "0", "0"], "security"),
    (["5", "2", "0", "0"], "privacy"),
    (["6", "1", "0", "0"], "diag"),
    (["6", "2", "0", "0"], "logs"),
    (["7", "1", "0", "0"], "core"),
    (["7", "2", "0", "0"], "nginx"),
    (["7", "3", "0", "0"], "rebuild"),
    (["7", "4", "0", "0"], "restart"),
    (["7", "5", "0", "0"], "configs"),
    (["8", "0"], "backup"),
    (["9", "0"], "remove"),
])
def test_main_menu_reaches_every_old_action(monkeypatch, inputs, expected):
    from vwn.cores import switch
    from vwn.modules import diag
    from vwn.tui import menu

    calls: list[str] = []
    monkeypatch.setattr(menu.console, "clear", lambda: None)
    monkeypatch.setattr(menu, "dashboard", lambda: None)
    monkeypatch.setattr(menu, "wait_key", lambda: None)
    monkeypatch.setattr(menu, "confirm", lambda *a: True)
    monkeypatch.setattr(switch, "recover_pending", lambda: None)
    monkeypatch.setattr(diag, "run_full_diag", lambda: calls.append("diag"))
    for key, attr in LEAVES.items():
        monkeypatch.setattr(menu, attr, lambda k=key: calls.append(k))
    it = iter(inputs)
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))

    menu.run_menu()
    assert calls == [expected]


def test_main_menu_rejects_out_of_range_and_empty(monkeypatch):
    from vwn.cores import switch
    from vwn.tui import menu

    buf = _console_buf(monkeypatch, menu)
    pauses: list[bool] = []
    monkeypatch.setattr(menu.console, "clear", lambda: None)
    monkeypatch.setattr(menu, "dashboard", lambda: None)
    monkeypatch.setattr(menu, "wait_key", lambda: pauses.append(True))
    monkeypatch.setattr(switch, "recover_pending", lambda: None)
    monkeypatch.setattr(menu, "manage_users",
                        lambda: pytest.fail("не должно вызываться"))
    it = iter(["20", "-1", "", "0"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))

    menu.run_menu()
    out = buf.getvalue()
    assert out.count("Неверный пункт") == 3
    assert len(pauses) == 3


def test_run_menu_survives_dashboard_error(monkeypatch):
    from vwn.cores import switch
    from vwn.tui import menu

    buf = _console_buf(monkeypatch, menu)
    monkeypatch.setattr(menu.console, "clear", lambda: None)
    monkeypatch.setattr(menu, "wait_key", lambda: None)
    monkeypatch.setattr(switch, "recover_pending", lambda: None)
    monkeypatch.setattr(menu, "dashboard",
                        lambda: (_ for _ in ()).throw(RuntimeError("panel [boom]")))
    it = iter(["0"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))

    menu.run_menu()
    out = buf.getvalue()
    assert "Панель статуса недоступна" in out
    assert "panel [boom]" in out


# ── Единый цикл подменю ────────────────────────────────────────────

def test_menu_loop_invalid_and_empty_input_keeps_menu(monkeypatch):
    calls: list[str] = []
    pauses: list[bool] = []
    it = iter(["9", "", "2", "0"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))
    monkeypatch.setattr(helpers, "wait_key", lambda: pauses.append(True))
    buf = _console_buf(monkeypatch, helpers)

    helpers.menu_loop(lambda: [("a", lambda: calls.append("a")),
                               ("b", lambda: calls.append("b"))])

    assert calls == ["b"]
    assert len(pauses) == 2
    assert buf.getvalue().count("Неверный пункт") == 2


# ── Ввод ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("ans,expected", [
    ("y", True), ("Y", True), ("yes", True),
    ("n", False), ("no", False), ("", False),
])
def test_confirm(monkeypatch, ans, expected):
    monkeypatch.setattr(builtins, "input", lambda *a: ans)
    assert helpers.confirm("Удалить?") is expected


def test_ask_list_is_one_based_and_zero_cancels(monkeypatch):
    monkeypatch.setattr(builtins, "input", lambda *a: "2")
    assert helpers.ask_list("Выбор", ["a", "b"]) == "b"
    monkeypatch.setattr(builtins, "input", lambda *a: "0")
    assert helpers.ask_list("Выбор", ["a", "b"]) is None
    it = iter(["x", "1"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))
    assert helpers.ask_list("Выбор", ["a", "b"]) == "a"


def test_ask_index_reprompts_until_valid_or_cancel(monkeypatch):
    it = iter(["0", "", "5", "2"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))
    assert helpers.ask_index("Номер", 3) is None
    it = iter(["", "5", "2"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))
    assert helpers.ask_index("Номер", 3) == 2


@pytest.mark.parametrize("raw,expected", [
    ("8080", 8080), ("1", 1), ("65535", 65535),
    ("0", None), ("65536", None), ("-1", None), ("abc", None), ("", None),
])
def test_ask_port_range(monkeypatch, raw, expected):
    monkeypatch.setattr(builtins, "input", lambda *a: raw)
    assert helpers.ask_port() == expected


def test_pick_country_reprompts_and_reports_single_error(monkeypatch):
    countries = [("DE", "Germany"), ("NL", "Netherlands")]
    buf = _console_buf(monkeypatch, helpers)
    it = iter(["xx", "ZZ", "2"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))
    assert helpers.pick_country(countries) == "NL"
    assert buf.getvalue().count("Неверный номер или код страны") == 2

    monkeypatch.setattr(builtins, "input", lambda *a: "")
    assert helpers.pick_country(countries) == ""

    monkeypatch.setattr(builtins, "input", lambda *a: "de")
    assert helpers.pick_country(countries) == "DE"


# ── run_cmd / run_task: вывод без rich-разметки ────────────────────

def test_run_cmd_does_not_parse_markup(monkeypatch):
    buf = _console_buf(monkeypatch, helpers)
    monkeypatch.setattr(helpers.shell, "run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 0, "[error] x [warn] y\n", ""))
    helpers.run_cmd(["journalctl", "-u", "x", "-n", "5"])
    out = buf.getvalue()
    assert "[error] x [warn] y" in out


def test_run_task_prints_start_and_result(monkeypatch):
    buf = _console_buf(monkeypatch, helpers)
    calls: list[int] = []
    assert helpers.run_task("Сборка", lambda: (calls.append(1), "ok")[1]) == "ok"
    assert helpers.run_task("Плохо",
                            lambda: (_ for _ in ()).throw(RuntimeError("boom [red]"))) is None
    out = buf.getvalue()
    assert calls == [1]
    assert ">>> Сборка" in out and "DONE Сборка" in out
    assert "FAIL Плохо" in out and "boom [red]" in out


# ── Редактор ───────────────────────────────────────────────────────

def test_edit_list_in_editor_splits_editor_args(monkeypatch, tmp_path):
    script = tmp_path / "ed.sh"
    script.write_text('#!/bin/sh\nfor last; do :; done\nprintf "example.com\\n" >> "$last"\n')
    script.chmod(0o755)
    target = tmp_path / "domains.txt"
    target.write_text("")
    monkeypatch.setenv("EDITOR", f"{script} --wait --flag")
    _console_buf(monkeypatch, helpers)

    assert helpers.edit_list_in_editor(str(target)) is True
    assert target.read_text() == "example.com\n"


def test_edit_list_in_editor_unchanged_keeps_file(monkeypatch, tmp_path):
    target = tmp_path / "domains.txt"
    target.write_text("keep.me\n")
    os.chmod(target, 0o600)
    before = target.stat()
    monkeypatch.setenv("EDITOR", f"{sys.executable} -c pass")
    _console_buf(monkeypatch, helpers)

    assert helpers.edit_list_in_editor(str(target)) is False
    after = target.stat()
    assert target.read_text() == "keep.me\n"
    assert (before.st_ino, before.st_mtime_ns) == (after.st_ino, after.st_mtime_ns)
    assert stat.S_IMODE(after.st_mode) == 0o600


# ── Безопасность: DNS ──────────────────────────────────────────────

def test_ask_ip_validates_family(monkeypatch):
    from vwn.tui import security_menu
    buf = _console_buf(monkeypatch, security_menu)
    it = iter(["not-an-ip", "2001:db8::1", "10.0.0.1"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))
    assert security_menu._ask_ip(4, "IPv4") == "10.0.0.1"
    out = buf.getvalue()
    assert "Некорректный IPv4-адрес: not-an-ip" in out
    assert "Некорректный IPv4-адрес: 2001:db8::1" in out


@pytest.mark.parametrize("has_resolvectl,expect_flush", [(True, 1), (False, 0)])
def test_dns_menu_custom_validates_and_applies(monkeypatch, has_resolvectl, expect_flush):
    from vwn.cores import refresh
    from vwn.tui import security_menu

    buf = _console_buf(monkeypatch, security_menu)
    saved: list[tuple] = []
    flushed: list = []
    restarted: list[bool] = []
    monkeypatch.setattr(security_menu, "dns_status",
                        lambda: {"preset": "", "v4": ["", ""], "v6": ["", ""]})
    monkeypatch.setattr(security_menu, "dns_set",
                        lambda *a: saved.append(a))
    monkeypatch.setattr(security_menu, "setup_system_dns", lambda: None)
    monkeypatch.setattr(security_menu.shutil, "which", lambda name: "/bin/resolvectl" if has_resolvectl else None)
    monkeypatch.setattr(security_menu.shell, "run", lambda *a, **k: flushed.append(a[0]))
    monkeypatch.setattr(refresh, "restart_active_services", lambda: restarted.append(True))
    monkeypatch.setattr(security_menu, "wait_key", lambda: None)
    it = iter(["6", "bad", "1.1.1.1", "1.0.0.1", "zz", "::1", "", "0"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))

    security_menu._dns_menu()

    assert saved == [("custom", "1.1.1.1", "1.0.0.1", "::1", "")]
    assert len(flushed) == expect_flush
    assert restarted == [True]
    out = buf.getvalue()
    assert "Некорректный IPv4-адрес: bad" in out
    assert "Некорректный IPv6-адрес: zz" in out


def test_security_menu_ufw_allow_existing_foreign_no_fail(monkeypatch, capsys):
    from vwn.modules import security
    from vwn.tui import security_menu

    buf = _console_buf(monkeypatch, security_menu)

    class R:
        def __init__(self, out=""):
            self.returncode = 0
            self.stdout = out
            self.stderr = ""

    ufw_calls = []

    def fake_run(cmd, *a, **kw):
        cmd = list(cmd)
        ufw_calls.append(cmd)
        if cmd[:3] == ["ufw", "status", "numbered"]:
            return R("[ 1] 80/tcp ALLOW IN Anywhere # foreign\n")
        if cmd[:3] == ["ufw", "show", "added"]:
            return R("Added user rules:\nufw allow 80/tcp comment 'foreign'\n")
        return R()

    monkeypatch.setattr(security, "ufw_installed", lambda: True)
    monkeypatch.setattr(security.shell, "run", fake_run)
    monkeypatch.setattr(security, "bbr_status",
                        lambda: {"enabled": False, "algo": "cubic"})
    monkeypatch.setattr(security, "fail2ban_status",
                        lambda active=None: {"active": False, "jailed": 0})
    monkeypatch.setattr(security, "ufw_status", lambda: {
        "active": True, "installed": True, "rules": ["80/tcp # foreign"]})
    monkeypatch.setattr(security, "webjail_status",
                        lambda active=None: {"enabled": False, "banned": 0})
    monkeypatch.setattr(security, "ipv6_status",
                        lambda: {"disabled": False})
    monkeypatch.setattr(security, "cpu_guard_status", lambda: False)
    monkeypatch.setattr(security, "ssh_password_auth_status",
                        lambda: {"password_auth": True,
                                 "root_password_login": False})
    monkeypatch.setattr(security, "_parse_ssh_port", lambda: 22)
    monkeypatch.setattr(security_menu, "_parse_ssh_port", lambda: 22)
    monkeypatch.setattr(security_menu, "dns_status",
                        lambda: {"preset": "", "v4": ["", ""], "v6": ["", ""]})
    monkeypatch.setattr(security_menu.shell, "services_active", lambda names: {})
    monkeypatch.setattr(security_menu, "wait_key", lambda: None)
    it = iter(["7", "80", "0"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))

    security_menu.security_menu()

    out = buf.getvalue() + capsys.readouterr().out
    assert "DONE Разрешить порт UFW 80" in out
    assert "FAIL" not in out
    assert not any(c[:2] == ["ufw", "allow"] for c in ufw_calls)


# ── Логи без shell-пайплайнов и от активного ядра ──────────────────

@pytest.mark.parametrize("core,services", [
    ("mihomo", ("mihomo-reality", "mihomo-grpc")),
    ("xray", ("xray-reality", "xray-grpc")),
])
def test_log_entries_use_active_core_and_no_shell(monkeypatch, core, services):
    from vwn.cores import registry
    from vwn.tui import logs_menu

    class _Backend:
        name = core
    backend = _Backend()
    backend.services = services
    monkeypatch.setattr(registry, "get_core", lambda *a, **k: backend)
    entries = logs_menu._log_entries()

    assert entries
    for _, cmd in entries:
        assert isinstance(cmd, list)
        assert not any("|" in part or "2>" in part or ">" in part for part in cmd)
        if cmd[0] == "journalctl":
            unit = cmd[cmd.index("-u") + 1]
            if core == "mihomo":
                assert not unit.startswith("xray-")
    units = [cmd[cmd.index("-u") + 1] for _, cmd in entries
             if cmd[0] == "journalctl" and "-u" in cmd]
    assert services[0] in units
    if core == "xray":
        assert not any(u.startswith("mihomo-") for u in units)


# ── Бэкапы через vwn.modules.backup ────────────────────────────────

def test_backup_menu_uses_backup_api(monkeypatch, tmp_path):
    from vwn.modules import backup
    from vwn.tui import backup_menu

    buf = _console_buf(monkeypatch, backup_menu)
    (tmp_path / "vwn_20260101_000000.tar.gz").write_bytes(b"x" * 2048)
    calls: list[tuple] = []
    monkeypatch.setattr(backup, "BACKUP_DIR", str(tmp_path))
    monkeypatch.setattr(backup, "expand_paths", lambda patterns=None: ["/x", "/y"])
    monkeypatch.setattr(backup, "create_backup", lambda: (calls.append(("create",)) or (True, str(tmp_path / "vwn_20260102_000000.tar.gz"))))
    monkeypatch.setattr(backup, "restore_backup", lambda f: (calls.append(("restore", f)) or (True, "Восстановлено.")))
    monkeypatch.setattr(backup, "delete_backup", lambda f: (calls.append(("delete", f)) or True))
    monkeypatch.setattr(backup_menu, "wait_key", lambda: None)
    it = iter(["2", "3", "1", "n", "3", "1", "y", "4", "1", "y", "1", "0"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))

    backup_menu.manage_backup()

    assert ("restore", "vwn_20260101_000000.tar.gz") in calls
    assert ("delete", "vwn_20260101_000000.tar.gz") in calls
    assert ("create",) in calls
    assert [c[0] for c in calls].count("restore") == 1
    assert [c[0] for c in calls].count("delete") == 1
    out = buf.getvalue()
    assert "Компонентов: 2" in out
    assert "vwn_20260101_000000.tar.gz" in out


# ── Пользователи: отказ в подтверждении ничего не меняет ───────────

def _patch_users(monkeypatch, inputs):
    from vwn.modules import users as usr
    from vwn.tui import users_menu

    calls: list[tuple] = []
    users_list = [
        {"uuid": "11111111-aaaa", "label": "alice", "token": "tok1"},
        {"uuid": "22222222-bbbb", "label": "bob", "token": "tok2"},
    ]
    monkeypatch.setattr(usr, "init_users_file", lambda: None)
    monkeypatch.setattr(usr, "list_users", lambda: users_list)
    monkeypatch.setattr(usr, "get_cached_flag", lambda: "FL")
    monkeypatch.setattr(usr, "rekey_user", lambda n: calls.append(("rekey", n)) or "new-uuid")
    monkeypatch.setattr(usr, "reissue_token", lambda n: calls.append(("token", n)) or "new-tok")
    monkeypatch.setattr(usr, "remove_user", lambda n: calls.append(("remove", n)) or True)
    monkeypatch.setattr(users_menu, "wait_key", lambda: None)
    it = iter(inputs)
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))
    return users_menu, calls


@pytest.mark.parametrize("inputs,forbidden", [
    (["4", "1", "n", "0"], "rekey"),
    (["5", "1", "n", "0"], "token"),
    (["2", "1", "n", "0"], "remove"),
])
def test_users_menu_decline_confirm_changes_nothing(monkeypatch, inputs, forbidden):
    users_menu, calls = _patch_users(monkeypatch, inputs)
    _console_buf(monkeypatch, users_menu)
    users_menu.manage_users()
    assert not any(c[0] == forbidden for c in calls)


# ── Туннели: подтверждение удаления и неверный ввод ────────────────

def _patch_tunnel(monkeypatch, inputs):
    from vwn.modules import psiphon, tunnels
    from vwn.tui import tunnel_menu

    calls: list[str] = []
    monkeypatch.setattr(tunnels, "get_tunnel_mode_current", lambda tag: "OFF")
    monkeypatch.setattr(tunnels, "render_tunnel_status",
                        lambda *a, **k: "OFF")
    monkeypatch.setattr(psiphon, "status", lambda: {"active": False, "country": ""})
    monkeypatch.setattr(psiphon, "remove", lambda: calls.append("remove"))
    monkeypatch.setattr(tunnel_menu, "wait_key", lambda: None)
    it = iter(inputs)
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))
    return tunnel_menu, calls


@pytest.mark.parametrize("inputs,expect_remove", [
    (["2", "n", "0"], False),
    (["2", "y", "0"], True),
])
def test_tunnel_delete_requires_confirm(monkeypatch, inputs, expect_remove):
    tunnel_menu, calls = _patch_tunnel(monkeypatch, inputs)
    _console_buf(monkeypatch, tunnel_menu)
    tunnel_menu.manage_tunnel("Psiphon", "psiphon.service", "psiphon", has_install=True)
    assert ("remove" in calls) is expect_remove


def test_tunnel_menu_invalid_input_stays(monkeypatch):
    tunnel_menu, calls = _patch_tunnel(monkeypatch, ["abc", "0"])
    buf = _console_buf(monkeypatch, helpers)
    _console_buf(monkeypatch, tunnel_menu)
    pauses: list[bool] = []
    monkeypatch.setattr(helpers, "wait_key", lambda: pauses.append(True))

    class _Backend:
        name = "xray"
        services = ("xray-reality",)
    from vwn.cores import registry
    monkeypatch.setattr(registry, "get_core", lambda *a, **k: _Backend())

    tunnel_menu.manage_tunnel("Psiphon", "psiphon.service", "psiphon", has_install=True)
    assert "Неверный пункт" in buf.getvalue()
    assert len(pauses) == 1
    assert calls == []


# ── Relay status терпит битый JSON ─────────────────────────────────

@pytest.mark.parametrize("content", ["{not json", "[]", '"str"', "123"])
def test_relay_status_broken_json(monkeypatch, tmp_path, content):
    from vwn.modules import relay
    cfg = tmp_path / "relay.json"
    cfg.write_text(content)
    monkeypatch.setattr(relay, "CONFIG", str(cfg))
    assert relay.status() == {"configured": False}


def test_relay_status_missing_and_valid(monkeypatch, tmp_path):
    from vwn.modules import relay
    cfg = tmp_path / "relay.json"
    monkeypatch.setattr(relay, "CONFIG", str(cfg))
    assert relay.status() == {"configured": False}
    cfg.write_text('{"protocol": "socks", "host": "1.2.3.4", "port": 1080}')
    assert relay.status() == {"configured": True, "protocol": "socks",
                              "host": "1.2.3.4", "port": 1080}


# ── Ядро и версия, nginx, полное удаление ──────────────────────────

def test_manage_core_shows_real_xray_version(monkeypatch):
    from vwn.cores import registry
    from vwn.tui import menu

    class _Backend:
        name = "xray"
        bin = "/usr/local/bin/xray"
        def available(self):
            return True
    monkeypatch.setattr(registry, "get_core", lambda *a, **k: _Backend())
    monkeypatch.setattr(menu.config, "vwn_conf_get",
                        lambda key: "26.12.22" if key == "XRAY_VERSION" else None)
    monkeypatch.setattr(builtins, "input", lambda *a: "0")
    buf = _console_buf(monkeypatch, menu)

    menu._manage_core()
    out = buf.getvalue()
    assert "xray (26.12.22)" in out


def test_update_nginx_reports_result(monkeypatch):
    from vwn.core import system
    from vwn.tui import menu

    buf = _console_buf(monkeypatch, menu)
    monkeypatch.setattr(menu, "wait_key", lambda: None)
    monkeypatch.setattr(system, "nginx_version", lambda: (1, 31, 9))
    monkeypatch.setattr(system, "update_nginx", lambda: True)
    menu._update_nginx()
    assert "Nginx обновлён" in buf.getvalue()

    monkeypatch.setattr(system, "update_nginx", lambda: False)
    menu._update_nginx()
    assert "Обновлять нечего" in buf.getvalue()


def test_add_domain_flow_invalid_stays_in_menu(monkeypatch):
    buf = _console_buf(monkeypatch, helpers)
    monkeypatch.setattr(helpers, "wait_key", lambda: None)
    it = iter(["1", "bad domain", "0"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))

    helpers.menu_loop(lambda: [("Добавить домен",
                                lambda: helpers.add_domain_flow("tor"))])

    assert "Ошибка" in buf.getvalue()


@pytest.mark.parametrize("answer,expect_renew", [
    (True, ["renew:new.example.com"]),
    (False, []),
])
def test_reality_change_domain_offers_ssl_renew_before_update(
        monkeypatch, answer, expect_renew):
    from vwn.modules import sub, xray
    from vwn.tui import protocols_menu

    events: list[str] = []
    monkeypatch.setattr(xray, "read_reality_info", lambda: {
        "mode": "tcp", "port": 443, "sni": "old.example.com",
        "uuid": "uuid-1234", "pub_key": "pubkey", "short_id": "ab"})
    monkeypatch.setattr(xray, "update_domain",
                        lambda d: events.append(f"update:{d}"))
    monkeypatch.setattr(sub, "get_disabled_protocols", lambda: set())
    monkeypatch.setattr(protocols_menu, "confirm",
                        lambda msg: events.append(f"confirm:{msg}") or answer)
    monkeypatch.setattr(protocols_menu, "_renew_ssl_flow",
                        lambda d: events.append(f"renew:{d}"))
    monkeypatch.setattr(protocols_menu, "run_task", lambda title, fn: fn())
    monkeypatch.setattr(protocols_menu, "wait_key", lambda: None)
    _console_buf(monkeypatch, protocols_menu)
    it = iter(["3", "new.example.com", "0"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))

    protocols_menu.manage_reality()

    assert events[0].startswith("confirm:")
    assert events[1:] == expect_renew + ["update:new.example.com"]


def test_full_remove_stops_exact_services_before_deleting(monkeypatch):
    from types import SimpleNamespace
    from vwn.cores import registry
    from vwn.modules import backup
    from vwn.tui import menu

    events: list[tuple] = []
    monkeypatch.setattr(
        registry, "get_core",
        lambda name=None: SimpleNamespace(
            services=("xray-reality",) if name == "xray"
            else ("mihomo-reality",)))
    monkeypatch.setattr(menu.shell, "run",
                        lambda argv, *a, **k: events.append(tuple(argv)))
    monkeypatch.setattr(menu.subprocess, "run",
                        lambda argv, *a, **k: events.append(tuple(argv)))
    monkeypatch.setattr(backup, "full_remove_paths",
                        lambda: ["/usr/local/etc/xray"])
    monkeypatch.setattr(menu, "wait_key", lambda: None)
    monkeypatch.setattr(
        menu.console, "print",
        lambda *a, **k: events.append(("print", str(a[0]) if a else "")))
    it = iter(["yes", "y"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))

    menu.full_remove()

    expected = backup.full_remove_services(
        ["xray-reality.service", "mihomo-reality.service"])
    ops = [e for e in events if e and e[0] == "systemctl"
           and len(e) >= 3 and e[1] in ("stop", "disable")]
    assert ops == [("systemctl", op, svc)
                   for svc in expected for op in ("stop", "disable")]
    rm_idx = next(i for i, e in enumerate(events)
                  if e and e[0] == "rm" and e[1] == "-rf")
    assert all(i < rm_idx for i, e in enumerate(events)
               if e and e[0] == "systemctl" and e[1] in ("stop", "disable"))
    msg_idx = next(i for i, e in enumerate(events)
                   if e and e[0] == "print" and "удалён" in e[1])
    assert rm_idx < msg_idx


def test_full_remove_declined_does_nothing(monkeypatch):
    from vwn.modules import backup
    from vwn.tui import menu

    ran: list = []
    monkeypatch.setattr(menu.subprocess, "run", lambda *a, **k: ran.append(a))
    monkeypatch.setattr(menu.shell, "run", lambda *a, **k: ran.append(a))
    monkeypatch.setattr(backup, "full_remove_paths", lambda: ["/x"])
    monkeypatch.setattr(builtins, "input", lambda *a: "no")
    _console_buf(monkeypatch, menu)
    menu.full_remove()
    assert ran == []


def test_full_remove_uses_backup_paths_and_keeps_cert_by_default(monkeypatch):
    from vwn.modules import backup
    from vwn.tui import menu

    rmd: list = []
    syscalls: list = []
    monkeypatch.setattr(menu.subprocess, "run",
                        lambda argv, *a, **k: rmd.append(argv))
    monkeypatch.setattr(menu.shell, "run",
                        lambda argv, *a, **k: syscalls.append(argv))
    monkeypatch.setattr(backup, "full_remove_paths",
                        lambda: ["/usr/local/etc/xray", "/etc/nginx/cert"])
    monkeypatch.setattr(menu, "wait_key", lambda: None)
    it = iter(["yes", "n"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))
    buf = _console_buf(monkeypatch, menu)

    menu.full_remove()
    assert rmd == [["rm", "-rf", "/usr/local/etc/xray"]]
    assert ["systemctl", "daemon-reload"] in syscalls
    assert "сертификат сохранён" in buf.getvalue()


# ── Дашборд: ядро и версия ─────────────────────────────────────────

def test_cert_days_cached_by_mtime(tmp_path, monkeypatch):
    from vwn.core import config

    monkeypatch.setattr(config, "CERT_DIR", str(tmp_path))
    monkeypatch.setattr(helpers, "_CERT_CACHE", None)
    cert = tmp_path / "cert.pem"
    cert.write_text("cert", encoding="utf-8")
    calls = []

    def fake_run(cmd, *a, **k):
        calls.append(list(cmd))
        return subprocess.CompletedProcess(
            cmd, 0, "notAfter=Jan 1 00:00:00 2030 GMT\n", "")

    monkeypatch.setattr(helpers.subprocess, "run", fake_run)
    first = helpers.cert_days()
    second = helpers.cert_days()
    assert first == second
    assert len(calls) == 1
    os.utime(cert, (1700000000, 1700000000))
    helpers.cert_days()
    assert len(calls) == 2


def test_protocols_show_qr_spawns_only_qrencode(monkeypatch):
    from vwn.modules import sub
    from vwn.tui import protocols_menu

    calls = []
    printed = []
    monkeypatch.setattr(sub, "build_qr_url",
                        lambda kind: f"vless://test/{kind}")
    monkeypatch.setattr(
        sub.subprocess, "run",
        lambda cmd, *a, **k: calls.append(list(cmd)) or subprocess.CompletedProcess(
            cmd, 0, "QRDATA", ""))
    monkeypatch.setattr(protocols_menu, "wait_key", lambda: None)
    monkeypatch.setattr(protocols_menu.console, "print",
                        lambda *a, **k: printed.append(a))

    protocols_menu._show_qr("reality")
    assert len(calls) == 1
    assert calls[0][0] == "qrencode"
    assert "-m" not in calls[0] and "vwn" not in calls[0]
    assert any("QRDATA" in str(p) for p in printed)


def test_dashboard_shows_core_and_version(monkeypatch):
    from vwn.cores import registry
    from vwn.modules import cdn, psiphon, relay, security, tor, warp
    from vwn.tui import dashboard as dash

    buf = _console_buf(monkeypatch, dash)
    conf = {"XRAY_VERSION": "26.12.22", "DOMAIN": "vpn.test", "SERVER_IP": "1.2.3.4"}
    monkeypatch.setattr(dash.config, "core_name", lambda: "xray")
    monkeypatch.setattr(dash.config, "vwn_conf_get", lambda k: conf.get(k))
    monkeypatch.setattr(dash.shell, "services_active",
                        lambda names: {n: False for n in names})
    monkeypatch.setattr(dash, "cert_days", lambda: "OK (30d)")
    monkeypatch.setattr(dash, "sub_status", lambda: "1 подп")
    monkeypatch.setattr(dash, "onoff", lambda flag: "ON" if flag else "OFF")

    class _Backend:
        services = ("xray-reality", "xray-grpc", "xray-xhttp", "xray-ws")
    monkeypatch.setattr(registry, "get_core", lambda *a, **k: _Backend())
    monkeypatch.setattr(cdn, "status", lambda *a, **k: {"mode": "auto_scan", "ip": "1.2.3.4",
                                                        "ping_ms": "", "watcher": False,
                                                        "found_count": 0})
    monkeypatch.setattr(warp, "status", lambda: {"active": False, "method": ""})
    monkeypatch.setattr(psiphon, "status", lambda *a, **k: {"active": False, "country": ""})
    monkeypatch.setattr(tor, "status", lambda *a, **k: {"active": False, "country": ""})
    monkeypatch.setattr(relay, "status", lambda: {"configured": False})
    monkeypatch.setattr(security, "bbr_status", lambda: {"enabled": True, "algo": "bbr"})
    monkeypatch.setattr(security, "fail2ban_status", lambda *a, **k: {"active": False, "jailed": 0})
    monkeypatch.setattr(security, "webjail_status", lambda *a, **k: {"enabled": False, "banned": 0})
    monkeypatch.setattr(security, "ipv6_status", lambda: {"disabled": False})
    monkeypatch.setattr(security, "cpu_guard_status", lambda: False)

    dash.dashboard()
    out = buf.getvalue()
    assert "Ядро:" in out and "xray" in out and "26.12.22" in out
    assert "VWN Панель" in out


# ── TUI: Psiphon поверх WARP требует готовый WARP ──────────────────

def test_ensure_warp_ready_declines_when_missing(monkeypatch):
    from vwn.modules import warp
    from vwn.tui import tunnel_menu

    buf = _console_buf(monkeypatch, tunnel_menu)
    monkeypatch.setattr(warp, "status", lambda: {"method": ""})
    monkeypatch.setattr(tunnel_menu, "confirm", lambda *a: False)
    installed = []
    monkeypatch.setattr(warp, "install", lambda m: installed.append(m))

    assert tunnel_menu._ensure_warp_ready() is False
    assert installed == []
    assert "WARP не установлен" in buf.getvalue()


def test_ensure_warp_ready_uses_method_port(monkeypatch):
    from vwn.core import shell
    from vwn.modules import warp
    from vwn.tui import tunnel_menu

    buf = _console_buf(monkeypatch, tunnel_menu)
    monkeypatch.setattr(warp, "status", lambda: {"method": "amnezia"})
    monkeypatch.setattr(tunnel_menu.config, "vwn_conf_get",
                        lambda k: "amnezia" if k == "WARP_METHOD" else None)
    monkeypatch.setattr(tunnel_menu, "confirm",
                        lambda *a: (_ for _ in ()).throw(AssertionError("confirm")))
    ports = []
    monkeypatch.setattr(shell, "port_listening",
                        lambda p, *a, **k: ports.append(p) or True)

    assert tunnel_menu._ensure_warp_ready() is True
    assert ports == [10809]
    assert "10809" in buf.getvalue()


# ── TUI: Relay check_ip (пути/процессы/temp) ───────────────────────

def _relay_check_fn(monkeypatch):
    from vwn.tui import menu
    captured = {}

    def fake_manage(name, svc, tag, *a, **k):
        captured.update(k.get("extra") or {})

    monkeypatch.setattr(menu, "manage_tunnel", fake_manage)
    menu._manage_relay()
    return captured["Проверить IP через Relay"]


def test_relay_check_ip_missing_xray_message(monkeypatch, tmp_path):
    from vwn.modules import relay
    from vwn.tui import menu

    fn = _relay_check_fn(monkeypatch)
    buf = _console_buf(monkeypatch, menu)
    monkeypatch.setattr(menu.config, "XRAY_BIN", str(tmp_path / "missing-xray"))
    monkeypatch.setattr(relay, "status", lambda: {
        "configured": True, "protocol": "vless",
        "host": "1.2.3.4", "port": 443})
    monkeypatch.setattr(subprocess, "Popen",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("Popen")))
    fn()
    assert "xray не найден" in buf.getvalue()


def test_relay_check_ip_uses_devnull_and_cleans_up(monkeypatch, tmp_path):
    import json
    from vwn.core import shell
    from vwn.modules import relay
    from vwn.tui import menu

    xray_bin = tmp_path / "xray"
    xray_bin.write_text("bin")
    xray_dir = tmp_path / "xraydir"
    fn = _relay_check_fn(monkeypatch)
    buf = _console_buf(monkeypatch, menu)
    monkeypatch.setattr(menu.config, "XRAY_BIN", str(xray_bin))
    monkeypatch.setattr(menu.config, "XRAY_DIR", str(xray_dir))
    monkeypatch.setattr(relay, "status", lambda: {
        "configured": True, "protocol": "vless",
        "host": "1.2.3.4", "port": 443})
    monkeypatch.setattr(relay, "_build_outbound", lambda s: {
        "tag": "relay", "protocol": "vless"})

    class _Proc:
        def __init__(self):
            self.killed = False
            self.waited = False
            self.rc = None
        def poll(self):
            return None
        def kill(self):
            self.killed = True
        def wait(self):
            self.waited = True

    proc = _Proc()
    popen_calls = []
    cfg_data = {}

    def fake_popen(cmd, *a, **k):
        popen_calls.append((list(cmd), dict(k)))
        with open(cmd[cmd.index("-config") + 1]) as fh:
            cfg_data.update(json.load(fh))
        return proc

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    ports = []
    monkeypatch.setattr(shell, "port_listening",
                        lambda p, *a, **k: ports.append(p) or True)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k:
                        subprocess.CompletedProcess(a[0], 0, "1.2.3.4\n", ""))

    fn()

    assert len(popen_calls) == 1
    cmd, kw = popen_calls[0]
    assert cmd[0] == str(xray_bin)
    assert cmd[1:3] == ["run", "-config"]
    assert cmd[cmd.index("-config") + 1].endswith(".json")
    assert kw.get("stdout") is subprocess.DEVNULL
    assert kw.get("stderr") is subprocess.DEVNULL
    assert cfg_data["inbounds"][0]["port"] == ports[0]
    assert proc.killed and proc.waited
    assert list(xray_dir.iterdir()) == []
    assert "Relay IP: 1.2.3.4" in buf.getvalue()


def test_relay_check_ip_popen_error_shown(monkeypatch, tmp_path):
    from vwn.modules import relay
    from vwn.tui import menu

    xray_bin = tmp_path / "xray"
    xray_bin.write_text("bin")
    xray_dir = tmp_path / "xraydir"
    fn = _relay_check_fn(monkeypatch)
    buf = _console_buf(monkeypatch, menu)
    monkeypatch.setattr(menu.config, "XRAY_BIN", str(xray_bin))
    monkeypatch.setattr(menu.config, "XRAY_DIR", str(xray_dir))
    monkeypatch.setattr(relay, "status", lambda: {
        "configured": True, "protocol": "vless",
        "host": "1.2.3.4", "port": 443})
    monkeypatch.setattr(relay, "_build_outbound", lambda s: {
        "tag": "relay", "protocol": "vless"})
    monkeypatch.setattr(subprocess, "Popen",
                        lambda *a, **k: (_ for _ in ()).throw(
                            OSError("exec denied")))

    fn()

    out = buf.getvalue()
    assert "exec denied" in out
    assert "Traceback" not in out
    assert list(xray_dir.iterdir()) == []


def test_relay_check_ip_xray_exits_shows_error(monkeypatch, tmp_path):
    from vwn.modules import relay
    from vwn.tui import menu

    xray_bin = tmp_path / "xray"
    xray_bin.write_text("bin")
    xray_dir = tmp_path / "xraydir"
    fn = _relay_check_fn(monkeypatch)
    buf = _console_buf(monkeypatch, menu)
    monkeypatch.setattr(menu.config, "XRAY_BIN", str(xray_bin))
    monkeypatch.setattr(menu.config, "XRAY_DIR", str(xray_dir))
    monkeypatch.setattr(relay, "status", lambda: {
        "configured": True, "protocol": "vless",
        "host": "1.2.3.4", "port": 443})
    monkeypatch.setattr(relay, "_build_outbound", lambda s: {
        "tag": "relay", "protocol": "vless"})

    class _Proc:
        returncode = 1
        def __init__(self):
            self.killed = False
            self.waited = False
        def poll(self):
            return 1
        def kill(self):
            self.killed = True
        def wait(self):
            self.waited = True

    proc = _Proc()
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: proc)
    monkeypatch.setattr(subprocess, "run",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("curl must not run")))

    fn()

    out = buf.getvalue()
    assert "xray завершился" in out
    assert proc.killed and proc.waited
    assert list(xray_dir.iterdir()) == []


# ── Task 3.7: TUI Relay status/delete и WARP stopped ───────────────

def _capture_tunnel_menu(monkeypatch):
    from vwn.tui import tunnel_menu
    captured = {}
    monkeypatch.setattr(
        tunnel_menu, "menu_loop",
        lambda build, render=None: captured.update(build=build(), render=render))
    return tunnel_menu, captured


def test_tunnel_menu_relay_active_and_delete_with_confirm(monkeypatch, tmp_path):
    import json
    from vwn.modules import relay, tunnels
    from vwn.tui import tunnel_menu

    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    (tmp_path / "relay.json").write_text(
        json.dumps({"protocol": "socks", "host": "1.2.3.4", "port": 1080}),
        encoding="utf-8")
    monkeypatch.setattr(tunnels, "get_tunnel_mode_current", lambda tag: "Global")
    calls = []
    monkeypatch.setattr(relay, "remove", lambda: calls.append("remove"))
    monkeypatch.setattr(tunnel_menu, "wait_key", lambda: None)
    monkeypatch.setattr(tunnel_menu, "confirm",
                        lambda text: calls.append(("confirm", text)) or True)
    monkeypatch.setattr(tunnel_menu, "run_task",
                        lambda title, fn: calls.append(title) or fn())
    buf = _console_buf(monkeypatch, tunnel_menu)
    tm, captured = _capture_tunnel_menu(monkeypatch)
    tm.manage_tunnel("Relay", "", "relay", has_configure=True)

    captured["render"]()
    out = buf.getvalue()
    assert "Relay" in out and "ACTIVE" in out

    items = dict(captured["build"])
    assert "Удалить" in items
    items["Удалить"]()
    assert "remove" in calls
    assert any(isinstance(c, tuple) and c[0] == "confirm" for c in calls)


def test_tunnel_menu_relay_delete_requires_confirm(monkeypatch, tmp_path):
    from vwn.modules import relay, tunnels
    from vwn.tui import tunnel_menu

    monkeypatch.setattr(tunnels, "get_tunnel_mode_current", lambda tag: "OFF")
    removed = []
    monkeypatch.setattr(relay, "remove", lambda: removed.append(1))
    monkeypatch.setattr(tunnel_menu, "wait_key", lambda: None)
    monkeypatch.setattr(tunnel_menu, "confirm", lambda text: False)
    _console_buf(monkeypatch, tunnel_menu)
    tm, captured = _capture_tunnel_menu(monkeypatch)
    tm.manage_tunnel("Relay", "", "relay", has_configure=True)
    dict(captured["build"])["Удалить"]()
    assert removed == []


def test_tunnel_menu_relay_configure_requires_confirm_before_overwrite(
        monkeypatch, tmp_path):
    import json
    from vwn.modules import relay, tunnels
    from vwn.tui import tunnel_menu

    cfg = tmp_path / "relay.json"
    original = json.dumps({"protocol": "socks", "host": "1.2.3.4", "port": 1080})
    cfg.write_text(original, encoding="utf-8")
    monkeypatch.setattr(relay, "CONFIG", str(cfg))
    monkeypatch.setattr(tunnels, "get_tunnel_mode_current", lambda tag: "OFF")
    configured = []
    monkeypatch.setattr(relay, "configure", lambda url: configured.append(url))
    monkeypatch.setattr(tunnel_menu, "wait_key", lambda: None)
    monkeypatch.setattr(tunnel_menu, "confirm", lambda text: False)
    monkeypatch.setattr(builtins, "input", lambda *a: "socks5://5.6.7.8:1080")
    _console_buf(monkeypatch, tunnel_menu)
    tm, captured = _capture_tunnel_menu(monkeypatch)
    tm.manage_tunnel("Relay", "", "relay", has_configure=True)
    configure = dict(captured["build"])["Настроить"]

    configure()
    assert configured == []
    assert cfg.read_text(encoding="utf-8") == original

    monkeypatch.setattr(tunnel_menu, "confirm", lambda text: True)
    configure()
    assert configured == ["socks5://5.6.7.8:1080"]


def test_tunnel_menu_warp_stopped_shown_not_active(monkeypatch):
    from vwn.modules import tunnels, warp
    from vwn.tui import tunnel_menu

    monkeypatch.setattr(warp, "status", lambda: {
        "method": "native", "active": False, "stopped": True})
    monkeypatch.setattr(tunnels, "get_tunnel_mode_current", lambda tag: "Global")
    buf = _console_buf(monkeypatch, tunnel_menu)
    tm, captured = _capture_tunnel_menu(monkeypatch)
    tm.manage_tunnel("WARP", "", "warp")
    captured["render"]()
    out = buf.getvalue()
    assert "STOPPED" in out
    assert "ACTIVE" not in out


def test_tunnel_menu_mode_errors_stay_in_menu(monkeypatch):
    from vwn.modules import tunnels, warp
    from vwn.tui import tunnel_menu

    monkeypatch.setattr(warp, "status", lambda: {
        "method": "native", "active": True, "stopped": False})
    monkeypatch.setattr(tunnels, "get_tunnel_mode_current", lambda tag: "OFF")
    monkeypatch.setattr(tunnel_menu, "_switch_tunnel_mode",
                        lambda tag, mode: (_ for _ in ()).throw(
                            RuntimeError("boom")))
    pauses = []
    monkeypatch.setattr(tunnel_menu, "wait_key", lambda: pauses.append(1))
    buf = _console_buf(monkeypatch, tunnel_menu)
    tm, captured = _capture_tunnel_menu(monkeypatch)
    tm.manage_tunnel("WARP", "", "warp")
    dict(captured["build"])["Глобальный режим"]()
    assert "boom" in buf.getvalue()
    assert pauses


def test_switch_mode_stopped_warp_clear_error(monkeypatch, tmp_path):
    from vwn.core import config as vc
    from vwn.tui import tunnel_menu

    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    vc.vwn_conf_set("WARP_STOPPED", "1")
    with pytest.raises(RuntimeError, match="WARP остановлен"):
        tunnel_menu._switch_tunnel_mode("warp", "Global")


# ── Task 1.6c: TUI rebuild под mihomo не рестартит ядро дважды ─────

def test_rebuild_configs_mihomo_no_extra_core_restart(monkeypatch):
    from vwn.cores import refresh, registry
    from vwn.tui import menu

    calls = []

    class Backend:
        name = "mihomo"

        def rebuild(self, refresh_ip=False):
            calls.append(("rebuild", refresh_ip))

    monkeypatch.setattr(registry, "get_core", lambda: Backend())
    monkeypatch.setattr(refresh, "restart_active_services",
                        lambda: calls.append("restart_active"))
    monkeypatch.setattr(menu, "run_cmd",
                        lambda cmd: calls.append(("cmd", tuple(cmd))))
    monkeypatch.setattr(menu, "wait_key", lambda: None)
    _console_buf(monkeypatch, menu)

    menu._rebuild_configs()

    assert ("rebuild", True) in calls
    assert "restart_active" not in calls
    assert ("cmd", ("nginx", "-t")) in calls
    assert ("cmd", ("systemctl", "reload", "nginx")) in calls
    assert not any(
        isinstance(c, tuple) and c[0] == "cmd" and c[1][:2] == ("systemctl", "restart")
        for c in calls)


def test_rebuild_configs_xray_still_restarts_services(monkeypatch):
    from vwn.cores import refresh, registry
    from vwn.tui import menu

    calls = []

    class Backend:
        name = "xray"

        def rebuild(self, refresh_ip=False):
            calls.append(("rebuild", refresh_ip))

    monkeypatch.setattr(registry, "get_core", lambda: Backend())
    monkeypatch.setattr(refresh, "restart_active_services",
                        lambda: calls.append("restart_active"))
    monkeypatch.setattr(menu, "run_cmd",
                        lambda cmd: calls.append(("cmd", tuple(cmd))))
    monkeypatch.setattr(menu, "wait_key", lambda: None)
    _console_buf(monkeypatch, menu)

    menu._rebuild_configs()

    assert "restart_active" in calls
    assert ("cmd", ("systemctl", "restart", "nginx")) in calls


# ── Task 3.10: TUI пересборка подписок использует strict ────────────

def test_users_menu_rebuild_subs_uses_strict_and_shows_fail(monkeypatch):
    from vwn.modules import sub as sub_mod
    from vwn.modules import users as usr
    from vwn.tui import users_menu

    calls = []

    def strict_rebuild(*a, **kw):
        calls.append(kw.get("strict"))
        raise RuntimeError("Подписки не пересобраны: нет SERVER_IP")

    monkeypatch.setattr(sub_mod, "rebuild_all_sub_files", strict_rebuild)
    monkeypatch.setattr(usr, "init_users_file", lambda: None)
    monkeypatch.setattr(usr, "list_users", lambda: [])
    monkeypatch.setattr(users_menu, "wait_key", lambda: None)
    buf = io.StringIO()
    console = Console(file=buf, width=200, force_terminal=False)
    monkeypatch.setattr(users_menu, "console", console)
    monkeypatch.setattr(helpers, "console", console)
    answers = iter(["7", "0"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(answers))

    users_menu.manage_users()

    out = buf.getvalue()
    assert calls == [True]
    assert "FAIL Пересборка подписок" in out
    assert "Traceback" not in out


def test_ensure_warp_ready_installs_and_continues(monkeypatch):
    from vwn.core import shell
    from vwn.modules import psiphon, warp
    from vwn.tui import tunnel_menu

    _console_buf(monkeypatch, tunnel_menu)
    state = {"installed": False}
    installed = []

    def fake_install(method):
        installed.append(method)
        state["installed"] = True

    monkeypatch.setattr(warp, "status",
                        lambda: {"method": "native"} if state["installed"]
                        else {"method": ""})
    monkeypatch.setattr(warp, "install", fake_install)
    monkeypatch.setattr(tunnel_menu, "confirm", lambda *a: True)
    monkeypatch.setattr(psiphon, "_warp_port", lambda: 10808)
    monkeypatch.setattr(shell, "port_listening", lambda p, *a, **k: True)

    assert tunnel_menu._ensure_warp_ready() is True
    assert installed == ["native"]


def test_ensure_warp_ready_starts_stopped_warp_and_continues(monkeypatch):
    from vwn.core import shell
    from vwn.modules import psiphon, warp
    from vwn.tui import tunnel_menu

    _console_buf(monkeypatch, tunnel_menu)
    state = {"stopped": True}
    started = []

    def fake_start():
        started.append(1)
        state["stopped"] = False

    monkeypatch.setattr(
        warp, "status",
        lambda: {"method": "native", "stopped": state["stopped"],
                 "active": not state["stopped"]})
    monkeypatch.setattr(warp, "start", fake_start)
    monkeypatch.setattr(tunnel_menu, "confirm", lambda *a: True)
    monkeypatch.setattr(psiphon, "_warp_port", lambda: 10808)
    monkeypatch.setattr(shell, "port_listening", lambda p, *a, **k: True)
    monkeypatch.setattr(tunnel_menu.config, "vwn_conf_get",
                        lambda k: "native" if k == "WARP_METHOD" else None)

    assert tunnel_menu._ensure_warp_ready() is True
    assert started == [1]


def test_protocols_menu_gcore_restricts_xhttp_modes(monkeypatch):
    import types
    from vwn.core import config
    from vwn.modules import sub as sub_mod, xray
    from vwn.tui import protocols_menu

    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("XHTTP_MODE", "auto")
    config.vwn_conf_set("XHTTP_CDN_MODE", "auto")
    buf = _console_buf(monkeypatch, protocols_menu)
    monkeypatch.setattr(protocols_menu, "wait_key", lambda: None)
    monkeypatch.setattr(
        protocols_menu, "shell",
        types.SimpleNamespace(
            services_active=lambda names: {n: False for n in names}))
    monkeypatch.setattr(xray, "read_grpc_xhttp_info", lambda: {
        "domain": "vpn.example.com", "stub_url": "https://example.com/",
        "grpc_service": "svc", "grpc_mode": "gun", "xhttp_path": "/x",
        "xhttp_mode": "auto", "xhttp_cdn_mode": "auto", "ws_path": "/ws",
        "uuid": "11111111-1111-1111-1111-111111111111"})
    monkeypatch.setattr(xray, "read_vless_encryption",
                        lambda: {"enabled": False})
    monkeypatch.setattr(sub_mod, "get_disabled_protocols", lambda: set())
    it = iter(["8", "9", "0"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))
    protocols_menu.manage_grpc_xhttp()
    out = buf.getvalue()
    assert "packet-up" in out
    assert "gcore" in out.lower()
    assert "stream-one" not in out and "stream-up" not in out
    assert "сохранённое значение не меняется" in out
    assert config.vwn_conf_get("XHTTP_MODE") == "auto"
    assert config.vwn_conf_get("XHTTP_CDN_MODE") == "auto"


def test_cdn_menu_gcore_actions_with_mocks(monkeypatch):
    from vwn.core import config
    from vwn.modules import gcore_cdn
    from vwn.tui import cdn_menu

    config.vwn_conf_set("GCORE_API_KEY", "TOK")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    buf = _console_buf(monkeypatch, cdn_menu)
    monkeypatch.setattr(cdn_menu, "wait_key", lambda: None)
    monkeypatch.setattr(
        cdn_menu, "confirm",
        lambda text="", *a, **k: not str(text).startswith("Задать"))
    monkeypatch.setattr(cdn_menu, "ask_list", lambda *a, **k: "manual")
    monkeypatch.setattr(cdn_menu, "run_task", lambda title, fn: fn())

    calls = []
    monkeypatch.setattr(gcore_cdn, "setup", lambda dom, **kw: (
        calls.append(("setup", dom, kw)) or {"paused": False}))
    monkeypatch.setattr(gcore_cdn, "resume", lambda dom, **kw: (
        calls.append(("resume", dom, kw)) or {"paused": False}))
    monkeypatch.setattr(gcore_cdn, "retry_certificate", lambda dom, **kw: (
        calls.append(("retry", dom, kw)) or {"paused": False}))
    monkeypatch.setattr(gcore_cdn, "return_to_cloudflare", lambda: calls.append(
        ("return", None, {})))
    monkeypatch.setattr(gcore_cdn, "teardown", lambda dom, **kw: (
        calls.append(("teardown", dom, kw)) or {}))
    monkeypatch.setattr(gcore_cdn, "status", lambda: {
        "provider": "gcore", "domain": "cdn.example.com",
        "stage": "ssl_pending", "active": False,
        "origin_group_id": 10, "resource_id": 20,
        "ssl": {"mode": "le", "status": "pending", "le_id": 555},
        "dns": {"mode": "manual", "status": "applied"},
        "edge_ip": ""})

    it = iter(["cdn.example.com"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))
    cdn_menu._gcore_master()
    assert calls and calls[-1][0] == "setup"
    setup_kw = calls[-1][2]
    assert setup_kw["dns_mode"] == "manual"
    assert callable(setup_kw["confirm"]) and callable(setup_kw["progress"])

    cdn_menu._gcore_status_resume()
    assert calls[-1][0] == "resume"
    assert callable(calls[-1][2]["confirm"])
    assert calls[-1][2]["dns_mode"] == "manual"

    cdn_menu._gcore_retry_cert()
    assert calls[-1][0] == "retry"
    assert callable(calls[-1][2]["confirm"])

    cdn_menu._gcore_return_cf()
    assert calls[-1][0] == "return"

    cdn_menu._gcore_teardown()
    assert calls[-1][0] == "teardown"
    assert calls[-1][1] == "cdn.example.com"
    assert callable(calls[-1][2]["confirm"])
    status_out = buf.getvalue()
    assert "ssl_pending" in status_out
    assert "LE-сертификат ещё выпускается" in status_out


def test_cdn_menu_gcore_token_prompt_getpass(monkeypatch):
    from vwn.core import config
    from vwn.modules import gcore_cdn
    from vwn.tui import cdn_menu

    config.vwn_conf_del("GCORE_API_KEY")
    _console_buf(monkeypatch, cdn_menu)
    monkeypatch.setattr(cdn_menu.getpass, "getpass",
                        lambda prompt="": "SECRET_TOKEN")
    assert cdn_menu._gcore_ensure_token() is True
    assert config.vwn_conf_get("GCORE_API_KEY") == "SECRET_TOKEN"


def test_cdn_menu_render_shows_provider_gcore(monkeypatch):
    from vwn.core import config
    from vwn.modules import cdn
    from vwn.tui import cdn_menu

    class Stop(Exception):
        pass

    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    buf = _console_buf(monkeypatch, cdn_menu)
    monkeypatch.setattr(cdn, "init_sources", lambda: None)
    monkeypatch.setattr(cdn, "status", lambda: {
        "mode": "auto_scan", "ip": "5.5.5.5", "ping_ms": "10",
        "watcher": True, "found_count": 2, "provider": "gcore"})
    monkeypatch.setattr(builtins, "input",
                        lambda *a: (_ for _ in ()).throw(Stop()))
    with pytest.raises(Stop):
        cdn_menu.manage_cdn()
    out = buf.getvalue()
    assert "gcore" in out and "cdn.example.com" in out


def test_cdn_menu_edit_found_uses_provider_file(monkeypatch):
    from vwn.core import config
    from vwn.modules import cdn
    from vwn.tui import cdn_menu

    class Stop(Exception):
        pass

    edited = []
    monkeypatch.setattr(cdn, "init_sources", lambda: None)
    monkeypatch.setattr(cdn, "status", lambda: {
        "mode": "auto_scan", "ip": "5.5.5.5", "ping_ms": "",
        "watcher": False, "found_count": 0, "provider": "gcore"})
    monkeypatch.setattr(cdn, "_provider_found_file",
                        lambda prov=None: "/tmp/cdn_found_gcore.txt")
    monkeypatch.setattr(cdn_menu, "edit_list_in_editor",
                        lambda path: edited.append(path))
    monkeypatch.setattr(cdn_menu, "wait_key", lambda: None)
    _console_buf(monkeypatch, cdn_menu)
    it = iter(["16", "0"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))
    cdn_menu.manage_cdn()
    assert edited == ["/tmp/cdn_found_gcore.txt"]


def test_cdn_menu_gcore_master_partial_cert_paths(monkeypatch):
    from vwn.core import config
    from vwn.tui import cdn_menu

    config.vwn_conf_set("GCORE_API_KEY", "TOK")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    buf = _console_buf(monkeypatch, cdn_menu)
    calls = []
    monkeypatch.setattr(cdn_menu, "wait_key", lambda: None)
    monkeypatch.setattr(cdn_menu, "confirm", lambda text="", *a, **k: True)
    monkeypatch.setattr(cdn_menu, "ask_list", lambda *a, **k: "Gcore DNS API (авто)")
    monkeypatch.setattr(cdn_menu, "run_task",
                        lambda title, fn: calls.append(title))
    it = iter(["cdn.example.com", "/tmp/cert.pem", ""])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))
    cdn_menu._gcore_master()
    assert calls == []
    assert "оба пути" in buf.getvalue()


def test_cdn_menu_gcore_change_token_getpass_no_leak(monkeypatch):
    from vwn.core import config
    from vwn.tui import cdn_menu

    config.vwn_conf_set("GCORE_API_KEY", "OLD_TOKEN")
    buf = _console_buf(monkeypatch, cdn_menu)
    monkeypatch.setattr(cdn_menu, "wait_key", lambda: None)
    monkeypatch.setattr(cdn_menu.getpass, "getpass",
                        lambda prompt="": "NEW_SECRET_TOKEN")
    cdn_menu._gcore_change_token()
    assert config.vwn_conf_get("GCORE_API_KEY") == "NEW_SECRET_TOKEN"
    out = buf.getvalue()
    assert "Токен Gcore обновлён" in out
    assert "NEW_SECRET_TOKEN" not in out and "OLD_TOKEN" not in out


def test_gcore_status_shows_a_record_and_spof_warning(monkeypatch):
    from vwn.modules import gcore_cdn
    from vwn.tui import cdn_menu

    buf = _console_buf(monkeypatch, cdn_menu)
    monkeypatch.setattr(cdn_menu, "wait_key", lambda: None)
    monkeypatch.setattr(cdn_menu, "confirm", lambda *a, **k: False)
    monkeypatch.setattr(gcore_cdn, "status", lambda: {
        "provider": "gcore", "domain": "cdn.example.com",
        "stage": "active", "active": True,
        "origin_group_id": 10, "resource_id": 20,
        "ssl": {"mode": "le", "status": "active", "le_id": 555},
        "dns": {"mode": "gcore", "status": "applied", "zone": "cdn.example.com",
                "record_type": "a", "managed_ip": "5.5.5.5",
                "target": "cl-test.gcorecdn.com"},
        "record_type": "a", "managed_ip": "5.5.5.5",
        "dns_target": "cl-test.gcorecdn.com",
        "edge_ip": "5.5.5.5"})
    cdn_menu._gcore_status_resume()
    out = buf.getvalue()
    assert "запись: A 5.5.5.5" in out
    assert "pinned A" in out and "SPoF" in out


def test_cdn_menu_gcore_rollback_action_with_confirm(monkeypatch):
    from vwn.core import config
    from vwn.modules import gcore_cdn
    from vwn.tui import cdn_menu

    config.vwn_conf_set("GCORE_API_KEY", "TOK")
    _console_buf(monkeypatch, cdn_menu)
    monkeypatch.setattr(cdn_menu, "wait_key", lambda: None)
    seen_confirms = []
    monkeypatch.setattr(cdn_menu, "confirm",
                        lambda text="", *a, **k: seen_confirms.append(text) or True)
    monkeypatch.setattr(cdn_menu, "run_task", lambda title, fn: fn())
    calls = []
    monkeypatch.setattr(gcore_cdn, "status", lambda: {
        "provider": "gcore", "domain": "cdn.example.com",
        "stage": "active", "active": True, "dns": {}})
    monkeypatch.setattr(
        gcore_cdn, "rollback_to_cname",
        lambda dom, **kw: calls.append((dom, kw)) or {"record_type": "cname"})
    cdn_menu._gcore_rollback_cname()
    assert calls and calls[0][0] == "cdn.example.com"
    assert callable(calls[0][1]["confirm"])
    assert seen_confirms and "rollback" in seen_confirms[0]
