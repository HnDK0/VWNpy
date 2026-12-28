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
