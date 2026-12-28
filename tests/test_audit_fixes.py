"""Regression tests for pre-commit audit fixes."""

import json
import subprocess

import pytest

from vwn.core import config, shell


class R:
    def __init__(self, rc=0, out="", err=""):
        self.returncode = rc
        self.stdout = out
        self.stderr = err


@pytest.fixture
def xenv(tmp_path, monkeypatch):
    from vwn.modules import xray
    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF", str(tmp_path / "xray_loopback.conf"))
    monkeypatch.setattr(config, "NGINX_MAIN_CONF", str(tmp_path / "nginx.conf"))
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(tmp_path / "systemd"))
    monkeypatch.setattr(config, "NGINX_CONF_DIR", str(tmp_path / "nginx_conf"))
    monkeypatch.setattr(config, "CERT_DIR", str(tmp_path / "cert"))
    monkeypatch.setattr(config, "REALITY_PUBLIC_PORT", 443)
    monkeypatch.setattr(config, "NGINX_LOOPBACK_PORT", 8443)
    monkeypatch.setattr(config, "XRAY_GRPC_PORT", 50001)
    monkeypatch.setattr(config, "XRAY_XHTTP_PORT", 50002)
    monkeypatch.setattr(config, "XRAY_WS_PORT", 50003)
    monkeypatch.setattr(xray, "derive_reality_public", lambda priv: "PUB")
    return tmp_path


def test_services_active_captures_stdout(monkeypatch):
    seen = {}

    def fake_run(cmd, *a, **k):
        seen.update(k)
        return R(3, "active\ninactive\n")

    monkeypatch.setattr(shell, "run", fake_run)
    assert shell.services_active(["a", "b"]) == {"a": True, "b": False}
    assert seen.get("capture") is True


def test_shell_run_task_false_result_is_failure(monkeypatch, capsys):
    assert shell.run_task("Шаг", lambda: False) is False
    out = capsys.readouterr()
    assert "FAIL" in out.out


def test_tui_run_task_false_result_is_failure(capsys):
    from vwn.tui import helpers
    assert helpers.run_task("Переименование", lambda: False) is None
    out = capsys.readouterr()
    assert "FAIL Переименование" in out.out
    assert "DONE" not in out.out


def test_run_install_tunnel_false_return_marks_failure(monkeypatch):
    from vwn import install as install_mod
    from vwn.core import system
    from vwn.modules import users, sub, security, psiphon
    from vwn.cores import refresh

    monkeypatch.setattr(shell, "is_root", lambda: True)
    monkeypatch.setattr(system, "preflight", lambda: True)
    monkeypatch.setattr(system, "setup_system_dns", lambda: None)
    monkeypatch.setattr(system, "setup_swap", lambda: None)
    monkeypatch.setattr(system, "install_packages", lambda pkgs: True)
    monkeypatch.setattr(system, "install_nginx", lambda *a, **k: None)
    monkeypatch.setattr(system, "install_xray", lambda *a, **k: None)
    monkeypatch.setattr(system, "nginx_has_grpc_module", lambda: True)
    monkeypatch.setattr(system, "get_server_ip", lambda: "1.2.3.4")
    monkeypatch.setattr(security, "_parse_ssh_port", lambda: 22)
    monkeypatch.setattr(security, "ipv6_disable", lambda: None)
    monkeypatch.setattr(install_mod, "_setup_ufw", lambda *a: None)
    monkeypatch.setattr(install_mod, "_provision_core", lambda opts: None)
    monkeypatch.setattr(install_mod.cert, "provision_cert", lambda *a, **k: None)
    monkeypatch.setattr(install_mod, "_enable_start", lambda svc: None)
    monkeypatch.setattr(sub, "rebuild_all_sub_files", lambda *a, **k: None)
    monkeypatch.setattr(shell, "nginx_reload", lambda: None)
    monkeypatch.setattr(config, "vwn_conf_set", lambda k, v: None)
    monkeypatch.setattr(users, "init_users_file", lambda: None)
    monkeypatch.setattr(users, "list_users",
                        lambda: [{"uuid": "u", "label": "default", "token": "t"}])
    monkeypatch.setattr(psiphon, "install", lambda *a, **k: False)
    monkeypatch.setattr(refresh, "restart_active_services", lambda: None)
    with pytest.raises(SystemExit) as exc:
        install_mod.run_install(["--domain", "vpn.test", "--psiphon"])
    assert exc.value.code != 0


def test_validate_grpc_service_rejects_trailing_newline():
    from vwn.core.validate import validate_grpc_service
    with pytest.raises(ValueError):
        validate_grpc_service("/abc\n/")


@pytest.mark.parametrize("bad", ["https:///x", "https://-", "https://.."])
def test_validate_url_requires_host(bad):
    from vwn.core.validate import validate_url
    with pytest.raises(ValueError):
        validate_url(bad)


def test_dns_validation_rejects_garbage():
    from vwn.core import system
    with pytest.raises(ValueError):
        system.dns_set(v4_primary="1.1.1.1\nnameserver 6.6.6.6")
    with pytest.raises(ValueError):
        system.dns_set(v6_primary="1.1.1.1")
    assert system._valid_dns("bad value", 4) == ""
    assert system._valid_dns("1.1.1.1", 4) == "1.1.1.1"
    assert system._valid_dns("2606:4700:4700::1111", 6) == "2606:4700:4700::1111"


def test_xhttp_and_grpc_nginx_failure_leaves_configs_untouched(xenv, monkeypatch):
    from vwn.modules import xray

    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    old_ng = open(config.NGINX_LOOPBACK_CONF, encoding="utf-8").read()
    old_path = config.vwn_conf_get("XHTTP_PATH")
    old_json = open(f"{config.XRAY_DIR}/xhttp.json", encoding="utf-8").read()
    import vwn.modules.sub as sub_mod
    monkeypatch.setattr(sub_mod, "rebuild_all_sub_files", lambda *a, **k: 0)

    def fake_run(cmd, *a, **kw):
        if list(cmd) == ["nginx", "-t"] and kw.get("check"):
            raise subprocess.CalledProcessError(1, cmd, "", "bad nginx")
        return R()

    monkeypatch.setattr(xray.shell, "run", fake_run)
    with pytest.raises(RuntimeError):
        xray.update_xhttp_path("/new/path")
    assert config.vwn_conf_get("XHTTP_PATH") == old_path
    assert open(f"{config.XRAY_DIR}/xhttp.json", encoding="utf-8").read() == old_json
    assert open(config.NGINX_LOOPBACK_CONF, encoding="utf-8").read() == old_ng

    old_grpc = config.vwn_conf_get("GRPC_SERVICE")
    with pytest.raises(RuntimeError):
        xray.update_grpc_service("newsvc")
    assert config.vwn_conf_get("GRPC_SERVICE") == old_grpc


def test_enable_reality_syncs_stale_disabled_clients_and_rules(xenv, monkeypatch):
    from vwn.modules import xray, users, sub as sub_mod

    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    monkeypatch.setattr(sub_mod, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: R())
    monkeypatch.setattr(xray, "_restart_nginx_checked", lambda: None)
    users_file = f"{config.XRAY_DIR}/users.conf"
    monkeypatch.setattr(users, "USERS_FILE", users_file)
    with open(users_file, "w") as f:
        f.write("old|old|t1\n")
    xray.disable_reality()
    # пользователь сменился, пока Reality выключен
    with open(users_file, "w") as f:
        f.write("new|new|t2\n")
    xray.enable_reality()
    cfg = json.loads(open(f"{config.XRAY_DIR}/xray-reality.json", encoding="utf-8").read())
    assert [c["id"] for c in cfg["inbounds"][0]["settings"]["clients"]] == ["new"]


def test_toggle_ws_on_creates_unit(xenv, monkeypatch):
    from vwn.modules import xray, sub as sub_mod

    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    monkeypatch.setattr(sub_mod, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: R())
    monkeypatch.setattr(xray, "_re_render_nginx_checked", lambda: None)
    xray.disable_ws()
    unit = f"{config.SYSTEMD_DIR}/xray-ws.service"
    xray.enable_ws()
    import os
    assert os.path.isfile(unit)


def test_toggle_protocol_rolls_back_on_nginx_failure(xenv, monkeypatch):
    from vwn.modules import xray, sub as sub_mod
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    monkeypatch.setattr(sub_mod, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: R())
    monkeypatch.setattr(xray, "_re_render_nginx_checked",
                        lambda: (_ for _ in ()).throw(RuntimeError("bad")))
    import os
    with pytest.raises(RuntimeError):
        xray.disable_grpc()
    assert os.path.isfile(f"{config.XRAY_DIR}/grpc.json")
    assert config.vwn_conf_get("DISABLED_PROTOCOLS") is None


def test_tor_remove_clears_tunnel_mode(monkeypatch, tmp_path):
    from vwn.modules import tor
    from vwn.cores import refresh
    import vwn.modules.tor as tor_mod
    config.vwn_conf_set("TOR_TUNNEL_MODE", "Global")
    monkeypatch.setattr(tor, "remove_outbound", lambda tag: None)
    monkeypatch.setattr(tor, "_runcmd", lambda *a, **k: R())
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "missing-torrc"))
    monkeypatch.setattr(tor, "DOMAINS_FILE", str(tmp_path / "missing-domains"))
    monkeypatch.setattr(tor_mod.system, "_pm", lambda: ("apt", {"remove": ["apt-get", "remove"]}))
    monkeypatch.setattr(refresh, "apply_tunnel_change", lambda: None)
    tor.remove()
    assert config.vwn_conf_get("TOR_TUNNEL_MODE") is None


def test_privacy_shred_chowns_logs(monkeypatch):
    from vwn.modules import privacy
    called = []
    monkeypatch.setattr(privacy, "_chown_xray_logs", lambda: called.append(1))
    monkeypatch.setattr(privacy.shell, "run", lambda *a, **k: R())
    privacy._shred_logs()
    assert called == [1]


def test_backup_failure_removes_partial_archive_and_permissions(monkeypatch, tmp_path):
    from vwn.modules import backup

    f = tmp_path / "file"
    f.write_text("x")
    monkeypatch.setattr(backup, "BACKUP_PATHS", [str(f)])
    monkeypatch.setattr(backup, "BACKUP_DIR", str(tmp_path / "b"))
    monkeypatch.setattr(backup.shell, "run",
                        lambda *a, **k: R(1, "", "disk full"))
    ok, _ = backup.create_backup()
    assert not ok
    assert not list((tmp_path / "b").glob("*.tar.gz"))

    monkeypatch.setattr(backup.shell, "run",
                        lambda *a, **k: R(0, "", ""))
    ok, path = backup.create_backup()
    assert ok
    import os, stat
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_run_task_handles_rename_false_as_failure(capsys, monkeypatch):
    from vwn.tui import helpers
    monkeypatch.setattr(helpers, "shell", helpers.shell)
    assert helpers.run_task("Переименование", lambda: False) is None
    out = capsys.readouterr()
    assert "FAIL" in out.out


def test_recover_skipped_for_help(monkeypatch, tmp_path):
    from click.testing import CliRunner
    from vwn import cli as vcli
    from vwn.cores import switch

    calls = []
    monkeypatch.setattr(switch, "recover_pending", lambda: calls.append(1))
    monkeypatch.setattr(config, "vwn_conf_get", lambda k: "x")
    monkeypatch.setattr(config, "vwn_conf_del", lambda k: None)
    monkeypatch.setattr("sys.argv", ["vwn", "qr", "--help"])
    r = CliRunner().invoke(vcli.cli, ["qr", "--help"])
    assert r.exit_code == 0
    assert calls == []


def test_ssh_hardening_requires_confirmation(monkeypatch):
    from vwn.tui import security_menu
    captured = {}
    calls = []
    monkeypatch.setattr(security_menu, "menu_loop",
                        lambda build, render=None: captured.setdefault("build", build))
    monkeypatch.setattr(security_menu, "confirm", lambda text: False)
    monkeypatch.setattr(security_menu, "run_task",
                        lambda title, fn: calls.append(title))
    monkeypatch.setattr(security_menu, "wait_key", lambda: None)
    security_menu.security_menu()
    items = captured["build"]()
    ssh = [fn for label, fn in items if "SSH:" in label][0]
    ssh()
    assert calls == []


def test_cdn_read_lines_tolerates_bad_utf8(tmp_path):
    from vwn.modules import cdn
    f = tmp_path / "cdn_found.txt"
    f.write_bytes(b"\xff\xfe\x00")
    assert cdn._read_lines(str(f)) == []


def test_tunnel_state_recovers_xray_state_before_mihomo_switch(monkeypatch, tmp_path):
    from vwn.cores import switch
    from vwn.core import tunnel_state

    calls = []
    monkeypatch.setattr(tunnel_state, "sync", lambda: calls.append(1))
    monkeypatch.setattr(switch.keystore, "migrate_from_xray_configs", lambda: None)
    monkeypatch.setattr(switch.keystore, "repair_reality_pubkey", lambda: None)
    from vwn.modules import xray
    monkeypatch.setattr(xray, "resolve_vless_policy", lambda: "none")
    monkeypatch.setattr(switch, "_backup_core", lambda old: None)
    monkeypatch.setattr(switch, "ensure_guard_unit", lambda: None)
    # остановим switch на этапе записи PENDING (registry.get_core вернёт old/new)
    class Old:
        name = "xray"
        services = ("xray-reality",)
    class New:
        name = "mihomo"
        services = ("mihomo-reality",)
        def available(self): return True
        def rebuild(self, refresh_ip=False): raise RuntimeError("stop-here")
    backends = {"xray": Old(), "mihomo": New()}
    monkeypatch.setattr(switch.registry, "get_core",
                        lambda name=None: backends[name or "xray"])
    monkeypatch.setattr(switch.config, "vwn_conf_set", lambda k, v: None)
    monkeypatch.setattr(switch.config, "vwn_conf_del", lambda k: None)
    monkeypatch.setattr(switch.config, "vwn_conf_get", lambda k: None)
    monkeypatch.setattr(switch, "_read_nginx_conf", lambda: None)
    monkeypatch.setattr(switch, "_stop_services", lambda s: None)
    monkeypatch.setattr(switch, "_disable_services", lambda s: None)
    monkeypatch.setattr(switch, "_restore_old", lambda old: None)
    monkeypatch.setattr(switch, "_clear_pending", lambda: None)
    with pytest.raises(RuntimeError, match="stop-here"):
        switch.switch_to("mihomo")
    assert calls == [1]


def test_atomic_disabled_xray_config_has_service_perms(tmp_path, monkeypatch):
    from vwn.core.atomic import write_atomic
    import os, stat
    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    p = xdir / "xray-reality.json.disabled"
    write_atomic(str(p), "{}")
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o640


def test_url_allows_localhost_and_underscore_hosts():
    from vwn.core.validate import validate_url
    assert validate_url("https://localhost/") == "https://localhost/"
    assert validate_url("https://my_host.example.com/x") == "https://my_host.example.com/x"


def test_tor_reapply_skips_broken_json(tmp_path, monkeypatch):
    from vwn.modules import tor
    from vwn.modules import _outbound
    p = tmp_path / "grpc.json"
    p.write_text("{broken", encoding="utf-8")
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "torrc"))
    (tmp_path / "torrc").write_text("SocksPort 40003\n", encoding="utf-8")
    monkeypatch.setattr(tor, "list_domains", lambda: [])
    monkeypatch.setattr(_outbound, "_paths", lambda: [str(p)])
    monkeypatch.setattr("vwn.cores.refresh.after_xray_config_change", lambda: False)
    tor.reapply_routing()
    assert p.read_text(encoding="utf-8") == "{broken"


def test_reissue_token_removes_old_legacy_sub_files(tmp_path, monkeypatch):
    from vwn.modules import users, sub
    subdir = tmp_path / "sub"
    subdir.mkdir()
    monkeypatch.setattr(users, "SUB_DIR", str(subdir))
    monkeypatch.setattr(users, "USERS_FILE", str(tmp_path / "users.conf"))
    monkeypatch.setattr(users, "apply_users_to_configs", lambda *a, **k: None)
    monkeypatch.setattr(sub, "build_user_sub_file",
                        lambda u, label, token, *a, **k: None)
    (tmp_path / "users.conf").write_text("u1|Иван|oldtok\n", encoding="utf-8")
    for suf in (".txt", ".html", ".yaml"):
        (subdir / f"_oldtok{suf}").write_text("x", encoding="utf-8")
    new = users.reissue_token(1)
    assert new and new != "oldtok"
    assert not list(subdir.glob("_oldtok.*"))


def test_update_domain_updates_disabled_reality_servernames(xenv, monkeypatch):
    from vwn.modules import xray, sub as sub_mod
    xray.provision_configs("old.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    monkeypatch.setattr(sub_mod, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: R())
    monkeypatch.setattr(xray, "_restart_nginx_checked", lambda: None)
    xray.disable_reality()
    monkeypatch.setattr(xray, "_re_render_nginx_checked", lambda **k: None)
    xray.update_domain("new.example.com")
    cfg = json.loads(open(f"{config.XRAY_DIR}/xray-reality.json.disabled", encoding="utf-8").read())
    assert cfg["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"] == ["new.example.com"]


def test_run_install_accepts_install_nginx_noop(monkeypatch):
    from vwn import install as install_mod
    from vwn.core import system
    from vwn.modules import users, sub, security
    from vwn.cores import refresh

    monkeypatch.setattr(shell, "is_root", lambda: True)
    monkeypatch.setattr(shell, "run_task", lambda desc, func, *a, **k: (
        func(*a, **k), True)[1])
    monkeypatch.setattr(system, "preflight", lambda: True)
    monkeypatch.setattr(system, "setup_system_dns", lambda: None)
    monkeypatch.setattr(system, "setup_swap", lambda: None)
    monkeypatch.setattr(system, "install_packages", lambda pkgs: True)
    monkeypatch.setattr(system, "install_nginx", lambda *a, **k: False)
    monkeypatch.setattr(system, "install_xray", lambda *a, **k: None)
    monkeypatch.setattr(system, "nginx_has_grpc_module", lambda: True)
    monkeypatch.setattr(system, "get_server_ip", lambda: "1.2.3.4")
    monkeypatch.setattr(security, "_parse_ssh_port", lambda: 22)
    monkeypatch.setattr(security, "ipv6_disable", lambda: None)
    monkeypatch.setattr(install_mod, "_setup_ufw", lambda *a: None)
    monkeypatch.setattr(install_mod, "_provision_core", lambda opts: None)
    monkeypatch.setattr(install_mod.cert, "provision_cert", lambda *a, **k: None)
    monkeypatch.setattr(install_mod, "_enable_start", lambda svc: None)
    monkeypatch.setattr(sub, "rebuild_all_sub_files", lambda *a, **k: None)
    monkeypatch.setattr(shell, "nginx_reload", lambda: None)
    monkeypatch.setattr(config, "vwn_conf_set", lambda k, v: None)
    monkeypatch.setattr(users, "init_users_file", lambda: None)
    monkeypatch.setattr(users, "list_users", lambda: [])
    monkeypatch.setattr(users, "add_user", lambda *a, **k: None)
    monkeypatch.setattr(refresh, "restart_active_services", lambda: None)
    install_mod.run_install(["--domain", "vpn.test"])
