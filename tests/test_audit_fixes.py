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


def _audit_env(xenv, monkeypatch):
    """Изолированное Xray-окружение для тестов Task 1.4."""
    from vwn.modules import xray, users, sub as sub_mod
    from vwn.cores import refresh

    monkeypatch.setattr(sub_mod, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(sub_mod, "build_user_sub_file", lambda *a, **k: None)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: R())
    monkeypatch.setattr(xray, "_restart_nginx_checked", lambda: None)
    monkeypatch.setattr(refresh, "restart_active_services", lambda: None)
    users_file = str(xenv / "users.conf")
    monkeypatch.setattr(users, "USERS_FILE", users_file)
    monkeypatch.setattr(users, "SUB_DIR", str(xenv / "sub"))
    return users_file


def test_disable_grpc_syncs_active_and_disabled_then_enable(xenv, monkeypatch):
    from vwn.modules import xray, users, _outbound, _domains

    users_file = _audit_env(xenv, monkeypatch)
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    with open(users_file, "w", encoding="utf-8") as fh:
        fh.write("u1|one|t1\nu2|two|t2\n")
    users.apply_users_to_configs(restart=False)
    removed_uuid = users.list_users()[0]["uuid"]

    xray.disable_grpc()
    users.remove_user(1)
    added = users.add_user("three")
    _outbound.add_outbound("relay", "socks", 1080)
    assert _domains.add_domain("relay", "example.org")

    disabled_path = xenv / "xray" / "grpc.json.disabled"
    disabled_cfg = json.loads(disabled_path.read_text(encoding="utf-8"))
    ids = [c["id"] for c in disabled_cfg["inbounds"][0]["settings"]["clients"]]
    assert removed_uuid not in ids
    assert added["uuid"] in ids
    assert any(o.get("tag") == "relay" for o in disabled_cfg["outbounds"])
    assert [r for r in disabled_cfg["routing"]["rules"]
            if r.get("outboundTag") == "relay"] == [{
                "type": "field", "domain": ["domain:example.org"],
                "outboundTag": "relay"}]

    xray.enable_grpc()
    active_path = xenv / "xray" / "grpc.json"
    assert active_path.is_file() and not disabled_path.exists()
    cfg = json.loads(active_path.read_text(encoding="utf-8"))
    ids = [c["id"] for c in cfg["inbounds"][0]["settings"]["clients"]]
    assert removed_uuid not in ids and added["uuid"] in ids
    assert any(o.get("tag") == "relay" for o in cfg["outbounds"])
    assert len([r for r in cfg["routing"]["rules"]
                if r.get("outboundTag") == "relay"]) == 1


@pytest.mark.parametrize("proto,filename,svc", [
    ("grpc", "grpc.json", "xray-grpc"),
    ("xhttp", "xhttp.json", "xray-xhttp"),
    ("ws", "ws.json", "xray-ws"),
    ("reality", "xray-reality.json", "xray-reality"),
])
def test_rebuild_and_provision_respect_disabled_protocol(
        xenv, monkeypatch, proto, filename, svc):
    from vwn.modules import xray, users, sub as sub_mod

    users_file = _audit_env(xenv, monkeypatch)
    calls = []
    monkeypatch.setattr(xray.shell, "run",
                        lambda cmd, *a, **k: calls.append(list(cmd)) or R())
    config.vwn_conf_set("DISABLED_PROTOCOLS", proto)
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    active = xenv / "xray" / filename
    disabled = xenv / "xray" / (filename + ".disabled")
    assert disabled.is_file() and not active.exists()
    assert not (xenv / "systemd" / (svc + ".service")).exists()

    with open(users_file, "w", encoding="utf-8") as fh:
        fh.write("new|new|t2\n")
    calls.clear()
    xray.rebuild_configs()
    assert disabled.is_file() and not active.exists()
    assert ["systemctl", "disable", svc] in calls
    assert ["systemctl", "stop", svc] in calls
    cfg = json.loads(disabled.read_text(encoding="utf-8"))
    ids = [c["id"] for c in cfg["inbounds"][0]["settings"]["clients"]]
    assert ids == ["new"]

    if proto == "reality":
        xray.enable_reality()
    else:
        xray._toggle_protocol(proto, True)
    assert active.is_file() and not disabled.exists()
    assert (xenv / "systemd" / (svc + ".service")).is_file()
    cfg = json.loads(active.read_text(encoding="utf-8"))
    assert [c["id"] for c in cfg["inbounds"][0]["settings"]["clients"]] == ["new"]


def test_all_protocols_disabled_updates_disabled_and_syncs_state(xenv, monkeypatch):
    from vwn.modules import xray, users, _outbound, _domains
    from vwn.core import tunnel_state
    from vwn.modules import warp

    users_file = _audit_env(xenv, monkeypatch)
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    with open(users_file, "w", encoding="utf-8") as fh:
        fh.write("u1|one|t1\n")
    config.vwn_conf_set("DISABLED_PROTOCOLS", "grpc,xhttp,ws,reality")
    xray.rebuild_configs()
    xray_dir = xenv / "xray"
    for name in config.XRAY_CONFIG_FILES:
        assert not (xray_dir / name).exists()
        assert (xray_dir / (name + ".disabled")).is_file()

    with open(users_file, "w", encoding="utf-8") as fh:
        fh.write("u2|two|t2\n")
    users.apply_users_to_configs(restart=False)
    _outbound.add_outbound("relay", "socks", 1080)
    assert _domains.add_domain("relay", "example.org")
    warp._apply_native_outbound("priv", "172.16.0.2", "127.0.0.1:2408")

    for name in config.XRAY_CONFIG_FILES:
        cfg = json.loads((xray_dir / (name + ".disabled")).read_text(encoding="utf-8"))
        ids = [c["id"] for c in cfg["inbounds"][0]["settings"]["clients"]]
        assert ids == ["u2"]
        assert any(o.get("tag") == "relay" for o in cfg["outbounds"])
        assert len([r for r in cfg["routing"]["rules"]
                    if r.get("outboundTag") == "relay"]) == 1

    state = tunnel_state.load()
    assert any(o.get("tag") == "warp-native" for o in state["outbounds"])
    assert any(l.get("tag") == "socks-warp"
               for l in state.get("listeners", []))
    assert any(r.get("outboundTag") == "relay"
               for r in state["routing"]["rules"])

    xray._toggle_protocol("grpc", True)
    grpc = json.loads((xray_dir / "grpc.json").read_text(encoding="utf-8"))
    assert [c["id"] for c in grpc["inbounds"][0]["settings"]["clients"]] == ["u2"]
    assert any(o.get("tag") == "relay" for o in grpc["outbounds"])
    assert len([r for r in grpc["routing"]["rules"]
                if r.get("outboundTag") == "relay"]) == 1
    assert (xray_dir / "xhttp.json.disabled").is_file()


def test_paths_returns_active_and_disabled_in_order(xenv, monkeypatch):
    from vwn.modules._outbound import _active_paths, _paths

    monkeypatch.setattr(config, "core_name", lambda: "xray")
    xray_dir = xenv / "xray"
    xray_dir.mkdir()
    (xray_dir / "grpc.json").write_text("{}", encoding="utf-8")
    (xray_dir / "grpc.json.disabled").write_text("{}", encoding="utf-8")
    (xray_dir / "xray-reality.json.disabled").write_text("{}", encoding="utf-8")
    (xray_dir / "ws.json.disabled").write_text("{}", encoding="utf-8")

    assert _paths() == [
        str(xray_dir / "xray-reality.json.disabled"),
        str(xray_dir / "grpc.json"),
        str(xray_dir / "grpc.json.disabled"),
        str(xray_dir / "ws.json.disabled"),
    ]
    assert _active_paths() == [str(xray_dir / "grpc.json")]


def test_disabled_reality_rebuild_with_xhttp_mode(xenv, monkeypatch):
    from vwn.modules import xray

    _audit_env(xenv, monkeypatch)
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    xray.disable_reality()
    config.vwn_conf_set("REALITY_MODE", "xhttp")
    config.vwn_conf_del("REALITY_XHTTP_PATH")
    xray.rebuild_configs()

    xray_dir = xenv / "xray"
    assert not (xray_dir / "xray-reality.json").exists()
    cfg = json.loads((xray_dir / "xray-reality.json.disabled").read_text(encoding="utf-8"))
    ss = cfg["inbounds"][0]["streamSettings"]
    assert ss["network"] == "xhttp"
    path = config.vwn_conf_get("REALITY_XHTTP_PATH")
    assert path and ss["xhttpSettings"]["path"] == path


def test_enable_protocol_keeps_fresh_active_over_stale_disabled(xenv, monkeypatch):
    from vwn.modules import xray

    _audit_env(xenv, monkeypatch)
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    xray.disable_grpc()
    active = xenv / "xray" / "grpc.json"
    fresh = {"inbounds": [{"settings": {"clients": [
        {"id": "fresh", "email": "fresh"}]}}],
        "outbounds": [], "routing": {"rules": []}}
    active.write_text(json.dumps(fresh), encoding="utf-8")

    xray.enable_grpc()

    cfg = json.loads(active.read_text(encoding="utf-8"))
    assert [c["id"] for c in cfg["inbounds"][0]["settings"]["clients"]] == ["fresh"]
    assert not (xenv / "xray" / "grpc.json.disabled").exists()


def test_toggle_enable_rollback_removes_created_unit_and_dropin(xenv, monkeypatch):
    from vwn.modules import xray

    _audit_env(xenv, monkeypatch)
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    xray.disable_grpc()
    unit = xenv / "systemd" / "xray-grpc.service"
    unit.unlink()
    config.vwn_conf_set("PRIVACY_MODE", "1")
    calls = []
    monkeypatch.setattr(xray.shell, "run",
                        lambda cmd, *a, **k: calls.append(list(cmd)) or R())
    monkeypatch.setattr(xray, "_re_render_nginx_checked",
                        lambda: (_ for _ in ()).throw(RuntimeError("bad nginx")))

    with pytest.raises(RuntimeError, match="bad nginx"):
        xray.enable_grpc()
    assert not unit.exists()
    assert not (xenv / "systemd" / "xray-grpc.service.d" / "no-journal.conf").exists()
    assert (xenv / "xray" / "grpc.json.disabled").is_file()
    assert not (xenv / "xray" / "grpc.json").exists()
    assert config.vwn_conf_get("DISABLED_PROTOCOLS") == "grpc"
    assert ["systemctl", "daemon-reload"] in calls


def test_enable_protocol_restores_privacy_dropin_for_grpc(xenv, monkeypatch):
    from vwn.modules import xray

    _audit_env(xenv, monkeypatch)
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    xray.disable_grpc()
    config.vwn_conf_set("PRIVACY_MODE", "1")
    monkeypatch.setattr(xray, "_re_render_nginx_checked", lambda: None)

    xray.enable_grpc()

    assert (xenv / "systemd" / "xray-grpc.service.d" /
            "no-journal.conf").is_file()


def _mihomo_env(xenv, monkeypatch):
    """Mihomo-окружение: provision 4 YAML + nginx, shell.run -> лог вызовов."""
    from vwn.cores import mihomo
    from vwn.cores.base import ProvisionParams
    from vwn.modules import users, sub as sub_mod
    from vwn.modules import xray

    rebuilt = []
    monkeypatch.setattr(sub_mod, "rebuild_all_sub_files",
                        lambda *a, **k: rebuilt.append(1) or 0)
    monkeypatch.setattr(sub_mod, "build_user_sub_file", lambda *a, **k: None)
    monkeypatch.setattr(users, "get_cached_flag", lambda *a, **k: "")
    users_file = str(xenv / "users.conf")
    monkeypatch.setattr(users, "USERS_FILE", users_file)
    monkeypatch.setattr(users, "SUB_DIR", str(xenv / "sub"))
    params = ProvisionParams(
        domain="vpn.example.com", stub="https://www.openstreetmap.org/",
        uuid="11111111-1111-1111-1111-111111111111",
        grpc_service="svc123", xhttp_path="/xhttp",
        reality_xhttp_path="/rx", ws_path="/ws", short_id="abcd1234",
        private_key="PRIV",
    )
    for key, value in (
        ("CORE", "mihomo"),
        ("DOMAIN", params.domain),
        ("STUB_URL", params.stub),
        ("UUID", params.uuid),
        ("GRPC_SERVICE", params.grpc_service),
        ("XHTTP_PATH", params.xhttp_path),
        ("REALITY_XHTTP_PATH", params.reality_xhttp_path),
        ("WS_PATH", params.ws_path),
        ("SHORT_ID", params.short_id),
        ("REALITY_PRIVKEY", params.private_key),
        ("REALITY_PUBKEY", "PUB"),
        ("REALITY_PORT", "443"),
        ("REALITY_MODE", "tcp"),
    ):
        config.vwn_conf_set(key, value)
    mihomo.MihomoBackend().provision(params)
    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        return R(0)

    monkeypatch.setattr(xray.shell, "run", fake_run)
    monkeypatch.setattr(xray.shell, "service_active", lambda svc: True)
    return params, calls, rebuilt, users_file


def test_mihomo_mutators_update_yaml_nginx_without_touching_xray(xenv, monkeypatch):
    from vwn.modules import xray

    params, calls, rebuilt, _ = _mihomo_env(xenv, monkeypatch)
    xray.update_grpc_service("newsvc")
    xray.update_xhttp_path("/newxhttp")
    xray.update_ws_path("/newpws")
    xray.update_domain("new.example.com")
    xray.update_stub_url("https://example.com/")
    xray.set_reality_mode("xhttp", xhttp_path="/newrx", xhttp_mode="auto")

    assert config.vwn_conf_get("GRPC_SERVICE") == "newsvc"
    assert config.vwn_conf_get("XHTTP_PATH") == "/newxhttp"
    assert config.vwn_conf_get("WS_PATH") == "/newpws"
    assert config.vwn_conf_get("DOMAIN") == "new.example.com"
    assert config.vwn_conf_get("STUB_URL") == "https://example.com/"
    assert config.vwn_conf_get("REALITY_MODE") == "xhttp"
    assert config.vwn_conf_get("REALITY_XHTTP_PATH") == "/newrx"
    mdir = xenv / "mihomo"
    assert "newsvc" in (mdir / "grpc" / "grpc.yaml").read_text(encoding="utf-8")
    assert "/newxhttp" in (mdir / "xhttp" / "xhttp.yaml").read_text(encoding="utf-8")
    assert "/newpws" in (mdir / "ws" / "ws.yaml").read_text(encoding="utf-8")
    reality = (mdir / "reality" / "reality.yaml").read_text(encoding="utf-8")
    assert "new.example.com" in reality and "/newrx" in reality
    ng = (xenv / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "new.example.com" in ng and "/newxhttp" in ng and "/newpws" in ng
    assert "example.com" in ng
    assert rebuilt
    assert ["nginx", "-t"] in calls
    assert ["systemctl", "reload", "nginx"] in calls
    assert any(c[:2] == ["systemctl", "restart"] and
               all(s.startswith("mihomo-") for s in c[2:]) for c in calls)
    assert not any("xray-" in " ".join(c) for c in calls)
    # Xray JSON не создавались
    xdir = xenv / "xray"
    assert not any((xdir / name).exists() or (xdir / (name + ".disabled")).exists()
                   for name in config.XRAY_CONFIG_FILES)


def test_mihomo_mutator_validation_and_refresh_errors_roll_back(xenv, monkeypatch):
    from vwn.modules import xray
    from vwn.cores import mihomo

    params, calls, _, _ = _mihomo_env(xenv, monkeypatch)
    old_conf = config.vwn_conf_get("XHTTP_PATH")
    old_yaml = (xenv / "mihomo" / "xhttp" / "xhttp.yaml").read_text(encoding="utf-8")
    old_ng = (xenv / "xray_loopback.conf").read_text(encoding="utf-8")

    with pytest.raises(ValueError):
        xray.update_xhttp_path("bad path{")
    with pytest.raises(ValueError):
        xray.update_grpc_service("/bad\n/")
    with pytest.raises(ValueError):
        xray.update_stub_url("https://a.com/x\n")
    with pytest.raises(ValueError):
        xray.set_grpc_mode("auto")
    assert calls == []
    assert config.vwn_conf_get("XHTTP_PATH") == old_conf

    def bad_validate(self, path):
        raise RuntimeError("bad yaml")

    monkeypatch.setattr(mihomo.MihomoBackend, "validate", bad_validate)
    with pytest.raises(RuntimeError, match="bad yaml"):
        xray.update_xhttp_path("/other/path")
    assert config.vwn_conf_get("XHTTP_PATH") == old_conf
    assert (xenv / "mihomo" / "xhttp" / "xhttp.yaml").read_text(
        encoding="utf-8") == old_yaml
    assert (xenv / "xray_loopback.conf").read_text(
        encoding="utf-8") == old_ng
    assert not any(c[0] == "systemctl" for c in calls)

    monkeypatch.setattr(mihomo.MihomoBackend, "validate",
                        lambda self, path: None)

    def bad_nginx(cmd, *a, **kw):
        calls.append(list(cmd))
        if list(cmd) == ["nginx", "-t"]:
            raise subprocess.CalledProcessError(1, cmd, "", "bad nginx")
        return R(0)

    monkeypatch.setattr(xray.shell, "run", bad_nginx)
    with pytest.raises(RuntimeError, match="nginx config invalid"):
        xray.update_xhttp_path("/other/path")
    assert config.vwn_conf_get("XHTTP_PATH") == old_conf
    assert (xenv / "mihomo" / "xhttp" / "xhttp.yaml").read_text(
        encoding="utf-8") == old_yaml
    assert (xenv / "xray_loopback.conf").read_text(
        encoding="utf-8") == old_ng
    assert not any(c[:2] == ["systemctl", "restart"] for c in calls)
    assert not any(c[:2] == ["systemctl", "reload"] for c in calls)


def test_mihomo_update_reality_port_transaction(xenv, monkeypatch):
    from vwn.modules import xray

    params, calls, rebuilt, _ = _mihomo_env(xenv, monkeypatch)
    monkeypatch.setattr(xray.shell, "port_listening", lambda *a, **k: False)
    xray.update_reality_port(8444)
    assert config.vwn_conf_get("REALITY_PORT") == "8444"
    reality = (xenv / "mihomo" / "reality" / "reality.yaml").read_text(
        encoding="utf-8")
    assert "port: 8444" in reality
    assert ["ufw", "allow", "8444/tcp"] in calls
    assert ["ufw", "delete", "allow", "443/tcp"] in calls
    assert ["nginx", "-t"] in calls
    assert ["systemctl", "reload", "nginx"] in calls
    assert rebuilt
    assert not any("xray-" in " ".join(c) for c in calls)

    # откат при незапустившемся сервисе
    old_yaml = reality
    calls.clear()
    restarted = {"n": 0}

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        if list(cmd)[:2] == ["systemctl", "restart"]:
            restarted["n"] += 1
        return R(0)

    monkeypatch.setattr(xray.shell, "run", fake_run)

    def service_active(svc):
        return restarted["n"] == 0

    monkeypatch.setattr(xray.shell, "service_active", service_active)
    config.vwn_conf_set("REALITY_PORT", "443")
    (xenv / "mihomo" / "reality" / "reality.yaml").write_text(
        old_yaml.replace("port: 8444", "port: 443"), encoding="utf-8")
    with pytest.raises(RuntimeError, match="не запустился"):
        xray.update_reality_port(8445)
    assert config.vwn_conf_get("REALITY_PORT") == "443"
    assert "port: 443" in (xenv / "mihomo" / "reality" / "reality.yaml").read_text(
        encoding="utf-8")
    assert ["ufw", "delete", "allow", "8445/tcp"] in calls
    assert any(c[:2] == ["systemctl", "restart"] for c in calls)


def test_mihomo_update_uuid_all_no_users_refreshes_yaml(xenv, monkeypatch):
    from vwn.modules import xray

    params, calls, rebuilt, users_file = _mihomo_env(xenv, monkeypatch)
    open(users_file, "w", encoding="utf-8").close()
    new_uuid = "22222222-2222-2222-2222-222222222222"
    assert xray.update_uuid_all(new_uuid) == new_uuid
    assert config.vwn_conf_get("UUID") == new_uuid
    reality = (xenv / "mihomo" / "reality" / "reality.yaml").read_text(
        encoding="utf-8")
    grpc = (xenv / "mihomo" / "grpc" / "grpc.yaml").read_text(encoding="utf-8")
    assert new_uuid in reality and new_uuid in grpc
    assert rebuilt
    assert ["nginx", "-t"] in calls
    assert ["systemctl", "reload", "nginx"] in calls
    assert not any("xray-" in " ".join(c) for c in calls)


def test_mihomo_update_uuid_all_with_users_rekeys_and_refreshes(xenv, monkeypatch):
    from vwn.modules import xray, users

    params, calls, rebuilt, users_file = _mihomo_env(xenv, monkeypatch)
    old_uuid = "33333333-3333-3333-3333-333333333333"
    (xenv / "users.conf").write_text(f"{old_uuid}|alice|tok\n",
                                     encoding="utf-8")
    new_uuid = xray.update_uuid_all()
    assert new_uuid and new_uuid != old_uuid
    assert config.vwn_conf_get("UUID") == new_uuid
    assert users.list_users()[0]["uuid"] == new_uuid
    reality = (xenv / "mihomo" / "reality" / "reality.yaml").read_text(
        encoding="utf-8")
    assert new_uuid in reality and old_uuid not in reality
    assert ["nginx", "-t"] in calls
    assert ["systemctl", "reload", "nginx"] in calls
    assert not any("xray-" in " ".join(c) for c in calls)


def test_mihomo_modes_and_read_info_without_xray_json(xenv, monkeypatch):
    from vwn.modules import xray

    params, calls, rebuilt, _ = _mihomo_env(xenv, monkeypatch)
    xray.set_grpc_mode("multi")
    xray.set_xhttp_mode("stream-one")
    xray.set_xhttp_cdn_mode("stream-up")
    assert config.vwn_conf_get("GRPC_MODE") == "multi"
    assert config.vwn_conf_get("XHTTP_MODE") == "stream-one"
    assert config.vwn_conf_get("XHTTP_CDN_MODE") == "stream-up"
    assert calls == []
    assert len(rebuilt) == 3
    xdir = xenv / "xray"
    assert not any((xdir / name).exists() or (xdir / (name + ".disabled")).exists()
                   for name in config.XRAY_CONFIG_FILES)

    config.vwn_conf_set("DISABLED_PROTOCOLS", "grpc,ws")
    xray.update_xhttp_path("/changed")
    config.vwn_conf_set("DISABLED_PROTOCOLS", "grpc,ws")
    info = xray.read_grpc_xhttp_info()
    assert info["grpc_active"] is False
    assert info["xhttp_active"] is True
    assert info["ws_active"] is False
    assert info["xhttp_path"] == "/changed"
    assert info["grpc_service"] == params.grpc_service
    assert info["xhttp_mode"] == "stream-one"

    config.vwn_conf_set("DISABLED_PROTOCOLS", "reality")
    config.vwn_conf_set("REALITY_PORT", "9443")
    info = xray.read_reality_info()
    assert info is not None
    assert info["sni"] == "vpn.example.com"
    assert info["port"] == 9443
    assert info["mode"] == "tcp"

    # отсутствие протокола -> понятная ошибка
    (xenv / "mihomo" / "grpc" / "grpc.yaml").unlink()
    config.vwn_conf_del("GRPC_SERVICE")
    with pytest.raises(RuntimeError, match="не установлен"):
        xray.set_grpc_mode("gun")


def test_tui_protocols_menu_uses_active_core(xenv, monkeypatch):
    from vwn.tui import protocols_menu

    params, calls, rebuilt, _ = _mihomo_env(xenv, monkeypatch)
    captured = {}
    monkeypatch.setattr(protocols_menu, "menu_loop",
                        lambda build, render=None: captured.update(
                            build=build, render=render))
    monkeypatch.setattr(protocols_menu, "wait_key", lambda: None)
    monkeypatch.setattr(protocols_menu, "ask_list", lambda *a, **k: "multi")
    tasks = []
    monkeypatch.setattr(protocols_menu, "run_task",
                        lambda title, fn: tasks.append(title) or fn())

    protocols_menu.manage_grpc_xhttp()
    captured["render"]()
    items = captured["build"]()
    mode_fn = [fn for label, fn in items if "режим gRPC" in label][0]
    mode_fn()
    assert config.vwn_conf_get("GRPC_MODE") == "multi"
    assert any("gRPC" in t for t in tasks)

    protocols_menu.manage_reality()
    captured["render"]()
    items = captured["build"]()
    assert any("Сменить транспорт" in label for label, _ in items)


def test_mihomo_enable_protocol_rolls_back_on_validate_failure(xenv, monkeypatch):
    from vwn.cores import mihomo

    params, calls, rebuilt, _ = _mihomo_env(xenv, monkeypatch)
    config.vwn_conf_set("DISABLED_PROTOCOLS", "grpc")
    backend = mihomo.MihomoBackend()
    backend.write_units(include_ws=True)
    (xenv / "systemd" / "mihomo-grpc.service").unlink(missing_ok=True)
    dropin = xenv / "systemd" / "mihomo-xhttp.service.d" / "no-journal.conf"
    dropin.parent.mkdir(parents=True, exist_ok=True)
    dropin.write_text("[Service]\nStandardOutput=null\n", encoding="utf-8")
    yaml_snap = {k: (xenv / "mihomo" / k / f"{k}.yaml").read_text(
        encoding="utf-8") for k in ("reality", "grpc", "xhttp", "ws")}
    ng_snap = (xenv / "xray_loopback.conf").read_text(encoding="utf-8")
    dropin_snap = dropin.read_text(encoding="utf-8")

    monkeypatch.setattr(mihomo.MihomoBackend, "validate",
                        lambda self, path: (_ for _ in ()).throw(
                            RuntimeError("bad yaml")))
    with pytest.raises(RuntimeError, match="bad yaml"):
        backend.enable_protocol("grpc")

    assert config.vwn_conf_get("DISABLED_PROTOCOLS") == "grpc"
    assert not (xenv / "systemd" / "mihomo-grpc.service").exists()
    assert (xenv / "systemd" / "mihomo-xhttp.service").is_file()
    assert dropin.read_text(encoding="utf-8") == dropin_snap
    for key, content in yaml_snap.items():
        assert (xenv / "mihomo" / key / f"{key}.yaml").read_text(
            encoding="utf-8") == content
    assert (xenv / "xray_loopback.conf").read_text(encoding="utf-8") == ng_snap


def test_mihomo_enable_protocol_rolls_back_on_start_failure(xenv, monkeypatch):
    from vwn.cores import mihomo

    params, calls, rebuilt, _ = _mihomo_env(xenv, monkeypatch)
    config.vwn_conf_set("DISABLED_PROTOCOLS", "grpc")
    backend = mihomo.MihomoBackend()
    backend.write_units(include_ws=True)
    (xenv / "systemd" / "mihomo-grpc.service").unlink(missing_ok=True)
    active = {"mihomo-reality", "mihomo-xhttp", "mihomo-ws"}
    monkeypatch.setattr(mihomo.MihomoBackend, "validate",
                        lambda self, path: None)

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        cmd = list(cmd)
        if cmd[:2] in (["systemctl", "start"], ["systemctl", "restart"]):
            active.update(s for s in cmd[2:] if s.startswith("mihomo-"))
        elif cmd[:2] == ["systemctl", "stop"]:
            active.difference_update(
                s for s in cmd[2:] if s.startswith("mihomo-"))
        return R(0)

    monkeypatch.setattr(mihomo.shell, "run", fake_run)
    monkeypatch.setattr(mihomo.shell, "service_active",
                        lambda svc: svc in active and svc != "mihomo-grpc")

    with pytest.raises(RuntimeError, match="не запустился"):
        backend.enable_protocol("grpc")

    assert active == {"mihomo-reality", "mihomo-xhttp", "mihomo-ws"}
    assert config.vwn_conf_get("DISABLED_PROTOCOLS") == "grpc"
    assert not (xenv / "systemd" / "mihomo-grpc.service").exists()
    assert (xenv / "systemd" / "mihomo-xhttp.service").is_file()


def test_mihomo_disable_protocol_rolls_back_on_nginx_failure(xenv, monkeypatch):
    from vwn.cores import mihomo

    params, calls, rebuilt, _ = _mihomo_env(xenv, monkeypatch)
    backend = mihomo.MihomoBackend()
    active = {"mihomo-reality", "mihomo-grpc", "mihomo-xhttp", "mihomo-ws"}
    dropin = xenv / "systemd" / "mihomo-grpc.service.d" / "no-journal.conf"
    dropin.parent.mkdir(parents=True, exist_ok=True)
    dropin.write_text("[Service]\nStandardOutput=null\n", encoding="utf-8")
    dropin_snap = dropin.read_text(encoding="utf-8")
    unit = xenv / "systemd" / "mihomo-grpc.service"
    unit_snap = unit.read_text(encoding="utf-8")
    yaml_snap = {k: (xenv / "mihomo" / k / f"{k}.yaml").read_text(
        encoding="utf-8") for k in ("reality", "grpc", "xhttp", "ws")}
    ng_snap = (xenv / "xray_loopback.conf").read_text(encoding="utf-8")

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        cmd = list(cmd)
        if cmd[:2] in (["systemctl", "start"], ["systemctl", "restart"]):
            active.update(s for s in cmd[2:] if s.startswith("mihomo-"))
        elif cmd[:2] == ["systemctl", "stop"]:
            active.difference_update(
                s for s in cmd[2:] if s.startswith("mihomo-"))
        return R(0)

    monkeypatch.setattr(mihomo.shell, "run", fake_run)
    monkeypatch.setattr(mihomo.shell, "service_active",
                        lambda svc: svc in active)
    monkeypatch.setattr(mihomo.MihomoBackend, "validate",
                        lambda self, path: None)
    monkeypatch.setattr(
        mihomo.shell, "nginx_reload",
        lambda: (_ for _ in ()).throw(RuntimeError("bad nginx")))

    with pytest.raises(RuntimeError, match="bad nginx"):
        backend.disable_protocol("grpc")

    assert config.vwn_conf_get("DISABLED_PROTOCOLS") is None
    assert unit.is_file() and unit.read_text(encoding="utf-8") == unit_snap
    assert dropin.is_file() and dropin.read_text(encoding="utf-8") == dropin_snap
    assert active == {"mihomo-reality", "mihomo-grpc",
                      "mihomo-xhttp", "mihomo-ws"}
    for key, content in yaml_snap.items():
        assert (xenv / "mihomo" / key / f"{key}.yaml").read_text(
            encoding="utf-8") == content
    assert (xenv / "xray_loopback.conf").read_text(encoding="utf-8") == ng_snap


def _legacy_xray_install(xenv, monkeypatch):
    from vwn.modules import xray

    _audit_env(xenv, monkeypatch)
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    xd = xenv / "xray"
    sd = xenv / "systemd"
    config.vwn_conf_del("GRPC_SERVICE")
    config.vwn_conf_set("WS_PATH", "/v2/api/oldws")
    (xd / "grpc.json").unlink(missing_ok=True)
    (sd / "xray-grpc.service").unlink(missing_ok=True)
    (xd / "config.json").write_text(json.dumps({"inbounds": [{
        "port": 50001,
        "streamSettings": {"network": "ws",
                           "wsSettings": {"path": "/v2/api/oldws"}}}]}),
        encoding="utf-8")
    (sd / "xray-ws.service").write_text("[Unit]\n", encoding="utf-8")
    config.vwn_conf_set("CORE", "mihomo")
    return xd, sd


def _switch_legacy_env(xenv, monkeypatch, calls):
    from vwn.cores import switch
    from vwn.cores.xray_backend import XrayBackend

    class OldMihomo:
        name = "mihomo"
        services = ("mihomo-reality",)
        config_files = ("reality.yaml",)
        config_dir = str(xenv / "mihomo")

        def __init__(self):
            self.rebuilt = []

        def available(self):
            return True

        def rebuild(self, refresh_ip=False):
            self.rebuilt.append(refresh_ip)

    old = OldMihomo()
    target = XrayBackend()
    monkeypatch.setattr(target, "available", lambda: True)

    def get_core(name=None):
        return old if (name or config.core_name()) == "mihomo" else target

    monkeypatch.setattr(switch.registry, "get_core", get_core)
    monkeypatch.setattr(switch, "_backup_core", lambda old: None)
    monkeypatch.setattr(switch, "ensure_guard_unit", lambda: None)
    monkeypatch.setattr(switch, "_reality_tls_ok", lambda: None)
    monkeypatch.setattr(switch, "_transport_ok", lambda: None)

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        return R(0)

    def port_listening(port, *a, **kw):
        return any(c[:2] == ["systemctl", "start"] for c in calls)

    monkeypatch.setattr(switch.shell, "run", fake_run)
    monkeypatch.setattr(switch.shell, "service_active", lambda svc: True)
    monkeypatch.setattr(switch.shell, "port_listening", port_listening)
    return switch, old


def test_switch_to_xray_legacy_ws_does_not_start_missing_service(
        xenv, monkeypatch):
    xd, sd = _legacy_xray_install(xenv, monkeypatch)
    calls = []
    switch, old = _switch_legacy_env(xenv, monkeypatch, calls)

    switch.switch_to("xray")

    assert config.core_name() == "xray"
    assert config.vwn_conf_get("DISABLED_PROTOCOLS") == "ws"
    assert not (sd / "xray-ws.service").exists()
    assert ["systemctl", "start", "xray-ws"] not in calls
    assert ["systemctl", "start", "xray-grpc"] in calls


def test_switch_to_xray_legacy_ws_rollback_does_not_start_missing_service(
        xenv, monkeypatch):
    xd, sd = _legacy_xray_install(xenv, monkeypatch)
    calls = []
    switch, old = _switch_legacy_env(xenv, monkeypatch, calls)
    monkeypatch.setattr(switch, "_healthy", lambda services: ["xray-grpc"])

    with pytest.raises(RuntimeError, match="Не удалось запустить xray"):
        switch.switch_to("xray")

    assert config.core_name() == "mihomo"
    assert old.rebuilt == [False]
    assert ["systemctl", "start", "xray-ws"] not in calls
    assert ["systemctl", "start", "mihomo-reality"] in calls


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


def test_privacy_survives_xray_provision_rebuild_update_and_toggle(
        xenv, monkeypatch):
    from vwn.modules import xray

    _audit_env(xenv, monkeypatch)
    config.vwn_conf_set("PRIVACY_MODE", "1")
    config.vwn_conf_set("MIHOMO_LOG_LEVEL", "warning")

    def assert_clean():
        for name in config.XRAY_CONFIG_FILES:
            for path in (xenv / "xray" / name,
                         xenv / "xray" / (name + ".disabled")):
                if path.is_file():
                    cfg = json.loads(path.read_text(encoding="utf-8"))
                    assert cfg["log"]["loglevel"] == "none"
                    assert cfg["log"]["access"] == "none"
        ng = (xenv / "xray_loopback.conf").read_text(encoding="utf-8")
        assert "access_log /var/log/nginx/access.log" not in ng
        assert config.vwn_conf_get("MIHOMO_LOG_LEVEL") == "silent"

    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    assert_clean()

    xray.disable_grpc()
    assert_clean()
    xray.rebuild_configs()
    assert_clean()

    xray.update_xhttp_path("/privacyx")
    assert_clean()

    xray.enable_grpc()
    assert_clean()
    for svc in config.XRAY_SERVICES:
        assert (xenv / "systemd" / f"{svc}.service.d" /
                "no-journal.conf").is_file()


def test_privacy_survives_mihomo_update_desync(xenv, monkeypatch):
    from vwn.modules import xray

    _mihomo_env(xenv, monkeypatch)
    config.vwn_conf_set("PRIVACY_MODE", "1")
    config.vwn_conf_set("MIHOMO_LOG_LEVEL", "warning")

    xray.update_xhttp_path("/privacyx")

    mdir = xenv / "mihomo"
    for key in ("reality", "grpc", "xhttp", "ws"):
        text = (mdir / key / f"{key}.yaml").read_text(encoding="utf-8")
        assert 'log-level: "silent"' in text
    ng = (xenv / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "access_log /var/log/nginx/access.log" not in ng
    assert config.vwn_conf_get("MIHOMO_LOG_LEVEL") == "silent"


def test_switch_to_same_core_reapplies_privacy(xenv, monkeypatch):
    from vwn.modules import xray
    from vwn.cores import switch

    _audit_env(xenv, monkeypatch)
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    config.vwn_conf_set("PRIVACY_MODE", "1")
    config.vwn_conf_set("MIHOMO_LOG_LEVEL", "warning")
    grpc = xenv / "xray" / "grpc.json"
    cfg = json.loads(grpc.read_text(encoding="utf-8"))
    cfg["log"]["loglevel"] = "warning"
    grpc.write_text(json.dumps(cfg), encoding="utf-8")

    switch.switch_to("xray")

    cfg = json.loads(grpc.read_text(encoding="utf-8"))
    assert cfg["log"]["loglevel"] == "none"
    assert cfg["log"]["access"] == "none"
    ng = (xenv / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "access_log /var/log/nginx/access.log" not in ng
    assert config.vwn_conf_get("MIHOMO_LOG_LEVEL") == "silent"


def test_mihomo_enable_protocol_restores_privacy_dropin(xenv, monkeypatch):
    from vwn.cores import mihomo

    _mihomo_env(xenv, monkeypatch)
    config.vwn_conf_set("PRIVACY_MODE", "1")
    backend = mihomo.MihomoBackend()
    backend.write_units(include_ws=True)

    backend.disable_protocol("grpc")
    dropin = xenv / "systemd" / "mihomo-grpc.service.d" / "no-journal.conf"
    assert not dropin.exists()

    backend.enable_protocol("grpc")
    assert dropin.is_file()


def test_mihomo_enable_protocol_privacy_dropin_rolls_back(xenv, monkeypatch):
    from vwn.cores import mihomo

    _mihomo_env(xenv, monkeypatch)
    config.vwn_conf_set("PRIVACY_MODE", "1")
    config.vwn_conf_set("DISABLED_PROTOCOLS", "grpc")
    backend = mihomo.MihomoBackend()
    backend.write_units(include_ws=True)
    monkeypatch.setattr(mihomo.shell, "service_active", lambda svc: False)

    with pytest.raises(RuntimeError, match="не запустился"):
        backend.enable_protocol("grpc")

    assert not (xenv / "systemd" / "mihomo-grpc.service.d" /
                "no-journal.conf").exists()


def test_switch_to_xray_omits_disabled_protocol_unit(xenv, monkeypatch):
    from vwn.modules import xray

    _audit_env(xenv, monkeypatch)
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    sd = xenv / "systemd"
    (sd / "xray-grpc.service").unlink(missing_ok=True)
    config.vwn_conf_set("DISABLED_PROTOCOLS", "grpc")
    config.vwn_conf_set("CORE", "mihomo")
    calls = []
    switch, _old = _switch_legacy_env(xenv, monkeypatch, calls)

    switch.switch_to("xray")

    assert config.core_name() == "xray"
    assert not (sd / "xray-grpc.service").exists()
    assert (sd / "xray-xhttp.service").is_file()


def test_mihomo_update_uuid_all_rolls_back_users_on_commit_failure(xenv, monkeypatch):
    from vwn.modules import xray

    _params, _calls, _rebuilt, users_file = _mihomo_env(xenv, monkeypatch)
    old_uuid = "33333333-3333-3333-3333-333333333333"
    old_line = f"{old_uuid}|alice|tok\n"
    open(users_file, "w", encoding="utf-8").write(old_line)
    old_conf_uuid = config.vwn_conf_get("UUID")

    def boom(*a, **k):
        raise RuntimeError("commit boom")

    monkeypatch.setattr(xray, "_mihomo_commit", boom)

    with pytest.raises(RuntimeError, match="commit boom"):
        xray.update_uuid_all()

    assert open(users_file, encoding="utf-8").read() == old_line
    assert config.vwn_conf_get("UUID") == old_conf_uuid


def test_mihomo_params_from_conf_fixes_legacy_grpc_sub(xenv, monkeypatch):
    from vwn.cores import mihomo

    _mihomo_env(xenv, monkeypatch)
    config.vwn_conf_set("GRPC_SERVICE", "sub")
    params = mihomo._params_from_conf([])
    assert params.grpc_service == "grpc"
    assert config.vwn_conf_get("GRPC_SERVICE") == "grpc"


def test_mihomo_transaction_restores_subscription_files(xenv, monkeypatch):
    from vwn.modules import sub as sub_mod, xray

    _mihomo_env(xenv, monkeypatch)
    subdir = xenv / "sub"
    subdir.mkdir()
    (subdir / "old.txt").write_text("old", encoding="utf-8")
    monkeypatch.setattr(sub_mod, "SUB_DIR", str(subdir))
    map_path = xenv / "nginx_conf" / "sub_map.conf"
    map_path.parent.mkdir(parents=True, exist_ok=True)
    map_path.write_text("oldmap", encoding="utf-8")
    config.vwn_conf_set("GRPC_SERVICE", "sub")

    with pytest.raises(RuntimeError, match="boom"):
        with xray._mihomo_transaction(["XHTTP_PATH"]):
            (subdir / "old.txt").write_text("changed", encoding="utf-8")
            (subdir / "new.txt").write_text("new", encoding="utf-8")
            map_path.write_text("newmap", encoding="utf-8")
            config.vwn_conf_set("GRPC_SERVICE", "grpc")
            raise RuntimeError("boom")

    assert (subdir / "old.txt").read_text(encoding="utf-8") == "old"
    assert not (subdir / "new.txt").exists()
    assert map_path.read_text(encoding="utf-8") == "oldmap"
    assert config.vwn_conf_get("GRPC_SERVICE") == "sub"


def test_provision_configs_applies_existing_users_uuids(xenv, monkeypatch):
    from vwn.modules import xray, users

    _audit_env(xenv, monkeypatch)
    with open(xenv / "users.conf", "w", encoding="utf-8") as fh:
        fh.write("old-user-uuid|alice|tok\n")

    params = xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV")

    assert params["uuid"] == "old-user-uuid"
    assert config.vwn_conf_get("UUID") == "old-user-uuid"
    for name in ("xray-reality.json", "grpc.json", "xhttp.json", "ws.json"):
        cfg = json.loads((xenv / "xray" / name).read_text(encoding="utf-8"))
        ids = [c["id"] for c in cfg["inbounds"][0]["settings"]["clients"]]
        assert ids == ["old-user-uuid"], name


def test_rebuild_configs_syncs_conf_uuid_with_first_user(xenv, monkeypatch):
    from vwn.modules import xray

    _audit_env(xenv, monkeypatch)
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV")
    with open(xenv / "users.conf", "w", encoding="utf-8") as fh:
        fh.write("u1|one|t1\nu2|two|t2\n")
    config.vwn_conf_set("UUID", "server-only-uuid")

    xray.rebuild_configs()

    assert config.vwn_conf_get("UUID") == "u1"
    for name in ("xray-reality.json", "grpc.json", "xhttp.json", "ws.json"):
        cfg = json.loads((xenv / "xray" / name).read_text(encoding="utf-8"))
        ids = [c["id"] for c in cfg["inbounds"][0]["settings"]["clients"]]
        assert ids == ["u1", "u2"], name


def test_mihomo_provision_syncs_conf_uuid_with_existing_users(xenv, monkeypatch):
    from vwn.modules import users
    from vwn.cores import registry
    from vwn.cores.base import ProvisionParams

    _mihomo_env(xenv, monkeypatch)
    with open(xenv / "users.conf", "w", encoding="utf-8") as fh:
        fh.write("u1|one|t1\n")
    backend = registry.get_core("mihomo")
    params = ProvisionParams(
        domain="vpn.example.com", stub="https://www.openstreetmap.org/",
        uuid="fresh-server-uuid", grpc_service="svc1", xhttp_path="/v2/api/x",
        ws_path="/v2/api/ws", short_id="abcd", private_key="PRIV",
        reality_xhttp_path="/v2/api/r", reality_mode="xhttp",
        decryption="", vless_encryption=False)
    backend.provision(params)

    assert config.vwn_conf_get("UUID") == "u1"
