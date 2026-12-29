import pytest
from click.testing import CliRunner

from vwn.core import config
from vwn.cores import versions
from vwn.cores.mihomo import MihomoBackend
from vwn.install import InstallOptions, _provision_core
from vwn.modules import users


def test_provision_mihomo_writes_configs_and_keys(tmp_path, monkeypatch):
    root = tmp_path
    monkeypatch.setattr(config, "XRAY_DIR", str(root / "xray"))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(root / "mihomo"))
    monkeypatch.setattr(config, "MIHOMO_BIN", str(root / "bin" / "mihomo"))
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(root / "systemd"))
    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF", str(root / "xray.conf"))
    monkeypatch.setattr(config, "KEYSTORE", str(root / "xray" / "keys.env"))
    monkeypatch.setattr(users, "USERS_FILE", str(root / "xray" / "users.conf"))
    monkeypatch.setattr(MihomoBackend, "generate_reality_keypair",
                        lambda self: ("priv", "pub"))
    monkeypatch.setattr(MihomoBackend, "generate_vless_keypair",
                        lambda self, strict=False: ("dec", "enc"))
    monkeypatch.setattr("vwn.core.system.generate_grpc_service", lambda: "GunService")
    monkeypatch.setattr("vwn.core.system.generate_random_path", lambda: "rand")

    opts = InstallOptions(domain="test.local", stub="https://httpbin.org/",
                          core="mihomo")
    _provision_core(opts)

    assert config.core_name() == "mihomo"
    assert config.vwn_conf_get("REALITY_PRIVKEY") == "priv"
    assert config.vwn_conf_get("VLESS_DECRYPTION") == "dec"
    assert config.vwn_conf_get("REALITY_XHTTP_MODE") == "auto"


def test_provision_mihomo_tcp_keeps_reality_xhttp_mode_unset(
        tmp_path, monkeypatch):
    root = tmp_path
    monkeypatch.setattr(config, "XRAY_DIR", str(root / "xray"))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(root / "mihomo"))
    monkeypatch.setattr(config, "MIHOMO_BIN", str(root / "bin" / "mihomo"))
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(root / "systemd"))
    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF", str(root / "xray.conf"))
    monkeypatch.setattr(config, "KEYSTORE", str(root / "xray" / "keys.env"))
    monkeypatch.setattr(users, "USERS_FILE", str(root / "xray" / "users.conf"))
    monkeypatch.setattr(MihomoBackend, "generate_reality_keypair",
                        lambda self: ("priv", "pub"))
    monkeypatch.setattr(MihomoBackend, "generate_vless_keypair",
                        lambda self, strict=False: ("dec", "enc"))
    monkeypatch.setattr("vwn.core.system.generate_grpc_service",
                        lambda: "GunService")
    monkeypatch.setattr("vwn.core.system.generate_random_path",
                        lambda: "rand")

    opts = InstallOptions(domain="test.local", stub="https://httpbin.org/",
                          core="mihomo", reality_mode="tcp",
                          xhttp_mode="packet-up")
    _provision_core(opts)
    assert config.vwn_conf_get("XHTTP_MODE") == "packet-up"
    assert config.vwn_conf_get("REALITY_XHTTP_MODE") is None


def test_update_mihomo_command_installs_latest(monkeypatch):
    from vwn import cli as vcli

    calls = {}
    monkeypatch.setattr(versions, "latest_version", lambda: "v9.9.9")
    monkeypatch.setattr(versions, "current_version", lambda: "v9.9.8")
    monkeypatch.setattr(versions, "install_mihomo",
                        lambda v: calls.setdefault("version", v) or v)
    monkeypatch.setattr(config, "core_name", lambda: "xray")
    r = CliRunner().invoke(vcli.cli, ["update-mihomo"])
    assert r.exit_code == 0, r.output
    assert calls["version"] == "v9.9.9"


def test_update_mihomo_with_version_does_not_call_latest(monkeypatch):
    from vwn import cli as vcli

    calls = {}
    monkeypatch.setattr(versions, "latest_version",
                        lambda: (_ for _ in ()).throw(
                            AssertionError("latest called")))
    monkeypatch.setattr(versions, "current_version", lambda: "v9.9.8")
    monkeypatch.setattr(versions, "install_mihomo",
                        lambda v: calls.setdefault("version", v) or v)
    monkeypatch.setattr(config, "core_name", lambda: "xray")
    r = CliRunner().invoke(vcli.cli, ["update-mihomo", "--version", "v1.2.3"])
    assert r.exit_code == 0, r.output
    assert calls["version"] == "v1.2.3"


def test_update_mihomo_latest_network_error_is_click_exception(monkeypatch):
    from vwn import cli as vcli

    monkeypatch.setattr(versions, "latest_version",
                        lambda: (_ for _ in ()).throw(OSError("network down")))
    r = CliRunner().invoke(vcli.cli, ["update-mihomo"])
    assert r.exit_code != 0
    assert "network down" in r.output


def test_provision_mihomo_overwrites_stale_private_key(tmp_path, monkeypatch):
    root = tmp_path
    monkeypatch.setattr(config, "XRAY_DIR", str(root / "xray"))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(root / "mihomo"))
    monkeypatch.setattr(config, "MIHOMO_BIN", str(root / "bin" / "mihomo"))
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(root / "systemd"))
    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF", str(root / "xray.conf"))
    monkeypatch.setattr(config, "KEYSTORE", str(root / "xray" / "keys.env"))
    monkeypatch.setattr(users, "USERS_FILE", str(root / "xray" / "users.conf"))
    config.vwn_conf_set("REALITY_PRIVKEY", "old-priv")
    config.vwn_conf_set("REALITY_PUBKEY", "old-pub")
    monkeypatch.setattr(MihomoBackend, "generate_reality_keypair",
                        lambda self: ("new-priv", "new-pub"))
    monkeypatch.setattr(MihomoBackend, "generate_vless_keypair",
                        lambda self, strict=False: ("dec", "enc"))
    monkeypatch.setattr("vwn.core.system.generate_grpc_service", lambda: "GunService")
    monkeypatch.setattr("vwn.core.system.generate_random_path", lambda: "rand")

    _provision_core(InstallOptions(domain="test.local", stub="https://httpbin.org/",
                                   core="mihomo"))
    assert config.vwn_conf_get("REALITY_PRIVKEY") == "new-priv"
    assert config.vwn_conf_get("REALITY_PUBKEY") == "new-pub"
    for key in ("reality", "grpc", "xhttp", "ws"):
        assert (root / "mihomo" / key / f"{key}.yaml").is_file()
    assert (root / "systemd" / "mihomo-reality.service").is_file()
    assert (root / "xray.conf").is_file()


def test_update_nginx_command_installs_latest(monkeypatch):
    from vwn import cli as vcli
    from vwn.core import system

    calls = {}
    runs = []

    class R:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(system, "latest_nginx_version", lambda: "1.31.9")
    monkeypatch.setattr(system, "install_nginx",
                        lambda v: calls.setdefault("version", v) is not None)
    monkeypatch.setattr(system.shell, "run",
                        lambda cmd, *a, **k: runs.append(cmd) or R())
    r = CliRunner().invoke(vcli.cli, ["update-nginx"])
    assert r.exit_code == 0, r.output
    assert calls["version"] == "1.31.9"
    assert ["nginx", "-t"] in runs
    assert ["systemctl", "restart", "nginx"] in runs


def test_update_nginx_skips_restart_on_bad_config(monkeypatch):
    from vwn import cli as vcli
    from vwn.core import system

    runs = []

    class R:
        returncode = 1
        stdout = ""
        stderr = "nginx: [emerg] bad config"

    monkeypatch.setattr(system, "latest_nginx_version", lambda: "1.31.9")
    monkeypatch.setattr(system, "install_nginx", lambda v: True)
    monkeypatch.setattr(system.shell, "run",
                        lambda cmd, *a, **k: runs.append(cmd) or R())
    r = CliRunner().invoke(vcli.cli, ["update-nginx"])
    assert r.exit_code != 0
    assert ["systemctl", "restart", "nginx"] not in runs


def test_xray_service_units_core_aware(tmp_path, monkeypatch):
    from vwn.core import system

    sd = tmp_path / "systemd"
    sd.mkdir()
    for svc in ("xray-reality", "xray-grpc"):
        (sd / f"{svc}.service").write_text("", encoding="utf-8")
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(sd))
    monkeypatch.setattr(config, "core_name", lambda: "mihomo")
    assert system._xray_service_units() == []

    monkeypatch.setattr(config, "core_name", lambda: "xray")
    config.vwn_conf_set("DISABLED_PROTOCOLS", "grpc")
    assert system._xray_service_units() == ["xray-reality"]


def test_update_xray_command_does_not_restart_separately(monkeypatch):
    import subprocess
    from vwn import cli as vcli
    from vwn.core import system

    calls = []
    monkeypatch.setattr(system, "install_xray",
                        lambda *a, **k: calls.append("install"))
    monkeypatch.setattr(subprocess, "run",
                        lambda *a, **k: calls.append(("run", a)))
    r = CliRunner().invoke(vcli.cli, ["update-xray"])
    assert r.exit_code == 0, r.output
    assert calls == ["install"]


def test_tui_core_update_mihomo_uses_latest_and_restarts_once(monkeypatch):
    import builtins
    import io
    from rich.console import Console
    from vwn.cores import registry
    from vwn.tui import menu

    class Backend:
        name = "mihomo"
        bin = "/usr/local/bin/mihomo"

        def __init__(self):
            self.installs = []
            self.restarts = 0

        def available(self):
            return True

        def install(self, version=None, latest=False):
            self.installs.append((version, latest))

        def restart_services(self):
            self.restarts += 1

    backend = Backend()
    monkeypatch.setattr(registry, "get_core", lambda *a, **k: backend)
    monkeypatch.setattr(menu.config, "vwn_conf_get", lambda key: None)
    monkeypatch.setattr(menu, "wait_key", lambda: None)
    monkeypatch.setattr(menu, "console",
                        Console(file=io.StringIO(), width=200,
                                force_terminal=False))
    answers = iter(["3", "0"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(answers))

    menu._manage_core()

    assert backend.installs == [(None, True)]
    assert backend.restarts == 1


def _mihomo_install_paths(root, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(root / "xray"))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(root / "mihomo"))
    monkeypatch.setattr(config, "MIHOMO_BIN", str(root / "bin" / "mihomo"))
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(root / "systemd"))
    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF", str(root / "xray.conf"))
    monkeypatch.setattr(config, "KEYSTORE", str(root / "xray" / "keys.env"))
    monkeypatch.setattr(users, "USERS_FILE", str(root / "xray" / "users.conf"))
    monkeypatch.setattr(MihomoBackend, "generate_reality_keypair",
                        lambda self: ("priv", "pub"))
    monkeypatch.setattr("vwn.core.system.generate_grpc_service",
                        lambda: "GunService")
    monkeypatch.setattr("vwn.core.system.generate_random_path",
                        lambda: "rand")
    monkeypatch.setattr("vwn.install.shell.run", lambda *a, **k: None)


def test_provision_mihomo_requires_vless_keys_unless_no_vless_enc(
        tmp_path, monkeypatch):
    _mihomo_install_paths(tmp_path, monkeypatch)
    strict_flags = []

    def empty_keys(self, strict=False):
        strict_flags.append(strict)
        return "", ""

    monkeypatch.setattr(MihomoBackend, "generate_vless_keypair", empty_keys)
    with pytest.raises(RuntimeError, match="VLESS Encryption"):
        _provision_core(InstallOptions(domain="test.local",
                                       stub="https://httpbin.org/",
                                       core="mihomo"))
    assert strict_flags == [True]

    monkeypatch.setattr(MihomoBackend, "generate_vless_keypair",
                        lambda self, strict=False: (_ for _ in ()).throw(
                            AssertionError("vless keys generated")))
    _provision_core(InstallOptions(domain="test.local",
                                   stub="https://httpbin.org/",
                                   core="mihomo", no_vless_enc=True))
    assert config.vwn_conf_get("VLESS_DECRYPTION") == "none"
    assert config.vwn_conf_get("VLESS_ENCRYPTION") is None


def test_provision_core_failure_restores_old_core_configs_and_services(
        tmp_path, monkeypatch):
    import json

    _mihomo_install_paths(tmp_path, monkeypatch)
    xdir = tmp_path / "xray"
    xdir.mkdir(parents=True, exist_ok=True)
    old_json = json.dumps({"inbounds": [{"settings": {}}]})
    (xdir / "xray-reality.json").write_text(old_json, encoding="utf-8")
    nginx = tmp_path / "xray.conf"
    nginx.write_text("old-nginx-conf", encoding="utf-8")
    config.vwn_conf_set("CORE", "xray")
    config.vwn_conf_set("DOMAIN", "old.example.com")
    events = []
    monkeypatch.setattr("vwn.install.shell.run",
                        lambda cmd, *a, **k: events.append(tuple(cmd)) or None)
    monkeypatch.setattr(MihomoBackend, "generate_vless_keypair",
                        lambda self, strict=False: ("dec", "enc"))

    def fail_provision(self, params):
        assert config.core_name() == "mihomo"
        events.append(("provision", None))
        raise RuntimeError("boom")

    monkeypatch.setattr(MihomoBackend, "provision", fail_provision)

    with pytest.raises(RuntimeError, match="boom"):
        _provision_core(InstallOptions(domain="new.example.com",
                                       stub="https://httpbin.org/",
                                       core="mihomo"))

    assert config.core_name() == "xray"
    assert config.vwn_conf_get("DOMAIN") == "old.example.com"
    assert (xdir / "xray-reality.json").read_text(encoding="utf-8") == old_json
    assert nginx.read_text(encoding="utf-8") == "old-nginx-conf"
    assert not (tmp_path / "mihomo" / "reality" / "reality.yaml").exists()
    i_provision = events.index(("provision", None))
    i_stop = events.index(("systemctl", "stop", "xray-reality"))
    i_start = events.index(("systemctl", "start", "xray-reality"))
    assert i_stop < i_provision < i_start
    assert ("systemctl", "start", "mihomo-reality") not in events


def test_provision_core_fresh_mihomo_ignores_old_xray_listeners(
        tmp_path, monkeypatch):
    import json

    _mihomo_install_paths(tmp_path, monkeypatch)
    xdir = tmp_path / "xray"
    xdir.mkdir(parents=True, exist_ok=True)
    (xdir / "grpc.json").write_text(json.dumps({
        "inbounds": [{"protocol": "socks", "tag": "socks-warp",
                      "listen": "127.0.0.1", "port": 10808}],
    }), encoding="utf-8")
    monkeypatch.setattr(MihomoBackend, "generate_vless_keypair",
                        lambda self, strict=False: ("dec", "enc"))
    monkeypatch.setattr("vwn.cores.mihomo._render_nginx", lambda params: None)

    _provision_core(InstallOptions(domain="test.local",
                                   stub="https://httpbin.org/",
                                   core="mihomo"))
    state = json.loads(config.vwn_conf_get("TUNNELS_STATE"))
    assert state["listeners"] == []
    for key in ("reality", "grpc", "xhttp", "ws"):
        text = (tmp_path / "mihomo" / key / f"{key}.yaml").read_text(
            encoding="utf-8")
        assert "socks-warp" not in text


def test_provision_command_applies_changes(monkeypatch):
    from vwn import install as install_mod
    from vwn import cli as vcli
    from vwn.core import shell
    from vwn.modules import sub
    from vwn.cores import refresh

    events = []
    monkeypatch.setattr(install_mod, "_provision_core",
                        lambda opts: events.append("provision"))
    monkeypatch.setattr(sub, "rebuild_all_sub_files",
                        lambda *a, **k: events.append("subs"))
    monkeypatch.setattr(shell, "nginx_reload", lambda: events.append("nginx"))
    monkeypatch.setattr(refresh, "restart_active_services",
                        lambda: events.append("restart"))

    r = CliRunner().invoke(vcli.cli, ["provision", "--domain", "vpn.test"])
    assert r.exit_code == 0, r.output
    assert events == ["provision", "subs", "nginx", "restart"]
