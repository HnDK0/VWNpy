import gzip
import hashlib
import json
import os
import stat

import pytest

from vwn.core import config
from vwn.cores import keystore, registry, versions
from vwn.cores.base import ProvisionParams
from vwn.cores import mihomo as mihomo_mod


def test_registry_default_is_xray(monkeypatch):
    monkeypatch.setattr(config, "vwn_conf_get", lambda key: None)
    assert config.core_name() == "xray"
    backend = registry.get_core()
    assert backend.name == "xray"
    assert "reality-tcp" in backend.capabilities
    assert "bt-rule" in backend.capabilities


def test_registry_mihomo_capabilities():
    backend = registry.get_core("mihomo")
    assert backend.name == "mihomo"
    assert "xhttp" in backend.capabilities
    assert "vless-enc" in backend.capabilities
    assert "bt-rule" not in backend.capabilities


def test_keystore_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "KEYSTORE", str(tmp_path / "keys.env"))
    keystore.set("REALITY_PRIVKEY", "priv")
    keystore.set("SHORT_ID", "abcd")
    assert keystore.get("REALITY_PRIVKEY") == "priv"
    assert keystore.get("SHORT_ID") == "abcd"
    assert config.vwn_conf_get("REALITY_PRIVKEY") == "priv"


def test_keystore_migrates_private_key(tmp_path, monkeypatch):
    xray_dir = tmp_path / "xray"
    xray_dir.mkdir()
    monkeypatch.setattr(config, "XRAY_DIR", str(xray_dir))
    monkeypatch.setattr(config, "KEYSTORE", str(xray_dir / "keys.env"))
    cfg = {
        "inbounds": [{
            "streamSettings": {"realitySettings": {"privateKey": "from-json"}}
        }]
    }
    (xray_dir / "xray-reality.json").write_text(json.dumps(cfg), encoding="utf-8")
    keystore.migrate_from_xray_configs()
    assert config.vwn_conf_get("REALITY_PRIVKEY") == "from-json"


def test_repair_reality_pubkey(monkeypatch):
    config.vwn_conf_set("REALITY_PRIVKEY", "priv")
    config.vwn_conf_set("REALITY_PUBKEY", "old")
    monkeypatch.setattr("vwn.modules.xray.derive_reality_public",
                        lambda priv: "new")
    assert keystore.repair_reality_pubkey() == "new"
    assert config.vwn_conf_get("REALITY_PUBKEY") == "new"


def test_bad_core_falls_back_to_default(monkeypatch):
    monkeypatch.setattr(config, "vwn_conf_get",
                        lambda key: "weird" if key == "CORE" else None)
    assert config.core_name() == "xray"
    assert "CORE=weird" in registry.sanitize()


def test_versions_asset_names():
    assert versions.asset_name("v1.19.33", "amd64-compatible") == \
        "mihomo-linux-amd64-compatible-v1.19.33.gz"
    assert versions.asset_name("v1.19.33", "arm64") == \
        "mihomo-linux-arm64-v1.19.33.gz"


def _params():
    return ProvisionParams(
        domain="test.local",
        stub="https://httpbin.org/",
        uuid="11111111-1111-1111-1111-111111111111",
        grpc_service="GunService",
        xhttp_path="/xhttp",
        reality_xhttp_path="/reality-xhttp",
        ws_path="/ws",
        short_id="abcd1234",
        private_key="priv",
        decryption="mlkem768x25519plus.native.600s." + "a" * 24,
        reality_mode="tcp",
    )


def test_mihomo_renders_four_configs(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "MIHOMO_DIR", str(tmp_path / "mihomo"))
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path / "xray"))
    monkeypatch.setattr(config, "vwn_conf_get", lambda key: None)
    users = [{"uuid": "u-1", "label": "alice"}]
    paths = mihomo_mod._render_all(_params(), users)
    assert set(paths) == {"reality", "grpc", "xhttp", "ws"}
    reality = open(paths["reality"], encoding="utf-8").read()
    assert "reality-config:" in reality
    assert "dest: \"127.0.0.1:8443\"" in reality
    assert "proxy: \"DIRECT\"" in reality
    assert "flow: \"xtls-rprx-vision\"" in reality
    xhttp = open(paths["xhttp"], encoding="utf-8").read()
    assert "allow-insecure:" not in xhttp
    assert "decryption:" in xhttp
    assert "xhttp-config:" in xhttp
    assert "direct-nameserver:" in xhttp
    assert "- \"system\"" in xhttp
    grpc = open(paths["grpc"], encoding="utf-8").read()
    assert "grpc-service-name: \"GunService\"" in grpc


def test_mihomo_allows_insecure_only_without_vless_encryption(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "MIHOMO_DIR", str(tmp_path / "mihomo"))
    monkeypatch.setattr(config, "vwn_conf_get", lambda key: None)
    p = ProvisionParams(**{**_params().__dict__, "decryption": "none"})
    paths = mihomo_mod._render_all(p, [{"uuid": "u-1", "label": "alice"}])
    xhttp = open(paths["xhttp"], encoding="utf-8").read()
    assert "allow-insecure: true" in xhttp
    assert "decryption:" not in xhttp


def test_mihomo_reality_xhttp_has_no_flow(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "MIHOMO_DIR", str(tmp_path / "mihomo"))
    monkeypatch.setattr(config, "vwn_conf_get", lambda key: None)
    p = ProvisionParams(**{**_params().__dict__, "reality_mode": "xhttp"})
    paths = mihomo_mod._render_all(p, [{"uuid": "u-1", "label": "alice"}])
    text = open(paths["reality"], encoding="utf-8").read()
    assert "flow:" not in text
    assert "xhttp-config:" in text
    assert "path: \"/reality-xhttp\"" in text
    assert "path: \"/xhttp\"" not in text


def test_manage_configs_opens_active_core_files(tmp_path, monkeypatch):
    import subprocess
    import vwn.tui.menu as menu
    from vwn.cores import registry as core_registry

    class Backend:
        name = "mihomo"

    mihomo_dir = tmp_path / "mihomo"
    for key in ("reality", "grpc", "xhttp", "ws"):
        path = mihomo_dir / key / f"{key}.yaml"
        path.parent.mkdir(parents=True)
        path.write_text("test: true\n", encoding="utf-8")

    calls = []
    monkeypatch.setattr(config, "MIHOMO_DIR", str(mihomo_dir))
    monkeypatch.setattr(core_registry, "get_core", lambda: Backend())
    monkeypatch.setattr(menu, "wait_key", lambda: None)
    monkeypatch.setattr(menu.subprocess, "run",
                        lambda argv, *a, **k: (calls.append(argv),
                                               subprocess.CompletedProcess(argv, 0))[1])
    monkeypatch.setattr("builtins.input", lambda *a: next(answers))
    answers = iter(["1", "0"])

    menu._manage_configs()

    assert calls
    assert calls[0][-1].endswith("mihomo/reality/reality.yaml")


def test_mihomo_units(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(tmp_path / "systemd"))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(tmp_path / "mihomo"))
    backend = mihomo_mod.MihomoBackend()
    units = backend.write_units(include_ws=True)
    assert len(units) == 4
    text = open(units[0], encoding="utf-8").read()
    assert "User=mihomo" in text
    assert "ExecStartPre=" in text
    assert units[0].endswith("mihomo-reality.service")


def test_restart_active_services_skips_inactive_core(monkeypatch):
    """Под mihomo нельзя перезапускать xray-юниты: restart поднимет их и отнимет порты."""
    from vwn.core import shell
    from vwn.cores import refresh

    calls = []
    monkeypatch.setattr(shell, "run", lambda cmd, **kw: calls.append(cmd))
    monkeypatch.setattr(config, "vwn_conf_get",
                        lambda key: "mihomo" if key == "CORE" else None)

    refresh.restart_active_services()

    assert calls == [["systemctl", "restart", svc] for svc in config.MIHOMO_SERVICES]


def test_cli_recovers_only_when_pending_and_not_service_commands(monkeypatch):
    from click.testing import CliRunner
    from vwn import cli as vcli
    from vwn.cores import switch
    from vwn.modules import cdn

    calls = []
    monkeypatch.setattr(switch, "recover_pending", lambda: calls.append(1))
    monkeypatch.setattr(cdn, "watch", lambda: 0)

    config.vwn_conf_set("CORE_SWITCH_PENDING", "mihomo")
    r = CliRunner().invoke(vcli.cli, ["cdn-watch"])
    assert r.exit_code == 0, r.output
    assert calls == []

    config.vwn_conf_del("CORE_SWITCH_PENDING")
    config.vwn_conf_set("CORE", "xray")
    r = CliRunner().invoke(vcli.cli, ["core", "list"])
    assert r.exit_code == 0, r.output
    assert calls == []

    config.vwn_conf_set("CORE_SWITCH_PENDING", "mihomo")
    r = CliRunner().invoke(vcli.cli, ["core", "list"])
    assert r.exit_code == 0, r.output
    assert calls == [1]


def test_rollback_mihomo(tmp_path, monkeypatch):
    dest = tmp_path / "bin" / "mihomo"
    prev = tmp_path / "bin" / "mihomo.prev"
    prev.mkdir(parents=True)
    (prev / "mihomo.v1.19.32").write_text("old-binary", encoding="utf-8")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text("new-binary", encoding="utf-8")
    version = versions.rollback_mihomo(str(dest))
    assert version == "v1.19.32"
    assert dest.read_text(encoding="utf-8") == "old-binary"
    assert config.vwn_conf_get("MIHOMO_VERSION") == "v1.19.32"


def test_mihomo_renders_empty_users(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "MIHOMO_DIR", str(tmp_path / "mihomo"))
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path / "xray"))
    monkeypatch.setattr(config, "vwn_conf_get", lambda key: None)
    paths = mihomo_mod._render_all(_params(), [])
    reality = open(paths["reality"], encoding="utf-8").read()
    assert "users: []" in reality
    grpc = open(paths["grpc"], encoding="utf-8").read()
    assert "users: []" in grpc


def test_keystore_migrates_legacy_privkey(tmp_path, monkeypatch):
    xray_dir = tmp_path / "xray"
    xray_dir.mkdir()
    legacy = xray_dir / "keys.env"
    legacy.write_text("REALITY_PRIVKEY=legacy-priv-migrated\nSHORT_ID=abcd\n",
                      encoding="utf-8")
    monkeypatch.setattr(config, "XRAY_DIR", str(xray_dir))
    monkeypatch.setattr(config, "KEYSTORE", str(legacy))

    keystore.migrate_from_xray_configs()

    assert config.vwn_conf_get("REALITY_PRIVKEY") == "legacy-priv-migrated"
    assert config.vwn_conf_get("SHORT_ID") == "abcd"
    assert (xray_dir / "keys.env.migrated").is_file()


def test_mihomo_install_backups_real_version_and_rollback(tmp_path, monkeypatch):
    dest = tmp_path / "bin" / "mihomo"
    dest.parent.mkdir(parents=True)
    dest.write_text("#!/bin/sh\necho 'Mihomo Meta v1.19.30 linux arm64'\n",
                    encoding="utf-8")
    dest.chmod(0o755)
    config.vwn_conf_del("MIHOMO_VERSION")

    new_binary = b"new-mihomo-binary"
    payload = gzip.compress(new_binary)
    digest = hashlib.sha256(payload).hexdigest()
    name = versions.asset_name("v1.19.33")
    monkeypatch.setattr(versions, "_release", lambda v: {
        "tag_name": v,
        "assets": [{"name": name, "digest": "sha256:" + digest,
                    "browser_download_url": "https://example.invalid/mihomo.gz"}],
    })

    class Resp:
        def __init__(self, data):
            self._data = data

        def read(self):
            return self._data

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(versions, "urlopen", lambda req, timeout=30: Resp(payload))

    versions.install_mihomo("v1.19.33", dest=str(dest))

    assert config.vwn_conf_get("MIHOMO_VERSION") == "v1.19.33"
    assert dest.read_bytes() == new_binary
    prev_dir = dest.parent / "mihomo.prev"
    assert (prev_dir / "mihomo.v1.19.30").is_file()
    assert not (prev_dir / "mihomo.v1.19.33").exists()

    restored = versions.rollback_mihomo(str(dest))
    assert restored == "v1.19.30"
    assert config.vwn_conf_get("MIHOMO_VERSION") == "v1.19.30"


def test_mihomo_refresh_validates_single_yaml_and_batches_restart(tmp_path, monkeypatch):
    calls = []
    validated = []
    monkeypatch.setattr(mihomo_mod.users_mod, "list_users", lambda: [])
    monkeypatch.setattr(mihomo_mod, "_params_from_conf", lambda users: _params())
    monkeypatch.setattr(mihomo_mod, "_render_nginx", lambda p: calls.append("nginx"))
    monkeypatch.setattr(mihomo_mod.MihomoBackend, "validate",
                        lambda self, path: validated.append(path))
    monkeypatch.setattr(mihomo_mod.shell, "service_active",
                        lambda svc: svc in ("mihomo-reality", "mihomo-xhttp"))
    monkeypatch.setattr(mihomo_mod.shell, "run",
                        lambda cmd, *a, **k: calls.append(list(cmd)))

    mihomo_mod.MihomoBackend().refresh(restart=True)

    # Валидируются все 4 staging-файла до замены рабочих YAML.
    assert len(validated) == 4
    for path in validated:
        assert path.endswith(".tmp")
    for key in ("reality", "grpc", "xhttp", "ws"):
        final = tmp_path / "mihomo" / key / f"{key}.yaml"
        assert final.is_file()
        assert not (final.parent / f".{key}.yaml.tmp").exists()
    assert ["systemctl", "restart", "mihomo-reality", "mihomo-xhttp"] in calls


def test_mihomo_refresh_restart_false_renders_without_reload_or_restart(tmp_path, monkeypatch):
    rendered = []
    calls = []
    monkeypatch.setattr(mihomo_mod.users_mod, "list_users", lambda: [])
    monkeypatch.setattr(mihomo_mod, "_params_from_conf", lambda users: _params())
    monkeypatch.setattr(mihomo_mod, "_render_nginx", lambda p: rendered.append(p))
    monkeypatch.setattr(mihomo_mod.MihomoBackend, "validate", lambda self, path: None)
    monkeypatch.setattr(mihomo_mod.shell, "run",
                        lambda cmd, *a, **k: calls.append(list(cmd)))

    mihomo_mod.MihomoBackend().refresh(restart=False)

    assert len(rendered) == 1
    assert calls == []
    for key in ("reality", "grpc", "xhttp", "ws"):
        assert (tmp_path / "mihomo" / key / f"{key}.yaml").is_file()


def test_mihomo_refresh_validation_failure_keeps_old_yamls(tmp_path, monkeypatch):
    old = {}
    for key in ("reality", "grpc", "xhttp", "ws"):
        path = tmp_path / "mihomo" / key / f"{key}.yaml"
        path.parent.mkdir(parents=True)
        content = f"old: {key}\n".encode("utf-8")
        path.write_bytes(content)
        old[path] = content
    calls = []
    attempts = {"n": 0}

    def bad_validate(self, path):
        attempts["n"] += 1
        if attempts["n"] == 3:
            raise RuntimeError("bad yaml")

    monkeypatch.setattr(mihomo_mod.users_mod, "list_users", lambda: [])
    monkeypatch.setattr(mihomo_mod, "_params_from_conf", lambda users: _params())
    monkeypatch.setattr(mihomo_mod, "_render_nginx", lambda p: calls.append("nginx"))
    monkeypatch.setattr(mihomo_mod.MihomoBackend, "validate", bad_validate)
    monkeypatch.setattr(mihomo_mod.shell, "service_active", lambda svc: True)
    monkeypatch.setattr(mihomo_mod.shell, "run",
                        lambda cmd, *a, **k: calls.append(list(cmd)))

    with pytest.raises(RuntimeError, match="bad yaml"):
        mihomo_mod.MihomoBackend().refresh(restart=True)

    for path, content in old.items():
        assert path.read_bytes() == content
        assert not (path.parent / f".{path.name}.tmp").exists()
    assert calls == []


def test_mihomo_refresh_partial_replace_restores_old_yamls(tmp_path, monkeypatch):
    old = {}
    for key in ("reality", "grpc", "xhttp", "ws"):
        path = tmp_path / "mihomo" / key / f"{key}.yaml"
        path.parent.mkdir(parents=True)
        content = f"old: {key}\n".encode("utf-8")
        path.write_bytes(content)
        old[path] = content

    real_replace = os.replace
    replaced = {"n": 0}

    def flaky_replace(src, dst):
        if str(dst).endswith(".yaml"):
            replaced["n"] += 1
            if replaced["n"] == 2:
                raise OSError("disk full")
        return real_replace(src, dst)

    monkeypatch.setattr(mihomo_mod.users_mod, "list_users", lambda: [])
    monkeypatch.setattr(mihomo_mod, "_params_from_conf", lambda users: _params())
    monkeypatch.setattr(mihomo_mod, "_render_nginx", lambda p: None)
    monkeypatch.setattr(mihomo_mod.MihomoBackend, "validate", lambda self, path: None)
    monkeypatch.setattr(mihomo_mod.shell, "run", lambda cmd, *a, **k: None)
    monkeypatch.setattr(mihomo_mod.os, "replace", flaky_replace)

    with pytest.raises(OSError, match="disk full"):
        mihomo_mod.MihomoBackend().refresh(restart=False)

    for path, content in old.items():
        assert path.read_bytes() == content
        assert not (path.parent / f".{path.name}.tmp").exists()


def test_mihomo_provision_ignores_old_xray_json_and_sets_marker(tmp_path, monkeypatch):
    xdir = tmp_path / "xray"
    xdir.mkdir()
    (xdir / "grpc.json").write_text(json.dumps({
        "inbounds": [{"protocol": "socks", "tag": "socks-warp",
                      "listen": "127.0.0.1", "port": 10808}],
        "outbounds": [], "routing": {"rules": []},
    }), encoding="utf-8")
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(tmp_path / "systemd"))
    validated = []
    monkeypatch.setattr(mihomo_mod, "_render_nginx", lambda p: None)
    monkeypatch.setattr(mihomo_mod.MihomoBackend, "validate",
                        lambda self, path: validated.append(path))

    mihomo_mod.MihomoBackend().provision(_params())

    state = json.loads(config.vwn_conf_get("TUNNELS_STATE"))
    assert state["listeners"] == []
    assert len(validated) == 4
    for key in ("reality", "grpc", "xhttp", "ws"):
        text = (tmp_path / "mihomo" / key / f"{key}.yaml").read_text(encoding="utf-8")
        assert "socks-warp" not in text


def test_legacy_mihomo_refresh_migrates_listeners_once(tmp_path, monkeypatch):
    from vwn.core import tunnel_state

    monkeypatch.setattr(config, "core_name", lambda: "mihomo")
    xdir = tmp_path / "xray"
    xdir.mkdir()
    (xdir / "grpc.json").write_text(json.dumps({
        "inbounds": [{"protocol": "socks", "tag": "socks-warp",
                      "listen": "127.0.0.1", "port": 10808}],
    }), encoding="utf-8")
    config.vwn_conf_set("TUNNELS_STATE", json.dumps(
        {"outbounds": [], "routing": {"rules": []}}))

    monkeypatch.setattr(mihomo_mod.users_mod, "list_users", lambda: [])
    monkeypatch.setattr(mihomo_mod, "_params_from_conf", lambda users: _params())
    monkeypatch.setattr(mihomo_mod, "_render_nginx", lambda p: None)
    monkeypatch.setattr(mihomo_mod.MihomoBackend, "validate", lambda self, path: None)

    mihomo_mod.MihomoBackend().refresh(restart=False)

    assert tunnel_state.load()["listeners"] == [{
        "tag": "socks-warp", "protocol": "socks",
        "listen": "127.0.0.1", "port": 10808,
    }]
    rendered = "".join(
        (tmp_path / "mihomo" / key / f"{key}.yaml").read_text(encoding="utf-8")
        for key in ("reality", "grpc", "xhttp", "ws"))
    assert rendered.count("socks-warp") == 1
    # Маркер блокирует повторную миграцию, даже если позже появился Xray-JSON.
    (xdir / "ws.json").write_text(json.dumps({
        "inbounds": [{"protocol": "socks", "tag": "socks-warp",
                      "listen": "127.0.0.1", "port": 10809}],
    }), encoding="utf-8")
    assert tunnel_state.migrate_listeners_from_xray() is False


def test_mihomo_enable_protocol_releases_443_before_start(monkeypatch):
    events = []
    monkeypatch.setattr("vwn.modules.xray._del_disabled", lambda proto: None)
    monkeypatch.setattr(mihomo_mod.MihomoBackend, "rebuild",
                        lambda self, refresh_ip=False: events.append("rebuild"))
    monkeypatch.setattr(mihomo_mod.shell, "run",
                        lambda cmd, *a, **k: events.append(tuple(cmd)) or None)
    monkeypatch.setattr(mihomo_mod.shell, "service_active", lambda svc: True)
    monkeypatch.setattr(mihomo_mod, "_service_enabled", lambda svc: False)

    mihomo_mod.MihomoBackend().enable_protocol("reality")

    assert events[0] == "rebuild"
    assert events.index(("nginx", "-t")) < events.index(
        ("systemctl", "reload", "nginx"))
    assert events.index(("systemctl", "reload", "nginx")) < events.index(
        ("systemctl", "daemon-reload"))
    assert events.index(("systemctl", "daemon-reload")) < events.index(
        ("systemctl", "start", "mihomo-reality"))
    assert ("systemctl", "enable", "mihomo-reality") in events


def test_mihomo_enable_protocol_raises_when_service_inactive(monkeypatch):
    monkeypatch.setattr("vwn.modules.xray._del_disabled", lambda proto: None)
    monkeypatch.setattr(mihomo_mod.MihomoBackend, "rebuild",
                        lambda self, refresh_ip=False: None)
    monkeypatch.setattr(mihomo_mod.shell, "run", lambda cmd, *a, **k: None)
    monkeypatch.setattr(mihomo_mod.shell, "service_active", lambda svc: False)

    with pytest.raises(RuntimeError, match="mihomo-reality"):
        mihomo_mod.MihomoBackend().enable_protocol("reality")


def test_mihomo_install_fresh_does_not_call_latest(tmp_path, monkeypatch):
    from vwn.cores import versions

    installed = []
    monkeypatch.setattr(versions, "latest_version",
                        lambda: (_ for _ in ()).throw(
                            AssertionError("latest called")))
    monkeypatch.setattr(versions, "install_mihomo",
                        lambda v: installed.append(v) or "v")
    monkeypatch.setattr(mihomo_mod.shell, "run", lambda *a, **k: None)
    monkeypatch.setattr("vwn.core.system._install_geo_databases", lambda: None)

    mihomo_mod.MihomoBackend().install()
    mihomo_mod.MihomoBackend().install("v1.2.3")

    assert installed == [None, "v1.2.3"]


def test_mihomo_install_latest_resolves_and_wraps_network_error(monkeypatch):
    from vwn.cores import versions

    installed = []
    monkeypatch.setattr(versions, "latest_version", lambda: "v9.9.9")
    monkeypatch.setattr(versions, "install_mihomo",
                        lambda v: installed.append(v) or v)
    monkeypatch.setattr(mihomo_mod.shell, "run", lambda *a, **k: None)
    monkeypatch.setattr("vwn.core.system._install_geo_databases", lambda: None)

    mihomo_mod.MihomoBackend().install(latest=True)
    assert installed == ["v9.9.9"]

    def fail():
        raise OSError("network down")

    monkeypatch.setattr(versions, "latest_version", fail)
    with pytest.raises(RuntimeError, match="network down"):
        mihomo_mod.MihomoBackend().install(latest=True)


def test_cli_core_update_mihomo_latest_and_single_restart(monkeypatch):
    from click.testing import CliRunner
    from vwn import cli as vcli

    class Backend:
        name = "mihomo"

        def __init__(self):
            self.installs = []
            self.restarts = 0

        def install(self, version=None, latest=False):
            self.installs.append((version, latest))

        def restart_services(self):
            self.restarts += 1

    backend = Backend()
    monkeypatch.setattr(registry, "get_core", lambda *a, **k: backend)

    r = CliRunner().invoke(vcli.cli, ["core", "update"])
    assert r.exit_code == 0, r.output
    assert backend.installs == [(None, True)]
    assert backend.restarts == 1

    r = CliRunner().invoke(vcli.cli, ["core", "update", "--version", "v1.2.3"])
    assert r.exit_code == 0, r.output
    assert backend.installs[-1] == ("v1.2.3", False)
    assert backend.restarts == 2


def test_cli_core_update_latest_network_error_is_click_exception(monkeypatch):
    from click.testing import CliRunner
    from vwn import cli as vcli
    from vwn.cores import versions

    monkeypatch.setattr(registry, "get_core",
                        lambda *a, **k: mihomo_mod.MihomoBackend())
    monkeypatch.setattr(versions, "latest_version",
                        lambda: (_ for _ in ()).throw(OSError("network down")))

    r = CliRunner().invoke(vcli.cli, ["core", "update"])
    assert r.exit_code != 0
    assert "network down" in r.output


def test_mihomo_provision_rejects_empty_decryption():
    from dataclasses import replace

    params = replace(_params(), decryption="", vless_encryption=True)
    with pytest.raises(RuntimeError, match="decryption"):
        mihomo_mod.MihomoBackend().provision(params)


def test_mihomo_install_latest_existing_bin_saves_prev(tmp_path, monkeypatch):
    from vwn.cores import versions

    dest = tmp_path / "bin" / "mihomo"
    dest.parent.mkdir(parents=True)
    dest.write_text("#!/bin/sh\necho 'Mihomo Meta v1.19.30 linux arm64'\n",
                    encoding="utf-8")
    dest.chmod(0o755)
    payload = gzip.compress(b"new")
    digest = hashlib.sha256(payload).hexdigest()
    name = versions.asset_name("v1.19.33")
    monkeypatch.setattr(versions, "_release", lambda v: {
        "tag_name": v,
        "assets": [{"name": name, "digest": "sha256:" + digest,
                    "browser_download_url": "https://example.invalid/mihomo.gz"}],
    })

    class Resp:
        def __init__(self, data):
            self._data = data

        def read(self):
            return self._data

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(versions, "urlopen",
                        lambda req, timeout=30: Resp(payload))
    monkeypatch.setattr(versions, "latest_version", lambda: "v1.19.33")
    monkeypatch.setattr(mihomo_mod.shell, "run", lambda *a, **k: None)
    monkeypatch.setattr("vwn.core.system._install_geo_databases", lambda: None)
    monkeypatch.setattr(config, "MIHOMO_BIN", str(dest))

    mihomo_mod.MihomoBackend().install(latest=True)

    assert config.vwn_conf_get("MIHOMO_VERSION") == "v1.19.33"
    assert dest.read_bytes() == b"new"


def test_xray_backend_protocol_methods(monkeypatch):
    from vwn.cores.xray_backend import XrayBackend
    from vwn.modules import xray as xray_mod
    from vwn.cores import refresh

    calls = []
    monkeypatch.setattr(xray_mod, "disable_reality", lambda: calls.append("d-reality"))
    monkeypatch.setattr(xray_mod, "enable_reality", lambda: calls.append("e-reality"))
    monkeypatch.setattr(xray_mod, "_toggle_protocol",
                        lambda proto, on: calls.append(f"{proto}:{on}"))
    monkeypatch.setattr(xray_mod, "rebuild_configs",
                        lambda refresh_ip=False: calls.append("rebuild"))
    monkeypatch.setattr(refresh, "restart_active_services",
                        lambda: calls.append("restart"))
    b = XrayBackend()
    b.disable_protocol("reality")
    b.enable_protocol("grpc")
    b.disable_protocol("xhttp")
    b.refresh(restart=True)
    assert calls == ["d-reality", "grpc:True", "xhttp:False", "rebuild", "restart"]
    import pytest
    with pytest.raises(ValueError):
        b.enable_protocol("bogus")


# ── Task 1.6c: один рестарт под mihomo ─────────────────────────────

def test_cli_rebuild_mihomo_does_not_restart_core_twice(monkeypatch):
    import subprocess
    from click.testing import CliRunner
    from vwn import cli as vcli
    from vwn.cores import registry

    calls = []

    class Backend:
        name = "mihomo"

        def rebuild(self, refresh_ip=False):
            calls.append(("rebuild", refresh_ip))

    monkeypatch.setattr(registry, "get_core", lambda *a, **k: Backend())
    monkeypatch.setattr(
        registry, "active_services",
        lambda b: (_ for _ in ()).throw(AssertionError("active_services")))
    monkeypatch.setattr(
        subprocess, "run",
        lambda cmd, *a, **k: calls.append(("cmd", tuple(cmd))))
    from vwn.core import config

    monkeypatch.setattr(config, "NGINX_SERVICE", "nginx")

    r = CliRunner().invoke(vcli.cli, ["rebuild"])
    assert r.exit_code == 0, r.output
    assert ("rebuild", True) in calls
    cmds = [c[1] for c in calls if c[0] == "cmd"]
    assert ("nginx", "-t") in cmds
    assert ("systemctl", "reload", "nginx") in cmds
    assert not any(c[:2] == ("systemctl", "restart") for c in cmds)
    assert not any("mihomo-" in " ".join(c) for c in cmds)


def test_cli_rebuild_xray_still_restarts_active_services(monkeypatch):
    import subprocess
    from click.testing import CliRunner
    from vwn import cli as vcli
    from vwn.cores import registry
    from vwn.core import config

    calls = []

    class Backend:
        name = "xray"

        def rebuild(self, refresh_ip=False):
            calls.append(("rebuild", refresh_ip))

    monkeypatch.setattr(registry, "get_core", lambda *a, **k: Backend())
    monkeypatch.setattr(registry, "active_services",
                        lambda b: ("xray-reality",))
    monkeypatch.setattr(
        subprocess, "run",
        lambda cmd, *a, **k: calls.append(("cmd", tuple(cmd))))
    monkeypatch.setattr(config, "NGINX_SERVICE", "nginx")

    r = CliRunner().invoke(vcli.cli, ["rebuild"])
    assert r.exit_code == 0, r.output
    cmds = [c[1] for c in calls if c[0] == "cmd"]
    assert ("systemctl", "restart", "xray-reality") in cmds
    assert ("systemctl", "restart", "nginx") in cmds


def test_vless_encryption_single_restart_under_mihomo(monkeypatch):
    from vwn.core import config
    from vwn.cores import refresh, registry
    from vwn.modules import xray

    xdir = config.XRAY_DIR
    import os
    os.makedirs(xdir, exist_ok=True)
    events = []

    class Backend:
        def __init__(self, name):
            self.name = name
            self.rebuilds = 0

        def rebuild(self, refresh_ip=False):
            self.rebuilds += 1

    monkeypatch.setattr(xray, "resolve_vless_policy", lambda **k: "dec")
    monkeypatch.setattr(refresh, "restart_active_services",
                        lambda: events.append("restart"))

    mihomo = Backend("mihomo")
    monkeypatch.setattr(registry, "get_core", lambda: mihomo)
    xray.enable_vless_encryption()
    assert mihomo.rebuilds == 1
    assert events == []

    xray_backend = Backend("xray")
    monkeypatch.setattr(registry, "get_core", lambda: xray_backend)
    events.clear()
    xray.disable_vless_encryption()
    assert xray_backend.rebuilds == 1
    assert events == ["restart"]


# ── Tasks 2.2/2.3: mihomo пути и DOMAIN ────────────────────────────

@pytest.mark.parametrize("bad", ["/", "/sub/x", "/a//b", "/a b", "/ws"])
def test_mihomo_provision_rejects_bad_public_path(monkeypatch, tmp_path, bad):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path / "xray"))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(tmp_path / "mihomo"))
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(tmp_path / "systemd"))
    params = ProvisionParams(**{**_params().__dict__, "xhttp_path": bad})
    with pytest.raises(ValueError):
        mihomo_mod.MihomoBackend().provision(params)


def test_mihomo_render_nginx_legacy_invalid_paths_fallback(tmp_path, monkeypatch):
    from vwn.modules import sub as sub_mod
    captured = {}
    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF", str(tmp_path / "nginx.conf"))
    monkeypatch.setattr(sub_mod, "get_disabled_protocols", lambda: set())
    monkeypatch.setattr("vwn.core.system._write_nginx_main_conf", lambda: None)
    monkeypatch.setattr(
        "vwn.modules.xray.write_nginx_loopback_config",
        lambda tpl, out, **kw: captured.update(kw),
    )
    params = ProvisionParams(**{**_params().__dict__,
                                "xhttp_path": "/", "ws_path": "/",
                                "reality_xhttp_path": "/"})
    mihomo_mod._render_nginx(params)
    assert captured["XHTTP_PATH"] == "/xhttp"
    assert captured["WS_PATH"] == "/ws"


def test_mihomo_params_from_conf_legacy_invalid_domain_falls_back(
        tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path / "xray"))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(tmp_path / "mihomo"))
    for key, value in (
        ("DOMAIN", "bad domain\n"),
        ("STUB_URL", "https://example.com/"),
        ("UUID", "u-1"),
        ("GRPC_SERVICE", "svc"),
        ("XHTTP_PATH", "/xhttp"),
        ("SHORT_ID", "abcd"),
    ):
        config.vwn_conf_set(key, value)
    monkeypatch.setattr(keystore, "reality_private_key", lambda: "priv")
    monkeypatch.setattr(keystore, "vless_decryption", lambda: "none")
    params = mihomo_mod._params_from_conf([])
    assert params.domain == "example.com"
    assert config.vwn_conf_get("DOMAIN") == "example.com"


def test_xray_and_mihomo_units_have_mode_0644(tmp_path, monkeypatch):
    from vwn.modules import xray

    monkeypatch.setattr(config, "SYSTEMD_DIR", str(tmp_path / "systemd"))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(tmp_path / "mihomo"))
    m_units = mihomo_mod.MihomoBackend().write_units(include_ws=True)
    x_units = xray.write_xray_units(
        units_dir=str(tmp_path / "systemd"),
        xray_bin="/usr/local/bin/xray",
        config_dir=str(tmp_path / "xray"),
        include_ws=True, disabled=set())
    assert m_units and x_units
    for p in m_units + x_units:
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o644, p


def test_write_nginx_loopback_config_and_restore_modes(tmp_path, monkeypatch):
    from vwn.core import system
    from vwn.modules import xray

    tpl = tmp_path / "tpl.conf"
    tpl.write_text("server { listen __NGINX_LOOPBACK_PORT__; "
                   "server_name __DOMAIN__; }\n", encoding="utf-8")
    out = tmp_path / "xray.conf"
    monkeypatch.setattr(system, "local_resolver_active", lambda: False)
    xray.write_nginx_loopback_config(
        str(tpl), str(out), NGINX_LOOPBACK_PORT="8443", DOMAIN="example.com")
    assert stat.S_IMODE(out.stat().st_mode) == 0o644
    assert "8443" in out.read_text(encoding="utf-8")

    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF", str(out))
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: None)
    xray._restore_nginx_conf("restored-conf")
    assert out.read_text(encoding="utf-8") == "restored-conf"
    assert stat.S_IMODE(out.stat().st_mode) == 0o644

    def fail_replace(src, dst):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as m:
        m.setattr(xray.os, "replace", fail_replace)
        xray._restore_nginx_conf("should-not-appear")
    assert out.read_text(encoding="utf-8") == "restored-conf"


def test_switch_guard_unit_and_restore_nginx_modes(tmp_path, monkeypatch):
    from vwn.cores import switch

    monkeypatch.setattr(config, "SYSTEMD_DIR", str(tmp_path / "systemd"))
    monkeypatch.setattr(switch.os, "geteuid", lambda: 0)
    monkeypatch.setattr(switch.shell, "run", lambda *a, **k: None)
    switch.ensure_guard_unit()
    unit = tmp_path / "systemd" / "vwn-core-guard.service"
    assert unit.is_file()
    assert stat.S_IMODE(unit.stat().st_mode) == 0o644

    nginx_conf = tmp_path / "xray.conf"
    nginx_conf.write_text("old", encoding="utf-8")
    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF", str(nginx_conf))
    switch._restore_nginx_conf("restored-nginx")
    assert nginx_conf.read_text(encoding="utf-8") == "restored-nginx"
    assert stat.S_IMODE(nginx_conf.stat().st_mode) == 0o644

    def fail_replace(src, dst):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as m:
        m.setattr(switch.os, "replace", fail_replace)
        switch._restore_nginx_conf("broken")
    assert nginx_conf.read_text(encoding="utf-8") == "restored-nginx"


# ── Task 3.9: core rollback/update, vwn update ─────────────────────

def test_cli_core_rollback_xray_stops_services_atomically_and_restarts(
        tmp_path, monkeypatch):
    import shutil as shutil_mod
    import subprocess
    from click.testing import CliRunner
    from vwn import cli as vcli
    from vwn.core import shell

    binary = tmp_path / "xray"
    old = tmp_path / "xray.old"
    binary.write_text("new-binary", encoding="utf-8")
    old.write_text("old-binary", encoding="utf-8")
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))

    class Backend:
        name = "xray"
        bin = str(binary)

    monkeypatch.setattr(registry, "get_core", lambda *a, **k: Backend())
    monkeypatch.setattr(registry, "active_services", lambda *a, **k: (
        "xray-reality", "xray-grpc"))
    monkeypatch.setattr(shell, "service_active",
                        lambda svc: svc == "xray-reality")
    events = []
    at_stop = []

    def fake_run(cmd, *a, **kw):
        events.append(list(cmd))
        if list(cmd[:2]) == ["systemctl", "stop"]:
            at_stop.append(binary.read_text(encoding="utf-8"))

        class R:
            returncode = 0
            stdout = ""
            stderr = ""
        return R()

    monkeypatch.setattr(shell, "run", fake_run)
    monkeypatch.setattr(shutil_mod, "copy2",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("copy2 used")))

    class VR:
        stdout = "Xray 26.10.31 (Xray, Penetrates Everything.)"
        stderr = ""

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: VR())

    r = CliRunner().invoke(vcli.cli, ["core", "rollback"])
    assert r.exit_code == 0, r.output
    assert at_stop == ["new-binary"]
    assert binary.read_text(encoding="utf-8") == "old-binary"
    assert stat.S_IMODE(binary.stat().st_mode) == 0o755
    assert config.vwn_conf_get("XRAY_VERSION") == "26.10.31"
    assert ["systemctl", "stop", "xray-reality"] in events
    assert ["systemctl", "start", "xray-reality"] in events
    assert ["systemctl", "stop", "xray-grpc"] not in events
    assert ["systemctl", "start", "xray-grpc"] not in events


def test_cli_core_rollback_mihomo_atomic_and_restarts(tmp_path, monkeypatch):
    import shutil as shutil_mod
    from click.testing import CliRunner
    from vwn import cli as vcli
    from vwn.core import shell

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    binary = bin_dir / "mihomo"
    binary.write_text("new-mihomo", encoding="utf-8")
    prev = bin_dir / "mihomo.prev"
    prev.mkdir()
    (prev / "mihomo.v1.19.32").write_text("old-mihomo", encoding="utf-8")
    monkeypatch.setattr(config, "MIHOMO_BIN", str(binary))
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))

    class Backend:
        name = "mihomo"

    monkeypatch.setattr(registry, "get_core", lambda *a, **k: Backend())
    monkeypatch.setattr(registry, "active_services",
                        lambda *a, **k: ("mihomo-reality", "mihomo-grpc"))
    monkeypatch.setattr(shell, "service_active",
                        lambda svc: svc == "mihomo-reality")
    events = []
    at_stop = []

    def fake_run(cmd, *a, **kw):
        events.append(list(cmd))
        if list(cmd[:2]) == ["systemctl", "stop"]:
            at_stop.append(binary.read_text(encoding="utf-8"))

        class R:
            returncode = 0
            stdout = ""
            stderr = ""
        return R()

    monkeypatch.setattr(shell, "run", fake_run)
    monkeypatch.setattr(shutil_mod, "copy2",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("copy2 used")))

    r = CliRunner().invoke(vcli.cli, ["core", "rollback"])
    assert r.exit_code == 0, r.output
    assert at_stop == ["new-mihomo"]
    assert binary.read_text(encoding="utf-8") == "old-mihomo"
    assert config.vwn_conf_get("MIHOMO_VERSION") == "v1.19.32"
    assert ["systemctl", "start", "mihomo-reality"] in events
    assert ["systemctl", "stop", "mihomo-grpc"] not in events


@pytest.mark.parametrize("exc", [RuntimeError("no prev"), OSError("disk")])
def test_cli_core_rollback_errors_are_click_exceptions(
        tmp_path, monkeypatch, exc):
    from click.testing import CliRunner
    from vwn import cli as vcli

    class Backend:
        name = "mihomo"

    monkeypatch.setattr(registry, "get_core", lambda *a, **k: Backend())
    monkeypatch.setattr(registry, "active_services", lambda *a, **k: ())
    monkeypatch.setattr(versions, "rollback_mihomo",
                        lambda *a, **k: (_ for _ in ()).throw(exc))
    r = CliRunner().invoke(vcli.cli, ["core", "rollback"])
    assert r.exit_code != 0
    assert str(exc) in r.output
    assert "Traceback" not in r.output


@pytest.mark.parametrize("args", [
    ["core", "update", "--check"],
    ["update-mihomo", "--check"],
])
def test_cli_update_check_network_error_is_click_exception(monkeypatch, args):
    from click.testing import CliRunner
    from vwn import cli as vcli

    monkeypatch.setattr(registry, "get_core",
                        lambda *a, **k: mihomo_mod.MihomoBackend())
    monkeypatch.setattr(versions, "current_version", lambda: "v0")
    monkeypatch.setattr(versions, "latest_version",
                        lambda: (_ for _ in ()).throw(OSError("network down")))
    r = CliRunner().invoke(vcli.cli, args)
    assert r.exit_code != 0
    assert "network down" in r.output
    assert "Traceback" not in r.output


class _UpdateResp:
    def __init__(self, data):
        self._data = data
        self._pos = 0

    def read(self, n=-1):
        if n is None or n < 0:
            chunk = self._data[self._pos:]
            self._pos = len(self._data)
        else:
            chunk = self._data[self._pos:self._pos + n]
            self._pos += len(chunk)
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _update_zip_bytes(include_wheel=True):
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        if include_wheel:
            zf.writestr("vwnpy-0.2.0-py3-none-any.whl", b"wheel")
        else:
            zf.writestr("README.txt", b"no wheel")
    return buf.getvalue()


def test_cli_update_downloads_release_wheel_and_installs(monkeypatch):
    import subprocess
    import urllib.request
    from types import SimpleNamespace
    from click.testing import CliRunner
    from vwn import cli as vcli

    seen = {}

    def fake_urlopen(url, timeout=None):
        seen["url"] = url
        seen["timeout"] = timeout
        return _UpdateResp(_update_zip_bytes())

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        return SimpleNamespace(returncode=0, stdout="0\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    r = CliRunner().invoke(vcli.cli, ["update"])
    assert r.exit_code == 0, r.output
    assert "releases/latest/download/vwnpy-wheel.zip" in seen["url"]
    assert seen["timeout"] == 60
    assert calls and calls[0][1:4] == ["-m", "pip", "install"]
    assert any(str(arg).endswith(".whl") for arg in calls[0])
    assert "Готово" in r.output


def test_cli_update_download_error_is_click_exception(monkeypatch):
    import urllib.request
    from click.testing import CliRunner
    from vwn import cli as vcli

    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **k: (_ for _ in ()).throw(TimeoutError("timed out")))
    r = CliRunner().invoke(vcli.cli, ["update"])
    assert r.exit_code != 0
    assert "Ошибка скачивания" in r.output
    assert "Traceback" not in r.output


def test_cli_update_bad_zip_is_click_exception(monkeypatch):
    import urllib.request
    from click.testing import CliRunner
    from vwn import cli as vcli

    monkeypatch.setattr(urllib.request, "urlopen",
                        lambda *a, **k: _UpdateResp(b"not-a-zip"))
    r = CliRunner().invoke(vcli.cli, ["update"])
    assert r.exit_code != 0
    assert "Ошибка архива" in r.output
    assert "Traceback" not in r.output


def test_cli_update_missing_wheel_is_click_exception(monkeypatch):
    import urllib.request
    from click.testing import CliRunner
    from vwn import cli as vcli

    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **k: _UpdateResp(_update_zip_bytes(False)))
    r = CliRunner().invoke(vcli.cli, ["update"])
    assert r.exit_code != 0
    assert "wheel не найден" in r.output


def test_cli_update_pip_failure_is_click_exception(monkeypatch):
    import subprocess
    import urllib.request
    from types import SimpleNamespace
    from click.testing import CliRunner
    from vwn import cli as vcli

    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **k: _UpdateResp(_update_zip_bytes()))
    monkeypatch.setattr(
        subprocess, "run",
        lambda *a, **k: SimpleNamespace(
            returncode=1, stdout="", stderr="pip boom"))
    r = CliRunner().invoke(vcli.cli, ["update"])
    assert r.exit_code != 0
    assert "pip boom" in r.output
    assert "Traceback" not in r.output


def test_mihomo_restore_file_chowns_group_with_explicit_mode(
        tmp_path, monkeypatch):
    import grp
    from types import SimpleNamespace

    mdir = tmp_path / "mihomo"
    monkeypatch.setattr(config, "MIHOMO_DIR", str(mdir))
    monkeypatch.setattr(grp, "getgrnam",
                        lambda name: SimpleNamespace(gr_gid=2222)
                        if name == "mihomo"
                        else (_ for _ in ()).throw(KeyError(name)))
    chowns = []
    monkeypatch.setattr(mihomo_mod.os, "fchown",
                        lambda fd, uid, gid: chowns.append((uid, gid)))
    path = mdir / "reality" / "reality.yaml"
    mihomo_mod._restore_file_snapshot(
        str(path), (b"log-level: silent\n", 0o640))

    assert chowns == [(-1, 2222)]
    assert stat.S_IMODE(path.stat().st_mode) == 0o640


def test_mihomo_protocol_transaction_restores_enabled_inactive(
        tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(tmp_path / "systemd"))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(tmp_path / "mihomo"))
    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF",
                        str(tmp_path / "xray.conf"))
    monkeypatch.setattr(config, "NGINX_MAIN_CONF",
                        str(tmp_path / "nginx.conf"))
    monkeypatch.setattr(config, "vwn_conf_get", lambda key: None)
    monkeypatch.setattr(mihomo_mod, "_service_enabled", lambda svc: True)
    monkeypatch.setattr(mihomo_mod.shell, "service_active", lambda svc: False)
    calls = []
    monkeypatch.setattr(mihomo_mod.shell, "run",
                        lambda cmd, *a, **k: calls.append(list(cmd)))

    with pytest.raises(RuntimeError, match="boom"):
        with mihomo_mod._protocol_transaction():
            raise RuntimeError("boom")

    cmds = [c for c in calls if c and c[0] == "systemctl"]
    for svc in config.MIHOMO_SERVICES:
        assert ["systemctl", "enable", svc] in cmds
        assert ["systemctl", "disable", svc] not in cmds
        assert ["systemctl", "stop", svc] in cmds


def test_mihomo_protocol_transaction_restores_subscriptions(tmp_path, monkeypatch):
    from vwn.modules import sub as sub_mod

    monkeypatch.setattr(config, "SYSTEMD_DIR", str(tmp_path / "systemd"))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(tmp_path / "mihomo"))
    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF", str(tmp_path / "xray.conf"))
    monkeypatch.setattr(config, "NGINX_MAIN_CONF", str(tmp_path / "nginx.conf"))
    subdir = tmp_path / "sub"
    subdir.mkdir()
    (subdir / "old.txt").write_text("old")
    monkeypatch.setattr(sub_mod, "SUB_DIR", str(subdir))
    monkeypatch.setattr(config, "vwn_conf_get", lambda key: None)
    monkeypatch.setattr(mihomo_mod, "_service_enabled", lambda svc: False)
    monkeypatch.setattr(mihomo_mod.shell, "service_active", lambda svc: False)
    monkeypatch.setattr(mihomo_mod.shell, "run", lambda *a, **k: None)

    with pytest.raises(RuntimeError, match="boom"):
        with mihomo_mod._protocol_transaction():
            (subdir / "old.txt").write_text("changed")
            (subdir / "new.txt").write_text("new")
            raise RuntimeError("boom")

    assert (subdir / "old.txt").read_text() == "old"
    assert not (subdir / "new.txt").exists()
