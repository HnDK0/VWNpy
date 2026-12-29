"""Tests for warp module."""

import json
import os
import stat
import subprocess

import pytest

from vwn.core import config
from vwn.modules import warp


class _R:
    returncode = 0
    stdout = ""
    stderr = ""


def test_check_ip_direct_only(monkeypatch):
    monkeypatch.setattr(warp.config, "vwn_conf_get", lambda k: "")

    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        r = _R()
        if "api.ipify.org" in str(cmd) and "socks5" not in str(cmd) and "-x" not in str(cmd):
            r.stdout = "1.2.3.4\n"
        return r

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = warp.check_ip()

    assert result["direct"] == "1.2.3.4"
    assert result["warp"] == ""
    assert result["country"] == ""


def test_check_ip_native(monkeypatch):
    monkeypatch.setattr(warp.config, "vwn_conf_get", lambda k: "native")

    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        r = _R()
        s = " ".join(str(c) for c in cmd) if isinstance(cmd, list) else str(cmd)
        if "api.ipify.org" in s and "--socks5" not in s:
            r.stdout = "1.2.3.4\n"
        if "--socks5-hostname" in s and "127.0.0.1:10808" in s:
            r.stdout = "100.100.1.1\n"
        if "mmdblookup" in s:
            r.stdout = '  { "country": { "iso_code": "DE" <packets> } }\n'
        return r

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = warp.check_ip()

    assert result["direct"] == "1.2.3.4"
    assert result["warp"] == "100.100.1.1"
    assert result["country"] == "DE"


# ── Bug 3: _add_routing_rule_if_missing не удаляет socks-warp rule ─

def test_add_routing_preserves_socks_warp(monkeypatch, tmp_path):
    """_add_routing_rule_if_missing() не должен удалять socks-warp routing rule."""
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    cfg = {"routing": {"rules": [
        {"type": "field", "inboundTag": ["socks-warp"], "outboundTag": "warp-native"},
    ]}, "outbounds": [{"tag": "warp-native", "protocol": "wireguard"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)

    warp._add_routing_rule_if_missing("warp-native", "Global")

    with open(p) as f:
        result = json.load(f)
    rules = result["routing"]["rules"]
    socks_rules = [r for r in rules if r.get("inboundTag") == ["socks-warp"]]
    assert len(socks_rules) == 1, "socks-warp rule must survive _add_routing_rule_if_missing"
    assert socks_rules[0]["outboundTag"] == "warp-native"


def test_remove_outbound_without_routing(monkeypatch, tmp_path):
    from vwn.cores import refresh
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(refresh, "after_xray_config_change", lambda: None)
    cfg = {"outbounds": [{"tag": "warp-native", "protocol": "wireguard"}]}
    p = tmp_path / "grpc.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")

    warp._remove_outbound("native")

    result = json.loads(p.read_text(encoding="utf-8"))
    assert result["outbounds"] == []
    assert result["routing"]["rules"] == []


def test_add_routing_correct_position(monkeypatch, tmp_path):
    """Global rule должен быть перед catch-all, после dns/block."""
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    cfg = {"routing": {"rules": [
        {"type": "field", "ip": ["127.0.0.53"], "outboundTag": "dns-out"},
        {"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block"},
        {"type": "field", "port": "0-65535", "outboundTag": "free"},
    ]}, "outbounds": []}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)

    warp._add_routing_rule_if_missing("warp-native", "Global")

    with open(p) as f:
        result = json.load(f)
    rules = result["routing"]["rules"]
    tags = [r.get("outboundTag") for r in rules]
    assert tags.index("warp-native") > tags.index("dns-out"), \
        "warp must be after dns-out"
    assert tags.index("warp-native") < tags.index("free"), \
        "warp must be before catch-all free"


def test_mihomo_warp_socks_listener_added_replaced_and_removed(tmp_path, monkeypatch):
    from vwn.core import tunnel_state
    from vwn.cores import mihomo_tunnels, refresh

    monkeypatch.setattr(config, "core_name", lambda: "mihomo")
    monkeypatch.setattr(refresh, "after_xray_config_change",
                        lambda: tunnel_state.sync())
    warp._apply_native_outbound("priv", "172.16.0.2", "127.0.0.1:2408")
    listeners = mihomo_tunnels.listeners()
    assert len(listeners) == 1
    assert listeners[0]["name"] == "socks-warp"
    assert listeners[0]["port"] == 10808

    warp._apply_amnezia_outbound()
    listeners = mihomo_tunnels.listeners()
    assert len(listeners) == 1
    assert listeners[0]["port"] == 10809

    warp._remove_outbound("native")
    assert mihomo_tunnels.listeners() == []
    raw = config.vwn_conf_get("TUNNELS_STATE")
    assert '"inbounds"' not in raw
    assert '"listeners":[]' in raw


def test_warp_native_uses_active_grpc_when_reality_disabled(tmp_path, monkeypatch):
    from vwn.cores import refresh

    xdir = tmp_path / "xray"
    xdir.mkdir()
    grpc = xdir / "grpc.json"
    grpc.write_text(json.dumps({
        "inbounds": [], "outbounds": [],
        "routing": {"rules": [{"type": "field", "port": "0-65535",
                               "outboundTag": "free"}]},
    }), encoding="utf-8")
    disabled = xdir / "xray-reality.json.disabled"
    disabled_cfg = {"inbounds": [{"protocol": "vless", "tag": "reality-in",
                                  "port": 443}],
                    "outbounds": []}
    disabled.write_text(json.dumps(disabled_cfg), encoding="utf-8")
    monkeypatch.setattr(refresh, "after_xray_config_change", lambda: None)

    warp._apply_native_outbound("priv", "172.16.0.2", "127.0.0.1:2408")

    result = json.loads(grpc.read_text(encoding="utf-8"))
    socks = [i for i in result["inbounds"] if i.get("tag") == "socks-warp"]
    assert len(socks) == 1
    assert socks[0]["port"] == 10808
    assert any(o.get("tag") == "warp-native" for o in result["outbounds"])
    assert json.loads(disabled.read_text(encoding="utf-8")) == disabled_cfg


# ── Task 1.6d: WARP_STOPPED и переходы stop/start/remove/install ───

def _warp_xray_env(tmp_path, monkeypatch):
    from vwn.cores import refresh

    xdir = tmp_path / "xray"
    xdir.mkdir(exist_ok=True)
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    monkeypatch.setattr(refresh, "restart_active_services", lambda: None)
    keys = tmp_path / "warp-keys.env"
    keys.write_text("WARP_PRIVATE_KEY=priv\nWARP_IPV4=172.16.0.2\n",
                    encoding="utf-8")
    monkeypatch.setattr(warp, "WARP_KEYS_FILE", str(keys))
    cfg = {
        "inbounds": [],
        "outbounds": [
            {"tag": "warp-native", "protocol": "wireguard"},
            {"tag": "free", "protocol": "freedom"},
        ],
        "routing": {"rules": [
            {"type": "field", "port": "0-65535", "outboundTag": "warp-native"},
            {"type": "field", "port": "0-65535", "outboundTag": "free"},
        ]},
    }
    (xdir / "grpc.json").write_text(json.dumps(cfg), encoding="utf-8")
    config.vwn_conf_set("WARP_METHOD", "native")
    config.vwn_conf_set("WARP_ENDPOINT", "127.0.0.1:2408")
    config.vwn_conf_set("WARP_TUNNEL_MODE", "Global")
    return xdir


def test_warp_stop_sets_flag_blocks_reapply_and_start_restores(tmp_path, monkeypatch):
    xdir = _warp_xray_env(tmp_path, monkeypatch)

    warp.stop()

    assert config.vwn_conf_get("WARP_STOPPED") == "1"
    st = warp.status()
    assert st["stopped"] is True and st["active"] is False
    res = json.loads((xdir / "grpc.json").read_text(encoding="utf-8"))
    assert not any(o.get("tag") == "warp-native" for o in res["outbounds"])
    assert not any(r.get("outboundTag") == "warp-native"
                   for r in res["routing"]["rules"])

    warp.reapply_warp()
    res = json.loads((xdir / "grpc.json").read_text(encoding="utf-8"))
    assert not any(o.get("tag") == "warp-native" for o in res["outbounds"])
    assert not any(r.get("outboundTag") == "warp-native"
                   for r in res["routing"]["rules"])
    assert config.vwn_conf_get("WARP_STOPPED") == "1"

    warp.start()

    assert config.vwn_conf_get("WARP_STOPPED") is None
    res = json.loads((xdir / "grpc.json").read_text(encoding="utf-8"))
    assert any(o.get("tag") == "warp-native" for o in res["outbounds"])
    assert any(r.get("outboundTag") == "warp-native"
               and r.get("port") == "0-65535"
               for r in res["routing"]["rules"])
    assert warp.status()["active"] is True


def test_warp_remove_clears_stopped_flag(tmp_path, monkeypatch):
    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    from vwn.cores import refresh
    monkeypatch.setattr(refresh, "restart_active_services", lambda: None)
    (xdir / "grpc.json").write_text(json.dumps({
        "outbounds": [{"tag": "warp-native", "protocol": "wireguard"}],
        "routing": {"rules": [{"type": "field", "port": "0-65535",
                               "outboundTag": "warp-native"}]},
    }), encoding="utf-8")
    monkeypatch.setattr(warp, "WARP_KEYS_FILE", str(tmp_path / "missing-keys"))
    monkeypatch.setattr(warp, "WGCF_BIN", str(tmp_path / "missing-wgcf"))
    monkeypatch.setattr(warp, "WGCF_WORKDIR", str(tmp_path / "missing-workdir"))
    config.vwn_conf_set("WARP_METHOD", "native")
    config.vwn_conf_set("WARP_STOPPED", "1")

    warp.remove()

    assert config.vwn_conf_get("WARP_STOPPED") is None
    assert config.vwn_conf_get("WARP_METHOD") is None


def test_warp_install_native_clears_stopped_flag(tmp_path, monkeypatch):
    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    from vwn.cores import refresh
    monkeypatch.setattr(refresh, "restart_active_services", lambda: None)
    (xdir / "grpc.json").write_text(json.dumps({
        "outbounds": [{"tag": "free", "protocol": "freedom"}],
        "routing": {"rules": [{"type": "field", "port": "0-65535",
                               "outboundTag": "free"}]},
    }), encoding="utf-8")
    config.vwn_conf_set("WARP_STOPPED", "1")
    monkeypatch.setattr(warp, "_install_wgcf", lambda: None)
    monkeypatch.setattr(warp, "_generate_keys", lambda: {
        "WARP_PRIVATE_KEY": "priv", "WARP_IPV4": "172.16.0.2"})
    monkeypatch.setattr(warp, "_pick_endpoint", lambda *a, **k: "127.0.0.1:2408")

    warp.install_native()

    assert config.vwn_conf_get("WARP_STOPPED") is None
    assert config.vwn_conf_get("WARP_METHOD") == "native"


def test_warp_ops_single_change_under_mihomo(tmp_path, monkeypatch):
    from vwn.cores import refresh

    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    keys = tmp_path / "warp-keys.env"
    keys.write_text("WARP_PRIVATE_KEY=priv\nWARP_IPV4=172.16.0.2\n",
                    encoding="utf-8")
    monkeypatch.setattr(warp, "WARP_KEYS_FILE", str(keys))
    (xdir / "grpc.json").write_text(json.dumps({
        "inbounds": [],
        "outbounds": [{"tag": "warp-native", "protocol": "wireguard"},
                      {"tag": "free"}],
        "routing": {"rules": [{"type": "field", "port": "0-65535",
                               "outboundTag": "warp-native"},
                              {"type": "field", "port": "0-65535",
                               "outboundTag": "free"}]},
    }), encoding="utf-8")
    config.vwn_conf_set("WARP_METHOD", "native")
    config.vwn_conf_set("WARP_ENDPOINT", "127.0.0.1:2408")
    config.vwn_conf_set("WARP_TUNNEL_MODE", "Global")
    events = []
    monkeypatch.setattr(refresh, "after_xray_config_change", lambda: events.append("sync") or True)
    monkeypatch.setattr(refresh, "restart_active_services", lambda: events.append("restart"))

    warp.stop()
    assert events == ["sync"]
    events.clear()
    warp.start()
    assert events == ["sync"]
    events.clear()
    warp.reapply_warp()
    assert events == ["sync"]


def test_warp_upgrade_does_not_clear_stopped(tmp_path, monkeypatch):
    config.vwn_conf_set("WARP_METHOD", "amnezia")
    config.vwn_conf_set("WARP_STOPPED", "1")
    calls = []
    monkeypatch.setattr(warp.shell, "run",
                        lambda cmd, *a, **k: calls.append(list(cmd)) or _R())
    from vwn.cores import refresh
    restarts = []
    monkeypatch.setattr(refresh, "restart_active_services",
                        lambda: restarts.append(1))

    warp.upgrade()

    assert config.vwn_conf_get("WARP_STOPPED") == "1"
    assert not any("restart" in c for c in calls)
    assert restarts == []


# ── Task 3.11: атомарность ключей, права, уникальные tmp ────────────

def test_warp_upgrade_failure_preserves_old_keys(tmp_path, monkeypatch):
    keys = tmp_path / "warp-keys.env"
    old = "WARP_PRIVATE_KEY=oldpriv\nWARP_IPV4=172.16.0.2\n"
    keys.write_text(old, encoding="utf-8")
    os.chmod(keys, 0o600)
    wgcf = tmp_path / "wgcf"
    wgcf.write_bytes(b"bin")
    workdir = tmp_path / "wgcf-work"
    monkeypatch.setattr(warp, "WARP_KEYS_FILE", str(keys))
    monkeypatch.setattr(warp, "WGCF_BIN", str(wgcf))
    monkeypatch.setattr(warp, "WGCF_WORKDIR", str(workdir))
    monkeypatch.setattr(warp, "_install_wgcf", lambda: None)
    monkeypatch.setattr(warp.time, "sleep", lambda s: None)
    config.vwn_conf_set("WARP_METHOD", "native")
    config.vwn_conf_del("WARP_STOPPED")

    class FailR:
        returncode = 1
        stdout = ""
        stderr = "register failed"

    monkeypatch.setattr(warp.shell, "run", lambda *a, **k: FailR())

    with pytest.raises(RuntimeError, match="wgcf register failed"):
        warp.upgrade()

    assert keys.read_text(encoding="utf-8") == old
    assert stat.S_IMODE(keys.stat().st_mode) == 0o600
    assert wgcf.read_bytes() == b"bin"


def test_warp_upgrade_restores_old_keys_on_late_failure(tmp_path, monkeypatch):
    keys = tmp_path / "warp-keys.env"
    old = "WARP_PRIVATE_KEY=oldpriv\nWARP_IPV4=172.16.0.2\n"
    keys.write_text(old, encoding="utf-8")
    os.chmod(keys, 0o600)
    wgcf = tmp_path / "wgcf"
    wgcf.write_bytes(b"bin")
    workdir = tmp_path / "wgcf-work"
    monkeypatch.setattr(warp, "WARP_KEYS_FILE", str(keys))
    monkeypatch.setattr(warp, "WGCF_BIN", str(wgcf))
    monkeypatch.setattr(warp, "WGCF_WORKDIR", str(workdir))
    monkeypatch.setattr(warp, "_install_wgcf", lambda: None)
    monkeypatch.setattr(warp.time, "sleep", lambda s: None)
    config.vwn_conf_set("WARP_METHOD", "native")
    config.vwn_conf_del("WARP_STOPPED")

    class R:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(cmd, *a, **k):
        if "register" in cmd:
            (workdir / "wgcf-account.toml").write_text("acct", encoding="utf-8")
        elif "generate" in cmd:
            (workdir / "wgcf-profile.conf").write_text(
                "PrivateKey = newpriv\nAddress = 172.16.0.5/32\n",
                encoding="utf-8")
        return R()

    monkeypatch.setattr(warp.shell, "run", fake_run)

    def fail_endpoint(*a, **k):
        raise RuntimeError("endpoint failed")

    monkeypatch.setattr(warp, "_pick_endpoint", fail_endpoint)

    with pytest.raises(RuntimeError, match="endpoint failed"):
        warp.upgrade()

    assert keys.read_text(encoding="utf-8") == old
    assert wgcf.read_bytes() == b"bin"


def test_warp_generate_keys_permissions(tmp_path, monkeypatch):
    keys_path = tmp_path / "etc-vwn" / "warp-keys.env"
    workdir = tmp_path / "wgcf"
    monkeypatch.setattr(warp, "WARP_KEYS_FILE", str(keys_path))
    monkeypatch.setattr(warp, "WGCF_WORKDIR", str(workdir))
    monkeypatch.setattr(warp, "WGCF_BIN", str(tmp_path / "wgcf-bin"))
    monkeypatch.setattr(warp, "_install_wgcf", lambda: None)
    monkeypatch.setattr(warp.time, "sleep", lambda s: None)

    class R:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(cmd, *a, **k):
        if "register" in cmd:
            (workdir / "wgcf-account.toml").write_text("acct", encoding="utf-8")
        elif "generate" in cmd:
            (workdir / "wgcf-profile.conf").write_text(
                "[Interface]\nPrivateKey = newpriv\n"
                "Address = 172.16.0.5/32\nAddress = fd00::5/128\n",
                encoding="utf-8")
        return R()

    monkeypatch.setattr(warp.shell, "run", fake_run)

    keys = warp._generate_keys()

    assert keys["WARP_PRIVATE_KEY"] == "newpriv"
    assert keys["WARP_IPV4"] == "172.16.0.5"
    assert keys["WARP_IPV6"] == "fd00::5"
    assert stat.S_IMODE(workdir.stat().st_mode) == 0o700
    assert stat.S_IMODE((workdir / "wgcf-account.toml").stat().st_mode) == 0o600
    assert stat.S_IMODE((workdir / "wgcf-profile.conf").stat().st_mode) == 0o600
    assert stat.S_IMODE(keys_path.stat().st_mode) == 0o600


def test_warp_awg_config_and_unit_modes(tmp_path, monkeypatch):
    conf = tmp_path / "amnezia" / "warp0.conf"
    unit = tmp_path / "systemd" / "amnezia-warp.service"
    monkeypatch.setattr(warp, "AWG_CONF", str(conf))
    monkeypatch.setattr(warp, "AWG_SERVICE_FILE", str(unit))
    monkeypatch.setattr(warp.shell, "run", lambda *a, **k: _R())

    warp._build_awg_conf("priv", "172.16.0.2", "127.0.0.1:2408")
    warp._create_awg_systemd()

    assert stat.S_IMODE(conf.stat().st_mode) == 0o600
    assert stat.S_IMODE(unit.stat().st_mode) == 0o644


def test_install_warp_svc_uses_unique_tmp_keyfile(tmp_path, monkeypatch):
    written = []
    real_write = warp.write_atomic

    def fake_write(path, content, mode=None):
        dest = tmp_path / "cloudflare-client.list" if path.endswith(".list") else path
        written.append((path, mode))
        real_write(str(dest), content, mode=mode)

    monkeypatch.setattr(warp, "write_atomic", fake_write)
    which_state = {"n": 0}

    def fake_which(name):
        if name != "warp-cli":
            return None
        which_state["n"] += 1
        return None if which_state["n"] == 1 else "/usr/bin/warp-cli"

    monkeypatch.setattr(warp.shutil, "which", fake_which)
    key_paths = []

    class R:
        returncode = 0
        stdout = ""
        stderr = ""

    class LsbR(R):
        stdout = "noble\n"

    def fake_run(cmd, *a, **kw):
        cmd = list(cmd)
        if cmd[0] == "curl":
            key_path = cmd[cmd.index("-o") + 1]
            assert os.path.exists(key_path)
            assert stat.S_IMODE(os.stat(key_path).st_mode) == 0o600
            key_paths.append(key_path)
        if cmd[0] == "lsb_release":
            return LsbR()
        return R()

    monkeypatch.setattr(warp.shell, "run", fake_run)

    warp._install_warp_svc()
    p1 = key_paths[-1]
    assert not os.path.exists(p1)

    which_state["n"] = 0
    warp._install_warp_svc()
    p2 = key_paths[-1]
    assert p1 != p2
    assert p1 != "/tmp/cloudflare-warp.gpg.asc"
    assert not os.path.exists(p2)
    assert any(path.endswith("cloudflare-client.list") and mode == 0o644
               for path, mode in written)


def test_warp_remove_cleans_socks_from_disabled_config(tmp_path, monkeypatch):
    from vwn.cores import refresh
    from vwn.modules import xray

    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(tmp_path / "systemd"))
    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF",
                        str(tmp_path / "xray.conf"))
    monkeypatch.setattr(config, "NGINX_MAIN_CONF",
                        str(tmp_path / "nginx.conf"))
    config.vwn_conf_set("CORE", "xray")
    monkeypatch.setattr(warp, "_install_wgcf", lambda: None)
    monkeypatch.setattr(warp, "_generate_keys", lambda: {
        "WARP_PRIVATE_KEY": "priv", "WARP_IPV4": "172.16.0.2"})
    monkeypatch.setattr(warp, "_pick_endpoint", lambda *a, **k: "127.0.0.1:2408")
    monkeypatch.setattr(warp, "WARP_KEYS_FILE", str(tmp_path / "missing-keys"))
    monkeypatch.setattr(warp, "WGCF_BIN", str(tmp_path / "missing-wgcf"))
    monkeypatch.setattr(warp, "WGCF_WORKDIR", str(tmp_path / "missing-wgcf-dir"))

    class R:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: R())
    monkeypatch.setattr(xray, "_restart_nginx_checked", lambda: None)
    monkeypatch.setattr(xray, "_re_render_nginx_checked", lambda **k: None)
    import vwn.modules.sub as sub_mod
    monkeypatch.setattr(sub_mod, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(refresh, "after_xray_config_change", lambda: False)
    monkeypatch.setattr(refresh, "restart_active_services", lambda: None)

    base = {
        "inbounds": [{"settings": {"clients": []}}],
        "outbounds": [], "routing": {"rules": []}, "log": {}, "dns": {},
    }
    for name in ("grpc.json", "xhttp.json"):
        (xdir / name).write_text(json.dumps(base), encoding="utf-8")

    warp.install_native()
    installed = json.loads((xdir / "grpc.json").read_text(encoding="utf-8"))
    assert any(i.get("tag") == "socks-warp"
               for i in installed["inbounds"])

    xray.disable_grpc()
    disabled = xdir / "grpc.json.disabled"
    assert any(i.get("tag") == "socks-warp"
               for i in json.loads(disabled.read_text(encoding="utf-8"))
               ["inbounds"])
    assert (xdir / "xhttp.json").is_file()

    warp.remove()
    after_remove = json.loads(disabled.read_text(encoding="utf-8"))
    assert not any(i.get("tag") == "socks-warp"
                   for i in after_remove["inbounds"])

    xray.enable_grpc()
    active = json.loads((xdir / "grpc.json").read_text(encoding="utf-8"))
    assert not any(i.get("tag") == "socks-warp"
                   for i in active.get("inbounds", []))
    assert not any(l.get("tag") == "socks-warp"
                   for l in active.get("listeners", []))
    assert not any(o.get("tag") == "warp-native"
                   for o in active.get("outbounds", []))
