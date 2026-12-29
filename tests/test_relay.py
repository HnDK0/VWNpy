"""Tests for relay module."""

import base64
import json
import os

import pytest

from vwn.core import config
from vwn.modules import relay


def test_parse_vless_url():
    url = ("vless://uuid@example.com:443?security=reality"
           "&sni=example.com&pbk=pubkey&sid=123&type=tcp&path=/")
    r = relay._parse_url(url)
    assert r["protocol"] == "vless"
    assert r["host"] == "example.com"
    assert r["port"] == 443
    assert r["uuid"] == "uuid"
    assert r["security"] == "reality"
    assert r["sni"] == "example.com"
    assert r["pbk"] == "pubkey"
    assert r["sid"] == "123"


def test_parse_socks_url():
    r = relay._parse_url("socks5://1.2.3.4:1080")
    assert r["protocol"] == "socks"
    assert r["host"] == "1.2.3.4"
    assert r["port"] == 1080


def test_parse_vmess_url():
    import base64, json
    v = {"add": "vmess.example.com", "port": 443, "id": "uuid",
         "tls": "tls", "net": "ws", "path": "/ws", "host": "fake.com"}
    b64 = base64.b64encode(json.dumps(v).encode()).decode()
    url = f"vmess://{b64}"
    r = relay._parse_url(url)
    assert r["protocol"] == "vmess"
    assert r["host"] == "vmess.example.com"
    assert r["uuid"] == "uuid"


def test_parse_vless_grpc_url():
    r = relay._parse_url("vless://uuid@ex.com:443?security=tls&sni=ex.com"
                         "&type=grpc&serviceName=my.svc&mode=multi")
    assert r["net"] == "grpc" and r["service"] == "my.svc" and r["grpc_mode"] == "multi"
    r = relay._parse_url("vless://uuid@ex.com:443?security=tls&type=grpc&serviceName=s")
    assert r["grpc_mode"] == "gun"


def test_build_outbound_vless_grpc():
    cfg = relay._parse_url("vless://uuid@ex.com:443?security=tls&sni=ex.com"
                           "&type=grpc&serviceName=my.svc&mode=multi")
    st = relay._build_outbound(cfg)["streamSettings"]
    assert st["network"] == "grpc" and st["security"] == "tls"
    assert st["grpcSettings"] == {"serviceName": "my.svc", "multiMode": True}
    assert st["tlsSettings"]["serverName"] == "ex.com"


def test_parse_vmess_grpc_service_from_path():
    import base64, json
    v = {"add": "v.example.com", "port": 443, "id": "uuid", "tls": "tls",
         "net": "grpc", "path": "vsvc", "type": "gun"}
    r = relay._parse_url("vmess://" + base64.b64encode(json.dumps(v).encode()).decode())
    assert r["service"] == "vsvc" and r["grpc_mode"] == "gun"


def test_relay_ws_outbound_still_supported():
    """Relay — клиент к ЧУЖОМУ серверу: ws-ссылки по-прежнему разбираются."""
    cfg = relay._parse_url("vless://uuid@ex.com:443?security=tls&sni=ex.com"
                           "&type=ws&path=%2Fw&host=h.com")
    st = relay._build_outbound(cfg)["streamSettings"]
    assert st["network"] == "ws" and st["wsSettings"]["path"] == "/w"


def test_build_outbound_socks():
    ob = relay._build_outbound({"protocol": "socks", "host": "1.2.3.4", "port": 1080})
    assert ob["tag"] == "relay"
    assert ob["protocol"] == "socks"
    assert ob["settings"]["address"] == "1.2.3.4"
    assert ob["settings"]["port"] == 1080


def test_build_outbound_vless_reality():
    cfg = {"protocol": "vless", "host": "ex.com", "port": 443, "uuid": "u",
           "security": "reality", "sni": "ex.com", "pbk": "pk", "sid": "s",
           "net": "tcp", "path": "/", "ws_host": "ex.com"}
    ob = relay._build_outbound(cfg)
    assert ob["tag"] == "relay"
    assert ob["protocol"] == "vless"
    assert ob["streamSettings"]["security"] == "reality"
    assert ob["streamSettings"]["realitySettings"]["serverName"] == "ex.com"


def test_build_outbound_vless_flat_settings():
    cfg = relay._parse_url(
        "vless://uuid@ex.com:443?security=tls&sni=ex.com&type=tcp")
    ob = relay._build_outbound(cfg)
    assert ob["protocol"] == "vless"
    assert "vnext" not in ob["settings"]
    assert ob["settings"]["address"] == "ex.com"
    assert ob["settings"]["port"] == 443
    assert ob["settings"]["id"] == "uuid"
    assert ob["settings"]["encryption"] == "none"


def test_build_outbound_vmess_flat_settings():
    cfg = {"protocol": "vmess", "host": "vm.example.com", "port": 443,
           "uuid": "uuid", "user": "", "pass": "", "security": "tls",
           "sni": "vm.example.com", "pbk": "", "sid": "", "net": "tcp",
           "path": "/", "ws_host": "vm.example.com", "service": "",
           "grpc_mode": "gun"}
    ob = relay._build_outbound(cfg)
    assert ob["protocol"] == "vmess"
    assert "vnext" not in ob["settings"]
    assert ob["settings"]["address"] == "vm.example.com"
    assert ob["settings"]["port"] == 443
    assert ob["settings"]["id"] == "uuid"
    assert ob["settings"]["security"] == "auto"


def test_parse_and_build_trojan():
    cfg = relay._parse_url(
        "trojan://secret@ex.com:443?security=tls&sni=ex.com&type=tcp")
    assert cfg["protocol"] == "trojan"
    assert cfg["uuid"] == "secret"
    ob = relay._build_outbound(cfg)
    assert ob["protocol"] == "trojan"
    assert "vnext" not in ob["settings"]
    assert "servers" not in ob["settings"]
    assert ob["settings"]["address"] == "ex.com"
    assert ob["settings"]["port"] == 443
    assert ob["settings"]["password"] == "secret"


def test_socks_credentials_preserved():
    cfg = relay._parse_url("socks5://user%40x:pa%3Ass@1.2.3.4:1080")
    assert cfg["user"] == "user@x"
    assert cfg["pass"] == "pa:ss"
    ob = relay._build_outbound(cfg)
    assert ob["settings"]["address"] == "1.2.3.4"
    assert ob["settings"]["port"] == 1080
    assert ob["settings"]["user"] == "user@x"
    assert ob["settings"]["pass"] == "pa:ss"


def test_configure(monkeypatch, tmp_path):
    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    monkeypatch.setattr(relay, "_apply_outbound", lambda ob: None)
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(relay.shell, "run", fake_run)

    r = relay.configure("socks5://1.2.3.4:1080")

    assert r["protocol"] == "socks"
    assert r["host"] == "1.2.3.4"
    assert os.path.isfile(relay.CONFIG)
    with open(relay.CONFIG) as f:
        saved = json.load(f)
    assert saved["host"] == "1.2.3.4"


def test_configure_caches_relay_country_once(monkeypatch, tmp_path):
    from vwn.modules import users

    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    monkeypatch.setattr(relay, "_apply_outbound", lambda ob: None)
    monkeypatch.setattr(
        relay.shell, "run",
        lambda cmd, *a, **kw: type("R", (), {
            "returncode": 0, "stdout": "", "stderr": ""})(),
    )
    calls = []

    def fake_country(host, timeout=3.0):
        calls.append(host)
        return "DE"

    monkeypatch.setattr(users, "country_for_host", fake_country)

    relay.configure("socks5://1.2.3.4:1080")

    assert calls == ["1.2.3.4"]
    assert config.vwn_conf_get("RELAY_COUNTRY") == "DE"


def test_configure_country_failure_clears_cache(monkeypatch, tmp_path):
    from vwn.modules import users

    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    monkeypatch.setattr(relay, "_apply_outbound", lambda ob: None)
    monkeypatch.setattr(
        relay.shell, "run",
        lambda cmd, *a, **kw: type("R", (), {
            "returncode": 0, "stdout": "", "stderr": ""})(),
    )
    config.vwn_conf_set("RELAY_COUNTRY", "DE")
    monkeypatch.setattr(users, "country_for_host", lambda host, timeout=3.0: "")

    relay.configure("socks5://1.2.3.4:1080")

    assert (config.vwn_conf_get("RELAY_COUNTRY") or "") == ""


def test_remove_clears_relay_country(monkeypatch, tmp_path):
    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    (tmp_path / "relay.json").write_text("{}", encoding="utf-8")
    config.vwn_conf_set("RELAY_COUNTRY", "DE")
    monkeypatch.setattr(
        relay.shell, "run",
        lambda cmd, *a, **kw: type("R", (), {
            "returncode": 0, "stdout": "", "stderr": ""})(),
    )

    relay.remove()

    assert config.vwn_conf_get("RELAY_COUNTRY") is None


def test_status_not_configured():
    assert relay.status() == {"configured": False}


def test_status_configured(monkeypatch, tmp_path):
    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    with open(relay.CONFIG, "w") as f:
        json.dump({"protocol": "socks", "host": "1.2.3.4", "port": 1080}, f)
    s = relay.status()
    assert s["configured"] is True
    assert s["host"] == "1.2.3.4"


def test_remove(monkeypatch, tmp_path):
    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    with open(relay.CONFIG, "w") as f:
        f.write("{}")
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(relay.shell, "run", fake_run)

    relay.remove()

    assert not os.path.isfile(relay.CONFIG)


def test_add_domain(monkeypatch, tmp_path):
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))

    cfg = {"routing": {"rules": []}, "outbounds": [{"tag": "relay"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)

    ok = relay.add_domain("example.com")
    assert ok is True
    assert relay.list_domains() == ["example.com"]
    assert config.vwn_conf_get("RELAY_TUNNEL_MODE") == "Split"


@pytest.mark.parametrize("bad", ["", "bad domain", "a/b", "example.com\n"])
def test_add_domain_validates_domain(monkeypatch, tmp_path, bad):
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    with pytest.raises(ValueError):
        relay.add_domain(bad)
    assert not (tmp_path / "relay_domains.txt").exists()


def test_remove_domain(monkeypatch, tmp_path):
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))

    cfg = {"routing": {"rules": [
        {"type": "field", "domain": ["domain:example.com"], "outboundTag": "relay"},
    ]}, "outbounds": [{"tag": "relay"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)
    (tmp_path / "relay_domains.txt").write_text("example.com\n", encoding="utf-8")

    relay.remove_domain(0)
    assert relay.list_domains() == []


def test_reapply_routing_global(monkeypatch, tmp_path):
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    vc.vwn_conf_set("RELAY_TUNNEL_MODE", "Global")

    with open(tmp_path / "relay.json", "w") as f:
        json.dump({"protocol": "socks", "host": "1.2.3.4", "port": 1080}, f)

    cfg = {"routing": {"rules": []}, "outbounds": [
        {"tag": "free"},
        {"tag": "block", "protocol": "blackhole"},
    ]}
    for name in ("grpc.json", "xhttp.json", "xray-reality.json"):
        with open(tmp_path / name, "w") as f:
            json.dump(cfg, f)

    relay.reapply_routing()

    with open(tmp_path / "grpc.json") as f:
        result = json.load(f)
    tags = [o["tag"] for o in result["outbounds"]]
    assert "relay" in tags
    port_rules = [r for r in result["routing"]["rules"]
                  if r.get("outboundTag") == "relay" and r.get("port") == "0-65535"]
    assert len(port_rules) == 1


def test_reapply_routing_split(monkeypatch, tmp_path):
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    vc.vwn_conf_set("RELAY_TUNNEL_MODE", "Split")

    with open(tmp_path / "relay.json", "w") as f:
        json.dump({"protocol": "socks", "host": "1.2.3.4", "port": 1080}, f)
    (tmp_path / "relay_domains.txt").write_text("google.com\n", encoding="utf-8")

    cfg = {"routing": {"rules": []}, "outbounds": [
        {"tag": "free"},
        {"tag": "block", "protocol": "blackhole"},
    ]}
    with open(tmp_path / "grpc.json", "w") as f:
        json.dump(cfg, f)

    relay.reapply_routing()

    with open(tmp_path / "grpc.json") as f:
        result = json.load(f)
    split_rules = [r for r in result["routing"]["rules"]
                   if r.get("outboundTag") == "relay" and r.get("domain")]
    assert len(split_rules) == 1
    assert "domain:google.com" in split_rules[0]["domain"]


def _vmess_url(payload: dict) -> str:
    raw = base64.b64encode(json.dumps(payload).encode()).decode()
    return f"vmess://{raw}"


def test_parse_vmess_port_string_becomes_int():
    r = relay._parse_url(_vmess_url(
        {"add": "vmess.example.com", "port": "443", "id": "uuid"}))
    assert r["port"] == 443
    assert isinstance(r["port"], int)


@pytest.mark.parametrize("url", [
    _vmess_url({"add": "vmess.example.com", "port": 70000, "id": "uuid"}),
    _vmess_url({"add": "vmess.example.com", "port": "abc", "id": "uuid"}),
    _vmess_url({"add": "", "port": 443, "id": "uuid"}),
    _vmess_url({"add": "vmess.example.com", "port": 443, "id": ""}),
    _vmess_url({"add": "vmess.example.com", "port": 443, "id": "uuid",
                "net": "../bogus"}),
    "http://1.2.3.4:8080",
    "socks5://1.2.3.4",
    "socks5://:1080",
    "vless://@ex.com:443",
    "vless://uuid@ex.com:abc",
    "vless://uuid@ex.com:70000",
    "vless://uuid@ex.com:443?security=tls&type=bogus",
    "vless://uuid@ex.com:443?security=plain",
])
def test_parse_rejects_invalid_urls(url):
    with pytest.raises(ValueError):
        relay._parse_url(url)


def test_vless_encryption_query_passed_to_outbound():
    enc = "mlkem768x25519plus.native.0rtt.100-111-1111.75-0-111.50-0-3333.abc"
    cfg = relay._parse_url(
        f"vless://uuid@ex.com:443?security=tls&sni=ex.com&type=tcp&encryption={enc}")
    assert cfg["encryption"] == enc
    ob = relay._build_outbound(cfg)
    assert ob["settings"]["encryption"] == enc


def test_invalid_url_does_not_touch_files_state_or_services(monkeypatch, tmp_path):
    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    config.vwn_conf_set("RELAY_TUNNEL_MODE", "Global")
    cfg_path = xdir / "grpc.json"
    cfg_old = json.dumps({"outbounds": [{"tag": "free"}],
                          "routing": {"rules": []}})
    cfg_path.write_text(cfg_old, encoding="utf-8")
    conf_before = (xdir / "vwn.conf").read_text(encoding="utf-8")
    calls = []
    monkeypatch.setattr(relay.shell, "run",
                        lambda cmd, *a, **k: calls.append(list(cmd)))

    with pytest.raises(ValueError):
        relay.configure("http://example.com:8080")

    assert not (tmp_path / "relay.json").exists()
    assert cfg_path.read_text(encoding="utf-8") == cfg_old
    assert (xdir / "vwn.conf").read_text(encoding="utf-8") == conf_before
    assert not (xdir / "vwn-tunnels.json").exists()
    assert calls == []


def test_configure_xray_test_failure_rolls_back(monkeypatch, tmp_path):
    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    config.vwn_conf_set("RELAY_TUNNEL_MODE", "Global")
    conf_before = (xdir / "vwn.conf").read_text(encoding="utf-8")
    relay_old = json.dumps({"protocol": "socks", "host": "9.9.9.9", "port": 1080})
    (tmp_path / "relay.json").write_text(relay_old, encoding="utf-8")
    cfg_path = xdir / "grpc.json"
    cfg_old = json.dumps({"outbounds": [
        {"tag": "free"}, {"tag": "block", "protocol": "blackhole"}],
        "routing": {"rules": []}}, indent=2)
    cfg_path.write_text(cfg_old, encoding="utf-8")
    runtime_old = '{"outbounds": [], "routing": {"rules": []}}'
    (xdir / "vwn-tunnels.json").write_text(runtime_old, encoding="utf-8")
    bin_path = tmp_path / "xray-bin"
    bin_path.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(config, "XRAY_BIN", str(bin_path))

    calls = []

    def fake_run(cmd, *a, **k):
        calls.append(list(cmd))
        if "-test" in cmd:
            test_path = cmd[cmd.index("-config") + 1]
            assert test_path.endswith(".json")
            with open(test_path, encoding="utf-8") as fh:
                assert isinstance(json.load(fh), dict)
        rc = 1 if "-test" in cmd else 0
        return type("R", (), {"returncode": rc,
                              "stdout": "bad config" if rc else "",
                              "stderr": ""})()

    monkeypatch.setattr(relay.shell, "run", fake_run)

    with pytest.raises(RuntimeError):
        relay.configure("socks5://1.2.3.4:1080")

    assert cfg_path.read_text(encoding="utf-8") == cfg_old
    assert (tmp_path / "relay.json").read_text(encoding="utf-8") == relay_old
    assert (xdir / "vwn.conf").read_text(encoding="utf-8") == conf_before
    assert (xdir / "vwn-tunnels.json").read_text(encoding="utf-8") == runtime_old
    assert config.vwn_conf_get("TUNNELS_STATE") is None
    assert not any("systemctl" in c for c in calls)
    assert not list(xdir.glob(".grpc.json.*"))


def test_validate_existing_checks_disabled_via_json_copy(monkeypatch, tmp_path):
    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    active = xdir / "grpc.json"
    active.write_text('{"outbounds": []}', encoding="utf-8")
    disabled = xdir / "grpc.json.disabled"
    disabled.write_text('{"outbounds": [], "disabled": true}', encoding="utf-8")
    bin_path = tmp_path / "xray-bin"
    bin_path.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(config, "XRAY_BIN", str(bin_path))

    seen = []

    def fake_run(cmd, *a, **k):
        path = cmd[cmd.index("-config") + 1]
        assert path.endswith(".json")
        assert path not in (str(active), str(disabled))
        with open(path, encoding="utf-8") as fh:
            seen.append(json.load(fh))
        return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(relay.shell, "run", fake_run)

    relay._validate_existing_xray_configs()

    assert seen == [{"outbounds": []}, {"outbounds": [], "disabled": True}]
    assert not list(xdir.glob(".*.json"))


def test_configure_mihomo_validate_failure_rolls_back(monkeypatch, tmp_path):
    from vwn.cores import mihomo as mihomo_mod
    from vwn.cores.base import ProvisionParams

    xdir = tmp_path / "xray"
    xdir.mkdir()
    mdir = tmp_path / "mihomo"
    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(mdir))
    config.vwn_conf_set("CORE", "mihomo")
    state_old = json.dumps({"outbounds": [
        {"tag": "tor", "protocol": "socks",
         "settings": {"address": "127.0.0.1", "port": 9040}}],
        "routing": {"rules": []}, "listeners": []}, separators=(",", ":"))
    config.vwn_conf_set("TUNNELS_STATE", state_old)
    config.vwn_conf_set("RELAY_TUNNEL_MODE", "Global")
    conf_before = (xdir / "vwn.conf").read_text(encoding="utf-8")
    relay_old = json.dumps({"protocol": "socks", "host": "9.9.9.9", "port": 1080})
    (tmp_path / "relay.json").write_text(relay_old, encoding="utf-8")
    runtime_old = '{"outbounds": [], "routing": {"rules": []}}'
    (xdir / "vwn-tunnels.json").write_text(runtime_old, encoding="utf-8")
    yaml_old = {}
    for key in ("reality", "grpc", "xhttp", "ws"):
        path = mdir / key / f"{key}.yaml"
        path.parent.mkdir(parents=True)
        content = f"old: {key}\n".encode("utf-8")
        path.write_bytes(content)
        yaml_old[path] = content

    params = ProvisionParams(
        domain="test.local", stub="https://httpbin.org/", uuid="uuid-1",
        grpc_service="GunSvc", xhttp_path="/xhttp", ws_path="/ws",
        short_id="abcd", private_key="priv", decryption="none")
    monkeypatch.setattr(mihomo_mod.users_mod, "list_users", lambda: [])
    monkeypatch.setattr(mihomo_mod, "_params_from_conf", lambda users: params)
    monkeypatch.setattr(mihomo_mod, "_render_nginx", lambda p: None)

    def bad_validate(self, path):
        raise RuntimeError("bad yaml")

    monkeypatch.setattr(mihomo_mod.MihomoBackend, "validate", bad_validate)
    calls = []

    def fake_run(cmd, *a, **k):
        calls.append(list(cmd))
        return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(relay.shell, "run", fake_run)

    with pytest.raises(RuntimeError, match="bad yaml"):
        relay.configure("socks5://1.2.3.4:1080")

    assert (tmp_path / "relay.json").read_text(encoding="utf-8") == relay_old
    assert (xdir / "vwn.conf").read_text(encoding="utf-8") == conf_before
    assert config.vwn_conf_get("TUNNELS_STATE") == state_old
    assert (xdir / "vwn-tunnels.json").read_text(encoding="utf-8") == runtime_old
    for path, content in yaml_old.items():
        assert path.read_bytes() == content
        assert not (path.parent / f".{path.name}.tmp").exists()
    assert not any("systemctl" in c for c in calls)


def test_reapply_routing_rolls_back_on_xray_test_failure(monkeypatch, tmp_path):
    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    config.vwn_conf_set("RELAY_TUNNEL_MODE", "Global")
    relay_old = json.dumps({"protocol": "socks", "host": "1.2.3.4", "port": 1080})
    (tmp_path / "relay.json").write_text(relay_old, encoding="utf-8")
    cfg_path = xdir / "grpc.json"
    cfg_old = json.dumps({"routing": {"rules": []}, "outbounds": [
        {"tag": "free"}, {"tag": "block", "protocol": "blackhole"}]}, indent=2)
    cfg_path.write_text(cfg_old, encoding="utf-8")
    conf_before = (xdir / "vwn.conf").read_text(encoding="utf-8")
    bin_path = tmp_path / "xray-bin"
    bin_path.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(config, "XRAY_BIN", str(bin_path))
    calls = []

    def fake_run(cmd, *a, **k):
        calls.append(list(cmd))
        if "-test" in cmd:
            assert cmd[cmd.index("-config") + 1].endswith(".json")
        rc = 1 if "-test" in cmd else 0
        return type("R", (), {"returncode": rc, "stdout": "bad", "stderr": ""})()

    monkeypatch.setattr(relay.shell, "run", fake_run)

    with pytest.raises(RuntimeError):
        relay.reapply_routing()

    assert cfg_path.read_text(encoding="utf-8") == cfg_old
    assert (xdir / "vwn.conf").read_text(encoding="utf-8") == conf_before
    assert config.vwn_conf_get("TUNNELS_STATE") is None
    assert not (xdir / "vwn-tunnels.json").exists()
    assert not any("systemctl" in c for c in calls)


def test_remove_rolls_back_on_error(monkeypatch, tmp_path):
    from vwn.modules import _domains

    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(relay, "CONFIG", str(xdir / "relay.json"))
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    relay_old = json.dumps({"protocol": "socks", "host": "1.2.3.4", "port": 1080})
    (xdir / "relay.json").write_text(relay_old, encoding="utf-8")
    cfg_old = json.dumps({"outbounds": [
        {"tag": "relay", "protocol": "socks",
         "settings": {"address": "1.2.3.4", "port": 1080}},
        {"tag": "block", "protocol": "blackhole"}],
        "routing": {"rules": [{"type": "field", "port": "0-65535",
                               "outboundTag": "relay"}]}}, indent=2)
    (xdir / "grpc.json").write_text(cfg_old, encoding="utf-8")
    (xdir / "relay_domains.txt").write_text("example.com\n", encoding="utf-8")
    config.vwn_conf_set("RELAY_TUNNEL_MODE", "Global")
    conf_before = (xdir / "vwn.conf").read_text(encoding="utf-8")

    def boom(tag):
        raise OSError("boom")

    monkeypatch.setattr(_domains, "remove_file", boom)
    calls = []
    monkeypatch.setattr(
        relay.shell, "run",
        lambda cmd, *a, **k: (calls.append(list(cmd)),
                              type("R", (), {"returncode": 0,
                                             "stdout": "", "stderr": ""})())[1])

    with pytest.raises(OSError):
        relay.remove()

    assert (xdir / "relay.json").read_text(encoding="utf-8") == relay_old
    assert (xdir / "grpc.json").read_text(encoding="utf-8") == cfg_old
    assert (xdir / "relay_domains.txt").read_text(encoding="utf-8") == "example.com\n"
    assert (xdir / "vwn.conf").read_text(encoding="utf-8") == conf_before
    assert config.vwn_conf_get("TUNNELS_STATE") is None
    assert not (xdir / "vwn-tunnels.json").exists()
    assert not any("systemctl" in c for c in calls)


def test_relay_legacy_httpupgrade_network_supported():
    cfg = relay._parse_url(
        "vless://uuid@ex.com:443?security=tls&sni=ex.com&type=httpupgrade"
        "&path=%2Fhu&host=ex.com")
    assert cfg["net"] == "httpupgrade"
    st = relay._build_outbound(cfg)["streamSettings"]
    assert st["network"] == "httpupgrade"
    assert st["httpupgradeSettings"] == {"path": "/hu", "host": "ex.com"}


def test_reapply_routing_skips_saved_invalid_network(monkeypatch, tmp_path):
    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    config.vwn_conf_set("RELAY_TUNNEL_MODE", "Global")
    monkeypatch.setattr("vwn.modules.tunnels.normalize_tunnel_conflicts",
                        lambda: None)
    (tmp_path / "relay.json").write_text(json.dumps({
        "protocol": "vless", "host": "example.com", "port": 443,
        "uuid": "uuid", "net": "bogus", "security": "tls",
    }), encoding="utf-8")

    relay.reapply_routing()  # не должно ронять rebuild

    assert not (xdir / "vwn-tunnels.json").exists()
    assert not (xdir / "grpc.json").exists()


def test_remove_clears_relay_tunnel_mode(monkeypatch, tmp_path):
    from vwn.modules import _domains

    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(relay, "CONFIG", str(xdir / "relay.json"))
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    monkeypatch.setattr(config, "core_name", lambda: "mihomo")
    monkeypatch.setattr(relay, "remove_outbound", lambda tag: None)
    monkeypatch.setattr(_domains, "remove_file", lambda tag: None)
    (xdir / "relay.json").write_text("{}", encoding="utf-8")
    config.vwn_conf_set("RELAY_TUNNEL_MODE", "Global")
    config.vwn_conf_set("RELAY_COUNTRY", "DE")

    relay.remove()

    assert config.vwn_conf_get("RELAY_TUNNEL_MODE") is None
    assert config.vwn_conf_get("RELAY_COUNTRY") is None


def test_remove_ignores_unrelated_broken_config(monkeypatch, tmp_path):
    from vwn.modules import _domains

    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(relay, "CONFIG", str(xdir / "relay.json"))
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    monkeypatch.setattr(config, "core_name", lambda: "xray")
    binp = tmp_path / "xray-bin"
    binp.write_text("", encoding="utf-8")
    monkeypatch.setattr(config, "XRAY_BIN", str(binp))
    monkeypatch.setattr(_domains, "remove_file", lambda tag: None)
    monkeypatch.setattr("vwn.cores.refresh.restart_active_services",
                        lambda: None)
    (xdir / "relay.json").write_text(json.dumps({
        "protocol": "socks", "host": "1.2.3.4", "port": 1080}), encoding="utf-8")
    (xdir / "grpc.json").write_text(json.dumps({
        "outbounds": [{"tag": "relay", "protocol": "socks"},
                      {"tag": "free", "protocol": "freedom"}],
        "routing": {"rules": []}}), encoding="utf-8")
    (xdir / "ws.json").write_text("{broken", encoding="utf-8")
    tested = []

    class R:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(cmd, *a, **kw):
        if "-test" in cmd:
            path = cmd[cmd.index("-config") + 1]
            tested.append(path)
            try:
                json.load(open(path, encoding="utf-8"))
            except Exception:
                return R()
            r = R(); r.returncode = 0
            return r
        return R()

    monkeypatch.setattr(relay.shell, "run", fake_run)
    relay.remove()
    assert not (xdir / "relay.json").exists()
    assert tested  # проверялись затронутые grpc.json/.disabled, а не битый ws.json
    assert all("ws.json" not in p for p in tested)
