"""Tests for psiphon module."""

import base64
import hashlib
import json
import os
import stat

import pytest

from vwn.modules import psiphon


def test_server_list_key_valid():
    # Ключ обязан быть полным (732 симв.) и совпадать с signingPublicKeyDigest
    # актуального server_list_compressed (sha256 строки ключа). Если Psiphon
    # в логе падает с "illegal base64 data at input byte N" — ломается здесь.
    k = psiphon.SERVER_LIST_KEY
    assert len(k) == 732
    assert base64.b64decode(k)
    digest = hashlib.sha256(k.encode()).hexdigest().upper()
    assert digest == "57DD879214D9A9E4519609883EEC96A687799C99BBC4BCF5E015D8C3A06368F7"


def test_status_inactive(monkeypatch):
    monkeypatch.setattr(psiphon.shell, "service_active", lambda s: False)
    assert psiphon.status() == {"active": False, "country": "", "mode": "plain", "port": 40002}


def test_status_active(monkeypatch, tmp_path):
    monkeypatch.setattr(psiphon.shell, "service_active", lambda s: True)
    monkeypatch.setattr(psiphon, "COUNTRY_FILE", str(tmp_path / "psiphon_country"))
    monkeypatch.setattr(psiphon, "MODE_FILE", str(tmp_path / "psiphon_mode"))
    with open(psiphon.COUNTRY_FILE, "w") as f:
        f.write("DE\n")
    with open(psiphon.MODE_FILE, "w") as f:
        f.write("warp")
    s = psiphon.status()
    assert s["active"] is True
    assert s["country"] == "DE"
    assert s["mode"] == "warp"


def test_install_downloads_binary(monkeypatch, tmp_path):
    monkeypatch.setattr(psiphon, "BIN", str(tmp_path / "psiphon-tunnel-core"))
    monkeypatch.setattr(psiphon, "CONFIG", str(tmp_path / "psiphon.json"))
    monkeypatch.setattr(psiphon, "SERVICE", str(tmp_path / "psiphon.service"))
    monkeypatch.setattr(psiphon, "MODE_FILE", str(tmp_path / "psiphon_mode"))
    monkeypatch.setattr(psiphon, "COUNTRY_FILE", str(tmp_path / "psiphon_country"))
    monkeypatch.setattr(psiphon, "DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(psiphon, "LOG_DIR", str(tmp_path / "log"))
    monkeypatch.setattr(psiphon.config, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(psiphon.time, "sleep", lambda s: None)

    calls = []
    class R:
        returncode = 0
        stdout = "x86_64"
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return R()
    monkeypatch.setattr(psiphon.shell, "run", fake_run)

    psiphon.install()

    # verify binary was downloaded
    dl = [c for c in calls if "curl" in str(c) and "psiphon-tunnel-core" in str(c)]
    assert len(dl) == 1
    assert "x86_64" in str(dl[0])

    # verify config written
    assert os.path.isfile(psiphon.CONFIG)
    with open(psiphon.CONFIG) as f:
        cfg = json.load(f)
    assert cfg["LocalSocksProxyPort"] == 40002
    assert "UpstreamProxyURL" not in cfg
    assert "RemoteServerListURLs" in cfg
    assert cfg["RemoteServerListURLs"][0]["OnlyAfterAttempts"] == 0
    assert "RemoteServerListUrl" not in cfg
    assert cfg["RemoteServerListDownloadFilename"] == "remote_server_list"
    assert cfg["EmitDiagnosticNotices"] is True

    # verify mode file
    assert open(psiphon.MODE_FILE).read().strip() == "plain"

    # verify country file
    assert open(psiphon.COUNTRY_FILE).read().strip() == ""

    # verify service written
    assert os.path.isfile(psiphon.SERVICE)


@pytest.mark.parametrize("method,port", [
    ("native", 10808),
    ("amnezia", 10809),
    ("warp-svc", 40000),
])
def test_warp_port_and_upstream_mapping(monkeypatch, method, port):
    monkeypatch.setattr(
        psiphon.config, "vwn_conf_get",
        lambda k: method if k == "WARP_METHOD" else None)
    assert psiphon._warp_port() == port
    assert psiphon._warp_upstream() == f"socks5://127.0.0.1:{port}"


def test_warp_port_legacy_fallback_warns(monkeypatch, capsys):
    monkeypatch.setattr(psiphon.config, "vwn_conf_get", lambda k: None)
    assert psiphon._warp_port() == 40000
    assert psiphon._warp_upstream() == "socks5://127.0.0.1:40000"
    assert "40000" in capsys.readouterr().out


def test_install_warp_mode_known_method_requires_port(monkeypatch, tmp_path):
    binp = tmp_path / "psiphon-tunnel-core"
    binp.write_text("x")
    monkeypatch.setattr(psiphon, "BIN", str(binp))
    monkeypatch.setattr(psiphon, "CONFIG", str(tmp_path / "psiphon.json"))
    monkeypatch.setattr(psiphon, "SERVICE", str(tmp_path / "psiphon.service"))
    monkeypatch.setattr(psiphon, "MODE_FILE", str(tmp_path / "psiphon_mode"))
    monkeypatch.setattr(psiphon, "COUNTRY_FILE", str(tmp_path / "psiphon_country"))
    monkeypatch.setattr(psiphon, "DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(psiphon, "LOG_DIR", str(tmp_path / "log"))
    monkeypatch.setattr(
        psiphon.config, "vwn_conf_get",
        lambda k: "native" if k == "WARP_METHOD" else None)
    ports = []
    monkeypatch.setattr(psiphon.shell, "port_listening",
                        lambda p, *a, **k: ports.append(p) or False)

    assert psiphon.install(country="DE", tunnel_mode="warp") is False
    assert ports == [10808]
    assert not os.path.exists(psiphon.CONFIG)
    assert not os.path.exists(psiphon.MODE_FILE)


def test_install_warp_mode_known_method_uses_its_port(monkeypatch, tmp_path):
    binp = tmp_path / "psiphon-tunnel-core"
    binp.write_text("x")
    monkeypatch.setattr(psiphon, "BIN", str(binp))
    monkeypatch.setattr(psiphon, "CONFIG", str(tmp_path / "psiphon.json"))
    monkeypatch.setattr(psiphon, "SERVICE", str(tmp_path / "psiphon.service"))
    monkeypatch.setattr(psiphon, "MODE_FILE", str(tmp_path / "psiphon_mode"))
    monkeypatch.setattr(psiphon, "COUNTRY_FILE", str(tmp_path / "psiphon_country"))
    monkeypatch.setattr(psiphon, "DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(psiphon, "LOG_DIR", str(tmp_path / "log"))
    monkeypatch.setattr(psiphon.config, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(psiphon.time, "sleep", lambda s: None)
    monkeypatch.setattr(
        psiphon.config, "vwn_conf_get",
        lambda k: "amnezia" if k == "WARP_METHOD" else None)
    ports = []
    monkeypatch.setattr(psiphon.shell, "port_listening",
                        lambda p, *a, **k: ports.append(p) or True)
    monkeypatch.setattr(psiphon.shell, "run",
                        lambda *a, **k: type("R", (), {
                            "returncode": 0, "stdout": "x86_64"})())
    monkeypatch.setattr(psiphon, "add_outbound", lambda *a: None)
    monkeypatch.setattr("vwn.cores.refresh.restart_active_services",
                        lambda: None)

    assert psiphon.install(country="DE", tunnel_mode="warp") is True
    assert 10809 in ports
    with open(psiphon.CONFIG) as f:
        cfg = json.load(f)
    assert cfg["UpstreamProxyURL"] == "socks5://127.0.0.1:10809"


def test_change_country_warp_uses_warp_port(monkeypatch, tmp_path):
    monkeypatch.setattr(psiphon, "CONFIG", str(tmp_path / "psiphon.json"))
    monkeypatch.setattr(psiphon, "MODE_FILE", str(tmp_path / "psiphon_mode"))
    monkeypatch.setattr(psiphon, "COUNTRY_FILE", str(tmp_path / "psiphon_country"))
    monkeypatch.setattr(
        psiphon.config, "vwn_conf_get",
        lambda k: "amnezia" if k == "WARP_METHOD" else None)
    (tmp_path / "psiphon_mode").write_text("warp")
    monkeypatch.setattr(psiphon.shell, "run",
                        lambda *a, **k: type("R", (), {
                            "returncode": 0, "stdout": ""})())

    psiphon.change_country("DE")
    with open(psiphon.CONFIG) as f:
        cfg = json.load(f)
    assert cfg["UpstreamProxyURL"] == "socks5://127.0.0.1:10809"
    assert cfg["EgressRegion"] == "DE"


def test_install_warp_mode(monkeypatch, tmp_path):
    monkeypatch.setattr(psiphon, "BIN", str(tmp_path / "psiphon-tunnel-core"))
    monkeypatch.setattr(psiphon, "CONFIG", str(tmp_path / "psiphon.json"))
    monkeypatch.setattr(psiphon, "SERVICE", str(tmp_path / "psiphon.service"))
    monkeypatch.setattr(psiphon, "MODE_FILE", str(tmp_path / "psiphon_mode"))
    monkeypatch.setattr(psiphon, "COUNTRY_FILE", str(tmp_path / "psiphon_country"))
    monkeypatch.setattr(psiphon, "DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(psiphon, "LOG_DIR", str(tmp_path / "log"))
    monkeypatch.setattr(psiphon.config, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(psiphon.time, "sleep", lambda s: None)

    calls = []
    class R:
        returncode = 0
        stdout = "x86_64"
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return R()
    monkeypatch.setattr(psiphon.shell, "run", fake_run)

    psiphon.install(country="DE", tunnel_mode="warp")

    with open(psiphon.CONFIG) as f:
        cfg = json.load(f)
    assert cfg["EgressRegion"] == "DE"
    assert cfg["UpstreamProxyURL"] == "socks5://127.0.0.1:40000"
    assert "RemoteServerListURLs" in cfg
    assert "RemoteServerListUrl" not in cfg
    assert open(psiphon.MODE_FILE).read().strip() == "warp"
    assert open(psiphon.COUNTRY_FILE).read().strip() == "DE"


def test_add_xray_outbound(monkeypatch, tmp_path):
    from vwn.modules import _outbound as ob
    monkeypatch.setattr(psiphon.config, "XRAY_DIR", str(tmp_path))
    cfg_path = tmp_path / "grpc.json"
    cfg = {"outbounds": [{"tag": "free", "protocol": "freedom"},
                          {"tag": "block", "protocol": "blackhole"}]}
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)

    ob.add_outbound("psiphon", "socks", 40002)

    with open(cfg_path) as f:
        cfg2 = json.load(f)
    tags = [o["tag"] for o in cfg2["outbounds"]]
    assert "psiphon" in tags
    assert tags.index("psiphon") < tags.index("block")


def test_remove_xray_outbound(monkeypatch, tmp_path):
    from vwn.modules import _outbound as ob
    monkeypatch.setattr(psiphon.config, "XRAY_DIR", str(tmp_path))
    cfg_path = tmp_path / "grpc.json"
    cfg = {"outbounds": [{"tag": "free"}, {"tag": "psiphon"}, {"tag": "block"}],
           "routing": {"rules": [{"outboundTag": "psiphon"}]}}
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)

    ob.remove_outbound("psiphon")

    with open(cfg_path) as f:
        cfg2 = json.load(f)
    tags = [o["tag"] for o in cfg2["outbounds"]]
    assert "psiphon" not in tags
    assert not any(r.get("outboundTag") == "psiphon" for r in cfg2["routing"]["rules"])


def test_remove(monkeypatch, tmp_path):
    monkeypatch.setattr(psiphon, "SERVICE", str(tmp_path / "psiphon.service"))
    monkeypatch.setattr(psiphon, "BIN", str(tmp_path / "psiphon-tunnel-core"))
    monkeypatch.setattr(psiphon, "CONFIG", str(tmp_path / "psiphon.json"))
    monkeypatch.setattr(psiphon, "MODE_FILE", str(tmp_path / "psiphon_mode"))
    monkeypatch.setattr(psiphon, "COUNTRY_FILE", str(tmp_path / "psiphon_country"))
    monkeypatch.setattr(psiphon, "DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(psiphon, "LOG_DIR", str(tmp_path / "log"))
    monkeypatch.setattr(psiphon.config, "XRAY_DIR", str(tmp_path))
    cache = psiphon._countries_cache_path()
    # create dummy files to remove
    for p in [psiphon.SERVICE, psiphon.BIN, psiphon.CONFIG, psiphon.MODE_FILE,
              psiphon.COUNTRY_FILE, cache]:
        with open(p, "w") as f:
            f.write("x")
    os.makedirs(psiphon.DATA_DIR, exist_ok=True)
    os.makedirs(psiphon.LOG_DIR, exist_ok=True)

    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(psiphon.shell, "run", fake_run)

    psiphon.remove()

    assert not os.path.isfile(psiphon.SERVICE)
    assert not os.path.isfile(psiphon.BIN)
    assert not os.path.isfile(psiphon.COUNTRY_FILE)
    assert not os.path.isfile(cache)
    flat = [" ".join(c) for c in calls]
    assert any("stop" in c for c in flat)
    assert any("daemon-reload" in c for c in flat)


def test_add_domain(monkeypatch, tmp_path):
    from vwn.modules import _domains
    monkeypatch.setattr(psiphon.config, "XRAY_DIR", str(tmp_path))

    cfg = {"routing": {"rules": []}, "outbounds": [{"tag": "psiphon"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)

    ok = psiphon.add_domain("example.com")
    assert ok is True
    assert psiphon.list_domains() == ["example.com"]
    assert psiphon.config.vwn_conf_get("PSIPHON_TUNNEL_MODE") == "Split"


@pytest.mark.parametrize("bad", ["", "bad domain", "a/b", "example.com\n"])
def test_add_domain_validates_domain(monkeypatch, tmp_path, bad):
    monkeypatch.setattr(psiphon.config, "XRAY_DIR", str(tmp_path))
    with pytest.raises(ValueError):
        psiphon.add_domain(bad)
    assert not (tmp_path / "psiphon_domains.txt").exists()


def test_remove_domain(monkeypatch, tmp_path):
    from vwn.modules import _domains
    monkeypatch.setattr(psiphon.config, "XRAY_DIR", str(tmp_path))

    cfg = {"routing": {"rules": [
        {"type": "field", "domain": ["domain:example.com"], "outboundTag": "psiphon"},
    ]}, "outbounds": [{"tag": "psiphon"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)
    (tmp_path / "psiphon_domains.txt").write_text("example.com\n", encoding="utf-8")

    psiphon.remove_domain(0)
    assert psiphon.list_domains() == []


def test_reapply_routing_global(monkeypatch, tmp_path):
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    vc.vwn_conf_set("PSIPHON_TUNNEL_MODE", "Global")

    cfg = {"routing": {"rules": []}, "outbounds": [
        {"tag": "psiphon", "protocol": "socks"},
        {"tag": "free"},
    ]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)

    psiphon.reapply_routing()

    with open(p) as f:
        result = json.load(f)
    port_rules = [r for r in result["routing"]["rules"]
                  if r.get("outboundTag") == "psiphon" and r.get("port") == "0-65535"]
    assert len(port_rules) == 1


def test_reapply_routing_split(monkeypatch, tmp_path):
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    vc.vwn_conf_set("PSIPHON_TUNNEL_MODE", "Split")

    cfg = {"routing": {"rules": []}, "outbounds": [
        {"tag": "psiphon", "protocol": "socks"},
        {"tag": "free"},
    ]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)
    (tmp_path / "psiphon_domains.txt").write_text("google.com\n", encoding="utf-8")

    psiphon.reapply_routing()

    with open(p) as f:
        result = json.load(f)
    split_rules = [r for r in result["routing"]["rules"]
                   if r.get("outboundTag") == "psiphon" and r.get("domain")]
    assert len(split_rules) == 1
    assert "domain:google.com" in split_rules[0]["domain"]


def test_reapply_routing_no_mode(monkeypatch, tmp_path):
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    if os.path.isfile(vc.vwn_conf_path()):
        os.remove(vc.vwn_conf_path())

    cfg = {"routing": {"rules": []}, "outbounds": [{"tag": "psiphon"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)

    psiphon.reapply_routing()

    with open(p) as f:
        result = json.load(f)
    assert len(result["routing"]["rules"]) == 0


def test_install_soft_fails_when_port_not_listening(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(psiphon, "BIN", str(tmp_path / "psiphon-tunnel-core"))
    monkeypatch.setattr(psiphon, "CONFIG", str(tmp_path / "psiphon.json"))
    monkeypatch.setattr(psiphon, "SERVICE", str(tmp_path / "psiphon.service"))
    monkeypatch.setattr(psiphon, "MODE_FILE", str(tmp_path / "psiphon_mode"))
    monkeypatch.setattr(psiphon, "COUNTRY_FILE", str(tmp_path / "psiphon_country"))
    monkeypatch.setattr(psiphon, "DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(psiphon, "LOG_DIR", str(tmp_path / "log"))
    monkeypatch.setattr(psiphon.config, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(psiphon.time, "sleep", lambda s: None)
    monkeypatch.setattr(psiphon.shell, "port_listening", lambda *a, **k: False)
    class R:
        returncode = 0
        stdout = "x86_64"
    monkeypatch.setattr(psiphon.shell, "run", lambda *a, **k: R())
    added = []
    monkeypatch.setattr(psiphon, "add_outbound", lambda *a: added.append(a))

    assert psiphon.install() is False
    assert added == []
    assert "не запустился" in capsys.readouterr().out


def test_install_success_adds_outbound(monkeypatch, tmp_path):
    monkeypatch.setattr(psiphon, "BIN", str(tmp_path / "psiphon-tunnel-core"))
    monkeypatch.setattr(psiphon, "CONFIG", str(tmp_path / "psiphon.json"))
    monkeypatch.setattr(psiphon, "SERVICE", str(tmp_path / "psiphon.service"))
    monkeypatch.setattr(psiphon, "MODE_FILE", str(tmp_path / "psiphon_mode"))
    monkeypatch.setattr(psiphon, "COUNTRY_FILE", str(tmp_path / "psiphon_country"))
    monkeypatch.setattr(psiphon, "DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(psiphon, "LOG_DIR", str(tmp_path / "log"))
    monkeypatch.setattr(psiphon.config, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(psiphon.time, "sleep", lambda s: None)
    monkeypatch.setattr(psiphon.shell, "port_listening", lambda *a, **k: True)
    class R:
        returncode = 0
        stdout = "x86_64"
    monkeypatch.setattr(psiphon.shell, "run", lambda *a, **k: R())
    added = []
    monkeypatch.setattr(psiphon, "add_outbound", lambda *a: added.append(a))
    monkeypatch.setattr("vwn.cores.refresh.restart_active_services", lambda: None)

    assert psiphon.install() is True
    assert added == [("psiphon", "socks", psiphon.PORT)]


def test_add_outbound_updates_existing_tag(monkeypatch, tmp_path):
    from vwn.modules import _outbound as ob
    monkeypatch.setattr(psiphon.config, "XRAY_DIR", str(tmp_path))
    cfg_path = tmp_path / "grpc.json"
    cfg = {"outbounds": [
        {"tag": "free", "protocol": "freedom"},
        {"tag": "psiphon", "protocol": "socks",
         "settings": {"servers": [{"address": "127.0.0.1", "port": 1}]}},
        {"tag": "block", "protocol": "blackhole"},
    ]}
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)

    ob.add_outbound("psiphon", "socks", 40002)

    with open(cfg_path) as f:
        cfg2 = json.load(f)
    ipsi = [o for o in cfg2["outbounds"] if o.get("tag") == "psiphon"]
    assert len(ipsi) == 1
    assert ipsi[0]["settings"]["port"] == 40002
    assert ipsi[0]["settings"]["address"] == "127.0.0.1"
    tags = [o["tag"] for o in cfg2["outbounds"]]
    assert tags.index("psiphon") < tags.index("block")


def test_change_country_does_not_ignore_stopped_warp(monkeypatch, tmp_path):
    monkeypatch.setattr(psiphon, "CONFIG", str(tmp_path / "psiphon.json"))
    monkeypatch.setattr(psiphon, "MODE_FILE", str(tmp_path / "psiphon_mode"))
    monkeypatch.setattr(psiphon, "COUNTRY_FILE", str(tmp_path / "psiphon_country"))
    (tmp_path / "psiphon_mode").write_text("warp")
    monkeypatch.setattr(
        psiphon.config, "vwn_conf_get",
        lambda k: "native" if k == "WARP_METHOD" else (
            "1" if k == "WARP_STOPPED" else None))
    calls = []
    monkeypatch.setattr(psiphon.shell, "run",
                        lambda *a, **k: calls.append(a) or type("R", (), {})())
    assert psiphon.change_country("DE") is False
    assert not os.path.exists(psiphon.CONFIG)
    assert calls == []
    assert psiphon.config.vwn_conf_get("WARP_STOPPED") == "1"


def test_psiphon_configs_and_service_permissions(monkeypatch, tmp_path):
    binp = tmp_path / "psiphon-tunnel-core"
    binp.write_text("x", encoding="utf-8")
    monkeypatch.setattr(psiphon, "BIN", str(binp))
    monkeypatch.setattr(psiphon, "CONFIG", str(tmp_path / "psiphon.json"))
    monkeypatch.setattr(psiphon, "SERVICE", str(tmp_path / "psiphon.service"))
    monkeypatch.setattr(psiphon, "MODE_FILE", str(tmp_path / "psiphon_mode"))
    monkeypatch.setattr(psiphon, "COUNTRY_FILE",
                        str(tmp_path / "psiphon_country"))
    monkeypatch.setattr(psiphon, "DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(psiphon, "LOG_DIR", str(tmp_path / "log"))
    monkeypatch.setattr(psiphon.config, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(psiphon.time, "sleep", lambda s: None)
    monkeypatch.setattr(psiphon.shell, "port_listening", lambda *a, **k: True)
    monkeypatch.setattr(psiphon.shell, "service_active", lambda s: True)

    class R:
        returncode = 0
        stdout = "x86_64"
        stderr = ""

    monkeypatch.setattr(psiphon.shell, "run", lambda *a, **k: R())
    monkeypatch.setattr(psiphon, "add_outbound", lambda *a: None)
    monkeypatch.setattr("vwn.cores.refresh.restart_active_services",
                        lambda: None)

    assert psiphon.install(country="DE") is True
    for path in (psiphon.CONFIG, psiphon.SERVICE, psiphon.MODE_FILE,
                 psiphon.COUNTRY_FILE):
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o644, path


# ── Динамический список стран ─────────────────────────────────

import subprocess
import zlib

from vwn.modules import _countries

TEST_PUBKEY = (
    "MIGdMA0GCSqGSIb3DQEBAQUAA4GLADCBhwKBgQCv2s8SKwzl0tN5jerP6njVrQlP"
    "tv1IkEznA5JBDtTLUQTALSAs4ajRQMnpatHdAfsi2f2RGvKWswuwd7HpuPp3lh9IC"
    "613cvBX3e7tPjLSRi3kVXs+rB7jp8gGe4kLiR48EoGt4g74jzDXrhp44DXU7ODXa"
    "yZp1vqMtplWxiIRowIBAw==")
TEST_SIG = (
    "dz9tTBjhirgAwAu45KiSIt5yfCfa400Vm9JOVPghqPSw9QHchHkug18upRZDOb8d"
    "qzJyXL79TM4M0Tvq9ToVcRcAkJonZs+HeOXdvOsP502kB1sXQdgI7BDmiESwByP7"
    "m9ycphmxT/luRN7blc0FfsfSyx8Sli6id1LD4a4lzZY=")
TEST_FORGED_SIG = (
    "R9XJRryk9SVi0HqP2cXWTLsar8SDHval+idaYPmTisrzvdXLwLd4GyyU8FSWyDnY"
    "DvHKvK6+VNjzxfDx4YQRezVx6LHp3HL06veWIZOtB20PlaV2CsAIgOF4f25s3GNO"
    "EeSLpG2SIPfzbQgBjwasrXcDTultYRkXElok5GHe3sQ=")
TEST_DATA = (
    "30203020302030207b22726567696f6e223a20226465222c20226970223a20"
    "22312e322e332e34227d\n"
    "30203020302030207b22726567696f6e223a20225553222c20226970223a20"
    "22352e362e372e38227d\n"
    "30203020302030207b22726567696f6e223a20223f3f222c20226970223a20"
    "22392e392e392e39227d")
TEST_SERVER_SIG = (
    "M8f1M+lmOy2pn3mtBUJkdWos3snJ6lCcm4TWgqRhI3mpPk50rYmEv3Ib5CxdTQU8"
    "A0KrlxcyQd7r2VHaoqU0S/YBMzr3Je0o5rOZiNE0Ssjo36e/GLgxrsKqL3SMgKwO"
    "8QBM8xYXL8cwo4nazezEP19d2FEu6dq9wFNrClZt534=")


def _digest_for(pubkey):
    return base64.b64encode(hashlib.sha256(pubkey.encode()).digest()).decode()


def _package(data=TEST_DATA, signature=TEST_SERVER_SIG,
             digest=None, pubkey=TEST_PUBKEY):
    return zlib.compress(json.dumps({
        "data": data,
        "signature": signature,
        "signingPublicKeyDigest": digest or _digest_for(pubkey),
    }).encode("utf-8"))


def test_verify_signature_accepts_valid():
    assert psiphon._verify_signature(
        TEST_PUBKEY, b"test payload", TEST_SIG) is True


def test_verify_signature_rejects_tampered_payload_or_signature():
    assert psiphon._verify_signature(
        TEST_PUBKEY, b"other payload", TEST_SIG) is False
    assert psiphon._verify_signature(
        TEST_PUBKEY, b"test payload", TEST_SIG[:-4] + "AAAA") is False
    assert psiphon._verify_signature(
        TEST_PUBKEY, b"test payload", "not base64!!!") is False
    assert psiphon._verify_signature(
        "not a key", b"test payload", TEST_SIG) is False


def test_verify_signature_rejects_garbage_prefix_e3():
    # EM содержит корректный хвост 00 01 FF..00 DI H, но перед ним мусор:
    # строгая проверка обязана отвергнуть (иначе e=3 позволяет подделку).
    assert psiphon._verify_signature(
        TEST_PUBKEY, b"test payload", TEST_FORGED_SIG) is False


def test_verify_server_list_ok():
    regions = psiphon._verify_server_list(_package(), TEST_PUBKEY)
    assert regions == {"DE", "US"}


def test_verify_server_list_stale_digest():
    digest = _digest_for(psiphon.SERVER_LIST_KEY)
    with pytest.raises(ValueError, match="SERVER_LIST_KEY устарел"):
        psiphon._verify_server_list(_package(digest=digest), TEST_PUBKEY)


def test_verify_server_list_bad_signature_and_tampered_data():
    with pytest.raises(ValueError, match="подпись"):
        psiphon._verify_server_list(_package(signature=TEST_FORGED_SIG),
                                    TEST_PUBKEY)
    with pytest.raises(ValueError, match="подпись"):
        psiphon._verify_server_list(_package(data=TEST_DATA + "\n30"),
                                    TEST_PUBKEY)


def test_verify_server_list_rejects_decompression_bomb(monkeypatch):
    monkeypatch.setattr(psiphon, "_MAX_SERVER_LIST_SIZE", 64)
    raw = zlib.compress(b"x" * 1000)
    with pytest.raises(ValueError, match="лимит"):
        psiphon._verify_server_list(raw, TEST_PUBKEY)


EMPTY_DATA = '30203020302030207b22726567696f6e223a20223f3f227d'
EMPTY_SIG = (
    "miAd6IieJUQ2wgyyicx8DmCTqRFsoXvJZImmbBLi2JWez5XaYgpgAlka2iYcEdYN"
    "b93zjXwFveIeoG7hzJT5pAZHVJ6+jDczwT8NDqlpF5G+0dilKHAr2jprLG1MSVvr"
    "S8jKYCcaBA+AkGh3oMMfHzNVF9CvL5fnKN5+mVAMI7g=")


def test_verify_server_list_empty_regions():
    with pytest.raises(ValueError, match="не содержит стран"):
        psiphon._verify_server_list(
            _package(data=EMPTY_DATA, signature=EMPTY_SIG), TEST_PUBKEY)


def test_fetch_countries_downloads_verifies_and_removes_tmp(monkeypatch):
    calls = []
    verified = []

    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        tmp = cmd[cmd.index("-o") + 1]
        with open(tmp, "wb") as fh:
            fh.write(b"raw-list")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def fake_verify(raw):
        verified.append(raw)
        return {"DE", "US"}

    monkeypatch.setattr(psiphon.shell, "run", fake_run)
    monkeypatch.setattr(psiphon, "_verify_server_list", fake_verify)
    assert psiphon._fetch_countries() == {"DE", "US"}
    assert verified == [b"raw-list"]
    assert any("curl" in c for c in calls)
    assert calls[0][calls[0].index("--max-filesize") + 1] == str(
        psiphon._MAX_SERVER_LIST_SIZE)
    tmp = calls[0][calls[0].index("-o") + 1]
    assert not os.path.exists(tmp)


def test_fetch_countries_removes_tmp_on_error(monkeypatch):
    paths = []

    def fake_run(cmd, *a, **kw):
        tmp = cmd[cmd.index("-o") + 1]
        paths.append(tmp)
        raise subprocess.CalledProcessError(22, cmd)

    monkeypatch.setattr(psiphon.shell, "run", fake_run)
    with pytest.raises(subprocess.CalledProcessError):
        psiphon._fetch_countries()
    assert paths and not os.path.exists(paths[0])


def test_fetch_countries_rejects_empty_file(monkeypatch):
    paths = []

    def fake_run(cmd, *a, **kw):
        paths.append(cmd[cmd.index("-o") + 1])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(psiphon.shell, "run", fake_run)
    with pytest.raises(ValueError, match="пуст"):
        psiphon._fetch_countries()
    assert paths and not os.path.exists(paths[0])


def test_fetch_countries_rejects_oversized_file(monkeypatch):
    paths = []
    monkeypatch.setattr(psiphon, "_MAX_SERVER_LIST_SIZE", 8)

    def fake_run(cmd, *a, **kw):
        tmp = cmd[cmd.index("-o") + 1]
        paths.append(tmp)
        with open(tmp, "wb") as fh:
            fh.write(b"x" * 9)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(psiphon.shell, "run", fake_run)
    with pytest.raises(ValueError, match="лимит размера"):
        psiphon._fetch_countries()
    assert paths and not os.path.exists(paths[0])


def test_list_countries_fresh_cache_skips_fetch(monkeypatch):
    path = psiphon._countries_cache_path()
    _countries.write_country_cache(path, ["de", "US"])

    def boom():
        raise AssertionError("fetch must not be called")

    monkeypatch.setattr(psiphon, "_fetch_countries", boom)
    result = psiphon.list_countries()
    assert [c for c, _ in result] == ["DE", "US"]


def test_list_countries_fetch_success_writes_cache(monkeypatch):
    monkeypatch.setattr(psiphon, "_fetch_countries",
                        lambda: {"de", "US"})
    result = psiphon.list_countries()
    assert [c for c, _ in result] == ["DE", "US"]
    codes, fresh = _countries.read_country_cache(
        psiphon._countries_cache_path())
    assert (codes, fresh) == (["DE", "US"], True)


def test_list_countries_returns_fetched_when_cache_write_fails(
        monkeypatch, capsys):
    monkeypatch.setattr(psiphon, "_fetch_countries", lambda: {"DE"})
    monkeypatch.setattr(
        _countries, "write_country_cache",
        lambda *a, **k: (_ for _ in ()).throw(OSError("read-only")))

    result = psiphon.list_countries()

    assert [c for c, _ in result] == ["DE"]
    assert "кэш не записан" in capsys.readouterr().out


def test_list_countries_fetch_error_uses_stale_cache(monkeypatch, capsys):
    path = psiphon._countries_cache_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"updated": 0, "codes": ["FR"]}, fh)

    def fail():
        raise ValueError("SERVER_LIST_KEY устарел: signingPublicKeyDigest "
                         "не совпадает")

    monkeypatch.setattr(psiphon, "_fetch_countries", fail)
    result = psiphon.list_countries()
    assert [c for c, _ in result] == ["FR"]
    out = " ".join(capsys.readouterr().out.split())
    assert "SERVER_LIST_KEY устарел" in out


def test_list_countries_fetch_error_without_cache_uses_hardcoded(
        monkeypatch, capsys):
    def fail():
        raise ValueError("подпись server list не прошла проверку")

    monkeypatch.setattr(psiphon, "_fetch_countries", fail)
    assert psiphon.list_countries() == psiphon.COUNTRIES
    out = " ".join(capsys.readouterr().out.split())
    assert "подпись server list не прошла проверку" in out


def test_list_countries_warns_safely_on_markup_in_reason(
        monkeypatch, capsys):
    monkeypatch.setattr(
        psiphon, "_fetch_countries",
        lambda: (_ for _ in ()).throw(RuntimeError("[/red]")))

    assert psiphon.list_countries() == psiphon.COUNTRIES
    assert "[/red]" in capsys.readouterr().out
