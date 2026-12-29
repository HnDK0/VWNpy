"""Tests for tor module."""

import io
import os
import stat

import pytest

from vwn.modules import tor


@pytest.fixture(autouse=True)
def _apt(monkeypatch):
    from vwn.core import system
    monkeypatch.setattr(system, "identify_os", lambda: "apt")


def test_status_inactive(monkeypatch):
    monkeypatch.setattr(tor.shell, "service_active", lambda s: False)
    s = tor.status()
    assert s["active"] is False
    assert s["port"] == 40003


def test_status_active(monkeypatch, tmp_path):
    monkeypatch.setattr(tor.shell, "service_active", lambda s: True)
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "torrc"))
    with open(tor.CONFIG, "w") as f:
        f.write("SocksPort 127.0.0.1:40003\nExitNodes {DE}\nStrictNodes 1\n")
    s = tor.status()
    assert s["active"] is True
    assert s["country"] == "DE"


def test_install(monkeypatch, tmp_path):
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "torrc"))
    monkeypatch.setattr(tor.time, "sleep", lambda s: None)
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: True)
    calls = []
    class R:
        returncode = 0
        stdout = ""
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return R()
    monkeypatch.setattr(tor.shell, "run", fake_run)
    monkeypatch.setattr(tor, "add_outbound", lambda *a: None)
    monkeypatch.setattr("vwn.cores.refresh.apply_tunnel_change", lambda: None)

    assert tor.install() is True

    flat = [" ".join(c) for c in calls]
    assert any("install" in c for c in flat)
    assert any("enable" in c for c in flat)
    assert os.path.isfile(tor.CONFIG)
    with open(tor.CONFIG) as f:
        assert "SocksPort" in f.read()


def test_install_soft_fails_when_port_not_listening(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "torrc"))
    monkeypatch.setattr(tor.time, "sleep", lambda s: None)
    class R:
        returncode = 0
        stdout = ""
    monkeypatch.setattr(tor.shell, "run", lambda *a, **k: R())
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: False)
    added = []
    monkeypatch.setattr(tor, "add_outbound", lambda *a: added.append(a))

    assert tor.install() is False
    assert added == []
    assert "не запустился" in capsys.readouterr().out


def test_install_with_country(monkeypatch, tmp_path):
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "torrc"))
    monkeypatch.setattr(tor.time, "sleep", lambda s: None)
    class R:
        returncode = 0
        stdout = ""
    monkeypatch.setattr(tor.shell, "run", lambda *a, **k: R())
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: True)
    monkeypatch.setattr(tor, "add_outbound", lambda *a: None)
    monkeypatch.setattr("vwn.cores.refresh.apply_tunnel_change", lambda: None)

    assert tor.install(country="CH") is True

    with open(tor.CONFIG) as f:
        content = f.read()
    assert "ExitNodes {CH}" in content
    assert "StrictNodes 1" in content


def test_remove(monkeypatch, tmp_path):
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "torrc"))
    with open(tor.CONFIG, "w") as f:
        f.write("SocksPort 40003\n")
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(tor.shell, "run", fake_run)

    tor.remove()

    assert not os.path.isfile(tor.CONFIG)
    flat = [" ".join(c) for c in calls]
    assert any("stop" in c for c in flat)
    assert any("remove" in c or "purge" in c for c in flat)


def test_change_country(monkeypatch, tmp_path):
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "torrc"))
    with open(tor.CONFIG, "w") as f:
        f.write("SocksPort 40003\n")
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(tor.shell, "run", fake_run)

    tor.change_country("US")

    with open(tor.CONFIG) as f:
        content = f.read()
    assert "ExitNodes {US}" in content
    assert any("restart" in str(c) for c in calls)


class _FakeControlSocket:
    def __init__(self, replies):
        self.sent = b""
        self._replies = list(replies)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def sendall(self, data):
        self.sent += data

    def makefile(self, mode):
        return io.BytesIO(b"\r\n".join(self._replies) + b"\r\n")


def test_renew_circuit(monkeypatch, tmp_path):
    import socket
    sock = _FakeControlSocket([b"250 OK", b"250 OK"])
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: sock)
    monkeypatch.setattr(tor, "COOKIE_FILE", str(tmp_path / "missing-cookie"))
    tor.renew_circuit()
    assert sock.sent.startswith(b"AUTHENTICATE")
    assert b"SIGNAL NEWNYM" in sock.sent


def test_renew_circuit_uses_cookie(monkeypatch, tmp_path):
    import socket
    cookie = tmp_path / "control_auth_cookie"
    cookie.write_bytes(b"\x01\xab")
    sock = _FakeControlSocket([b"250 OK", b"250 OK"])
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: sock)
    monkeypatch.setattr(tor, "COOKIE_FILE", str(cookie))
    tor.renew_circuit()
    assert sock.sent.startswith(b"AUTHENTICATE 01ab\r\n")
    assert b"SIGNAL NEWNYM" in sock.sent


def test_renew_circuit_raises_on_auth_failure(monkeypatch, tmp_path):
    import socket
    sock = _FakeControlSocket([b"515 Authentication required"])
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: sock)
    monkeypatch.setattr(tor, "COOKIE_FILE", str(tmp_path / "missing-cookie"))
    with pytest.raises(RuntimeError, match="authentication"):
        tor.renew_circuit()


def test_renew_circuit_raises_on_newnym_failure(monkeypatch, tmp_path):
    import socket
    sock = _FakeControlSocket([b"250 OK", b"552 Unrecognized signal"])
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: sock)
    monkeypatch.setattr(tor, "COOKIE_FILE", str(tmp_path / "missing-cookie"))
    with pytest.raises(RuntimeError, match="NEWNYM"):
        tor.renew_circuit()


def test_change_country_preserves_bridges(monkeypatch, tmp_path):
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "torrc"))
    with open(tor.CONFIG, "w") as f:
        f.write(
            "SocksPort 40003\n"
            "UseBridges 1\n"
            "ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy\n"
            "Bridge obfs4 1.2.3.4:443 cert=abc\n"
            "ExitNodes {DE}\n"
        )
    class R:
        returncode = 0
        stdout = ""
    monkeypatch.setattr(tor.shell, "run", lambda *a, **k: R())

    tor.change_country("US")

    with open(tor.CONFIG) as f:
        content = f.read()
    assert "ExitNodes {US}" in content
    assert "UseBridges 1" in content
    assert "ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy" in content
    assert "Bridge obfs4 1.2.3.4:443 cert=abc" in content


def test_install_preserves_bridges(monkeypatch, tmp_path):
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "torrc"))
    with open(tor.CONFIG, "w") as f:
        f.write("UseBridges 1\nBridge obfs4 1.2.3.4:443 cert=abc\n")
    class R:
        returncode = 0
        stdout = "/usr/bin/tor"
    monkeypatch.setattr(tor.shell, "run", lambda *a, **k: R())
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: True)
    monkeypatch.setattr(tor, "add_outbound", lambda *a: None)
    monkeypatch.setattr("vwn.cores.refresh.apply_tunnel_change", lambda: None)

    assert tor.install() is True
    with open(tor.CONFIG) as f:
        content = f.read()
    assert "UseBridges 1" in content
    assert "Bridge obfs4 1.2.3.4:443 cert=abc" in content


# ── Bridges ─────────────────────────────────────────────────

def test_install_obfs4(monkeypatch):
    calls = []
    class R:
        returncode = 0
        stdout = "/usr/bin/obfs4proxy"
    monkeypatch.setattr(tor.shell, "run", lambda *a, **k: R())
    assert tor.install_obfs4()
    # already installed → no apt calls


def test_install_obfs4_not_found(monkeypatch):
    class R:
        returncode = 0
        stdout = ""
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        if "which" in cmd:
            return type("R", (), {"returncode": 1, "stdout": ""})()
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(tor.shell, "run", fake_run)
    assert tor.install_obfs4()
    assert any("obfs4proxy" in str(c) for c in calls)


def test_install_obfs4_fallback_lyrebird(monkeypatch):
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        if "which" in cmd:
            return type("R", (), {"returncode": 1, "stdout": ""})()
        if "lyrebird" in cmd:
            return type("R", (), {"returncode": 0, "stdout": ""})()
        if "obfs4proxy" in cmd:
            return type("R", (), {"returncode": 1, "stdout": ""})()
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(tor.shell, "run", fake_run)
    assert tor.install_obfs4()
    assert any("lyrebird" in str(c) for c in calls)


def test_install_uses_package_manager(monkeypatch, tmp_path):
    from vwn.core import system
    monkeypatch.setattr(system, "identify_os", lambda: "dnf")
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        if cmd[:2] == ["which", "tor"]:
            return type("R", (), {"returncode": 1, "stdout": ""})()
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(tor.shell, "run", fake_run)
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "torrc"))
    monkeypatch.setattr(tor.time, "sleep", lambda s: None)
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: True)
    monkeypatch.setattr(tor, "add_outbound", lambda *a: None)
    monkeypatch.setattr("vwn.cores.refresh.apply_tunnel_change", lambda: None)

    assert tor.install() is True
    flat = [" ".join(c) for c in calls]
    assert not any(c.startswith("apt-get") for c in flat)
    assert any(c.startswith("dnf") and "install" in c and " tor" in c for c in flat)


def test_add_bridges(monkeypatch, tmp_path):
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "torrc"))
    with open(tor.CONFIG, "w") as f:
        f.write("SocksPort 40003\n")
    class R:
        returncode = 0
        stdout = "/usr/bin/obfs4proxy"
    monkeypatch.setattr(tor.shell, "run", lambda *a, **k: R())
    ok = tor.add_bridges("obfs4", ["obfs4 1.2.3.4:443 FINGERPRINT cert=abc iat-mode=0"])
    assert ok
    with open(tor.CONFIG) as f:
        content = f.read()
    assert "UseBridges 1" in content
    assert "ClientTransportPlugin" in content
    assert "Bridge obfs4 1.2.3.4" in content


def test_remove_bridges(monkeypatch, tmp_path):
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "torrc"))
    with open(tor.CONFIG, "w") as f:
        f.write("SocksPort 40003\nUseBridges 1\nBridge obfs4 1.2.3.4:443 cert=abc\n")
    class R:
        returncode = 0
        stdout = ""
    monkeypatch.setattr(tor.shell, "run", lambda *a, **k: R())
    tor.remove_bridges()
    with open(tor.CONFIG) as f:
        content = f.read()
    assert "UseBridges" not in content
    assert "Bridge" not in content


def test_bridge_status_in_config(monkeypatch, tmp_path):
    monkeypatch.setattr(tor.shell, "service_active", lambda s: True)
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "torrc"))
    with open(tor.CONFIG, "w") as f:
        f.write("UseBridges 1\nBridge obfs4 1.2.3.4:443\nBridge obfs4 5.6.7.8:443\n")
    s = tor.status()
    assert s["bridges"] is True
    assert s["bridge_count"] == 2


# ── Domains (Split) ──────────────────────────────────────────

def test_add_domain(monkeypatch, tmp_path):
    monkeypatch.setattr(tor, "DOMAINS_FILE", str(tmp_path / "domains.txt"))
    tor.add_domain("example.com")
    assert tor.list_domains() == ["example.com"]


def test_add_domain_validates_and_is_atomic(monkeypatch, tmp_path):
    monkeypatch.setattr(tor, "DOMAINS_FILE", str(tmp_path / "domains.txt"))
    calls = []
    orig = tor.write_atomic

    def spy(path, content, **kw):
        calls.append(path)
        return orig(path, content, **kw)

    monkeypatch.setattr(tor, "write_atomic", spy)
    for bad in ("", "not a domain", "a/b", "http://example.com",
                "example.com\n"):
        with pytest.raises(ValueError):
            tor.add_domain(bad)
    assert tor.list_domains() == []
    assert calls == []
    assert tor.add_domain("example.com") is True
    assert calls == [str(tmp_path / "domains.txt")]
    assert not list(tmp_path.glob(".domains.txt.*.tmp"))


def test_add_domain_with_outbound_applies_split_and_mode(monkeypatch, tmp_path):
    import json
    from vwn.core import config as vc

    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(tor, "DOMAINS_FILE", str(tmp_path / "tor_domains.txt"))
    monkeypatch.setattr("vwn.cores.refresh.apply_tunnel_change", lambda: None)
    cfg = {"routing": {"rules": [
        {"type": "field", "port": "0-65535", "outboundTag": "free"},
    ]}, "outbounds": [
        {"tag": "tor", "protocol": "socks"},
        {"tag": "free", "protocol": "freedom"},
    ]}
    p = tmp_path / "grpc.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")

    assert tor.add_domain("example.com") is True
    assert vc.vwn_conf_get("TOR_TUNNEL_MODE") == "Split"
    result = json.loads(p.read_text(encoding="utf-8"))
    split = [r for r in result["routing"]["rules"]
             if r.get("outboundTag") == "tor"]
    assert len(split) == 1
    assert split[0]["domain"] == ["domain:example.com"]


def test_remove_domain_without_mode_keeps_outbound(monkeypatch, tmp_path):
    import json
    from vwn.core import config as vc

    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(tor, "DOMAINS_FILE", str(tmp_path / "tor_domains.txt"))
    monkeypatch.setattr("vwn.cores.refresh.apply_tunnel_change", lambda: None)
    cfg = {"routing": {"rules": [
        {"type": "field", "domain": ["domain:example.com"], "outboundTag": "tor"},
        {"type": "field", "port": "0-65535", "outboundTag": "free"},
    ]}, "outbounds": [
        {"tag": "tor", "protocol": "socks"},
        {"tag": "free", "protocol": "freedom"},
    ]}
    p = tmp_path / "grpc.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    (tmp_path / "tor_domains.txt").write_text("example.com\n", encoding="utf-8")
    assert vc.vwn_conf_get("TOR_TUNNEL_MODE") is None

    tor.remove_domain(0)
    result = json.loads(p.read_text(encoding="utf-8"))
    assert tor.list_domains() == []
    assert any(o["tag"] == "tor" for o in result["outbounds"])
    assert not [r for r in result["routing"]["rules"]
                if r.get("outboundTag") == "tor" and r.get("domain")]


def test_add_domain_multi(monkeypatch, tmp_path):
    monkeypatch.setattr(tor, "DOMAINS_FILE", str(tmp_path / "domains.txt"))
    tor.add_domain("b.com")
    tor.add_domain("a.com")
    tor.add_domain("b.com")
    assert tor.list_domains() == ["a.com", "b.com"]


def test_remove_domain(monkeypatch, tmp_path):
    monkeypatch.setattr(tor, "DOMAINS_FILE", str(tmp_path / "domains.txt"))
    tor.add_domain("x.com")
    tor.add_domain("y.com")
    tor.remove_domain(0)
    assert tor.list_domains() == ["y.com"]


def test_add_domain_blocked_in_global(monkeypatch, tmp_path):
    """Global guard — tor.add_domain() возвращает False при Global rule."""
    from vwn.modules._outbound import _paths
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(tor, "DOMAINS_FILE", str(tmp_path / "domains.txt"))

    cfg = {"routing": {"rules": [
        {"type": "field", "port": "0-65535", "outboundTag": "tor"},
    ]}, "outbounds": [{"tag": "tor", "protocol": "socks"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        import json
        json.dump(cfg, f)

    ok = tor.add_domain("example.com")
    assert ok is False
    assert not os.path.isfile(str(tmp_path / "domains.txt"))


def test_apply_domains_skips_global(monkeypatch, tmp_path):
    """_apply_domains() не патчит规则 если есть Global rule."""
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(tor, "DOMAINS_FILE", str(tmp_path / "domains.txt"))
    (tmp_path / "domains.txt").write_text("example.com\n", encoding="utf-8")

    import json
    cfg = {"routing": {"rules": [
        {"type": "field", "port": "0-65535", "outboundTag": "tor"},
    ]}, "outbounds": [{"tag": "tor", "protocol": "socks"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)

    tor._apply_domains()

    with open(p) as f:
        result = json.load(f)
    rules = result["routing"]["rules"]
    assert rules[0].get("port") == "0-65535"
    assert rules[0].get("domain") is None


def test_reapply_routing_global(monkeypatch, tmp_path):
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(tor, "DOMAINS_FILE", str(tmp_path / "domains.txt"))
    vc.vwn_conf_set("TOR_TUNNEL_MODE", "Global")

    import json
    cfg = {"routing": {"rules": []}, "outbounds": [
        {"tag": "tor", "protocol": "socks"},
        {"tag": "free"},
    ]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)

    tor.reapply_routing()

    with open(p) as f:
        result = json.load(f)
    port_rules = [r for r in result["routing"]["rules"]
                  if r.get("outboundTag") == "tor" and r.get("port") == "0-65535"]
    assert len(port_rules) == 1


def test_tor_config_mode_0644(monkeypatch, tmp_path):
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "tor" / "torrc"))
    tor._write_config("DE")
    assert stat.S_IMODE(os.stat(tor.CONFIG).st_mode) == 0o644
    content = open(tor.CONFIG, encoding="utf-8").read()
    assert "ExitNodes {DE}" in content


def test_tor_official_repo_uses_unique_tmp_keyfile(monkeypatch, tmp_path):
    repo = tmp_path / "sources.list.d" / "tor.list"
    keyring = tmp_path / "keyring.gpg"
    monkeypatch.setattr(tor, "REPO_FILE", str(repo))
    monkeypatch.setattr(tor, "KEYRING", str(keyring))
    key_paths = []

    class R:
        returncode = 0
        stdout = ""
        stderr = ""

    class LsbR(R):
        stdout = "noble\n"

    def fake_run(cmd, *a, **kw):
        cmd = list(cmd)
        if cmd[:2] == ["lsb_release", "-sc"]:
            return LsbR()
        if cmd[0] == "curl":
            p = cmd[cmd.index("-o") + 1]
            assert os.path.exists(p)
            key_paths.append(p)
            with open(p, "wb") as fh:
                fh.write(b"key")
        if cmd[0] == "gpg":
            with open(cmd[cmd.index("-o") + 1], "wb") as fh:
                fh.write(b"keyring")
        return R()

    monkeypatch.setattr(tor.shell, "run", fake_run)

    assert tor._add_official_repo() is True
    assert key_paths
    assert key_paths[-1] != "/tmp/tor-key.asc"
    assert not os.path.exists(key_paths[-1])
    assert stat.S_IMODE(repo.stat().st_mode) == 0o644
    assert "noble main" in repo.read_text(encoding="utf-8")

    repo.unlink()
    assert tor._add_official_repo() is True
    assert len(key_paths) == 2
    assert key_paths[0] != key_paths[1]
    assert not os.path.exists(key_paths[-1])


def test_tor_official_repo_skips_sources_on_key_failure(monkeypatch, tmp_path):
    repo = tmp_path / "sources.list.d" / "tor.list"
    keyring = tmp_path / "keyring.gpg"
    monkeypatch.setattr(tor, "REPO_FILE", str(repo))
    monkeypatch.setattr(tor, "KEYRING", str(keyring))

    class R:
        returncode = 0
        stdout = ""
        stderr = ""

    class LsbR(R):
        stdout = "resolute\n"

    class FailR(R):
        returncode = 22

    def fake_run(cmd, *a, **kw):
        cmd = list(cmd)
        if cmd[:2] == ["lsb_release", "-sc"]:
            return LsbR()
        if cmd[0] == "curl":
            return FailR()
        return R()

    monkeypatch.setattr(tor.shell, "run", fake_run)

    assert tor._add_official_repo() is False
    assert not repo.exists()
    assert not keyring.exists()


def test_tor_empty_domains_apply_clears_split_mode(monkeypatch, tmp_path):
    from vwn.core import config
    from vwn.modules import tor
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(tor, "DOMAINS_FILE", str(tmp_path / "tor_domains.txt"))
    monkeypatch.setattr("vwn.core.tunnel_state.sync", lambda: None)
    monkeypatch.setattr("vwn.cores.refresh.apply_tunnel_change", lambda: False)
    (tmp_path / "tor_domains.txt").write_text("", encoding="utf-8")
    config.vwn_conf_set("TOR_TUNNEL_MODE", "Split")
    cfg = {"outbounds": [{"tag": "tor", "protocol": "socks"},
                         {"tag": "free", "protocol": "freedom"}],
           "routing": {"rules": [
               {"type": "field", "domain": ["domain:old.com"],
                "outboundTag": "tor"},
               {"type": "field", "port": "0-65535", "outboundTag": "free"}]}}
    import json
    (tmp_path / "grpc.json").write_text(json.dumps(cfg), encoding="utf-8")

    tor._apply_domains()

    assert config.vwn_conf_get("TOR_TUNNEL_MODE") is None
    rules = json.loads((tmp_path / "grpc.json").read_text(encoding="utf-8"))["routing"]["rules"]
    assert not any(r.get("outboundTag") == "tor" for r in rules)


def test_tor_missing_domains_file_clears_split_mode(monkeypatch, tmp_path):
    from vwn.core import config
    from vwn.modules import tor
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(tor, "DOMAINS_FILE", str(tmp_path / "missing.txt"))
    config.vwn_conf_set("TOR_TUNNEL_MODE", "Split")
    tor._apply_domains()
    assert config.vwn_conf_get("TOR_TUNNEL_MODE") is None
