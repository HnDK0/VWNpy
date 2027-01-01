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
    cache = tor._countries_cache_path()
    os.makedirs(os.path.dirname(cache), exist_ok=True)
    with open(cache, "w", encoding="utf-8") as fh:
        fh.write("{}")
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(tor.shell, "run", fake_run)

    tor.remove()

    assert not os.path.isfile(tor.CONFIG)
    assert not os.path.isfile(cache)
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


def _cookie_data():
    return bytes(range(32))


class _FakeStream:
    def __init__(self, sock):
        self.sock = sock

    def readline(self, size=-1):
        buf = self.sock._buf
        if not buf:
            return b""
        limit = len(buf) if size is None or size < 0 else min(len(buf), size)
        idx = buf.find(b"\n", 0, limit)
        if idx != -1:
            line = buf[:idx + 1]
            self.sock._buf = buf[idx + 1:]
            return line
        if 0 <= size < len(buf):
            line = buf[:size]
            self.sock._buf = buf[size:]
            return line
        self.sock._buf = b""
        return buf

    def close(self):
        pass


class _FakeControlSocket:
    def __init__(self, exchanges):
        self.exchanges = list(exchanges)
        self.sent = b""
        self._buf = b""
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def close(self):
        self.closed = True

    def sendall(self, data):
        self.sent += data
        for line in data.decode("utf-8").splitlines():
            if not line or line == "QUIT":
                continue
            if not self.exchanges:
                raise AssertionError(f"unexpected command {line!r}")
            prefix, reply = self.exchanges.pop(0)
            if not line.startswith(prefix):
                raise AssertionError(
                    f"expected command {prefix!r}, got {line!r}")
            if reply is None:
                self.closed = True
            else:
                self._buf += reply

    def makefile(self, mode):
        return _FakeStream(self)

    @property
    def all_sent(self):
        return self.sent.decode("utf-8")


_PROTOCOL_NULL = (
    b"250-PROTOCOLINFO 1\r\n"
    b"250-AUTH METHODS=NULL\r\n"
    b"250-VERSION Tor=\"0.4.8.0\"\r\n"
    b"250 OK\r\n")


def _protocol_cookie(cookie_file):
    return (
        b"250-PROTOCOLINFO 1\r\n"
        b"250-AUTH METHODS=COOKIE,SAFECOOKIE,NULL COOKIEFILE=\""
        + str(cookie_file).encode() + b"\"\r\n"
        b"250-VERSION Tor=\"0.4.8.0\"\r\n"
        b"250 OK\r\n")


def _connect_factory(monkeypatch, socks):
    import socket
    from collections import deque
    queue = deque(socks)
    created = []

    def fake_create(*a, **k):
        sock = queue.popleft()
        created.append(sock)
        return sock

    monkeypatch.setattr(socket, "create_connection", fake_create)
    return created


def test_renew_circuit_null_auth(monkeypatch, tmp_path):
    sock = _FakeControlSocket([
        ("PROTOCOLINFO 1", _PROTOCOL_NULL),
        ("AUTHENTICATE", b"250 OK\r\n"),
        ("SIGNAL NEWNYM", b"250 OK\r\n"),
    ])
    _connect_factory(monkeypatch, [sock])
    monkeypatch.setattr(tor, "COOKIE_FILE", str(tmp_path / "missing-cookie"))
    tor.renew_circuit()
    assert sock.all_sent.startswith("PROTOCOLINFO 1\r\nAUTHENTICATE\r\n")
    assert "SIGNAL NEWNYM" in sock.all_sent


def test_renew_circuit_null_auth_ignores_stale_cookie(monkeypatch, tmp_path):
    cookie = tmp_path / "control_auth_cookie"
    cookie.write_bytes(_cookie_data())
    sock = _FakeControlSocket([
        ("PROTOCOLINFO 1", _PROTOCOL_NULL),
        ("AUTHENTICATE", b"250 OK\r\n"),
        ("SIGNAL NEWNYM", b"250 OK\r\n"),
    ])
    _connect_factory(monkeypatch, [sock])
    monkeypatch.setattr(tor, "COOKIE_FILE", str(cookie))
    tor.renew_circuit()
    assert "AUTHENTICATE\r\n" in sock.all_sent
    assert _cookie_data().hex() not in sock.all_sent


def test_renew_circuit_uses_cookie(monkeypatch, tmp_path):
    cookie = tmp_path / "control_auth_cookie"
    cookie.write_bytes(_cookie_data())
    sock = _FakeControlSocket([
        ("PROTOCOLINFO 1", _protocol_cookie(cookie)),
        ("AUTHENTICATE " + _cookie_data().hex(), b"250 OK\r\n"),
        ("SIGNAL NEWNYM", b"250 OK\r\n"),
    ])
    _connect_factory(monkeypatch, [sock])
    monkeypatch.setattr(tor, "COOKIE_FILE", str(tmp_path / "missing-cookie"))
    monkeypatch.setattr(tor, "COOKIE_FILES", (str(cookie),))
    tor.renew_circuit()
    assert sock.sent.startswith(
        f"PROTOCOLINFO 1\r\nAUTHENTICATE {_cookie_data().hex()}\r\n".encode())
    assert b"SIGNAL NEWNYM" in sock.sent


def test_renew_circuit_ignores_cookie_wrong_length(monkeypatch, tmp_path):
    cookie = tmp_path / "control_auth_cookie"
    cookie.write_bytes(b"\x01\xab")
    sock = _FakeControlSocket([
        ("PROTOCOLINFO 1", _protocol_cookie(cookie)),
        ("AUTHENTICATE", b"250 OK\r\n"),
        ("SIGNAL NEWNYM", b"250 OK\r\n"),
    ])
    _connect_factory(monkeypatch, [sock])
    monkeypatch.setattr(tor, "COOKIE_FILE", str(tmp_path / "missing-cookie"))
    monkeypatch.setattr(tor, "COOKIE_FILES", (str(cookie),))
    tor.renew_circuit()
    assert "AUTHENTICATE\r\n" in sock.all_sent
    assert "01ab" not in sock.all_sent


def test_renew_circuit_ignores_cookie_outside_allowed_files(
        monkeypatch, tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    secret = tmp_path / "secret"
    secret.write_bytes(_cookie_data())
    sock = _FakeControlSocket([
        ("PROTOCOLINFO 1", _protocol_cookie(secret)),
        ("AUTHENTICATE", b"250 OK\r\n"),
        ("SIGNAL NEWNYM", b"250 OK\r\n"),
    ])
    _connect_factory(monkeypatch, [sock])
    monkeypatch.setattr(tor, "COOKIE_FILE", str(allowed / "missing-cookie"))
    monkeypatch.setattr(tor, "COOKIE_FILES", (str(allowed / "missing-cookie"),))
    tor.renew_circuit()
    assert "AUTHENTICATE\r\n" in sock.all_sent
    assert _cookie_data().hex() not in sock.all_sent


def test_cookie_path_allowlist_blocks_traversal_symlink_relative(
        monkeypatch, tmp_path):
    allowed = tmp_path / "allowed_cookie"
    allowed.write_bytes(_cookie_data())
    secret = tmp_path / "secret"
    secret.write_bytes(_cookie_data())
    link = tmp_path / "link_cookie"
    link.symlink_to(secret)
    monkeypatch.setattr(tor, "COOKIE_FILES", (str(allowed), str(link)))
    monkeypatch.chdir(tmp_path)

    assert tor._cookie_path_allowed(str(allowed)) is True
    assert tor._cookie_path_allowed(str(allowed) + "/../secret") is False
    assert tor._cookie_path_allowed(str(link)) is False
    assert tor._cookie_path_allowed("secret") is False


def test_cookie_path_allowlist_production_paths():
    assert tor._cookie_path_allowed("/var/lib/tor/control_auth_cookie") is True
    assert tor._cookie_path_allowed("/run/tor/control.authcookie") is True
    assert tor._cookie_path_allowed("/var/run/tor/control.authcookie") is True


def test_renew_circuit_missing_cookie_falls_back_to_null(
        monkeypatch, tmp_path):
    missing = tmp_path / "missing_cookie"
    sock = _FakeControlSocket([
        ("PROTOCOLINFO 1", _protocol_cookie(missing)),
        ("AUTHENTICATE", b"250 OK\r\n"),
        ("SIGNAL NEWNYM", b"250 OK\r\n"),
    ])
    _connect_factory(monkeypatch, [sock])
    monkeypatch.setattr(tor, "COOKIE_FILE", str(missing))
    monkeypatch.setattr(tor, "COOKIE_FILES", (str(missing),))
    tor.renew_circuit()
    assert "AUTHENTICATE\r\n" in sock.all_sent


def test_renew_circuit_retries_515_cookie_then_null(monkeypatch, tmp_path):
    cookie = tmp_path / "control_auth_cookie"
    cookie.write_bytes(_cookie_data())
    first = _FakeControlSocket([
        ("PROTOCOLINFO 1", _protocol_cookie(cookie)),
        ("AUTHENTICATE " + _cookie_data().hex(),
         b"515 Authentication required\r\n"),
    ])
    second = _FakeControlSocket([
        ("PROTOCOLINFO 1", _protocol_cookie(cookie)),
        ("AUTHENTICATE", b"250 OK\r\n"),
        ("SIGNAL NEWNYM", b"250 OK\r\n"),
    ])
    created = _connect_factory(monkeypatch, [first, second])
    monkeypatch.setattr(tor, "COOKIE_FILE", str(tmp_path / "missing-cookie"))
    monkeypatch.setattr(tor, "COOKIE_FILES", (str(cookie),))
    tor.renew_circuit()
    assert len(created) == 2
    assert first.closed
    assert "AUTHENTICATE " + _cookie_data().hex() in first.all_sent
    assert "AUTHENTICATE\r\n" in second.all_sent


def test_renew_circuit_fails_when_both_auth_methods_fail(
        monkeypatch, tmp_path):
    cookie = tmp_path / "control_auth_cookie"
    cookie.write_bytes(_cookie_data())
    first = _FakeControlSocket([
        ("PROTOCOLINFO 1", _protocol_cookie(cookie)),
        ("AUTHENTICATE " + _cookie_data().hex(),
         b"515 Authentication required\r\n"),
    ])
    second = _FakeControlSocket([
        ("PROTOCOLINFO 1", _protocol_cookie(cookie)),
        ("AUTHENTICATE", b"515 Authentication required\r\n"),
    ])
    _connect_factory(monkeypatch, [first, second])
    monkeypatch.setattr(tor, "COOKIE_FILE", str(tmp_path / "missing-cookie"))
    monkeypatch.setattr(tor, "COOKIE_FILES", (str(cookie),))
    with pytest.raises(RuntimeError, match="authentication"):
        tor.renew_circuit()


def test_renew_circuit_raises_on_auth_failure(monkeypatch, tmp_path):
    sock = _FakeControlSocket([
        ("PROTOCOLINFO 1", _PROTOCOL_NULL),
        ("AUTHENTICATE", b"515 Authentication required\r\n"),
    ])
    _connect_factory(monkeypatch, [sock])
    monkeypatch.setattr(tor, "COOKIE_FILE", str(tmp_path / "missing-cookie"))
    with pytest.raises(RuntimeError, match="authentication"):
        tor.renew_circuit()


def test_renew_circuit_raises_on_protocolinfo_failure(monkeypatch, tmp_path):
    sock = _FakeControlSocket([
        ("PROTOCOLINFO 1", b"515 Authentication required\r\n"),
    ])
    _connect_factory(monkeypatch, [sock])
    monkeypatch.setattr(tor, "COOKIE_FILE", str(tmp_path / "missing-cookie"))
    with pytest.raises(RuntimeError, match="authentication"):
        tor.renew_circuit()


def test_renew_circuit_raises_on_newnym_failure(monkeypatch, tmp_path):
    sock = _FakeControlSocket([
        ("PROTOCOLINFO 1", _PROTOCOL_NULL),
        ("AUTHENTICATE", b"250 OK\r\n"),
        ("SIGNAL NEWNYM", b"552 Unrecognized signal\r\n"),
    ])
    _connect_factory(monkeypatch, [sock])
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


# ── Динамический список стран ─────────────────────────────────

import json
import subprocess

from vwn.modules import _countries


def test_parse_reply_dash_data_and_errors():
    import io
    code, items, final = tor._read_reply(io.BytesIO(
        b"250-ip-to-country/1.2.3.4=de\r\n250 OK\r\n"))
    assert code == 250
    assert items == [("ip-to-country/1.2.3.4=de", None)]
    assert final == "OK"

    code, items, final = tor._read_reply(io.BytesIO(
        b"250+ns/all=\r\nr first\r\ns Exit Running Valid\r\n.\r\n"
        b"250 OK\r\n"))
    assert code == 250
    assert items == [("ns/all=", "r first\ns Exit Running Valid")]
    assert final == "OK"

    for raw, expected in [
        (b"551 Unable to get info\r\n", 551),
        (b"552 Unrecognized key\r\n", 552),
        (b"250 OK\r\n", 250),
    ]:
        code, items, final = tor._read_reply(io.BytesIO(raw))
        assert code == expected
        assert items == []


def test_read_reply_rejects_oversized_line_and_reply(monkeypatch):
    import io
    monkeypatch.setattr(tor, "_MAX_CONTROL_LINE", 64)
    with pytest.raises(RuntimeError, match="длинная строка"):
        tor._read_reply(io.BytesIO(b"250-" + b"x" * 100 + b"\r\n"))
    monkeypatch.setattr(tor, "_MAX_CONTROL_LINE", 1024)
    monkeypatch.setattr(tor, "_MAX_CONTROL_REPLY_SIZE", 8)
    with pytest.raises(RuntimeError, match="большой ответ"):
        tor._read_reply(io.BytesIO(b"250-a=b\r\n250 OK\r\n"))
    monkeypatch.setattr(tor, "_MAX_CONTROL_REPLY_SIZE", 1024)
    monkeypatch.setattr(tor, "_MAX_CONTROL_LINES", 2)
    with pytest.raises(RuntimeError, match="много строк"):
        tor._read_reply(io.BytesIO(b"250-a=1\r\n250-b=2\r\n250 OK\r\n"))


def test_read_reply_errors_on_eof_incomplete_and_mismatched_code():
    import io
    with pytest.raises(RuntimeError, match="соединение закрыто"):
        tor._read_reply(io.BytesIO(b""))
    with pytest.raises(RuntimeError, match="data-ответе"):
        tor._read_reply(io.BytesIO(b"250+ns/all=\r\nr line\r\n"))
    with pytest.raises(RuntimeError, match="несогласованный код"):
        tor._read_reply(io.BytesIO(b"250-a=b\r\n551 c\r\n"))


def _ns_entry(nick, ip, orport, flags):
    return (f"r {nick} AAAA BBBB 2027-01-01 00:00:00 {ip} {orport} 9030\n"
            f"s {' '.join(flags)}\n")


def _getinfo_reply(values):
    lines = []
    for key, value in values.items():
        lines.append(f"250-{key}={value}\r\n")
    lines.append("250 OK\r\n")
    return "".join(lines).encode()


def test_countries_from_control_filters_and_lowercase(monkeypatch):
    ns = (
        _ns_entry("good1", "10.0.0.1", "9001", ["Exit", "Running", "Valid"])
        + _ns_entry("bad", "10.0.0.2", "9001",
                    ["Exit", "Running", "Valid", "BadExit"])
        + _ns_entry("no_orport", "10.0.0.3", "0",
                    ["Exit", "Running", "Valid"])
        + _ns_entry("not_running", "10.0.0.4", "9001", ["Exit", "Valid"])
        + _ns_entry("good2", "10.0.0.5", "9001", ["Exit", "Running", "Valid"])
        + _ns_entry("a1", "10.0.0.6", "9001", ["Exit", "Running", "Valid"])
        + _ns_entry("unknown", "10.0.0.7", "9001", ["Exit", "Running", "Valid"])
        + _ns_entry("xz", "10.0.0.8", "9001", ["Exit", "Running", "Valid"])
    ).encode()
    sock = _FakeControlSocket([
        ("PROTOCOLINFO 1", _PROTOCOL_NULL),
        ("AUTHENTICATE", b"250 OK\r\n"),
        ("GETINFO ip-to-country/ipv4-available",
         _getinfo_reply({"ip-to-country/ipv4-available": "1"})),
        ("GETINFO ns/all",
         b"250+ns/all=\r\n" + ns + b".\r\n250 OK\r\n"),
        ("GETINFO ip-to-country/10.0.0.1 ip-to-country/10.0.0.5 "
         "ip-to-country/10.0.0.6 ip-to-country/10.0.0.7 "
         "ip-to-country/10.0.0.8",
         _getinfo_reply({
             "ip-to-country/10.0.0.1": "de",
             "ip-to-country/10.0.0.5": "us",
             "ip-to-country/10.0.0.6": "a1",
             "ip-to-country/10.0.0.7": "??",
             "ip-to-country/10.0.0.8": "xz",
         })),
    ])
    _connect_factory(monkeypatch, [sock])
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: True)
    monkeypatch.setattr(tor, "COOKIE_FILE", "/nonexistent-cookie")
    assert tor._countries_from_control() == {"DE", "US"}


def test_exit_ips_handles_a_line_between_r_and_s():
    ns = (
        "r n1 AAAA BBBB 2027-01-01 00:00:00 10.0.0.1 9001 9030\n"
        "a [2001:db8::1]:9001\n"
        "s Exit Running Valid\n"
    )
    assert tor._exit_ips_from_ns(ns) == ["10.0.0.1"]


def test_countries_from_control_batch_error_falls_back_to_single(
        monkeypatch):
    ns = (
        _ns_entry("n1", "10.0.0.1", "9001", ["Exit", "Running", "Valid"])
        + _ns_entry("n2", "10.0.0.2", "9001", ["Exit", "Running", "Valid"])
    ).encode()
    sock = _FakeControlSocket([
        ("PROTOCOLINFO 1", _PROTOCOL_NULL),
        ("AUTHENTICATE", b"250 OK\r\n"),
        ("GETINFO ip-to-country/ipv4-available",
         _getinfo_reply({"ip-to-country/ipv4-available": "1"})),
        ("GETINFO ns/all",
         b"250+ns/all=\r\n" + ns + b".\r\n250 OK\r\n"),
        ("GETINFO ip-to-country/10.0.0.1 ip-to-country/10.0.0.2",
         b"552 Unrecognized key\r\n"),
        ("GETINFO ip-to-country/10.0.0.1",
         b"551 Unable to get info\r\n"),
        ("GETINFO ip-to-country/10.0.0.2",
         _getinfo_reply({"ip-to-country/10.0.0.2": "fr"})),
    ])
    _connect_factory(monkeypatch, [sock])
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: True)
    monkeypatch.setattr(tor, "COOKIE_FILE", "/nonexistent-cookie")
    assert tor._countries_from_control() == {"FR"}


def test_countries_from_control_unavailable_ipv4(monkeypatch):
    sock = _FakeControlSocket([
        ("PROTOCOLINFO 1", _PROTOCOL_NULL),
        ("AUTHENTICATE", b"250 OK\r\n"),
        ("GETINFO ip-to-country/ipv4-available",
         _getinfo_reply({"ip-to-country/ipv4-available": "0"})),
    ])
    _connect_factory(monkeypatch, [sock])
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: True)
    monkeypatch.setattr(tor, "COOKIE_FILE", "/nonexistent-cookie")
    with pytest.raises(RuntimeError, match="ip-to-country"):
        tor._countries_from_control()


def test_fetch_onionoo_countries_filters(monkeypatch):
    payload = {
        "relays": [
            {"country": "DE", "flags": ["Exit", "Running"]},
            {"country": "us", "flags": ["Exit", "Running"]},
            {"country": "FR", "flags": ["Exit", "BadExit"]},
            {"country": "xz", "flags": ["Exit"]},
            {"country": "A1", "flags": ["Exit"]},
            {"country": "??", "flags": ["Exit"]},
            {"country": None, "flags": ["Exit"]},
            {"flags": ["Exit"]},
        ]
    }
    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return type("R", (), {
            "returncode": 0, "stdout": json.dumps(payload), "stderr": ""})()

    monkeypatch.setattr(tor.shell, "run", fake_run)
    assert tor._fetch_onionoo_countries() == {"DE", "US"}
    assert calls and "curl" in calls[0]
    assert any("onionoo.torproject.org" in str(x) for x in calls[0])
    assert any("flag=Exit" in str(x) for x in calls[0])
    assert calls[0][calls[0].index("--max-filesize") + 1] == str(
        tor.ONIONOO_MAX_SIZE)


def test_fetch_onionoo_countries_empty_or_error(monkeypatch):
    def fake_run(cmd, *a, **kw):
        return type("R", (), {
            "returncode": 0, "stdout": json.dumps({"relays": []}),
            "stderr": ""})()

    monkeypatch.setattr(tor.shell, "run", fake_run)
    with pytest.raises(RuntimeError):
        tor._fetch_onionoo_countries()

    def fail_run(cmd, *a, **kw):
        return type("R", (), {"returncode": 22, "stdout": "",
                              "stderr": "curl: (22) 403"})()

    monkeypatch.setattr(tor.shell, "run", fail_run)
    with pytest.raises(RuntimeError, match="curl exit 22"):
        tor._fetch_onionoo_countries()

    def bad_json(cmd, *a, **kw):
        return type("R", (), {"returncode": 0, "stdout": "not json",
                              "stderr": ""})()

    monkeypatch.setattr(tor.shell, "run", bad_json)
    with pytest.raises(RuntimeError, match="JSON"):
        tor._fetch_onionoo_countries()


def test_fetch_onionoo_countries_rejects_oversized(monkeypatch):
    monkeypatch.setattr(tor, "ONIONOO_MAX_SIZE", 10)

    def fake_run(cmd, *a, **kw):
        return type("R", (), {
            "returncode": 0, "stdout": json.dumps({"relays": [{"country": "DE"}]}),
            "stderr": ""})()

    monkeypatch.setattr(tor.shell, "run", fake_run)
    with pytest.raises(RuntimeError, match="большой ответ"):
        tor._fetch_onionoo_countries()


def test_list_countries_prefers_control_and_writes_cache(monkeypatch):
    cache = tor._countries_cache_path()
    _countries.write_country_cache(cache, ["FR"])
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: True)
    monkeypatch.setattr(tor, "_countries_from_control", lambda: {"de"})

    def boom():
        raise AssertionError("onionoo must not be called")

    monkeypatch.setattr(tor, "_fetch_onionoo_countries", boom)
    result = tor.list_countries()
    assert [c for c, _ in result] == ["DE"]
    codes, fresh = _countries.read_country_cache(cache)
    assert (codes, fresh) == (["DE"], True)


def test_list_countries_fresh_cache_no_control_no_network(monkeypatch):
    cache = tor._countries_cache_path()
    _countries.write_country_cache(cache, ["us", "de"])
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: False)

    def boom(*a, **k):
        raise AssertionError("network must not be called")

    monkeypatch.setattr(tor.shell, "run", boom)
    monkeypatch.setattr(tor, "_fetch_onionoo_countries", boom)
    result = tor.list_countries()
    assert [c for c, _ in result] == ["DE", "US"]


def test_list_countries_falls_back_to_onionoo_and_updates_cache(monkeypatch):
    cache = tor._countries_cache_path()
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: False)
    monkeypatch.setattr(tor, "_fetch_onionoo_countries", lambda: {"US"})
    result = tor.list_countries()
    assert [c for c, _ in result] == ["US"]
    codes, fresh = _countries.read_country_cache(cache)
    assert (codes, fresh) == (["US"], True)


def test_list_countries_returns_control_result_when_cache_write_fails(
        monkeypatch, capsys):
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: True)
    monkeypatch.setattr(tor, "_countries_from_control", lambda: {"de"})
    monkeypatch.setattr(tor, "_fetch_onionoo_countries",
                        lambda: (_ for _ in ()).throw(
                            AssertionError("onionoo must not be called")))
    monkeypatch.setattr(
        _countries, "write_country_cache",
        lambda *a, **k: (_ for _ in ()).throw(OSError("read-only")))

    result = tor.list_countries()

    assert [c for c, _ in result] == ["DE"]
    assert "кэш не записан" in capsys.readouterr().out


def test_list_countries_returns_onionoo_result_when_cache_write_fails(
        monkeypatch, capsys):
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: False)
    monkeypatch.setattr(tor, "_fetch_onionoo_countries", lambda: {"us"})
    monkeypatch.setattr(
        _countries, "write_country_cache",
        lambda *a, **k: (_ for _ in ()).throw(OSError("read-only")))

    result = tor.list_countries()

    assert [c for c, _ in result] == ["US"]
    assert "кэш не записан" in capsys.readouterr().out


def test_list_countries_control_failure_uses_onionoo(monkeypatch):
    cache = tor._countries_cache_path()
    os.makedirs(os.path.dirname(cache), exist_ok=True)
    with open(cache, "w", encoding="utf-8") as fh:
        json.dump({"updated": 0, "codes": ["FR"]}, fh)
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: True)
    monkeypatch.setattr(tor, "_countries_from_control",
                        lambda: (_ for _ in ()).throw(
                            RuntimeError("ip-to-country недоступен")))
    fetched = []

    def fake_onionoo():
        fetched.append(1)
        return {"DE"}

    monkeypatch.setattr(tor, "_fetch_onionoo_countries", fake_onionoo)
    result = tor.list_countries()
    assert fetched == [1]
    assert [c for c, _ in result] == ["DE"]


def test_list_countries_error_uses_stale_cache(monkeypatch, capsys):
    cache = tor._countries_cache_path()
    os.makedirs(os.path.dirname(cache), exist_ok=True)
    with open(cache, "w", encoding="utf-8") as fh:
        json.dump({"updated": 0, "codes": ["FR"]}, fh)
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: False)
    monkeypatch.setattr(tor, "_fetch_onionoo_countries",
                        lambda: (_ for _ in ()).throw(
                            RuntimeError("onionoo: curl exit 22")))
    result = tor.list_countries()
    assert [c for c, _ in result] == ["FR"]
    assert "curl exit 22" in capsys.readouterr().out


def test_list_countries_error_without_cache_uses_hardcoded(
        monkeypatch, capsys):
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: False)
    monkeypatch.setattr(tor, "_fetch_onionoo_countries",
                        lambda: (_ for _ in ()).throw(
                            RuntimeError("onionoo: сеть недоступна")))
    assert tor.list_countries() == tor.COUNTRIES
    assert "сеть недоступна" in capsys.readouterr().out


def test_list_countries_reports_control_and_onionoo_reasons(
        monkeypatch, capsys):
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: True)
    monkeypatch.setattr(tor, "_countries_from_control",
                        lambda: (_ for _ in ()).throw(
                            RuntimeError("control down")))
    monkeypatch.setattr(tor, "_fetch_onionoo_countries",
                        lambda: (_ for _ in ()).throw(
                            RuntimeError("onionoo down")))

    assert tor.list_countries() == tor.COUNTRIES

    out = " ".join(capsys.readouterr().out.split())
    assert "control down" in out and "onionoo down" in out


def _install_fake_env(monkeypatch, tmp_path, calls):
    monkeypatch.setattr(tor, "CONFIG", str(tmp_path / "torrc"))
    monkeypatch.setattr(tor.shell, "port_listening", lambda *a, **k: True)
    monkeypatch.setattr(tor, "add_outbound", lambda *a: None)
    monkeypatch.setattr("vwn.cores.refresh.apply_tunnel_change", lambda: None)

    class R:
        returncode = 0
        stdout = "/usr/bin/tor"
        stderr = ""

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        return R()

    monkeypatch.setattr(tor.shell, "run", fake_run)


def test_install_skips_geoip_db_when_geoip_exists(monkeypatch, tmp_path):
    calls = []
    _install_fake_env(monkeypatch, tmp_path, calls)
    orig_isfile = os.path.isfile
    monkeypatch.setattr(
        os.path, "isfile",
        lambda p: True if p == tor.GEOIP_FILE else orig_isfile(p))

    assert tor.install() is True
    flat = [" ".join(c) for c in calls]
    assert not any("tor-geoipdb" in c for c in flat)


def test_install_installs_geoip_db_once_when_missing(monkeypatch, tmp_path):
    calls = []
    _install_fake_env(monkeypatch, tmp_path, calls)
    orig_isfile = os.path.isfile
    monkeypatch.setattr(
        os.path, "isfile",
        lambda p: False if p == tor.GEOIP_FILE else orig_isfile(p))

    assert tor.install() is True
    flat = [" ".join(c) for c in calls]
    geoip_calls = [c for c in flat if "tor-geoipdb" in c]
    assert len(geoip_calls) == 1
