import datetime

import pytest

from vwn.core import config
from vwn.modules import diag, xray


def test_cert_info_days_zero_not_expired(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "CERT_DIR", str(tmp_path))
    (tmp_path / "cert.pem").write_text("cert", encoding="utf-8")
    not_before = datetime.datetime.now() - datetime.timedelta(days=10)
    not_after = datetime.datetime.now() + datetime.timedelta(hours=12)

    class R:
        returncode = 0
        stdout = (
            "subject=CN = vpn.example.com\n"
            "issuer=CN = Example CA\n"
            f"notBefore={not_before.strftime('%b %d %H:%M:%S %Y GMT')}\n"
            f"notAfter={not_after.strftime('%b %d %H:%M:%S %Y GMT')}\n"
        )
    monkeypatch.setattr(diag.subprocess, "run", lambda *a, **k: R())
    out = diag._cert_info()
    assert "EXPIRED" not in out
    assert "0d left" in out


def test_cert_info_negative_days_expired(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "CERT_DIR", str(tmp_path))
    (tmp_path / "cert.pem").write_text("cert", encoding="utf-8")
    not_before = datetime.datetime.now() - datetime.timedelta(days=30)
    not_after = datetime.datetime.now() - datetime.timedelta(days=2)

    class R:
        returncode = 0
        stdout = (
            "subject=CN = vpn.example.com\n"
            "issuer=CN = Example CA\n"
            f"notBefore={not_before.strftime('%b %d %H:%M:%S %Y GMT')}\n"
            f"notAfter={not_after.strftime('%b %d %H:%M:%S %Y GMT')}\n"
        )
    monkeypatch.setattr(diag.subprocess, "run", lambda *a, **k: R())
    out = diag._cert_info()
    assert "EXPIRED" in out


def test_diag_transports_uses_443_when_reality_disabled(monkeypatch):
    values = {
        "DOMAIN": "vpn.example.com",
        "GRPC_SERVICE": "svc",
        "XHTTP_PATH": "/x",
        "VLESS_DECRYPTION": "none",
    }
    monkeypatch.setattr(config, "vwn_conf_get", lambda k: values.get(k))
    monkeypatch.setattr("vwn.modules.sub.get_disabled_protocols",
                        lambda: {"reality"})
    from vwn.cores import registry
    class B:
        name = "xray"
    monkeypatch.setattr(registry, "get_core", lambda name=None: B())
    monkeypatch.setattr(diag, "console", type("C", (), {
        "print": staticmethod(lambda *a, **k: None)}))
    calls = []

    class R:
        returncode = 0
        stdout = "200"
        stderr = ""
    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        return R()
    monkeypatch.setattr(diag.shell, "run", fake_run)
    diag._diag_transports()
    resolves = [c[c.index("--resolve") + 1] for c in calls if "--resolve" in c]
    assert resolves
    assert all(r.endswith(":443:127.0.0.1") for r in resolves)


def test_diag_network_ss_called_once(monkeypatch):
    monkeypatch.setattr(config, "vwn_conf_get", lambda k: None)
    monkeypatch.setattr(diag, "console", type("C", (), {
        "print": staticmethod(lambda *a, **k: None)}))
    calls = []

    class R:
        returncode = 0
        stdout = "LISTEN 0 128 0.0.0.0:443 0.0.0.0:*\n"
        stderr = ""
    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        return R()
    monkeypatch.setattr(diag.shell, "run", fake_run)
    diag._diag_network()
    assert sum(1 for c in calls if c[:2] == ["ss", "-tlnp"]) == 1


def _openssl_out(san: str):
    class R:
        returncode = 0
        stdout = (
            "subject=CN = example.com\n"
            f"notAfter=Dec 28 12:00:00 2099 GMT\n"
            f"X509v3 Subject Alternative Name:\n    {san}\n"
        )
        stderr = ""
    return R()


def test_xray_check_cert_accounts_for_domain(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "CERT_DIR", str(tmp_path))
    (tmp_path / "cert.pem").write_text("cert", encoding="utf-8")
    monkeypatch.setattr(xray.shell, "run",
                        lambda *a, **k: _openssl_out("DNS:example.com, DNS:www.example.com"))
    ok = xray.check_cert("www.example.com")
    assert ok["valid"] is True and ok["domain_match"] is True
    bad = xray.check_cert("other.example.com")
    assert bad["valid"] is False and bad["domain_match"] is False
    assert bad["reason"] == "domain_mismatch"


def test_xray_check_cert_wildcard(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "CERT_DIR", str(tmp_path))
    (tmp_path / "cert.pem").write_text("cert", encoding="utf-8")
    monkeypatch.setattr(xray.shell, "run",
                        lambda *a, **k: _openssl_out("DNS:*.example.com"))
    assert xray.check_cert("sub.example.com")["valid"] is True
    assert xray.check_cert("a.b.example.com")["valid"] is False


# ── Task 3.8: диагностика без побочных эффектов ────────────────────

def test_config_summary_does_not_create_or_apply_users(monkeypatch, tmp_path):
    from vwn.modules import sub as sub_mod, users

    xdir = tmp_path / "xray"
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    monkeypatch.setattr(users, "USERS_FILE", str(xdir / "users.conf"))
    config.vwn_conf_set("UUID", "550e8400-e29b-41d4-a716-446655440000")
    config.vwn_conf_set("DOMAIN", "vpn.example.com")

    def boom(*a, **k):
        raise AssertionError("status не должен мутировать/пересобирать")

    monkeypatch.setattr(users, "init_users_file", boom)
    monkeypatch.setattr(users, "apply_users_to_configs", boom)
    monkeypatch.setattr(sub_mod, "build_user_sub_file", boom)

    out = diag._config_summary()

    assert "0 user(s)" in out
    assert not (xdir / "users.conf").exists()


def test_config_summary_with_users_get_cached_flag_no_network(
        monkeypatch, tmp_path):
    import socket
    import urllib.request
    from vwn.modules import users

    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    monkeypatch.setattr(users, "USERS_FILE", str(xdir / "users.conf"))
    monkeypatch.setattr(users, "_VWN_FLAG_CACHE", None)
    (xdir / "users.conf").write_text(
        "550e8400-e29b-41d4-a716-446655440000|u1|tok1\n", encoding="utf-8")
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    config.vwn_conf_set("SERVER_IP", "1.2.3.4")
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("HTTP в hot path")),
    )
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("DNS в hot path")),
    )

    out = diag._config_summary()

    assert "1 user(s)" in out and "u1" in out


def test_run_full_diag_no_mutation_no_restart(monkeypatch, tmp_path):
    import hashlib
    import json
    import os
    import socket
    import types
    import urllib.request
    from vwn.modules import users

    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    monkeypatch.setattr(users, "USERS_FILE", str(xdir / "users.conf"))
    monkeypatch.setattr(users, "SUB_DIR", str(tmp_path / "sub"))
    monkeypatch.setattr(config, "NGINX_CONF_DIR", str(tmp_path / "conf.d"))
    monkeypatch.setattr(config, "CERT_DIR", str(tmp_path / "cert"))
    monkeypatch.setattr(config, "XRAY_BIN", str(tmp_path / "no-xray"))
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    config.vwn_conf_set("UUID", "550e8400-e29b-41d4-a716-446655440000")
    config.vwn_conf_set("SERVER_IP", "1.2.3.4")
    (xdir / "users.conf").write_text(
        "550e8400-e29b-41d4-a716-446655440000|u1|tok1\n", encoding="utf-8")
    (xdir / "grpc.json").write_text(
        json.dumps({"routing": {"rules": []}, "outbounds": []}), encoding="utf-8")

    watched = [xdir / "vwn.conf", xdir / "users.conf", xdir / "grpc.json"]

    def snap():
        out = {}
        for p in watched:
            st = os.stat(p)
            out[str(p)] = (hashlib.sha256(p.read_bytes()).hexdigest(),
                           st.st_mtime_ns)
        return out

    before = snap()
    called = []

    class R:
        def __init__(self, rc=0, stdout="", stderr=""):
            self.returncode = rc
            self.stdout = stdout
            self.stderr = stderr

    def fake_shell(cmd, *a, **kw):
        called.append(list(cmd))
        if cmd[:2] == ["ss", "-tlnp"]:
            return R(0, "LISTEN 0 128 0.0.0.0:443 0.0.0.0:*\n")
        if cmd[0] == "curl":
            return R(0, "1.2.3.4\n")
        return R(0, "")

    def fake_subprocess(cmd, *a, **kw):
        called.append(list(cmd))
        if cmd[0] == "uptime":
            return R(0, "up 1 day\n")
        if cmd[0] == "df":
            return R(0, "Use%\n 1%\n")
        if cmd[0] == "free":
            return R(0, "Mem: 100 / 200\n")
        return R(0, "")

    def boom(*a, **k):
        raise AssertionError("диагностика не должна мутировать users")

    monkeypatch.setattr(diag.shell, "run", fake_shell)
    monkeypatch.setattr(diag.subprocess, "run", fake_subprocess)
    monkeypatch.setattr(users, "init_users_file", boom)
    monkeypatch.setattr(users, "apply_users_to_configs", boom)
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("HTTP в hot path")),
    )
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("DNS в hot path")),
    )
    monkeypatch.setattr(
        diag, "sys",
        types.SimpleNamespace(stdout=types.SimpleNamespace(
            reconfigure=lambda **kw: None)),
    )
    monkeypatch.setattr(
        diag, "console",
        types.SimpleNamespace(print=lambda *a, **k: None),
    )

    diag.run_full_diag()

    assert snap() == before
    mutating = {"restart", "start", "stop", "reload", "enable", "disable",
                "daemon-reload", "try-restart", "reload-or-restart"}
    assert not [c for c in called
                if c and c[0] == "systemctl" and len(c) > 1
                and c[1] in mutating]
    assert not [c for c in called if any(word in c for word in
                                         ("restart", "reload"))]
