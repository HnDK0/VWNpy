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
