import os

import pytest

from vwn.core import cert, config, system


def test_cert_self_signed(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CERT_DIR", str(tmp_path / "cert"))

    captured = {}

    def fake_run(cmd, *a, **k):
        class R:
            returncode = 0
            stdout = ""
            stderr = ""
        captured["cmd"] = list(cmd)
        # эмулируем openssl: создаём выходные файлы, чтобы os.chmod не упал
        if "req" in cmd:
            for i, tok in enumerate(cmd):
                if tok in ("-keyout", "-out") and i + 1 < len(cmd):
                    open(cmd[i + 1], "w").close()
        return R()

    monkeypatch.setattr(cert.shell, "run", fake_run)
    monkeypatch.setattr(cert.shell, "die", lambda m: (_ for _ in ()).throw(SystemExit(m)))

    cert.provision_cert("vpn.example.com", "self")

    cmd = captured["cmd"]
    assert cmd[0] == "openssl" and "req" in cmd
    assert "-subj" in cmd and "/CN=vpn.example.com" in cmd
    key_path = str(tmp_path / "cert" / "cert.key")
    assert os.path.exists(key_path)
    if os.name == "posix":  # на Windows os.chmod не задаёт Unix-права
        assert oct(os.stat(key_path).st_mode & 0o777) == "0o600"


def test_cert_unknown_method(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CERT_DIR", str(tmp_path / "cert"))
    with pytest.raises(ValueError):
        cert.provision_cert("x.com", "bogus")


def test_preflight_ok(monkeypatch):
    monkeypatch.setattr(system, "identify_os", lambda: "apt")
    monkeypatch.setattr(system.shell, "is_root", lambda: True)
    assert system.preflight() is True


class _R:
    def __init__(self, rc=0, out="", err=""):
        self.returncode = rc
        self.stdout = out
        self.stderr = err


def _setup_acme(tmp_path, monkeypatch):
    home = tmp_path / "home"
    acme_dir = home / ".acme.sh"
    acme_dir.mkdir(parents=True)
    acme = acme_dir / "acme.sh"
    acme.write_text("#!/bin/sh\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(config, "CERT_DIR", str(tmp_path / "cert"))
    return acme


def _acme_run(issue_rc, issue_out="", issue_err="", write_cert=True,
              install_rc=0):
    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append((list(cmd), kw))
        if "--issue" in cmd:
            return _R(issue_rc, issue_out, issue_err)
        if "--install-cert" in cmd:
            if write_cert:
                cert_p = cmd[cmd.index("--fullchain-file") + 1]
                key_p = cmd[cmd.index("--key-file") + 1]
                ca_p = cmd[cmd.index("--ca-file") + 1]
                with open(cert_p, "w") as fh:
                    fh.write("cert")
                with open(key_p, "w") as fh:
                    fh.write("key")
                os.chmod(key_p, 0o640)
                with open(ca_p, "w") as fh:
                    fh.write("chain")
            return _R(install_rc)
        return _R()
    return fake_run, calls


def test_acme_issue_rc2_is_not_error_and_installs_cert(tmp_path, monkeypatch):
    _setup_acme(tmp_path, monkeypatch)
    fake_run, calls = _acme_run(2, issue_err="RENEW_SKIP")
    monkeypatch.setattr(cert.shell, "run", fake_run)

    cert.provision_cert("vpn.example.com", "cf",
                        cf_email="a@example.com", cf_key="k")

    issue_call = [c for c in calls if "--issue" in c[0]][0]
    assert issue_call[1].get("check") is False
    assert issue_call[1].get("capture") is True
    install_call = [c for c in calls if "--install-cert" in c[0]]
    assert len(install_call) == 1
    assert install_call[0][1].get("check") is True
    assert install_call[0][1].get("capture") is True
    key_path = tmp_path / "cert" / "cert.key"
    assert (tmp_path / "cert" / "cert.pem").exists()
    assert (tmp_path / "cert" / "chain.pem").exists()
    assert oct(os.stat(key_path).st_mode & 0o777) == "0o600"


def test_acme_issue_other_rc_raises_with_details(tmp_path, monkeypatch):
    _setup_acme(tmp_path, monkeypatch)
    fake_run, calls = _acme_run(1, issue_err="dns problem")
    monkeypatch.setattr(cert.shell, "run", fake_run)

    with pytest.raises(RuntimeError) as exc:
        cert.provision_cert("vpn.example.com", "cf",
                            cf_email="a@example.com", cf_key="k")
    assert "dns problem" in str(exc.value)
    assert "1" in str(exc.value)
    assert not any("--install-cert" in c[0] for c in calls)


def test_acme_issue_missing_cert_after_install_raises(tmp_path, monkeypatch):
    _setup_acme(tmp_path, monkeypatch)
    fake_run, _ = _acme_run(0, write_cert=False)
    monkeypatch.setattr(cert.shell, "run", fake_run)

    with pytest.raises(RuntimeError):
        cert.provision_cert("vpn.example.com", "cf",
                            cf_email="a@example.com", cf_key="k")


def test_acme_issue_standalone_ufw_comment_and_ownership(tmp_path, monkeypatch):
    from vwn.modules import security

    _setup_acme(tmp_path, monkeypatch)
    fake_run, _ = _acme_run(0)
    monkeypatch.setattr(cert.shell, "run", fake_run)
    ufw = []

    def fake_deny(port, proto="tcp", comment=None):
        ufw.append(("deny", port, proto, comment))

    def fake_add_owned(port, proto="tcp", comment=""):
        ufw.append(("add_owned", port, proto, comment))
        return True

    monkeypatch.setattr(security, "ufw_allow",
                        lambda *a, **k: ufw.append(("allow",) + a))
    monkeypatch.setattr(security, "ufw_deny", fake_deny)
    monkeypatch.setattr(security, "_ufw_add_owned_rule",
                        fake_add_owned, raising=False)

    cert.provision_cert("vpn.example.com", "standalone")
    assert ("add_owned", 80, "tcp", "acme.sh standalone") in ufw
    assert ("deny", 80, "tcp", "acme.sh standalone") in ufw


def test_acme_issue_standalone_fallback_requires_comment(tmp_path, monkeypatch):
    from vwn.modules import security

    _setup_acme(tmp_path, monkeypatch)
    fake_run, _ = _acme_run(0)
    monkeypatch.setattr(cert.shell, "run", fake_run)
    ufw = []
    monkeypatch.setattr(security, "ufw_allow",
                        lambda *a: ufw.append(("allow",) + a))
    monkeypatch.setattr(security, "ufw_deny",
                        lambda *a: ufw.append(("deny",) + a))
    monkeypatch.delattr(security, "_ufw_add_owned_rule", raising=False)

    cert.provision_cert("vpn.example.com", "standalone")
    assert ("allow", 80, "tcp", "acme.sh standalone") in ufw
    assert ("deny", 80, "tcp") in ufw


def test_acme_issue_standalone_does_not_remove_foreign_rule(
        tmp_path, monkeypatch):
    from vwn.modules import security

    _setup_acme(tmp_path, monkeypatch)
    fake_run, _ = _acme_run(0)
    monkeypatch.setattr(cert.shell, "run", fake_run)
    ufw = []
    monkeypatch.setattr(security, "ufw_allow",
                        lambda *a, **k: ufw.append(("allow",) + a))
    monkeypatch.setattr(security, "ufw_deny",
                        lambda *a, **k: ufw.append(("deny",) + a))
    monkeypatch.setattr(security, "_ufw_add_owned_rule",
                        lambda *a: False, raising=False)
    monkeypatch.setattr(security, "_ufw_rule_state",
                        lambda port, proto: (False, set()))

    cert.provision_cert("vpn.example.com", "standalone")
    assert not any(call[0] == "deny" for call in ufw)


def test_cert_rejects_bad_domain(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CERT_DIR", str(tmp_path / "cert"))
    with pytest.raises(ValueError):
        cert.provision_cert("bad domain", "self")
    with pytest.raises(ValueError):
        cert.provision_cert("bad domain", "bogus")


def test_acme_issue_cleans_stale_owned_rule_after_crash(tmp_path, monkeypatch):
    from vwn.modules import security

    _setup_acme(tmp_path, monkeypatch)
    fake_run, _ = _acme_run(0)
    monkeypatch.setattr(cert.shell, "run", fake_run)
    ufw = []
    monkeypatch.setattr(security, "_ufw_add_owned_rule",
                        lambda *a: False, raising=False)
    monkeypatch.setattr(security, "_ufw_rule_state",
                        lambda port, proto: (True, {"acme.sh standalone"}))
    monkeypatch.setattr(security, "ufw_deny",
                        lambda port, proto="tcp", comment=None:
                        ufw.append(("deny", port, proto, comment)))

    cert.provision_cert("vpn.example.com", "standalone")
    assert ("deny", 80, "tcp", "acme.sh standalone") in ufw
