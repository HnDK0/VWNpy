"""Быстрый инсталл: Gcore-флаги, валидация и применение в run_install."""

import pytest

from vwn.core import config
from vwn.install import (InstallOptions, _resolve_gcore_token,
                         parse_auto_args, validate_auto_options)


def test_parse_gcore_and_mode_flags():
    opts = parse_auto_args([
        "--domain", "vpn.example.com",
        "--core", "mihomo", "--lang", "en",
        "--xhttp-mode", "packet-up", "--reality-mode", "xhttp",
        "--cdn-provider", "gcore", "--gcore-domain", "cdn.example.com",
        "--gcore-dns-mode", "manual", "--gcore-token", "TOK123",
        "--gcore-cert", "/tmp/cert.pem", "--gcore-key", "/tmp/key.pem",
    ])
    assert opts.core == "mihomo" and opts.lang == "en"
    assert opts.xhttp_mode == "packet-up" and opts.reality_mode == "xhttp"
    assert opts.cdn_provider == "gcore"
    assert opts.gcore_domain == "cdn.example.com"
    assert opts.gcore_dns_mode == "manual"
    assert opts.gcore_token == "TOK123"
    assert opts.gcore_cert == "/tmp/cert.pem"
    assert opts.gcore_key == "/tmp/key.pem"
    assert opts.gcore_flags_used is True
    validate_auto_options(opts)


def test_validate_gcore_requires_domain():
    with pytest.raises(ValueError, match="gcore-domain"):
        validate_auto_options(parse_auto_args(
            ["--domain", "vpn.example.com", "--cdn-provider", "gcore"]))
    with pytest.raises(ValueError, match="gcore-domain"):
        validate_auto_options(parse_auto_args(
            ["--domain", "vpn.example.com", "--gcore-token", "TOK"]))


def test_validate_cdn_provider_conflicts_and_bad_values():
    with pytest.raises(ValueError, match="несовместим"):
        validate_auto_options(parse_auto_args([
            "--domain", "vpn.example.com", "--cdn-provider", "cloudflare",
            "--gcore-domain", "cdn.example.com"]))
    with pytest.raises(ValueError, match="cdn-provider"):
        validate_auto_options(parse_auto_args([
            "--domain", "vpn.example.com", "--cdn-provider", "bogus"]))
    with pytest.raises(ValueError, match="gcore-dns-mode"):
        validate_auto_options(parse_auto_args([
            "--domain", "vpn.example.com", "--cdn-provider", "gcore",
            "--gcore-domain", "cdn.example.com",
            "--gcore-dns-mode", "bad"]))
    with pytest.raises(ValueError, match="xhttp-mode"):
        validate_auto_options(parse_auto_args([
            "--domain", "vpn.example.com", "--xhttp-mode", "bad"]))
    with pytest.raises(ValueError, match="reality-mode"):
        validate_auto_options(parse_auto_args([
            "--domain", "vpn.example.com", "--reality-mode", "bad"]))


def test_validate_gcore_cert_key_pair():
    base = ["--domain", "vpn.example.com", "--cdn-provider", "gcore",
            "--gcore-domain", "cdn.example.com"]
    with pytest.raises(ValueError, match="вместе"):
        validate_auto_options(parse_auto_args(base + ["--gcore-cert", "/c"]))
    with pytest.raises(ValueError, match="вместе"):
        validate_auto_options(parse_auto_args(base + ["--gcore-key", "/k"]))
    validate_auto_options(parse_auto_args(
        base + ["--gcore-cert", "/c", "--gcore-key", "/k"]))


def test_validate_gcore_token_and_token_file(tmp_path):
    base = ["--domain", "vpn.example.com", "--cdn-provider", "gcore",
            "--gcore-domain", "cdn.example.com"]
    with pytest.raises(ValueError, match="пробелы"):
        validate_auto_options(parse_auto_args(base + [
            "--gcore-token", "BAD TOKEN"]))
    missing = tmp_path / "missing.txt"
    with pytest.raises(ValueError, match="не удалось прочитать"):
        validate_auto_options(parse_auto_args(base + [
            "--gcore-token-file", str(missing)]))
    empty = tmp_path / "empty.txt"
    empty.write_text("  \n", encoding="utf-8")
    with pytest.raises(ValueError, match="пустым"):
        validate_auto_options(parse_auto_args(base + [
            "--gcore-token-file", str(empty)]))
    good = tmp_path / "token.txt"
    good.write_text("  TOKFILE  \n", encoding="utf-8")
    opts = parse_auto_args(base + ["--gcore-token-file", str(good)])
    validate_auto_options(opts)
    assert _resolve_gcore_token(opts) == "TOKFILE"


def test_resolve_gcore_token_priority(tmp_path, monkeypatch):
    good = tmp_path / "token.txt"
    good.write_text("FROM_FILE\n", encoding="utf-8")
    conf = {}
    monkeypatch.setattr(config, "vwn_conf_get", lambda k: conf.get(k))
    monkeypatch.delenv("GCORE_API_KEY", raising=False)

    opts = parse_auto_args([
        "--domain", "vpn.example.com", "--cdn-provider", "gcore",
        "--gcore-domain", "cdn.example.com",
        "--gcore-token", "FROM_FLAG",
        "--gcore-token-file", str(good)])
    assert _resolve_gcore_token(opts) == "FROM_FLAG"

    opts = parse_auto_args([
        "--domain", "vpn.example.com", "--cdn-provider", "gcore",
        "--gcore-domain", "cdn.example.com",
        "--gcore-token-file", str(good)])
    assert _resolve_gcore_token(opts) == "FROM_FILE"

    opts = parse_auto_args([
        "--domain", "vpn.example.com", "--cdn-provider", "gcore",
        "--gcore-domain", "cdn.example.com"])
    monkeypatch.setenv("GCORE_API_KEY", "FROM_ENV")
    assert _resolve_gcore_token(opts) == "FROM_ENV"

    monkeypatch.delenv("GCORE_API_KEY", raising=False)
    conf["GCORE_API_KEY"] = "FROM_CONF"
    assert _resolve_gcore_token(opts) == "FROM_CONF"

    conf.pop("GCORE_API_KEY")
    with pytest.raises(ValueError, match="не задан"):
        _resolve_gcore_token(opts)
    monkeypatch.setenv("GCORE_API_KEY", "BAD ENV")
    with pytest.raises(ValueError, match="пробелы"):
        _resolve_gcore_token(opts)


class _R:
    def __init__(self, rc=0, out="", err=""):
        self.returncode = rc
        self.stdout = out
        self.stderr = err


def _patch_install(monkeypatch, events, *, provider="cloudflare",
                   gcore_setup=None, return_fn=None):
    from vwn import install as install_mod
    from vwn.core import shell, system
    from vwn.modules import users, sub, security, gcore_cdn, cdn
    from vwn.cores import refresh

    conf = {}
    monkeypatch.setattr(shell, "is_root", lambda: True)
    monkeypatch.setattr(system, "preflight", lambda: True)
    monkeypatch.setattr(system, "setup_system_dns", lambda: None)
    monkeypatch.setattr(system, "setup_swap", lambda: None)
    monkeypatch.setattr(system, "install_packages", lambda pkgs: True)
    monkeypatch.setattr(system, "install_package", lambda pkg: True)
    monkeypatch.setattr(system, "install_nginx", lambda *a, **k: None)
    monkeypatch.setattr(system, "install_xray", lambda *a, **k: None)
    monkeypatch.setattr(system, "nginx_has_grpc_module", lambda: True)
    monkeypatch.setattr(system, "get_server_ip", lambda: "1.2.3.4")
    monkeypatch.setattr(security, "_parse_ssh_port", lambda: 22)
    monkeypatch.setattr(security, "ipv6_disable", lambda: None)
    monkeypatch.setattr(install_mod, "_setup_ufw", lambda *a: None)
    monkeypatch.setattr(install_mod, "_provision_core",
                        lambda opts: events.append("provision"))
    monkeypatch.setattr(install_mod.cert, "provision_cert",
                        lambda *a, **k: events.append("cert"))
    monkeypatch.setattr(install_mod, "_enable_start",
                        lambda svc: events.append(f"start:{svc}"))
    monkeypatch.setattr(sub, "rebuild_all_sub_files", lambda *a, **k: None)
    monkeypatch.setattr(shell, "nginx_reload",
                        lambda: events.append("nginx_reload"))
    monkeypatch.setattr(config, "vwn_conf_get", lambda k: conf.get(k))
    monkeypatch.setattr(config, "vwn_conf_set",
                        lambda k, v: conf.__setitem__(k, v))
    monkeypatch.setattr(config, "vwn_conf_del", lambda k: conf.pop(k, None))
    monkeypatch.setattr(users, "init_users_file", lambda: None)
    monkeypatch.setattr(users, "list_users",
                        lambda: [{"uuid": "u", "label": "default", "token": "t"}])
    monkeypatch.setattr(users, "add_user", lambda *a, **k: {})
    monkeypatch.setattr(refresh, "restart_active_services",
                        lambda: events.append("restart_active"))
    monkeypatch.setattr(shell, "run",
                        lambda cmd, *a, **k: events.append(
                            ("cmd", tuple(cmd))) or _R())
    monkeypatch.setattr(cdn, "provider", lambda: provider)

    captured = {"conf": conf}

    def default_setup(domain, **kw):
        events.append("gcore_setup")
        captured["setup_domain"] = domain
        captured["setup_kw"] = kw
        if kw.get("progress"):
            kw["progress"]("проверка доступа")
        if kw.get("confirm"):
            assert kw["confirm"]({"type": "options"}) is False
        return {"paused": False, "stage": "active"}

    monkeypatch.setattr(gcore_cdn, "set_token",
                        lambda tok: (events.append("set_token"),
                                     captured.__setitem__("token", tok)))
    monkeypatch.setattr(gcore_cdn, "setup", gcore_setup or default_setup)
    monkeypatch.setattr(gcore_cdn, "return_to_cloudflare",
                        return_fn or (lambda: events.append("return_cf")))
    return install_mod, captured


def test_run_install_gcore_setup_after_tunnels_and_no_token_leak(
        monkeypatch, capsys, tmp_path):
    token_file = tmp_path / "token.txt"
    token = "SECRET_GCORE_TOKEN_XYZ"
    token_file.write_text(token + "\n", encoding="utf-8")
    events = []
    install_mod, captured = _patch_install(monkeypatch, events)
    install_mod.run_install([
        "--domain", "vpn.example.com",
        "--cdn-provider", "gcore",
        "--gcore-domain", "cdn.example.com",
        "--gcore-token-file", str(token_file),
        "--gcore-cert", "/tmp/cert.pem", "--gcore-key", "/tmp/key.pem",
    ])
    assert "gcore_setup" in events
    assert events.index("restart_active") < events.index("gcore_setup")
    assert captured["token"] == token
    assert captured["setup_domain"] == "cdn.example.com"
    kw = captured["setup_kw"]
    assert kw["dns_mode"] == "gcore"
    assert kw["custom_cert"] == ("/tmp/cert.pem", "/tmp/key.pem")
    assert callable(kw["confirm"]) and callable(kw["progress"])
    out = capsys.readouterr()
    assert token not in out.out and token not in out.err
    assert "проверка доступа" in out.out


def test_run_install_gcore_paused_manual_ok(monkeypatch, capsys):
    events = []
    install_mod, _ = _patch_install(
        monkeypatch, events,
        gcore_setup=lambda domain, **kw: {
            "paused": True, "stage": "dns_manual",
            "message": "создайте CNAME"})
    monkeypatch.setenv("GCORE_API_KEY", "ENVTOKEN")
    install_mod.run_install([
        "--domain", "vpn.example.com", "--cdn-provider", "gcore",
        "--gcore-domain", "cdn.example.com", "--gcore-dns-mode", "manual"])
    out = capsys.readouterr()
    text = out.out + out.err
    assert "Продолжите" in text and "Gcore: статус / продолжить" in text
    assert "PAUSED" in text and "DONE Gcore CDN" not in text
    assert "ждёт завершения DNS" in text
    assert "ENVTOKEN" not in text


def test_run_install_gcore_paused_gcore_mode_fails(monkeypatch, capsys):
    events = []
    install_mod, _ = _patch_install(
        monkeypatch, events,
        gcore_setup=lambda domain, **kw: {
            "paused": True, "stage": "ssl_pending", "message": "wait"})
    monkeypatch.setenv("GCORE_API_KEY", "ENVTOKEN")
    with pytest.raises(SystemExit) as exc:
        install_mod.run_install([
            "--domain", "vpn.example.com", "--cdn-provider", "gcore",
            "--gcore-domain", "cdn.example.com"])
    assert exc.value.code != 0
    out = capsys.readouterr()
    text = out.out + out.err
    assert "Gcore CDN" in text
    assert "Gcore setup paused (ssl_pending)" in text
    assert "ENVTOKEN" not in text


def test_run_install_gcore_manual_ssl_pending_fails(monkeypatch, capsys):
    events = []
    install_mod, _ = _patch_install(
        monkeypatch, events,
        gcore_setup=lambda domain, **kw: {
            "paused": True, "stage": "ssl_pending", "message": "wait"})
    monkeypatch.setenv("GCORE_API_KEY", "ENVTOKEN")
    with pytest.raises(SystemExit) as exc:
        install_mod.run_install([
            "--domain", "vpn.example.com", "--cdn-provider", "gcore",
            "--gcore-domain", "cdn.example.com", "--gcore-dns-mode", "manual"])
    assert exc.value.code != 0
    text = capsys.readouterr()
    allout = text.out + text.err
    assert "Gcore setup paused (ssl_pending)" in allout
    assert "DNS manual" not in allout


def test_run_install_gcore_confirmation_refused_fails(monkeypatch, capsys):
    events = []
    calls = []

    def needs_confirm(domain, **kw):
        calls.append(kw["confirm"]({"type": "dns_delete_a_aaaa",
                                    "domain": domain}))
        raise RuntimeError("изменение отклонено")

    install_mod, _ = _patch_install(monkeypatch, events,
                                    gcore_setup=needs_confirm)
    monkeypatch.setenv("GCORE_API_KEY", "ENVTOKEN")
    with pytest.raises(SystemExit) as exc:
        install_mod.run_install([
            "--domain", "vpn.example.com", "--cdn-provider", "gcore",
            "--gcore-domain", "cdn.example.com"])
    assert exc.value.code != 0
    assert calls == [False]
    out = capsys.readouterr()
    text = out.out + out.err
    assert "требуется подтверждение" in text
    assert "ENVTOKEN" not in text


def test_run_install_unknown_gcore_flag_not_masked(monkeypatch, capsys):
    events = []
    install_mod, _ = _patch_install(monkeypatch, events)
    with pytest.raises(SystemExit) as exc:
        install_mod.run_install([
            "--domain", "vpn.example.com", "--gcore-tokn", "X"])
    assert exc.value.code != 0
    out = capsys.readouterr()
    assert "Неизвестные флаги" in out.out + out.err
    assert "gcore-domain" not in out.out + out.err
    assert events == []


def test_run_install_gcore_exception_marks_failed(monkeypatch, capsys):
    events = []
    token = "SECRET_EXC_TOKEN"

    def boom(domain, **kw):
        raise RuntimeError(f"api error without token")

    install_mod, _ = _patch_install(monkeypatch, events, gcore_setup=boom)
    monkeypatch.setenv("GCORE_API_KEY", token)
    with pytest.raises(SystemExit) as exc:
        install_mod.run_install([
            "--domain", "vpn.example.com", "--cdn-provider", "gcore",
            "--gcore-domain", "cdn.example.com"])
    assert exc.value.code != 0
    out = capsys.readouterr()
    assert token not in out.out + out.err


def test_run_install_cdn_provider_cloudflare_returns_from_gcore(
        monkeypatch, capsys):
    events = []
    install_mod, _ = _patch_install(monkeypatch, events, provider="gcore")
    install_mod.run_install([
        "--domain", "vpn.example.com", "--cdn-provider", "cloudflare"])
    assert "return_cf" in events
    out = capsys.readouterr()
    assert "FAIL" not in out.out + out.err


def test_run_install_cdn_provider_cloudflare_noop_on_cloudflare(
        monkeypatch):
    events = []
    install_mod, _ = _patch_install(monkeypatch, events, provider="cloudflare")
    install_mod.run_install([
        "--domain", "vpn.example.com", "--cdn-provider", "cloudflare"])
    assert "return_cf" not in events
    assert "gcore_setup" not in events


def test_run_install_no_cdn_flags_noop(monkeypatch):
    events = []
    install_mod, _ = _patch_install(monkeypatch, events, provider="gcore")
    install_mod.run_install(["--domain", "vpn.example.com"])
    assert "return_cf" not in events
    assert "gcore_setup" not in events


def test_run_install_missing_token_fails_without_leak(monkeypatch, capsys):
    events = []
    install_mod, _ = _patch_install(monkeypatch, events, provider="cloudflare")
    monkeypatch.delenv("GCORE_API_KEY", raising=False)
    with pytest.raises(SystemExit) as exc:
        install_mod.run_install([
            "--domain", "vpn.example.com", "--cdn-provider", "gcore",
            "--gcore-domain", "cdn.example.com"])
    assert exc.value.code != 0
    out = capsys.readouterr()
    assert "Gcore API-токен не задан" in out.out + out.err
    assert "gcore_setup" not in events
    assert events == []
