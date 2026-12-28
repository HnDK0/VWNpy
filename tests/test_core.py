import os

import vwn.core.config as config
from vwn.core.validate import (validate_port, validate_domain, validate_url,
                               validate_grpc_service)
from vwn.core.render import render_config
from vwn.core.system import find_free_port, generate_random_path, \
    parse_nginx_version, version_ge, NGINX_TARGET_VER, \
    _xray_arch_tag, _parse_xray_version


def test_validate_port_ok():
    assert validate_port(443) == 443
    assert validate_port("8443", 443, 65535) == 8443


def test_validate_port_out_of_range():
    import pytest
    with pytest.raises(ValueError):
        validate_port(70000)
    with pytest.raises(ValueError):
        validate_port("abc")


def test_validate_domain():
    assert validate_domain("vpn.example.com") == "vpn.example.com"
    import pytest
    with pytest.raises(ValueError):
        validate_domain("not a domain")
    with pytest.raises(ValueError):
        validate_domain("http://x.com")


def test_validate_url_fixed_bug():
    # ИСПРАВЛЕНИЕ бага 2.1: раньше всегда падало
    assert validate_url("https://www.openstreetmap.org/") == "https://www.openstreetmap.org/"
    assert validate_url("https://a.b/c_d-e") == "https://a.b/c_d-e"
    import pytest
    with pytest.raises(ValueError):
        validate_url("https://a b")          # пробел недопустим
    with pytest.raises(ValueError):
        validate_url("http://example.com")  # только https


def test_render_config(tmp_path):
    tpl = tmp_path / "t.txt"
    tpl.write_text("port=__PORT__\npath=__PATH__\nx=__PORT__", encoding="utf-8")
    out = tmp_path / "o.txt"
    render_config(str(tpl), str(out), {"PORT": "50001", "PATH": "/v2/api/ab&cd"})
    assert out.read_text(encoding="utf-8") == "port=50001\npath=/v2/api/ab&cd\nx=50001"


def test_find_free_port():
    p = find_free_port(50001, 50001)
    assert p == 50001


def test_generate_random_path():
    p = generate_random_path()
    assert p.startswith("/v2/api/")
    assert len(p) == len("/v2/api/") + 32  # secrets.token_hex(16) -> 32 hex


def test_parse_nginx_version():
    assert parse_nginx_version("nginx version: nginx/1.30.0") == (1, 30, 0)
    assert parse_nginx_version("nginx/1.29.4 (built from src)") == (1, 29, 4)
    assert parse_nginx_version("no version here") is None


def test_version_ge():
    assert version_ge((1, 30, 0), (1, 30, 0)) is True
    assert version_ge((1, 30, 1), (1, 30, 0)) is True
    assert version_ge((1, 29, 9), (1, 30, 0)) is False
    assert version_ge(None, (1, 30, 0)) is False
    assert version_ge(parse_nginx_version(f"nginx/{NGINX_TARGET_VER}"),
                      (1, 30, 0)) is True


def test_latest_nginx_version(monkeypatch):
    from vwn.core import system

    class Resp:
        def read(self):
            return (b'<a href="/download/nginx-1.31.9.tar.gz">1.31.9</a>'
                    b'<a href="/download/nginx-1.9.5.tar.gz">1.9.5</a>'
                    b'<a href="/download/nginx-1.30.7.tar.gz">1.30.7</a>')

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(system.urllib.request, "urlopen", lambda *a, **k: Resp())
    # числовое сравнение, а не лексикографическое: 1.31.9 > 1.9.5
    assert system.latest_nginx_version() == "1.31.9"


def test_xray_arch_tag():
    assert _xray_arch_tag("x86_64") == "64"
    assert _xray_arch_tag("aarch64") == "arm64-v8a"
    assert _xray_arch_tag("armv7l") == "arm32-v7a"
    assert _xray_arch_tag("riscv64") == ""


def test_parse_xray_version():
    assert _parse_xray_version('{"tag_name": "v25.3.1"}') == "v25.3.1"
    assert _parse_xray_version("no version") == ""
    assert _parse_xray_version("[1, 2, 3]") == ""
    assert _parse_xray_version('{"tag_name": null}') == ""


def test_config_crud(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    assert config.vwn_conf_get("DOMAIN") is None
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    assert config.vwn_conf_get("DOMAIN") == "vpn.example.com"
    # перезапись
    config.vwn_conf_set("DOMAIN", "new.example.com")
    assert config.vwn_conf_get("DOMAIN") == "new.example.com"
    config.vwn_conf_del("DOMAIN")
    assert config.vwn_conf_get("DOMAIN") is None


def test_config_stays_0600_after_delete(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    config.vwn_conf_set("UUID", "u")
    config.vwn_conf_del("UUID")
    mode = os.stat(tmp_path / "vwn.conf").st_mode & 0o777
    assert mode == 0o600 or os.name == "nt"


def test_config_b64_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    # значение с спецсимволами кодируется в @b64
    config.vwn_conf_set("TOKEN", "ab@c/d e")
    assert config.vwn_conf_get("TOKEN") == "ab@c/d e"
    raw = (tmp_path / "vwn.conf").read_text(encoding="utf-8")
    assert "@b64:" in raw
    assert "ab@c/d e" not in raw.splitlines()[0]


def test_config_invalid_key(tmp_path, monkeypatch):
    import pytest
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    with pytest.raises(ValueError):
        config.vwn_conf_set("bad key", "x")


def test_validate_grpc_service():
    import pytest
    assert validate_grpc_service("svcabc123") == "svcabc123"
    assert validate_grpc_service(" /my.Svc-1_x/ ") == "my.Svc-1_x"   # "/" по краям срезаются
    for bad in ("", "/", "a/b", "a b", ".hidden", "a;b", "a" * 65, "путь"):
        with pytest.raises(ValueError):
            validate_grpc_service(bad)


def test_generate_grpc_service():
    from vwn.core.system import generate_grpc_service
    a, b = generate_grpc_service(), generate_grpc_service()
    assert a != b and a.startswith("svc") and "/" not in a
    assert validate_grpc_service(a) == a


def test_drop_zero_body_buffer(tmp_path):
    from vwn.core import system
    p = tmp_path / "xray.conf"
    p.write_text("server {\n    client_max_body_size 0;\n"
                 "    client_body_buffer_size 0;\n"
                 "    client_body_timeout 1w;\n}\n")
    system._drop_zero_body_buffer(str(p))
    text = p.read_text()
    assert "client_body_buffer_size" not in text
    assert "client_max_body_size 0;" in text
    assert "client_body_timeout 1w;" in text


def test_drop_zero_body_buffer_missing_file(tmp_path):
    from vwn.core import system
    system._drop_zero_body_buffer(str(tmp_path / "nope.conf"))


def test_shell_run_check_raises():
    import subprocess
    import sys
    import pytest
    from vwn.core import shell

    with pytest.raises(subprocess.CalledProcessError) as exc:
        shell.run([sys.executable, "-c", "import sys; sys.exit(3)"], check=True)
    assert exc.value.returncode == 3


def test_shell_run_default_does_not_raise():
    import sys
    from vwn.core import shell

    r = shell.run([sys.executable, "-c", "import sys; sys.exit(3)"])
    assert r.returncode == 3


def test_config_cache_invalidated_on_write(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    config.vwn_conf_set("DOMAIN", "a.example.com")
    assert config.vwn_conf_get("DOMAIN") == "a.example.com"
    config.vwn_conf_set("DOMAIN", "b.example.com")
    assert config.vwn_conf_get("DOMAIN") == "b.example.com"


def test_config_cache_sees_external_change(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    config.vwn_conf_set("DOMAIN", "a.example.com")
    assert config.vwn_conf_get("DOMAIN") == "a.example.com"
    (tmp_path / "vwn.conf").write_text(
        "DOMAIN=external.example.com\n", encoding="utf-8")
    assert config.vwn_conf_get("DOMAIN") == "external.example.com"


def test_config_missing_not_cached(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    assert config.vwn_conf_get("DOMAIN") is None
    config.vwn_conf_set("DOMAIN", "late.example.com")
    assert config.vwn_conf_get("DOMAIN") == "late.example.com"


def test_config_cache_per_path(tmp_path, monkeypatch):
    a, b = tmp_path / "a", tmp_path / "b"
    monkeypatch.setattr(config, "XRAY_DIR", str(a))
    config.vwn_conf_set("DOMAIN", "a.example.com")
    monkeypatch.setattr(config, "XRAY_DIR", str(b))
    config.vwn_conf_set("DOMAIN", "b.example.com")
    assert config.vwn_conf_get("DOMAIN") == "b.example.com"
    monkeypatch.setattr(config, "XRAY_DIR", str(a))
    assert config.vwn_conf_get("DOMAIN") == "a.example.com"


def test_config_bad_b64_returns_none(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    (tmp_path / "vwn.conf").write_text("TOKEN=@b64:abc\n", encoding="utf-8")
    assert config.vwn_conf_get("TOKEN") is None


def test_render_config_single_pass_and_atomic(tmp_path):
    tpl = tmp_path / "t.txt"
    tpl.write_text("a=__A__ b=__B__ c=__UNKNOWN__", encoding="utf-8")
    out = tmp_path / "o.txt"
    render_config(str(tpl), str(out), {"A": "__B__", "B": "value"})
    assert out.read_text(encoding="utf-8") == "a=__B__ b=value c=__UNKNOWN__"
    if os.name == "posix":
        assert os.stat(out).st_mode & 0o777 == 0o600


def test_validate_domain_punycode():
    assert validate_domain("xn--bcher-kva.xn--p1ai") == "xn--bcher-kva.xn--p1ai"
    import pytest
    with pytest.raises(ValueError):
        validate_domain("пример.рф")


def test_validate_url_rejects_newline_semicolon():
    import pytest
    for bad in ("https://a.com/x\n", "https://a.com/x;", "https://a.com/x\ny"):
        with pytest.raises(ValueError):
            validate_url(bad)


def test_services_active_single_call_and_parsing(monkeypatch):
    from vwn.core import shell

    calls = []

    class R:
        returncode = 3
        stdout = "active\ninactive\nfailed\n"
        stderr = ""

    def fake_run(cmd, *a, **k):
        calls.append((list(cmd), k))
        return R()

    monkeypatch.setattr(shell, "run", fake_run)
    assert shell.services_active(["a.service", "b.service", "c.service"]) == {
        "a.service": True, "b.service": False, "c.service": False,
    }
    assert len(calls) == 1
    assert calls[0][0] == ["systemctl", "is-active", "a.service",
                           "b.service", "c.service"]
    assert calls[0][1].get("check") is False


def test_services_active_short_output_and_empty(monkeypatch):
    from vwn.core import shell

    calls = []
    monkeypatch.setattr(
        shell, "run",
        lambda cmd, *a, **k: calls.append(list(cmd)) or type(
            "R", (), {"returncode": 110, "stdout": "active\n", "stderr": ""})(),
    )
    assert shell.services_active(["a", "b"]) == {"a": True, "b": False}
    assert shell.services_active([]) == {}
    assert len(calls) == 1
