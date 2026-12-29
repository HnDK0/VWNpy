import os
import stat
import zipfile
from types import SimpleNamespace

import pytest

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
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
    assert find_free_port(p, p) == p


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


def _setup_install_xray(tmp_path, monkeypatch, *, arch="x86_64",
                        curl_rc=0, zip_bytes=None, probe_rc=0,
                        active="active", copy_fail=False,
                        restart_fail=False):
    from vwn.core import system

    bin_path = tmp_path / "bin" / "xray"
    bin_path.parent.mkdir(parents=True, exist_ok=True)
    bin_path.write_bytes(b"old-binary")
    monkeypatch.setattr(config, "XRAY_BIN", str(bin_path))
    monkeypatch.setattr(system, "_install_geo_databases", lambda: None)
    monkeypatch.setattr(system, "_xray_service_units",
                        lambda: ["xray-reality"])
    monkeypatch.setattr(system.platform, "machine", lambda: arch)

    if zip_bytes is None:
        zip_bytes = b""
    calls = []
    state = {"restart_failed": False}

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        if cmd[0] == "curl":
            if curl_rc == 0:
                out = cmd[cmd.index("-o") + 1]
                with open(out, "wb") as fh:
                    fh.write(zip_bytes)
            return SimpleNamespace(returncode=curl_rc, stdout="", stderr="")
        if cmd[0] == "systemctl":
            action = cmd[1]
            if action == "is-active":
                rc = 0 if active == "active" else 3
                return SimpleNamespace(returncode=rc, stdout=active + "\n",
                                       stderr="")
            if action == "restart" and restart_fail and not state["restart_failed"]:
                state["restart_failed"] = True
                raise OSError("restart failed")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if len(cmd) >= 2 and cmd[1] == "version" and \
                os.path.basename(cmd[0]).startswith(".xray-"):
            return SimpleNamespace(returncode=probe_rc,
                                   stdout="Xray 25.3.1 (Xray, Penetrates)\n"
                                   if probe_rc == 0 else "",
                                   stderr="" if probe_rc == 0 else "bad binary")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(system.shell, "run", fake_run)
    if copy_fail:
        def bad_copy(*a, **kw):
            raise OSError("disk full")
        monkeypatch.setattr(system.shutil, "copyfile", bad_copy)

    real_makedirs = os.makedirs
    real_open = open

    def fake_makedirs(path, *a, **kw):
        if str(path) == "/var/log/xray":
            path = str(tmp_path / "log")
        return real_makedirs(path, *a, **kw)

    def fake_open(path, *a, **kw):
        if str(path).startswith("/var/log/xray/"):
            path = str(tmp_path / "log" / os.path.basename(path))
        return real_open(path, *a, **kw)

    monkeypatch.setattr(system.os, "makedirs", fake_makedirs)
    monkeypatch.setattr(system, "open", fake_open, raising=False)
    return system, bin_path, calls, state


def _make_xray_zip(tmp_path, name="xray.zip", member="xray"):
    p = tmp_path / name
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr(member, "#!/bin/sh\necho Xray 25.3.1\n")
    return p.read_bytes()


def test_install_xray_success_swaps_and_restarts_once(tmp_path, monkeypatch):
    zip_bytes = _make_xray_zip(tmp_path)
    system, bin_path, calls, _ = _setup_install_xray(
        tmp_path, monkeypatch, zip_bytes=zip_bytes)

    system.install_xray()

    assert bin_path.read_bytes() == b"#!/bin/sh\necho Xray 25.3.1\n"
    old = tmp_path / "bin" / "xray.old"
    assert old.read_bytes() == b"old-binary"
    assert config.vwn_conf_get("XRAY_VERSION") == "25.3.1"
    assert ["systemctl", "stop", "xray-reality"] in calls
    assert calls.count(["systemctl", "restart", "xray-reality"]) == 1
    assert ["systemctl", "daemon-reload"] in calls
    probe_idx = next(i for i, c in enumerate(calls)
                     if len(c) >= 2 and c[1] == "version"
                     and os.path.basename(c[0]).startswith(".xray-"))
    stop_idx = calls.index(["systemctl", "stop", "xray-reality"])
    assert probe_idx < stop_idx
    # временный бинарь создаётся в целевом каталоге, а не в /tmp
    assert os.path.dirname(calls[probe_idx][0]) == str(bin_path.parent)


def test_install_xray_does_not_stop_inactive_units(tmp_path, monkeypatch):
    zip_bytes = _make_xray_zip(tmp_path)
    system, bin_path, calls, _ = _setup_install_xray(
        tmp_path, monkeypatch, zip_bytes=zip_bytes, active="inactive")

    system.install_xray()

    assert bin_path.read_bytes() == b"#!/bin/sh\necho Xray 25.3.1\n"
    assert not any(c[:2] == ["systemctl", "stop"] for c in calls)
    assert not any(c[:2] == ["systemctl", "restart"] for c in calls)


def test_install_xray_failures_leave_binary_and_services(tmp_path, monkeypatch):
    cases = [
        {"curl_rc": 1},
        {"zip_bytes": b"not a zip"},
        {"arch": "riscv64"},
        {"zip_bytes": _make_xray_zip(tmp_path), "probe_rc": 1},
        {"zip_bytes": _make_xray_zip(tmp_path), "copy_fail": True},
    ]
    for opts in cases:
        with pytest.raises(RuntimeError):
            system, bin_path, calls, _ = _setup_install_xray(
                tmp_path, monkeypatch, **opts)
            system.install_xray()
        assert bin_path.read_bytes() == b"old-binary"
        assert not (tmp_path / "bin" / "xray.old").exists()
        assert not any(c[:2] == ["systemctl", "stop"] for c in calls)
        assert not any(c[:2] == ["systemctl", "restart"] for c in calls)
        assert not list((tmp_path / "bin").glob(".xray-*"))


def test_install_xray_restores_on_error_after_swap(tmp_path, monkeypatch):
    zip_bytes = _make_xray_zip(tmp_path)
    system, bin_path, calls, _ = _setup_install_xray(
        tmp_path, monkeypatch, zip_bytes=zip_bytes, restart_fail=True)

    with pytest.raises(OSError):
        system.install_xray()

    assert bin_path.read_bytes() == b"old-binary"
    assert not (tmp_path / "bin" / "xray.old").exists()
    restarts = [c for c in calls if c[:2] == ["systemctl", "restart"]]
    assert len(restarts) == 2
    assert config.vwn_conf_get("XRAY_VERSION") is None


def _geo_env(tmp_path, monkeypatch):
    from vwn.core import system

    geo = tmp_path / "xray-geo"
    mmdb = tmp_path / "share" / "GeoLite2-Country.mmdb"
    monkeypatch.setattr(system, "XRAY_GEO_DIR", str(geo))
    monkeypatch.setattr(system, "MMDB_FILE", str(mmdb))
    calls = []
    state = {"rc": 0, "payload": b"new-data"}

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        out = cmd[cmd.index("-o") + 1]
        if state["rc"] == 0 and state["payload"]:
            with open(out, "wb") as fh:
                fh.write(state["payload"])
        return SimpleNamespace(returncode=state["rc"], stdout="",
                               stderr="err" if state["rc"] else "")

    monkeypatch.setattr(system.shell, "run", fake_run)
    return system, geo, mmdb, calls, state


def test_install_geo_databases_atomic_success_and_modes(tmp_path, monkeypatch):
    system, geo, mmdb, calls, state = _geo_env(tmp_path, monkeypatch)
    state["payload"] = b"geo-payload"

    system._install_geo_databases()

    for name in ("geoip.dat", "geosite.dat"):
        p = geo / name
        assert p.read_bytes() == b"geo-payload"
        assert stat.S_IMODE(p.stat().st_mode) == 0o644
    assert mmdb.read_bytes() == b"geo-payload"
    assert stat.S_IMODE(mmdb.stat().st_mode) == 0o644
    outs = [c[c.index("-o") + 1] for c in calls]
    assert len(outs) == 3
    for out in outs:
        assert os.path.dirname(out) in (str(geo), str(mmdb.parent))
        assert os.path.basename(out).endswith(".tmp")
        assert not os.path.exists(out)
    assert not list(geo.glob(".*.tmp"))
    assert not list(mmdb.parent.glob(".*.tmp"))


def test_install_geo_databases_failure_keeps_old_files(tmp_path, monkeypatch):
    system, geo, mmdb, calls, state = _geo_env(tmp_path, monkeypatch)
    geo.mkdir(parents=True)
    old = b"old-geo-bytes"
    for name in ("geoip.dat", "geosite.dat"):
        (geo / name).write_bytes(old)

    state["rc"] = 1
    state["payload"] = b"partial-download"
    system._install_geo_databases()
    for name in ("geoip.dat", "geosite.dat"):
        assert (geo / name).read_bytes() == old
    assert not mmdb.exists()

    state["rc"] = 0
    state["payload"] = b""
    system._install_geo_databases()
    for name in ("geoip.dat", "geosite.dat"):
        assert (geo / name).read_bytes() == old
    assert not mmdb.exists()
    assert not list(geo.glob(".*.tmp"))
    assert not list(mmdb.parent.glob(".*.tmp"))


def test_geo_databases_mmdb_redownload_only_if_missing_or_empty(
        tmp_path, monkeypatch):
    system, geo, mmdb, calls, state = _geo_env(tmp_path, monkeypatch)
    mmdb.parent.mkdir(parents=True)
    mmdb.write_bytes(b"")
    state["payload"] = b"mmdb-new"

    system._install_geo_databases()
    assert mmdb.read_bytes() == b"mmdb-new"
    assert stat.S_IMODE(mmdb.stat().st_mode) == 0o644

    calls.clear()
    state["payload"] = b"should-not-replace"
    system._install_geo_databases()
    assert not any("GeoLite2-Country.mmdb" in " ".join(c) for c in calls)
    assert mmdb.read_bytes() == b"mmdb-new"


def test_nginx_main_conf_mode_and_enospc_keeps_old(tmp_path, monkeypatch):
    from vwn.core import system

    dest = tmp_path / "nginx.conf"
    dest.write_text("old-nginx-conf", encoding="utf-8")
    monkeypatch.setattr(config, "NGINX_MAIN_CONF", str(dest))

    system._write_nginx_main_conf()
    assert stat.S_IMODE(dest.stat().st_mode) == 0o644
    before = dest.read_text(encoding="utf-8")

    def fail_replace(src, dst):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as m:
        m.setattr(system.os, "replace", fail_replace)
        with pytest.raises(OSError):
            system._write_nginx_main_conf()
    assert dest.read_text(encoding="utf-8") == before
    assert not list(tmp_path.glob(".nginx.conf.*.tmp"))


def test_drop_zero_body_buffer_sets_mode_0644(tmp_path):
    from vwn.core import system

    p = tmp_path / "xray.conf"
    p.write_text("server {\n    client_body_buffer_size 0;\n}\n",
                 encoding="utf-8")
    os.chmod(p, 0o600)
    system._drop_zero_body_buffer(str(p))
    assert stat.S_IMODE(p.stat().st_mode) == 0o644
    assert "client_body_buffer_size" not in p.read_text(encoding="utf-8")


def test_write_atomic_chowns_service_group_with_explicit_mode(
        tmp_path, monkeypatch):
    import grp
    from vwn.core import atomic

    xdir = tmp_path / "xray"
    xdir.mkdir()
    mdir = tmp_path / "mihomo"
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(mdir))
    groups = {
        "xray": SimpleNamespace(gr_gid=1111),
        "mihomo": SimpleNamespace(gr_gid=2222),
    }
    monkeypatch.setattr(grp, "getgrnam", lambda name: groups[name])
    chowns = []
    monkeypatch.setattr(atomic.os, "fchown",
                        lambda fd, uid, gid: chowns.append((uid, gid)))

    xpath = xdir / "xray-reality.json"
    dpath = xdir / "xray-reality.json.disabled"
    mpath = mdir / "reality" / "reality.yaml"
    atomic.write_atomic(str(xpath), "{}", mode=0o640)
    atomic.write_atomic(str(dpath), "{}", mode=0o640)
    atomic.write_atomic(str(mpath), "a: 1\n", mode=0o640)

    assert chowns == [(-1, 1111), (-1, 1111), (-1, 2222)]
    for p in (xpath, dpath, mpath):
        assert stat.S_IMODE(p.stat().st_mode) == 0o640


def test_write_atomic_missing_service_group_is_graceful(tmp_path, monkeypatch):
    import grp
    from vwn.core import atomic

    xdir = tmp_path / "xray"
    xdir.mkdir()
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))

    def missing(name):
        raise KeyError(name)

    monkeypatch.setattr(grp, "getgrnam", missing)
    p = xdir / "grpc.json"
    atomic.write_atomic(str(p), "{}", mode=0o640)
    assert p.read_text(encoding="utf-8") == "{}"
    assert stat.S_IMODE(p.stat().st_mode) == 0o640
