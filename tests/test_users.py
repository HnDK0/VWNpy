import os
import json

import pytest

from vwn.core import config
from vwn.modules import users, sub


@pytest.fixture
def conf(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "NGINX_CONF_DIR", str(tmp_path / "conf.d"))
    monkeypatch.setattr(config, "NGINX_LOOPBACK_PORT", 8443)
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path / "xray"))
    monkeypatch.setattr(users, "USERS_FILE", str(tmp_path / "users.conf"))
    monkeypatch.setattr(users, "SUB_DIR", str(tmp_path / "sub"))
    monkeypatch.setattr(sub, "SUB_DIR", str(tmp_path / "sub"))
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    config.vwn_conf_set("UUID", "550e8400-e29b-41d4-a716-446655440000")
    config.vwn_conf_set("SERVER_IP", "1.2.3.4")
    return tmp_path


# ── helpers ────────────────────────────────────────────────

def test_safe_label():
    assert users.safe_label("Hello World!") == "HelloWorld"
    assert users.safe_label("user_123") == "user_123"
    assert users.safe_label("a|b|c") == "abc"
    assert users.safe_label("тест") == ""
    assert users.safe_label("") == ""
    assert users.safe_label("---") == "---"
    assert users.safe_label("a" * 200) == "a" * 200


def test_sub_filename():
    assert users.sub_filename("user1", "ABC123") == "user1_ABC123.txt"
    assert users.sub_filename("Hello World", "tok") == "HelloWorld_tok.txt"
    assert users.sub_filename("", "t") == "_t.txt"


@pytest.mark.parametrize("fname,expected", [
    ("user1_ABC123.txt", True),
    ("user1_ABC123.html", True),
    ("user1_ABC123.yaml", True),
    ("user1_ABC123.json", False),
    ("user1_2_ABC123.txt", False),   # чужой label с тем же префиксом
    ("user10_ABC123.txt", False),    # не начинается с "user1_"
    ("user1_.txt", False),           # пустой токен
])
def test_is_sub_file_for(fname, expected):
    assert users.is_sub_file_for(fname, "user1") is expected


def test_generate_token_length():
    assert len(users.generate_token()) == 32
    assert len(users.generate_token(16)) == 16
    assert len(users.generate_token(64)) == 64
    assert len(users.generate_token(0)) == 0
    tok = users.generate_token()
    assert all(c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" for c in tok)


# ── _read_lines / _write_lines ─────────────────────────────

def test_read_lines_missing(tmp_path):
    assert users._read_lines(str(tmp_path / "nope")) == []


def test_read_lines_skips_blanks(tmp_path):
    p = str(tmp_path / "f")
    with open(p, "w") as f:
        f.write("a|b|c\n\n\nd|e|f\n")
    assert users._read_lines(p) == ["a|b|c", "d|e|f"]


def test_write_lines_creates_file(tmp_path):
    p = str(tmp_path / "out.txt")
    users._write_lines(p, ["a|b|c", "d|e|f"])
    with open(p) as f:
        assert f.read() == "a|b|c\nd|e|f\n"
    perms = os.stat(p).st_mode & 0o777
    assert perms == 0o600 or os.name == "nt"


def test_write_lines_overwrites(tmp_path):
    p = str(tmp_path / "out.txt")
    users._write_lines(p, ["x"])
    users._write_lines(p, ["y", "z"])
    with open(p) as f:
        assert f.read() == "y\nz\n"


def test_write_lines_empty(tmp_path):
    p = str(tmp_path / "out.txt")
    users._write_lines(p, [])
    with open(p) as f:
        assert f.read() == ""


# ── _country_code_to_flag ──────────────────────────────────

def test_country_code_to_flag():
    de = users._country_code_to_flag("DE")
    assert len(de) == 2
    assert ord(de[0]) >= 0x1F1E6
    ru = users._country_code_to_flag("RU")
    assert len(ru) == 2
    globe = users._country_code_to_flag("XYZ")
    assert globe == "\U0001f310"
    assert users._country_code_to_flag("") == "\U0001f310"
    assert users._country_code_to_flag("DEU") == "\U0001f310"
    assert users._country_code_to_flag("d") == "\U0001f310"


# ── get_country_flag ───────────────────────────────────────

def test_get_country_flag_fallback_on_error(monkeypatch):
    import socket
    import urllib.request

    def _forbidden(*a, **kw):
        raise AssertionError("hot path не должен ходить в сеть/DNS")

    monkeypatch.setattr(urllib.request, "urlopen", _forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", _forbidden)

    flag = users.get_country_flag("")
    assert flag == "\U0001f310"

    flag = users.get_country_flag("999.999.999.999")
    assert flag == "\U0001f310"

    # hostname в горячем пути не резолвится
    flag = users.get_country_flag("relay.example.com")
    assert flag == "\U0001f310"


def test_get_country_flag_uses_local_mmdb_without_network(monkeypatch, tmp_path):
    import socket
    import urllib.request

    mmdb = tmp_path / "GeoLite2-Country.mmdb"
    mmdb.write_bytes(b"")
    monkeypatch.setattr(users, "MMDB_FILE", str(mmdb))

    class R:
        stdout = '  "iso_code": "DE"\n'
        returncode = 0

    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        return R()

    monkeypatch.setattr(users.subprocess, "run", fake_run)
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("HTTP в hot path")),
    )
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("DNS в hot path")),
    )

    assert users.get_country_flag("198.51.100.7") == users._country_code_to_flag("DE")
    assert calls and calls[0][0] == "mmdblookup"


def test_country_for_host_timeout_and_error_return_empty(monkeypatch):
    import socket
    import threading

    def _fail(*a, **kw):
        raise OSError("no dns")

    monkeypatch.setattr(socket, "getaddrinfo", _fail)
    assert users.country_for_host("relay.example.com", timeout=0.1) == ""

    release = threading.Event()

    def _slow(*a, **kw):
        release.wait(1)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", _slow)
    try:
        assert users.country_for_host("slow.example.com", timeout=0.05) == ""
    finally:
        release.set()


# ── get_cached_flag ────────────────────────────────────────

def test_get_cached_flag_no_ip(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(users, "_VWN_FLAG_CACHE", None)
    flag = users.get_cached_flag()
    assert flag == "\U0001f310"


def test_get_cached_flag_uses_cache(conf, monkeypatch):
    monkeypatch.setattr(users, "_VWN_FLAG_CACHE", None)
    flag = users.get_cached_flag()
    assert flag == "\U0001f310" or len(flag) == 2


# ── _read_json / _write_json ───────────────────────────────

def test_read_json_missing(tmp_path):
    assert users._read_json(str(tmp_path / "nope.json")) is None


def test_read_json_valid(tmp_path):
    p = str(tmp_path / "test.json")
    with open(p, "w") as f:
        json.dump({"a": 1}, f)
    assert users._read_json(p) == {"a": 1}


def test_write_json(tmp_path):
    p = str(tmp_path / "out.json")
    users._write_json(p, {"x": [1, 2]})
    with open(p) as f:
        assert json.load(f) == {"x": [1, 2]}


# ── get_active_modes_suffix ────────────────────────────────

def test_get_active_modes_suffix_no_config(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path / "empty"))
    assert users.get_active_modes_suffix() == ""


def test_get_active_modes_suffix_no_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    os.makedirs(str(tmp_path), exist_ok=True)
    with open(str(tmp_path / "grpc.json"), "w") as f:
        json.dump({"routing": {"rules": []}}, f)
    assert users.get_active_modes_suffix() == ""


def test_get_active_modes_suffix_with_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    os.makedirs(str(tmp_path), exist_ok=True)
    with open(str(tmp_path / "grpc.json"), "w") as f:
        json.dump({
            "routing": {
                "rules": [
                    {"type": "field", "port": "0-65535", "outboundTag": "warp"},
                    {"type": "field", "port": "0-65535", "outboundTag": "tor"},
                ]
            }
        }, f)
    suffix = users.get_active_modes_suffix()
    assert "\U0001f310" in suffix
    assert "\u2601\ufe0f" in suffix  # WARP cloud
    assert "\U0001f9c5" in suffix  # Tor onion


def test_get_active_modes_warp_method_tags(tmp_path, monkeypatch):
    """WARP method-specific tags (warp-native, warp-svc, warp-amnezia) are recognized."""
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    os.makedirs(str(tmp_path), exist_ok=True)
    with open(str(tmp_path / "grpc.json"), "w") as f:
        json.dump({
            "routing": {
                "rules": [
                    {"type": "field", "port": "0-65535", "outboundTag": "warp-native"},
                ]
            }
        }, f)
    suffix = users.get_active_modes_suffix()
    assert "\u2601\ufe0f" in suffix  # WARP cloud emoji


def test_get_active_modes_without_grpc_uses_other_config_no_http(tmp_path, monkeypatch):
    import urllib.request
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    (tmp_path / "xray-reality.json").write_text(json.dumps({
        "routing": {"rules": [
            {"type": "field", "port": "0-65535", "outboundTag": "warp-native"},
        ]}
    }), encoding="utf-8")
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("WARP не должен ходить в сеть")),
    )
    suffix = users.get_active_modes_suffix()
    assert "\u2601\ufe0f" in suffix


def test_get_active_modes_reads_relay_json_not_relay_conf(tmp_path, monkeypatch):
    import socket
    import urllib.request

    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    (tmp_path / "grpc.json").write_text(json.dumps({
        "routing": {"rules": [
            {"type": "field", "port": "0-65535", "outboundTag": "relay"},
        ]}
    }), encoding="utf-8")
    (tmp_path / "relay.json").write_text(json.dumps({
        "host": "198.51.100.7", "port": 443,
    }), encoding="utf-8")
    (tmp_path / "relay.conf").write_text("RELAY_HOST=old.example.com\n", encoding="utf-8")
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("HTTP в hot path")),
    )
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("DNS в hot path")),
    )
    monkeypatch.setattr(
        users, "_country_code_for_ip",
        lambda ip: "DE" if ip == "198.51.100.7" else "",
    )
    suffix = users.get_active_modes_suffix()
    assert "\U0001f309" in suffix
    assert users._country_code_to_flag("DE") in suffix


def test_get_active_modes_relay_uses_cached_country_and_no_dns(tmp_path, monkeypatch):
    import socket
    import urllib.request

    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    (tmp_path / "grpc.json").write_text(json.dumps({
        "routing": {"rules": [
            {"type": "field", "port": "0-65535", "outboundTag": "relay"},
        ]}
    }), encoding="utf-8")
    (tmp_path / "relay.json").write_text(json.dumps({
        "host": "relay.example.com", "port": 443,
    }), encoding="utf-8")
    config.vwn_conf_set("RELAY_COUNTRY", "DE")
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("HTTP в hot path")),
    )
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("DNS в hot path")),
    )
    suffix = users.get_active_modes_suffix()
    assert users._country_code_to_flag("DE") in suffix
    # hostname без кэша не резолвится — только эмодзи без флага
    config.vwn_conf_del("RELAY_COUNTRY")


def test_get_active_modes_relay_hostname_without_cache_no_flag(tmp_path, monkeypatch):
    import socket
    import urllib.request

    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    (tmp_path / "grpc.json").write_text(json.dumps({
        "routing": {"rules": [
            {"type": "field", "port": "0-65535", "outboundTag": "relay"},
        ]}
    }), encoding="utf-8")
    (tmp_path / "relay.json").write_text(json.dumps({
        "host": "relay.example.com", "port": 443,
    }), encoding="utf-8")
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("HTTP в hot path")),
    )
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("DNS в hot path")),
    )
    suffix = users.get_active_modes_suffix()
    assert "\U0001f309" in suffix
    assert len(suffix) == len("\U0001f310 \U0001f309")


def test_hot_path_flag_modes_name_and_add_user_no_network(conf, tmp_path, monkeypatch):
    import socket
    import urllib.request

    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("HTTP в hot path")),
    )
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("DNS в hot path")),
    )
    monkeypatch.setattr(users, "_VWN_FLAG_CACHE", None)
    monkeypatch.setattr(users, "apply_users_to_configs", lambda *a, **k: None)
    # Изолируемся от локальной GeoLite2-базы: на Linux mmdblookup есть и
    # вернёт страну для SERVER_IP; здесь проверяем fallback без сети.
    monkeypatch.setattr(users, "_country_code_for_ip", lambda ip: "")

    assert users.get_cached_flag() == "\U0001f310"
    assert users.get_active_modes_suffix() == ""
    assert "VL-gRPC" in users.get_config_name("gRPC", "u")
    added = users.add_user("netuser")
    assert added["label"] == "netuser"
    assert (tmp_path / "sub" / f"netuser_{added['token']}.txt").exists()


def test_get_config_name_uses_given_flag_modes_without_loading(conf, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("не должно вызываться при переданных flag/modes")

    monkeypatch.setattr(users, "get_cached_flag", boom)
    monkeypatch.setattr(users, "get_active_modes_suffix", boom)
    name = users.get_config_name("Reality", "u", flag="FL", modes=" M",
                                 reality_mode="xhttp")
    assert name == "FL VL-Reality-XHTTP | u FL M"


# ── get_config_name ────────────────────────────────────────

def test_get_config_name_grpc(conf, monkeypatch):
    monkeypatch.setattr(users, "_VWN_FLAG_CACHE", "\U0001f310")
    name = users.get_config_name("gRPC", "test")
    assert "VL-gRPC" in name
    assert "test" in name
    assert "\U0001f310" in name


def test_get_config_name_reality(conf, monkeypatch):
    monkeypatch.setattr(users, "_VWN_FLAG_CACHE", "\U0001f310")
    name = users.get_config_name("Reality", "test")
    assert "VL-Reality" in name


def test_get_config_name_reality_xhttp(conf, monkeypatch):
    monkeypatch.setattr(users, "_VWN_FLAG_CACHE", "\U0001f310")
    config.vwn_conf_set("REALITY_MODE", "xhttp")
    name = users.get_config_name("Reality", "test")
    assert "VL-Reality-XHTTP" in name


def test_get_config_name_xhttp(conf, monkeypatch):
    monkeypatch.setattr(users, "_VWN_FLAG_CACHE", "\U0001f310")
    name = users.get_config_name("XHTTP", "test")
    assert "VL-XHTTP" in name


def test_get_config_name_unknown_type(conf, monkeypatch):
    monkeypatch.setattr(users, "_VWN_FLAG_CACHE", "\U0001f310")
    name = users.get_config_name("Custom", "x")
    assert "VL-Custom" in name


def test_get_config_name_empty_label(conf, monkeypatch):
    monkeypatch.setattr(users, "_VWN_FLAG_CACHE", "\U0001f310")
    name = users.get_config_name("gRPC", "")
    assert name.endswith(" \U0001f310")
    assert "VL-gRPC" in name


# ── init_users_file ────────────────────────────────────────

def test_init_users_file_from_uuid(conf, tmp_path):
    assert not os.path.isfile(str(tmp_path / "users.conf"))
    users.init_users_file()
    assert os.path.isfile(str(tmp_path / "users.conf"))
    with open(str(tmp_path / "users.conf")) as f:
        line = f.read().strip()
    parts = line.split("|")
    assert parts[0] == "550e8400-e29b-41d4-a716-446655440000"
    assert len(parts) == 3
    assert len(parts[2]) == 32


def test_init_users_file_idempotent(conf, tmp_path):
    users.init_users_file()
    users.init_users_file()
    with open(str(tmp_path / "users.conf")) as f:
        lines = f.readlines()
    assert len(lines) == 1


def test_init_users_file_no_uuid(tmp_path, monkeypatch):
    monkeypatch.setattr(users, "USERS_FILE", str(tmp_path / "users.conf"))
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    users.init_users_file()
    assert not os.path.isfile(str(tmp_path / "users.conf"))


def test_init_users_file_perms(conf, tmp_path):
    users.init_users_file()
    perms = os.stat(str(tmp_path / "users.conf")).st_mode & 0o777
    assert perms == 0o600 or os.name == "nt"


# ── list_users ─────────────────────────────────────────────

def test_list_users_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(users, "USERS_FILE", str(tmp_path / "nope"))
    assert users.list_users() == []


def test_list_users(conf, tmp_path):
    users.init_users_file()
    lst = users.list_users()
    assert len(lst) == 1
    assert lst[0]["uuid"] == "550e8400-e29b-41d4-a716-446655440000"
    assert lst[0]["label"].startswith("default_")
    assert len(lst[0]["token"]) == 32


def test_list_users_skips_partial_lines(tmp_path, monkeypatch):
    p = str(tmp_path / "users.conf")
    monkeypatch.setattr(users, "USERS_FILE", p)
    users._write_lines(p, [
        "full-uuid|label|token",
        "uuid-only",
        "uuid|label",
    ])
    lst = users.list_users()
    assert len(lst) == 2
    assert lst[0]["uuid"] == "full-uuid"
    assert lst[0]["label"] == "label"
    assert lst[1]["uuid"] == "uuid"
    assert lst[1]["label"] == "label"


def test_list_users_extra_parts_ignored(tmp_path, monkeypatch):
    p = str(tmp_path / "users.conf")
    monkeypatch.setattr(users, "USERS_FILE", p)
    users._write_lines(p, ["a|b|c|d|e"])
    lst = users.list_users()
    assert len(lst) == 1
    assert lst[0]["uuid"] == "a"
    assert lst[0]["label"] == "b"
    assert lst[0]["token"] == "c|d|e"


# ── uuid/label/token helpers ───────────────────────────────

def test_list_users_line_fields(conf, tmp_path):
    users.init_users_file()
    u = users.list_users()[0]
    assert u["uuid"] == "550e8400-e29b-41d4-a716-446655440000"
    assert u["label"].startswith("default_")
    assert len(u["token"]) == 32


# ── users_count ────────────────────────────────────────────

def test_users_count(conf, tmp_path):
    assert users.users_count() == 0
    users.init_users_file()
    assert users.users_count() == 1
    users.add_user("two")
    assert users.users_count() == 2


# ── add_user ───────────────────────────────────────────────

def test_add_user(conf, tmp_path):
    users.init_users_file()
    r = users.add_user("testuser")
    assert r["uuid"] is not None
    assert r["label"] == "testuser"
    assert len(r["token"]) == 32
    lst = users.list_users()
    assert len(lst) == 2
    assert lst[1]["label"] == "testuser"


def test_add_user_auto_label(conf, tmp_path):
    users.init_users_file()
    r = users.add_user()
    assert r["label"].startswith("user")
    r2 = users.add_user()
    assert r2["label"] not in (r["label"],)  # unique


def test_add_user_with_pipe_in_label(conf, tmp_path):
    users.init_users_file()
    r = users.add_user("a|b")
    assert r["label"] == "ab"
    assert "|" not in r["label"]


def test_add_user_unique_uuid(conf, tmp_path):
    users.init_users_file()
    r1 = users.add_user("u1")
    r2 = users.add_user("u2")
    assert r1["uuid"] != r2["uuid"]


def test_add_user_unique_token(conf, tmp_path):
    users.init_users_file()
    r1 = users.add_user("u1")
    r2 = users.add_user("u2")
    assert r1["token"] != r2["token"]


def test_add_user_many(tmp_path, monkeypatch):
    monkeypatch.setattr(users, "USERS_FILE", str(tmp_path / "users.conf"))
    monkeypatch.setattr(users, "SUB_DIR", str(tmp_path / "sub"))
    monkeypatch.setattr(sub, "SUB_DIR", str(tmp_path / "sub"))
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path / "xray"))
    config.vwn_conf_set("DOMAIN", "x.com")
    config.vwn_conf_set("UUID", "u1")
    config.vwn_conf_set("SERVER_IP", "1.1.1.1")
    users.init_users_file()
    for i in range(100):
        users.add_user(f"u{i}")
    assert users.users_count() == 101


# ── remove_user ───────────────────────────────────────────

def test_remove_user(conf, tmp_path):
    users.init_users_file()
    users.add_user("testuser")
    assert len(users.list_users()) == 2
    ok = users.remove_user(2)
    assert ok
    assert len(users.list_users()) == 1


def test_remove_user_first(conf, tmp_path):
    users.init_users_file()
    users.add_user("two")
    assert len(users.list_users()) == 2
    users.remove_user(1)
    lst = users.list_users()
    assert len(lst) == 1
    assert lst[0]["label"] == "two"


def test_remove_user_invalid(conf, tmp_path):
    users.init_users_file()
    ok = users.remove_user(99)
    assert not ok
    assert users.users_count() == 1


def test_remove_user_zero(conf, tmp_path):
    users.init_users_file()
    assert not users.remove_user(0)


def test_remove_user_cleans_sub_files(conf, tmp_path):
    users.init_users_file()
    u = users.add_user("delete_me")
    os.makedirs(str(tmp_path / "sub"), exist_ok=True)
    safe = users.safe_label("delete_me")
    for suffix in ["_xxx.txt", "_yyy.html", "_zzz.yaml"]:
        open(str(tmp_path / "sub" / (safe + suffix)), "w").close()
    users.remove_user(2)
    remaining = os.listdir(str(tmp_path / "sub"))
    assert all("delete_me" not in f for f in remaining)


# ── rename_user ───────────────────────────────────────────

def test_rename_user(conf, tmp_path):
    users.init_users_file()
    users.add_user("oldname")
    ok = users.rename_user(2, "newname")
    assert ok
    assert users.list_users()[1]["label"] == "newname"


def test_rename_user_empty(conf, tmp_path):
    users.init_users_file()
    users.add_user("old")
    assert not users.rename_user(2, "")


def test_rename_user_invalid_index(conf, tmp_path):
    users.init_users_file()
    assert not users.rename_user(99, "x")


def test_rename_user_same_label(conf, tmp_path):
    users.init_users_file()
    ok = users.rename_user(1, users.list_users()[0]["label"])
    assert ok


def test_rename_user_cleans_old_sub_files(conf, tmp_path, monkeypatch):
    monkeypatch.setattr(users, "apply_users_to_configs", lambda: None)
    import vwn.modules.sub as sub
    monkeypatch.setattr(sub, "build_user_sub_file", lambda *a, **kw: None)
    users.init_users_file()
    u = users.add_user("aaa")
    subdir = str(tmp_path / "sub")
    monkeypatch.setattr(users, "SUB_DIR", subdir)
    os.makedirs(subdir, exist_ok=True)
    for suffix in ["_t.txt", "_t.html", "_t.yaml"]:
        open(str(tmp_path / "sub" / ("aaa" + suffix)), "w").close()
    users.rename_user(2, "bbb")
    remaining = os.listdir(subdir)
    assert all("aaa" not in f for f in remaining)


# ── rekey_user ────────────────────────────────────────────

def test_rekey_user(conf, tmp_path):
    users.init_users_file()
    old_uuid = users.list_users()[0]["uuid"]
    new_uuid = users.rekey_user(1)
    assert new_uuid is not None
    assert new_uuid != old_uuid
    assert len(new_uuid) == 36
    assert users.list_users()[0]["uuid"] == new_uuid


def test_rekey_user_invalid(conf, tmp_path):
    assert users.rekey_user(99) is None


def test_rekey_user_invalid_zero(conf, tmp_path):
    assert users.rekey_user(0) is None


def test_rekey_user_multi(conf, tmp_path):
    users.init_users_file()
    users.add_user("a")
    users.add_user("b")
    uid2 = users.list_users()[1]["uuid"]
    uid3 = users.list_users()[2]["uuid"]
    users.rekey_user(2)
    assert users.list_users()[1]["uuid"] != uid2
    assert users.list_users()[2]["uuid"] == uid3  # untouched


# ── reissue_token ─────────────────────────────────────────

def test_reissue_token(conf, tmp_path):
    users.init_users_file()
    old_token = users.list_users()[0]["token"]
    new_token = users.reissue_token(1)
    assert new_token is not None
    assert new_token != old_token
    assert len(new_token) == 32


def test_reissue_token_invalid(conf, tmp_path):
    assert users.reissue_token(99) is None


def test_reissue_token_adds_missing(conf, tmp_path, monkeypatch):
    p = str(tmp_path / "users.conf")
    monkeypatch.setattr(users, "USERS_FILE", p)
    users._write_lines(p, ["u|l"])
    new_tok = users.reissue_token(1)
    assert new_tok is not None
    assert users.list_users()[0]["token"] == new_tok


# ── get_sub_url ───────────────────────────────────────────

def test_get_sub_url(conf, tmp_path):
    url = users.get_sub_url("user1", "TOKEN1")
    assert url == "https://vpn.example.com/sub/user1_TOKEN1.txt"


def test_get_sub_url_no_domain(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    url = users.get_sub_url("user1", "TOKEN1")
    assert url is None


def test_get_sub_url_special_label(conf, tmp_path):
    url = users.get_sub_url("Hello World", "tok")
    assert url == "https://vpn.example.com/sub/HelloWorld_tok.txt"


def test_get_sub_yaml_url(conf, tmp_path):
    url = users.get_sub_yaml_url("user1", "TOKEN1")
    assert url == "https://vpn.example.com/sub/user1_TOKEN1.yaml"


def test_get_sub_yaml_url_no_domain(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    assert users.get_sub_yaml_url("user1", "TOKEN1") is None


def test_get_sub_yaml_url_special_label(conf, tmp_path):
    url = users.get_sub_yaml_url("Hello World", "tok")
    assert url == "https://vpn.example.com/sub/HelloWorld_tok.yaml"


# ── apply_users_to_configs ────────────────────────────────

def test_apply_no_users(tmp_path, monkeypatch):
    monkeypatch.setattr(users, "USERS_FILE", str(tmp_path / "empty"))
    monkeypatch.setattr(users, "list_users", lambda: [])
    users.apply_users_to_configs()


def test_apply_writes_to_grpc_config(conf, tmp_path, monkeypatch):
    os.makedirs(str(tmp_path / "xray"), exist_ok=True)
    ws = str(tmp_path / "xray" / "grpc.json")
    with open(ws, "w") as f:
        json.dump({"inbounds": [{"settings": {"clients": []}}]}, f)
    users.init_users_file()
    users.apply_users_to_configs()
    with open(ws) as f:
        cfg = json.load(f)
    assert len(cfg["inbounds"][0]["settings"]["clients"]) == 1


def test_apply_writes_to_xhttp_config(conf, tmp_path, monkeypatch):
    os.makedirs(str(tmp_path / "xray"), exist_ok=True)
    xh = str(tmp_path / "xray" / "xhttp.json")
    with open(xh, "w") as f:
        json.dump({"inbounds": [{"settings": {"clients": []}}]}, f)
    users.init_users_file()
    users.apply_users_to_configs()
    with open(xh) as f:
        cfg = json.load(f)
    assert len(cfg["inbounds"][0]["settings"]["clients"]) == 1


def test_apply_writes_to_reality_config(conf, tmp_path, monkeypatch):
    os.makedirs(str(tmp_path / "xray"), exist_ok=True)
    rl = str(tmp_path / "xray" / "xray-reality.json")
    with open(rl, "w") as f:
        json.dump({"inbounds": [{"settings": {"clients": []}}]}, f)
    users.init_users_file()
    users.apply_users_to_configs()
    with open(rl) as f:
        cfg = json.load(f)
    assert len(cfg["inbounds"][0]["settings"]["clients"]) == 1
    assert "flow" in cfg["inbounds"][0]["settings"]["clients"][0]


def test_apply_multi_user(conf, tmp_path, monkeypatch):
    os.makedirs(str(tmp_path / "xray"), exist_ok=True)
    ws = str(tmp_path / "xray" / "grpc.json")
    with open(ws, "w") as f:
        json.dump({"inbounds": [{"settings": {"clients": []}}]}, f)
    users.init_users_file()
    users.add_user("second")
    users.apply_users_to_configs()
    with open(ws) as f:
        cfg = json.load(f)
    assert len(cfg["inbounds"][0]["settings"]["clients"]) == 2


def test_apply_no_rules_for_flow(conf, tmp_path, monkeypatch):
    os.makedirs(str(tmp_path / "xray"), exist_ok=True)
    ws = str(tmp_path / "xray" / "grpc.json")
    with open(ws, "w") as f:
        json.dump({"inbounds": [{"settings": {"clients": []}}]}, f)
    users.init_users_file()
    users.apply_users_to_configs()
    with open(ws) as f:
        cfg = json.load(f)
    assert "flow" not in cfg["inbounds"][0]["settings"]["clients"][0]


# ── Edge cases: write consistency ─────────────────────────

def test_write_lines_atomic(tmp_path):
    p = str(tmp_path / "target.txt")
    users._write_lines(p, ["line1"])
    users._write_lines(p, ["line2"])
    with open(p) as f:
        assert f.read().strip() == "line2"


def test_write_lines_no_partial_writes(tmp_path):
    p = str(tmp_path / "target.txt")
    users._write_lines(p, ["good"])
    with open(p, "w") as f:
        f.write("corrupt")
    # даже если tmp-файл не создастся, os.replace не удалит оригинал
    users._write_lines(p, ["final"])
    with open(p) as f:
        assert f.read().strip() == "final"


def test_read_json_broken_returns_none(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{not json", encoding="utf-8")
    assert users._read_json(str(p)) is None


def test_write_json_xray_perms(tmp_path, monkeypatch):
    xdir = tmp_path / "xray"
    monkeypatch.setattr(config, "XRAY_DIR", str(xdir))
    p = xdir / "grpc.json"
    users._write_json(str(p), {"x": 1})
    if os.name == "posix":
        assert os.stat(p).st_mode & 0o777 == 0o640


def test_write_json_private_perms(tmp_path):
    p = tmp_path / "relay.json"
    users._write_json(str(p), {"x": 1})
    if os.name == "posix":
        assert os.stat(p).st_mode & 0o777 == 0o600


def test_apply_empty_existing_users_file_clears_clients(conf, tmp_path, monkeypatch):
    os.makedirs(str(tmp_path / "xray"), exist_ok=True)
    grpc = str(tmp_path / "xray" / "grpc.json")
    with open(grpc, "w") as f:
        json.dump({"inbounds": [{"settings": {"clients": [
            {"id": "old", "email": "old"}]}}]}, f)
    users_file = tmp_path / "users.conf"
    users_file.write_text("", encoding="utf-8")
    monkeypatch.setattr(users, "USERS_FILE", str(users_file))
    monkeypatch.setattr(users.shell, "run", lambda *a, **k: type(
        "R", (), {"returncode": 0, "stdout": "", "stderr": ""})())
    monkeypatch.setattr("vwn.modules.sub.get_disabled_protocols", lambda: set())

    users.apply_users_to_configs()

    with open(grpc) as f:
        cfg = json.load(f)
    assert cfg["inbounds"][0]["settings"]["clients"] == []


def test_mihomo_apply_users_empty_triggers_refresh(monkeypatch):
    from vwn.cores.mihomo import MihomoBackend
    calls = []
    monkeypatch.setattr(MihomoBackend, "refresh",
                        lambda self, restart=True: calls.append(restart))
    MihomoBackend().apply_users([])
    assert calls == [True]


def test_apply_users_restart_flag(tmp_path, monkeypatch):
    monkeypatch.setattr(users, "USERS_FILE", str(tmp_path / "xray" / "users.conf"))
    (tmp_path / "xray").mkdir()
    (tmp_path / "xray" / "users.conf").write_text("", encoding="utf-8")
    calls = []
    monkeypatch.setattr("vwn.cores.refresh.restart_active_services",
                        lambda: calls.append(1))

    users.apply_users_to_configs(restart=False)
    assert calls == []
    users.apply_users_to_configs()
    assert calls == [1]


# ── Валидация label (P1-2/P1-3/P2-2) ─────────────────────────────

def test_add_user_rejects_cyrillic_label(conf, tmp_path):
    users.init_users_file()
    with pytest.raises(ValueError):
        users.add_user("Иван")
    assert users.users_count() == 1


@pytest.mark.parametrize("bad", ["a\nb", "a\rb", "a\x00b", "\tname"])
def test_add_user_rejects_control_chars(conf, tmp_path, bad):
    users.init_users_file()
    with pytest.raises(ValueError):
        users.add_user(bad)
    assert users.users_count() == 1


def test_add_user_normalizes_and_detects_safe_label_collision(conf, tmp_path):
    users.init_users_file()
    r = users.add_user("Hello World!")
    assert r["label"] == "HelloWorld"
    r2 = users.add_user("ab")
    assert r2["label"] == "ab"
    with pytest.raises(ValueError):
        users.add_user("a b")  # safe_label => "ab", уже занят


def test_remove_user_works_for_legacy_cyrillic_label(conf, tmp_path):
    users.init_users_file()
    p = str(tmp_path / "users.conf")
    users._write_lines(p, ["uuid-1|Иван|tok123"])
    subdir = tmp_path / "sub"
    subdir.mkdir(exist_ok=True)
    legacy = subdir / "_tok123.txt"
    legacy.write_text("x")
    assert users.remove_user(1)
    assert users.users_count() == 0
    assert not legacy.exists()


def test_rename_user_invalid_new_label_keeps_old_sub_files(conf, tmp_path, monkeypatch):
    monkeypatch.setattr(users, "apply_users_to_configs", lambda *a, **k: None)
    import vwn.modules.sub as sub_mod
    monkeypatch.setattr(sub_mod, "build_user_sub_file", lambda *a, **k: None)
    users.init_users_file()
    users.add_user("oldname")
    subdir = tmp_path / "sub"
    subdir.mkdir(exist_ok=True)
    oldf = subdir / "oldname_tok.txt"
    oldf.write_text("old")
    assert not users.rename_user(2, "Иван")
    assert oldf.exists()
    assert users.list_users()[1]["label"] == "oldname"


def test_rename_user_collision_rejected(conf, tmp_path, monkeypatch):
    monkeypatch.setattr(users, "apply_users_to_configs", lambda *a, **k: None)
    import vwn.modules.sub as sub_mod
    monkeypatch.setattr(sub_mod, "build_user_sub_file", lambda *a, **k: None)
    users.init_users_file()
    users.add_user("first")
    users.add_user("second")
    assert not users.rename_user(3, "first")
    assert users.list_users()[2]["label"] == "second"


def test_rename_legacy_cyrillic_label_to_valid(conf, tmp_path, monkeypatch):
    monkeypatch.setattr(users, "apply_users_to_configs", lambda *a, **k: None)
    import vwn.modules.sub as sub_mod
    monkeypatch.setattr(sub_mod, "build_user_sub_file", lambda *a, **k: None)
    users._write_lines(users.USERS_FILE, ["uuid-1|Иван|tok"])
    assert users.rename_user(1, "ivan")
    assert users.list_users()[0]["label"] == "ivan"


# ── Task 2.6: лимит label, token в путях, транзакции ─────────────

def test_label_length_boundary_64_65_230(conf, tmp_path):
    users.init_users_file()
    ok = users.add_user("a" * 64)
    assert ok["label"] == "a" * 64
    with pytest.raises(ValueError):
        users.add_user("b" * 65)
    with pytest.raises(ValueError):
        users.add_user("c" * 230)
    # raw label длиннее 64 отклоняется, даже если safe_label короче
    with pytest.raises(ValueError):
        users.add_user(" " + "d" * 64)
    assert users.users_count() == 2
    assert not users.rename_user(2, "e" * 65)


@pytest.mark.parametrize("bad", ["../../evil", "a/b", "", "tok\n"])
def test_invalid_token_rejected_in_paths_and_urls(conf, tmp_path, bad):
    with pytest.raises(ValueError):
        users.sub_filename("user1", bad)
    with pytest.raises(ValueError):
        users.get_sub_url("user1", bad)
    with pytest.raises(ValueError):
        users.get_sub_yaml_url("user1", bad)
    subdir = tmp_path / "sub"
    subdir.mkdir()
    keep = subdir / "user1_good.txt"
    keep.write_text("keep")
    users._remove_user_sub_files("user1", bad)
    assert keep.exists()
    assert not (tmp_path / "evil").exists()


def test_remove_user_sub_files_warns_on_bad_token(tmp_path, monkeypatch, caplog):
    subdir = tmp_path / "sub"
    subdir.mkdir()
    keep = subdir / "_good.txt"
    keep.write_text("keep")
    monkeypatch.setattr(users, "SUB_DIR", str(subdir))
    with caplog.at_level("WARNING"):
        users._remove_user_sub_files("", "../../evil")
    assert keep.exists()
    assert "некорректный token" in caplog.text


def _prepare_tx_env(conf, tmp_path):
    xdir = tmp_path / "xray"
    xdir.mkdir(exist_ok=True)
    cfg = xdir / "grpc.json"
    cfg.write_text('{"inbounds": [{"settings": {"clients": []}}]}', encoding="utf-8")
    users.init_users_file()
    return cfg


def _tx_state(tmp_path, cfg):
    subdir = tmp_path / "sub"
    files = {}
    if subdir.is_dir():
        files = {p.name: p.read_text(encoding="utf-8") for p in sorted(subdir.iterdir())}
    return {
        "conf": (tmp_path / "users.conf").read_text(encoding="utf-8"),
        "cfg": cfg.read_text(encoding="utf-8"),
        "sub": files,
    }


def _boom(*args, **kwargs):
    raise RuntimeError("boom")


def test_add_user_rolls_back_on_sub_build_failure(conf, tmp_path, monkeypatch):
    import vwn.modules.sub as sub_mod
    cfg = _prepare_tx_env(conf, tmp_path)
    users.add_user("old")
    before = _tx_state(tmp_path, cfg)
    monkeypatch.setattr(sub_mod, "build_user_sub_file", _boom)
    with pytest.raises(RuntimeError):
        users.add_user("newuser")
    assert _tx_state(tmp_path, cfg) == before
    assert "newuser" not in (tmp_path / "users.conf").read_text(encoding="utf-8")


def test_add_user_rolls_back_on_apply_failure(conf, tmp_path, monkeypatch):
    cfg = _prepare_tx_env(conf, tmp_path)
    before = _tx_state(tmp_path, cfg)
    monkeypatch.setattr(users, "apply_users_to_configs", _boom)
    with pytest.raises(RuntimeError):
        users.add_user("newuser")
    assert _tx_state(tmp_path, cfg) == before


def test_rename_user_rolls_back_on_sub_build_failure(conf, tmp_path, monkeypatch):
    import vwn.modules.sub as sub_mod
    cfg = _prepare_tx_env(conf, tmp_path)
    users.add_user("oldname")
    before = _tx_state(tmp_path, cfg)
    monkeypatch.setattr(sub_mod, "build_user_sub_file", _boom)
    with pytest.raises(RuntimeError):
        users.rename_user(2, "newname")
    assert _tx_state(tmp_path, cfg) == before
    assert users.list_users()[1]["label"] == "oldname"


def test_reissue_token_rolls_back_on_sub_build_failure(conf, tmp_path, monkeypatch):
    import vwn.modules.sub as sub_mod
    cfg = _prepare_tx_env(conf, tmp_path)
    old_token = users.list_users()[0]["token"]
    before = _tx_state(tmp_path, cfg)
    monkeypatch.setattr(sub_mod, "build_user_sub_file", _boom)
    with pytest.raises(RuntimeError):
        users.reissue_token(1)
    assert _tx_state(tmp_path, cfg) == before
    assert users.list_users()[0]["token"] == old_token


def test_rekey_user_rolls_back_on_sub_build_failure(conf, tmp_path, monkeypatch):
    import vwn.modules.sub as sub_mod
    cfg = _prepare_tx_env(conf, tmp_path)
    before = _tx_state(tmp_path, cfg)
    monkeypatch.setattr(sub_mod, "build_user_sub_file", _boom)
    with pytest.raises(RuntimeError):
        users.rekey_user(1)
    assert _tx_state(tmp_path, cfg) == before


def test_rekey_user_rolls_back_invalid_legacy_token_and_restarts(
        conf, tmp_path, monkeypatch):
    cfg = _prepare_tx_env(conf, tmp_path)
    users._write_lines(users.USERS_FILE, ["old-uuid|Иван|bad token"])
    before = _tx_state(tmp_path, cfg)
    restarts = []
    monkeypatch.setattr("vwn.cores.refresh.restart_active_services",
                        lambda: restarts.append(1))
    with pytest.raises(ValueError):
        users.rekey_user(1)
    assert _tx_state(tmp_path, cfg) == before
    assert users.list_users()[0]["uuid"] == "old-uuid"
    assert restarts


def test_update_uuid_all_rolls_back_users_and_configs(conf, tmp_path, monkeypatch):
    from vwn.modules import xray

    xdir = tmp_path / "xray"
    xdir.mkdir(exist_ok=True)
    cfg = xdir / "grpc.json"
    cfg.write_text(
        '{"inbounds": [{"settings": {"clients": []}}]}', encoding="utf-8")
    users._write_lines(users.USERS_FILE, ["old-uuid|Иван|bad token"])
    before_users = (tmp_path / "users.conf").read_text(encoding="utf-8")
    before_cfg = cfg.read_text(encoding="utf-8")
    before_uuid = config.vwn_conf_get("UUID")
    restarts = []
    monkeypatch.setattr("vwn.cores.refresh.restart_active_services",
                        lambda: restarts.append(1))
    with pytest.raises(ValueError):
        xray.update_uuid_all()
    assert (tmp_path / "users.conf").read_text(encoding="utf-8") == before_users
    assert cfg.read_text(encoding="utf-8") == before_cfg
    assert config.vwn_conf_get("UUID") == before_uuid
    assert restarts
