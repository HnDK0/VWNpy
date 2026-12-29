import base64
import os
import re

import pytest

from vwn.core import config
from vwn.modules import sub


@pytest.fixture
def conf(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(config, "NGINX_CONF_DIR", str(tmp_path / "conf.d"))
    monkeypatch.setattr(config, "NGINX_LOOPBACK_PORT", 8443)
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    config.vwn_conf_set("UUID", "550e8400-e29b-41d4-a716-446655440000")
    config.vwn_conf_set("GRPC_SERVICE", "svcabc123")
    config.vwn_conf_set("XHTTP_PATH", "/v2/api/xyz")
    config.vwn_conf_set("XHTTP_MODE", "auto")
    config.vwn_conf_set("REALITY_PORT", "443")
    config.vwn_conf_set("REALITY_DEST", "microsoft.com:443")
    config.vwn_conf_set("REALITY_PUBKEY", "test-pub-key")
    config.vwn_conf_set("SHORT_ID", "abcdef0123456789")
    config.vwn_conf_set("SERVER_IP", "1.2.3.4")
    return tmp_path


def test_generate_reality_url():
    url = sub.generate_reality_url(
        "uuid-1", "1.2.3.4", 443, "abc", "microsoft.com",
        "pub-key", "Reality user1 1.2.3.4",
    )
    assert url.startswith("vless://uuid-1@1.2.3.4:443")
    assert "security=reality" in url
    assert "sni=microsoft.com" in url
    assert "pbk=pub-key" in url
    assert "sid=abc" in url
    assert "support-x25519mlkem768=true" in url
    assert "flow=xtls-rprx-vision" in url
    assert "Reality" in url


def test_generate_grpc_url():
    url = sub.generate_grpc_url(
        "uuid-1", "vpn.example.com", 8443, "svcabc123",
        "vpn.example.com", "gRPC user1 1.2.3.4",
    )
    assert url.startswith("vless://uuid-1@vpn.example.com:8443")
    assert "encryption=none" in url
    assert "security=tls" in url
    assert "type=grpc" in url
    assert "serviceName=svcabc123" in url
    assert "mode=gun" in url                       # по умолчанию — совместимый gun
    assert "authority=vpn.example.com" in url      # через CDN :authority = домен, не IP
    assert "sni=vpn.example.com" in url
    assert "type=ws" not in url
    assert "path=svcabc123" in url


def test_generate_grpc_url_multi_and_cdn_host():
    url = sub.generate_grpc_url("u", "1.2.3.4", 443, "svc", "d.example.com", "n", mode="multi")
    assert url.startswith("vless://u@1.2.3.4:443")
    assert "mode=multi" in url
    assert "sni=d.example.com" in url and "authority=d.example.com" in url


def test_generate_xhttp_url():
    url = sub.generate_xhttp_url(
        "uuid-1", "vpn.example.com", 8443, "/v2/api/xyz",
        "vpn.example.com", "XHTTP user1 1.2.3.4",
        mode="auto",
    )
    assert url.startswith("vless://uuid-1@vpn.example.com:8443")
    assert "type=xhttp" in url
    assert "mode=auto" in url
    assert "alpn=h2" in url


def test_safe_label():
    assert sub.safe_label("Hello World!") == "HelloWorld"
    assert sub.safe_label("user_123") == "user_123"
    assert sub.safe_label("a|b|c") == "abc"


def test_sub_filename():
    assert sub.sub_filename("user1", "ABC123") == "user1_ABC123.txt"
    assert sub.sub_filename("Hello World", "tok") == "HelloWorld_tok.txt"


def test_generate_token_length():
    assert len(sub.generate_token()) == 32
    assert len(sub.generate_token(16)) == 16


def test_write_sub_file(tmp_path):
    lines = ["vless://...line1", "vless://...line2"]
    path = sub.write_sub_file(str(tmp_path), "user1", "TOKEN1", lines)
    assert os.path.isfile(path)
    with open(path) as f:
        raw = f.read()
    decoded = base64.b64decode(raw).decode()
    assert "line1" in decoded
    assert "line2" in decoded
    # mode 0o644 (Unix) — пропускаем на Windows, где stat иной
    if os.name != "nt":
        assert os.stat(path).st_mode & 0o777 == 0o644


def test_write_sub_map(tmp_path):
    conf_d = tmp_path / "conf.d"
    os.makedirs(conf_d)
    path = sub.write_sub_map(str(conf_d), "DE")
    assert os.path.isfile(path)
    content = open(path).read()
    assert "DE VLESS" in content
    assert "$sub_label" in content
    assert "\\.yaml$" in content


def test_build_user_html_page(tmp_path):
    tpl = tmp_path / "user_page.html"
    tpl.write_text(
        "<html>{{PAGE_TITLE}} {{SUB_URL}} {{SUB_YAML_URL}} {{CONFIGS_HTML}}</html>"
    )
    out = tmp_path / "out.html"
    sub.build_user_html_page(
        str(tpl), str(out),
        "uuid-1", "user1", "https://vpn.example.com/sub/user1_TOKEN1.txt",
        ["vless://abc@1.2.3.4:443?security=reality#test"],
        sub_yaml_url="https://vpn.example.com/sub/user1_TOKEN1.yaml",
        page_title="user1 \xb7 vpn.example.com",
        server_ip="1.2.3.4",
    )
    html = out.read_text(encoding="utf-8")
    assert "user1" in html
    assert "vpn.example.com" in html
    assert "vless://abc@1.2.3.4:443?security=reality#test" in html
    assert "user1_TOKEN1.yaml" in html


def test_build_user_sub_file(conf, tmp_path, monkeypatch):
    monkeypatch.setattr(sub, "SUB_DIR", str(tmp_path))
    sub.build_user_sub_file(
        "550e8400-e29b-41d4-a716-446655440000",
        "user1", "TOKEN1",
        "vpn.example.com", "1.2.3.4",
        output_dir=str(tmp_path),
    )
    # .txt created
    txt_path = tmp_path / "user1_TOKEN1.txt"
    assert txt_path.exists()
    b64 = txt_path.read_text()
    decoded = base64.b64decode(b64).decode()
    # прямой XHTTP/Reality → серверный IP
    assert "1.2.3.4:443" in decoded
    # .html created
    found_html = list(tmp_path.glob("user1*.html"))
    assert len(found_html) == 1
    html = found_html[0].read_text(encoding="utf-8")
    assert "vpn.example.com" in html
    # .yaml created
    yaml_path = tmp_path / "user1_TOKEN1.yaml"
    assert yaml_path.exists()
    assert "proxies:" in yaml_path.read_text(encoding="utf-8")


# ── XHTTP/gRPC ссылки: ALPN и режим клиента ─────────────────────────

def test_xhttp_url_alpn_h2_only():
    u = sub.generate_xhttp_url("u", "h.example.com", 443, "/x", "d.example.com", "n", mode="stream-one")
    assert "alpn=h2&" in u and "http%2F1.1" not in u   # stream-up/one по HTTP/1.1 не работают
    assert "mode=stream-one" in u and "encryption=none" in u


def test_grpc_url_alpn_h2_only():
    u = sub.generate_grpc_url("u", "h.example.com", 443, "svc", "d.example.com", "n")
    assert "alpn=h2&" in u and "http%2F1.1" not in u   # gRPC живёт только поверх h2


def test_grpc_url_encodes_service_name():
    u = sub.generate_grpc_url("u", "h", 443, "a.b-c_d", "d.example.com", "n")
    assert "serviceName=a.b-c_d" in u
    assert "path=a.b-c_d" in u

def test_user_sub_contains_grpc_not_ws(conf, tmp_path):
    (tmp_path / "connect_host").write_text("cdn.example.com", encoding="utf-8")
    sub.build_user_sub_file("550e8400-e29b-41d4-a716-446655440000", "user1", "TOKEN1",
                            "vpn.example.com", "1.2.3.4", output_dir=str(tmp_path))
    decoded = base64.b64decode((tmp_path / "user1_TOKEN1.txt").read_text()).decode()
    grpc_lines = [l for l in decoded.splitlines() if "type=grpc" in l]
    assert len(grpc_lines) == 1
    assert "serviceName=svcabc123" in grpc_lines[0]
    assert "VL-gRPC" in grpc_lines[0] or "VL-gRPC" in __import__("urllib.parse").parse.unquote(grpc_lines[0])
    assert "type=ws" not in decoded
    html = (tmp_path / "user1_TOKEN1.html").read_text(encoding="utf-8")
    assert "gRPC + TLS" in html and 'class="cfg-icon grpc"' in html
    assert "WS + TLS" not in html


def test_user_sub_grpc_mode_and_disabled(conf, tmp_path):
    (tmp_path / "connect_host").write_text("cdn.example.com", encoding="utf-8")
    config.vwn_conf_set("GRPC_MODE", "multi")
    sub.build_user_sub_file("u", "user1", "T", "vpn.example.com", "1.2.3.4",
                            output_dir=str(tmp_path))
    decoded = base64.b64decode((tmp_path / "user1_T.txt").read_text()).decode()
    assert "mode=multi" in [l for l in decoded.splitlines() if "type=grpc" in l][0]
    config.vwn_conf_set("DISABLED_PROTOCOLS", "grpc")
    sub.build_user_sub_file("u", "user1", "T", "vpn.example.com", "1.2.3.4",
                            output_dir=str(tmp_path))
    decoded = base64.b64decode((tmp_path / "user1_T.txt").read_text()).decode()
    assert "type=grpc" not in decoded and "type=xhttp" in decoded


@pytest.mark.parametrize("given,expected", [
    ("auto", "stream-one"), ("", "stream-one"),
    ("stream-one", "stream-one"), ("packet-up", "packet-up"),
])
def test_reality_xhttp_url_never_auto(given, expected):
    u = sub.generate_reality_url("u", "1.2.3.4", 443, "sid", "microsoft.com", "pbk", "n",
                                 mode="xhttp", xhttp_path="/r", xhttp_mode=given)
    assert f"mode={expected}" in u and "mode=auto" not in u
    assert "alpn=h2" in u


def test_generate_mihomo_yaml_grpc():
    proxies = [{"name": "gRPC", "type": "vless", "server": "example.com", "port": 443,
                "uuid": "u", "udp": True, "tls": True, "servername": "example.com",
                "client-fingerprint": "chrome", "network": "grpc",
                "grpc-opts": {"grpc-service-name": "svc", "ping-interval": 15}}]
    y = sub.generate_mihomo_yaml(proxies)
    assert "proxies:" in y
    assert "ping-interval: 15" in y
    assert "grpc-service-name: svc" in y


def test_generate_mihomo_yaml_reality():
    proxies = [{"name": "Reality", "type": "vless", "server": "1.2.3.4", "port": 443,
                "uuid": "u", "udp": True, "flow": "xtls-rprx-vision", "encryption": "",
                "tls": True, "servername": "dest.com", "client-fingerprint": "chrome",
                "reality-opts": {"public-key": "pbk", "short-id": "sid",
                                 "support-x25519mlkem768": True},
                "network": "tcp"}]
    y = sub.generate_mihomo_yaml(proxies)
    assert "support-x25519mlkem768: true" in y
    assert "flow: xtls-rprx-vision" in y


def test_build_mihomo_proxies():
    proxies = sub.build_mihomo_proxies(
        "uuid", "label", "domain.com", "cdn.com", "1.2.3.4",
        "svc", "gun", "/xhttp", "auto", "443", "dest.com", "pbk", "sid",
        "tcp", "", "auto", set(),
    )
    assert len(proxies) >= 2
    grpc = [p for p in proxies if p.get("network") == "grpc"][0]
    assert grpc["grpc-opts"]["ping-interval"] == 15


@pytest.mark.parametrize("given,expected", [
    ("auto", "stream-one"), ("", "stream-one"),
    ("stream-one", "stream-one"), ("packet-up", "packet-up"),
])
def test_mihomo_reality_xhttp_mode_never_auto(given, expected):
    proxies = sub.build_mihomo_proxies(
        "u", "label", "d.com", "c.com", "1.2.3.4",
        "", "", "", "", "443", "dest.com", "pbk", "sid",
        "xhttp", "/r", given, set(),
    )
    y = sub.generate_mihomo_yaml(proxies)
    assert f"mode: {expected}" in y and "mode: auto" not in y
    assert proxies[0]["alpn"] == ["h2"]


def test_generate_mihomo_yaml_empty():
    assert sub.generate_mihomo_yaml([]) == "proxies: []\n"


def test_generate_mihomo_yaml_escapes_quotes():
    proxies = [{"name": 'a "b c', "type": "vless", "server": "s", "port": 443,
                "uuid": "u", "udp": True, "tls": True, "servername": "s",
                "client-fingerprint": "chrome"}]
    y = sub.generate_mihomo_yaml(proxies)
    assert 'name: "a \\"b c"' in y


def test_generate_mihomo_yaml_quotes_reserved():
    proxies = [{"name": "yes", "type": "vless", "server": "s", "port": 443,
                "uuid": "u", "udp": True, "tls": True, "servername": "s",
                "client-fingerprint": "chrome"}]
    assert 'name: "yes"' in sub.generate_mihomo_yaml(proxies)


def test_write_sub_file_removes_stale_and_keeps_other_prefix(tmp_path):
    stale = tmp_path / "user1_OLD.yaml"
    other = tmp_path / "user1_2_OLD.txt"   # чужой label с тем же префиксом
    stale.write_text("old")
    other.write_text("other")
    sub.write_sub_file(str(tmp_path), "user1", "TOKEN1", ["vless://x"])
    assert not stale.exists()
    assert other.exists()


def test_write_sub_yaml_creates_file(tmp_path):
    path = sub.write_sub_yaml(str(tmp_path), "user one", "TOK", [])
    assert os.path.basename(path) == "userone_TOK.yaml"
    assert os.path.exists(path)


def test_sub_yaml_filename_matches_nginx_regex():
    name = f"{sub.safe_label('Hello World')}_{sub.generate_token()}.yaml"
    assert re.fullmatch(r"/sub/[A-Za-z0-9_-]+_[A-Za-z0-9]+\.yaml", "/sub/" + name)
    # legacy label с пустым префиксом тоже отдаётся nginx
    assert re.fullmatch(r"/sub/[A-Za-z0-9_-]*_[A-Za-z0-9]+\.yaml", "/sub/_tok.yaml")


def test_html_ws_host_has_no_fragment(conf, tmp_path):
    url = sub.generate_ws_url(
        "uuid-1", "1.2.3.4", 443, "/ws", "vpn.example.com",
        "WS user", vless_encryption="none",
    )
    tpl = os.path.join(os.path.dirname(sub.__file__), "..", "data", "user_page.html")
    out = tmp_path / "page.html"
    sub.build_user_html_page(
        tpl, str(out), "uuid-1", "user", "https://vpn.example.com/sub/x.txt",
        [url], domain="vpn.example.com", server_ip="1.2.3.4",
    )
    html = out.read_text(encoding="utf-8")
    m = re.search(r'<div class="cfg-host">(.*?)</div>', html, re.S)
    assert m is not None
    assert m.group(1) == "vpn.example.com"
    assert "#%F0" not in m.group(1)


def test_rebuild_all_sub_files_refreshes_ip_and_flag(conf, tmp_path, monkeypatch):
    import socket
    import urllib.request
    from vwn.core import system
    from vwn.modules import users

    users._VWN_FLAG_CACHE = None
    config.vwn_conf_set("SERVER_IP", "1.1.1.1")
    monkeypatch.setattr(system, "get_server_ip", lambda: "2.2.2.2")
    monkeypatch.setattr(users, "get_country_flag", lambda ip: f"flag:{ip}")
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("HTTP в hot path")),
    )
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("DNS в hot path")),
    )
    users_file = tmp_path / "users.conf"
    users_file.write_text("uuid-1|user|token\n", encoding="utf-8")
    monkeypatch.setattr(users, "USERS_FILE", str(users_file))
    monkeypatch.setattr(sub, "build_user_sub_file", lambda *a, **k: None)

    count = sub.rebuild_all_sub_files(
        output_dir=str(tmp_path / "sub"), refresh_ip=True,
    )
    assert count == 1
    assert config.vwn_conf_get("SERVER_IP") == "2.2.2.2"
    assert users.get_cached_flag() == "flag:2.2.2.2"
    users._VWN_FLAG_CACHE = None


def test_rebuild_computes_suffix_flag_and_top_ips_once_no_http(conf, tmp_path, monkeypatch):
    import urllib.request
    from vwn.modules import cdn, users as users_mod

    users_file = tmp_path / "users.conf"
    users_file.write_text(
        "".join(f"uuid-{i}|user{i}|tok{i}\n" for i in range(1, 4)),
        encoding="utf-8",
    )
    monkeypatch.setattr(users_mod, "USERS_FILE", str(users_file))
    (tmp_path / "connect_host").write_text("1.1.1.1", encoding="utf-8")
    config.vwn_conf_set("CDN_TOP_COUNT", "2")
    found = tmp_path / "cdn_found.txt"
    found.write_text("2.2.2.2 10 US\n", encoding="utf-8")
    monkeypatch.setattr(cdn, "FOUND_FILE", str(found))
    monkeypatch.setattr(cdn, "BLACKLIST_FILE", str(tmp_path / "blacklist.txt"))

    counters = {"suffix": 0, "flag": 0, "top_ips": 0, "read_lines": 0}
    monkeypatch.setattr(users_mod, "get_active_modes_suffix",
                        lambda: counters.__setitem__("suffix", counters["suffix"] + 1) or " M")
    monkeypatch.setattr(users_mod, "get_cached_flag",
                        lambda *a, **k: counters.__setitem__("flag", counters["flag"] + 1) or "FL")
    monkeypatch.setattr(cdn, "top_ips",
                        lambda current, count=None, files=None: (
                            counters.__setitem__("top_ips", counters["top_ips"] + 1)
                            or ["1.1.1.1", "2.2.2.2"]))
    orig_read_lines = cdn._read_lines

    def read_lines(path):
        counters["read_lines"] += 1
        return orig_read_lines(path)

    monkeypatch.setattr(cdn, "_read_lines", read_lines)
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("HTTP в горячем пути")),
    )

    count = sub.rebuild_all_sub_files(output_dir=str(tmp_path / "sub"))
    assert count == 3
    assert counters["suffix"] == 1
    assert counters["flag"] == 1
    assert counters["top_ips"] == 1
    assert counters["read_lines"] == 2
    assert (tmp_path / "sub" / "user1_tok1.txt").exists()
    assert (tmp_path / "sub" / "user3_tok3.yaml").exists()


# ── P3-1: YAML-квотирование и IPv6 ─────────────────────────────────

def test_yaml_str_quotes_non_safe_and_reserved():
    assert sub._yaml_str("123456") == '"123456"'
    assert sub._yaml_str("1.2.3.4") == '"1.2.3.4"'
    assert sub._yaml_str("2001:db8::1") == '"2001:db8::1"'
    assert sub._yaml_str("svc-1_A") == "svc-1_A"
    assert sub._yaml_str("yes") == '"yes"'
    assert sub._yaml_str(15) == "15"
    assert sub._yaml_str(True) == "true"


def test_generate_mihomo_yaml_quotes_server():
    proxies = [{
        "name": "srv", "type": "vless", "server": "1.2.3.4", "port": 443,
        "uuid": "u", "udp": True, "tls": True, "servername": "example.com",
        "client-fingerprint": "chrome",
    }]
    y = sub.generate_mihomo_yaml(proxies)
    assert 'server: "1.2.3.4"' in y


def test_ipv6_host_bracketed_in_links():
    r = sub.generate_reality_url("u", "2001:db8::1", 443, "sid", "example.com", "pbk", "n")
    assert r.startswith("vless://u@[2001:db8::1]:443")
    g = sub.generate_grpc_url("u", "2001:db8::1", 443, "svc", "example.com", "n")
    assert g.startswith("vless://u@[2001:db8::1]:443")
    x = sub.generate_xhttp_url("u", "2001:db8::1", 443, "/x", "example.com", "n")
    assert x.startswith("vless://u@[2001:db8::1]:443")
    w = sub.generate_ws_url("u", "2001:db8::1", 443, "/ws", "example.com", "n")
    assert w.startswith("vless://u@[2001:db8::1]:443")


def test_html_ipv6_host_display(tmp_path):
    tpl = tmp_path / "user_page.html"
    tpl.write_text("{{CONFIGS_HTML}}", encoding="utf-8")
    out = tmp_path / "out.html"
    url = sub.generate_reality_url("u", "2001:db8::1", 443, "sid",
                                   "example.com", "pbk", "n")
    sub.build_user_html_page(
        str(tpl), str(out), "u", "user",
        "https://example.com/sub/user_t.txt", [url],
        domain="example.com", server_ip="2001:db8::1",
    )
    html = out.read_text(encoding="utf-8")
    assert "[2001:db8::1]" in html


def test_write_sub_map_allows_empty_label(tmp_path):
    path = sub.write_sub_map(str(tmp_path))
    content = open(path).read()
    assert "[A-Za-z0-9_-]*)_" in content


# ── Task 2.6: token/safe_label в путях подписок ────────────────────

@pytest.mark.parametrize("bad", ["../../evil", "a/b", "", "tok\n"])
def test_invalid_token_never_creates_files_outside_subdir(tmp_path, bad):
    out = tmp_path / "sub"
    with pytest.raises(ValueError):
        sub.sub_filename("user1", bad)
    with pytest.raises(ValueError):
        sub.html_filename("user1", bad)
    with pytest.raises(ValueError):
        sub.write_sub_file(str(out), "user1", bad, ["vless://x"])
    with pytest.raises(ValueError):
        sub.write_sub_yaml(str(out), "user1", bad, [])
    with pytest.raises(ValueError):
        sub.build_user_sub_file("u", "user1", bad, "vpn.example.com", "1.2.3.4",
                                output_dir=str(out))
    assert not out.exists()
    assert not (tmp_path / "evil").exists()


def test_rebuild_skips_invalid_legacy_tokens_and_keeps_dummy_uuids(
        conf, tmp_path, monkeypatch, capsys):
    from vwn.modules import users

    users_file = tmp_path / "users.conf"
    users_file.write_text(
        "u|good|tok1\n"
        "uuid-1|good2|tok2\n"
        "uuid-2|bad|../../evil\n"
        "uuid-3|slash|a/b\n"
        "uuid-4|empty|\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(users, "USERS_FILE", str(users_file))
    monkeypatch.setattr(users, "get_cached_flag", lambda *a, **k: "FL")
    monkeypatch.setattr(users, "get_active_modes_suffix", lambda: "")
    sub_dir = tmp_path / "sub"
    count = sub.rebuild_all_sub_files(output_dir=str(sub_dir))
    assert count == 2
    for label, tok in (("good", "tok1"), ("good2", "tok2")):
        assert (sub_dir / f"{label}_{tok}.txt").exists()
        assert (sub_dir / f"{label}_{tok}.yaml").exists()
        assert (sub_dir / f"{label}_{tok}.html").exists()
    assert "evil" not in " ".join(os.listdir(tmp_path))
    assert "пропущен" in capsys.readouterr().err


# ── Task 3.5: hot path флагов/подписок без сети/DNS ─────────────────

def test_hot_path_qr_rebuild_and_sub_file_no_network(conf, tmp_path, monkeypatch):
    import socket
    import urllib.request
    from vwn.modules import users as users_mod

    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("HTTP в hot path")),
    )
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("DNS в hot path")),
    )
    users_file = tmp_path / "users.conf"
    users_file.write_text("uuid-1|u1|tok1\n", encoding="utf-8")
    monkeypatch.setattr(users_mod, "USERS_FILE", str(users_file))
    sub_dir = tmp_path / "sub"
    count = sub.rebuild_all_sub_files(output_dir=str(sub_dir))
    assert count == 1
    url = sub.build_qr_url("reality")
    assert url.startswith("vless://")
    sub.build_user_sub_file(
        "uuid-1", "u2", "tok2", "vpn.example.com", "1.2.3.4",
        output_dir=str(sub_dir),
    )
    assert (sub_dir / "u2_tok2.txt").exists()


# ── Task 2.3: безопасный YAML и валидация DOMAIN ───────────────────

def test_yaml_str_escapes_control_characters():
    for s in ("a\nb", "a\rb", "a\tb", "a\x00b", 'a"b', "a: b", "#x"):
        out = sub._yaml_str(s)
        assert out.startswith('"') and out.endswith('"')
        assert "\n" not in out and "\r" not in out
        assert "\t" not in out and "\x00" not in out


def test_generate_mihomo_yaml_escapes_control_in_all_fields():
    evil = "x\n  server: evil.com"
    proxies = [{
        "name": evil, "type": "vless", "server": evil, "port": 443,
        "uuid": evil, "udp": True, "flow": evil, "encryption": evil,
        "tls": True, "servername": evil, "client-fingerprint": evil,
        "network": "ws", "ws-opts": {"path": evil, "headers": {"Host": evil}},
    }]
    y = sub.generate_mihomo_yaml(proxies)
    assert "\n  server: evil.com" not in y
    lines = y.splitlines()
    assert sum(1 for line in lines if line.startswith("    server:")) == 1
    assert sum(1 for line in lines if line.startswith("    servername:")) == 1
    assert "\\n" in y


def test_build_user_sub_file_legacy_invalid_domain_falls_back(
        conf, tmp_path, monkeypatch):
    from vwn.modules import users
    monkeypatch.setattr(users, "get_cached_flag", lambda *a, **k: "")
    config.vwn_conf_set("DOMAIN", "bad domain\n")
    out = tmp_path / "sub"
    sub.build_user_sub_file(
        "550e8400-e29b-41d4-a716-446655440000", "user1", "TOKEN1",
        "bad domain\n", "1.2.3.4", output_dir=str(out),
    )
    assert config.vwn_conf_get("DOMAIN") == "example.com"
    html = (out / "user1_TOKEN1.html").read_text(encoding="utf-8")
    assert "https://example.com/sub/user1_TOKEN1" in html
    yaml_text = (out / "user1_TOKEN1.yaml").read_text(encoding="utf-8")
    assert 'servername: "example.com"' in yaml_text


def test_build_user_sub_file_rejects_explicit_bad_domain(conf, tmp_path):
    with pytest.raises(ValueError):
        sub.build_user_sub_file(
            "550e8400-e29b-41d4-a716-446655440000", "user1", "TOKEN1",
            "bad domain", "1.2.3.4", output_dir=str(tmp_path / "sub"),
        )


def test_rebuild_all_sub_files_invalid_domain_falls_back(
        conf, tmp_path, monkeypatch):
    from vwn.modules import users
    users_file = tmp_path / "users.conf"
    users_file.write_text("uuid-1|user|tok\n", encoding="utf-8")
    monkeypatch.setattr(users, "USERS_FILE", str(users_file))
    monkeypatch.setattr(users, "get_cached_flag", lambda *a, **k: "")
    config.vwn_conf_set("DOMAIN", "bad domain\n")
    out = tmp_path / "sub"
    count = sub.rebuild_all_sub_files(output_dir=str(out))
    assert count == 1
    assert config.vwn_conf_get("DOMAIN") == "example.com"
    html = (out / "user_tok.html").read_text(encoding="utf-8")
    assert "https://example.com/sub/user_tok" in html
    yaml_text = (out / "user_tok.yaml").read_text(encoding="utf-8")
    assert 'servername: "example.com"' in yaml_text


# ── Task 3.10: strict-контракт rebuild_all_sub_files ───────────────

def test_rebuild_all_sub_files_nonstrict_missing_server_ip_returns_zero(
        conf, tmp_path, monkeypatch, capsys):
    from vwn.modules import users
    config.vwn_conf_del("SERVER_IP")
    users_file = tmp_path / "users.conf"
    users_file.write_text("uuid-1|user|tok\n", encoding="utf-8")
    monkeypatch.setattr(users, "USERS_FILE", str(users_file))
    count = sub.rebuild_all_sub_files(output_dir=str(tmp_path / "sub"))
    assert count == 0
    assert "SERVER_IP" in capsys.readouterr().err


def test_rebuild_all_sub_files_strict_requires_domain_and_server_ip(
        conf, tmp_path, monkeypatch):
    from vwn.modules import users
    users_file = tmp_path / "users.conf"
    users_file.write_text("uuid-1|user|tok\n", encoding="utf-8")
    monkeypatch.setattr(users, "USERS_FILE", str(users_file))
    config.vwn_conf_del("SERVER_IP")
    with pytest.raises(RuntimeError, match="SERVER_IP"):
        sub.rebuild_all_sub_files(output_dir=str(tmp_path / "sub"), strict=True)
    config.vwn_conf_set("SERVER_IP", "1.2.3.4")
    config.vwn_conf_del("DOMAIN")
    with pytest.raises(RuntimeError, match="DOMAIN"):
        sub.rebuild_all_sub_files(output_dir=str(tmp_path / "sub"), strict=True)


def test_rebuild_all_sub_files_strict_missing_users_conf_does_not_create(
        conf, tmp_path, monkeypatch):
    from vwn.modules import users
    users_file = tmp_path / "users.conf"
    assert not users_file.exists()
    monkeypatch.setattr(users, "USERS_FILE", str(users_file))
    called = []
    monkeypatch.setattr(users, "init_users_file", lambda: called.append(1))
    with pytest.raises(RuntimeError, match="users.conf"):
        sub.rebuild_all_sub_files(output_dir=str(tmp_path / "sub"), strict=True)
    assert called == []
    assert not users_file.exists()
    assert not (tmp_path / "sub").exists()


def test_rebuild_all_sub_files_strict_empty_users_is_success(
        conf, tmp_path, monkeypatch, caplog):
    from vwn.modules import users
    users_file = tmp_path / "users.conf"
    users_file.write_text("", encoding="utf-8")
    monkeypatch.setattr(users, "USERS_FILE", str(users_file))
    with caplog.at_level("WARNING"):
        count = sub.rebuild_all_sub_files(
            output_dir=str(tmp_path / "sub"), strict=True)
    assert count == 0
    assert "пользовател" in caplog.text


def test_cli_sub_rebuild_strict_error_is_click_exception(
        conf, tmp_path, monkeypatch):
    from click.testing import CliRunner
    from vwn import cli as vcli
    from vwn.core import system
    from vwn.modules import users
    users_file = tmp_path / "users.conf"
    users_file.write_text("uuid-1|user|tok\n", encoding="utf-8")
    monkeypatch.setattr(users, "USERS_FILE", str(users_file))
    monkeypatch.setattr(system, "get_server_ip", lambda: "UNKNOWN")
    config.vwn_conf_del("SERVER_IP")
    r = CliRunner().invoke(vcli.cli, ["sub", "rebuild"])
    assert r.exit_code != 0
    assert "SERVER_IP" in r.output
    assert "Traceback" not in r.output
