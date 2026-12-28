"""CDN: несколько IPv4 для XHTTP-CDN/WS в подписках (CDN_TOP_COUNT)."""

import base64
import builtins
from urllib.parse import unquote

import pytest

from vwn.core import config
from vwn.modules import cdn, sub, users


def _patch_cdn_files(tmp_path, monkeypatch):
    monkeypatch.setattr(cdn, "FOUND_FILE", str(tmp_path / "cdn_found.txt"))
    monkeypatch.setattr(cdn, "BLACKLIST_FILE", str(tmp_path / "cdn_blacklist.txt"))
    monkeypatch.setattr(cdn, "XRAY_DIR", str(tmp_path))


def _found(tmp_path, lines):
    (tmp_path / "cdn_found.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.fixture
def conf(tmp_path, monkeypatch):
    _patch_cdn_files(tmp_path, monkeypatch)
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(config, "NGINX_CONF_DIR", str(tmp_path / "conf.d"))
    monkeypatch.setattr(config, "NGINX_LOOPBACK_PORT", 8443)
    monkeypatch.setattr(users, "get_country_flag", lambda ip: "")
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    config.vwn_conf_set("UUID", "550e8400-e29b-41d4-a716-446655440000")
    config.vwn_conf_set("GRPC_SERVICE", "svcabc123")
    config.vwn_conf_set("XHTTP_PATH", "/v2/api/xyz")
    config.vwn_conf_set("XHTTP_MODE", "auto")
    config.vwn_conf_set("WS_PATH", "/ws")
    config.vwn_conf_set("REALITY_PORT", "443")
    config.vwn_conf_set("REALITY_DEST", "microsoft.com:443")
    config.vwn_conf_set("REALITY_PUBKEY", "test-pub-key")
    config.vwn_conf_set("SHORT_ID", "abcdef0123456789")
    config.vwn_conf_set("SERVER_IP", "1.2.3.4")
    return tmp_path


# ── top_ips ────────────────────────────────────────────────────────

def test_top_ips_count_1_returns_current(tmp_path, monkeypatch):
    _patch_cdn_files(tmp_path, monkeypatch)
    _found(tmp_path, ["2.2.2.2 10 US", "3.3.3.3 20 US"])
    monkeypatch.setattr(config, "vwn_conf_get", lambda key: "1")
    assert cdn.top_ips("1.1.1.1") == ["1.1.1.1"]


def test_top_ips_explicit_count_1(tmp_path, monkeypatch):
    _patch_cdn_files(tmp_path, monkeypatch)
    _found(tmp_path, ["2.2.2.2 10 US"])
    assert cdn.top_ips("1.1.1.1", 1) == ["1.1.1.1"]


def test_top_ips_domain_not_expanded(tmp_path, monkeypatch):
    _patch_cdn_files(tmp_path, monkeypatch)
    _found(tmp_path, ["2.2.2.2 10 US"])
    assert cdn.top_ips("cdn.example.com", 5) == ["cdn.example.com"]


@pytest.mark.parametrize("current", ["", "not-an-ip", "2001:db8::1"])
def test_top_ips_empty_invalid_ipv6(tmp_path, monkeypatch, current):
    _patch_cdn_files(tmp_path, monkeypatch)
    _found(tmp_path, ["2.2.2.2 10 US"])
    expected = [] if current == "" else [current]
    assert cdn.top_ips(current, 5) == expected


def test_top_ips_dedup_and_order(tmp_path, monkeypatch):
    _patch_cdn_files(tmp_path, monkeypatch)
    _found(tmp_path, ["3.3.3.3 5 US", "2.2.2.2 10 US", "3.3.3.3 15 US",
                      "garbage line", "2001:db8::1 20 US", "4.4.4.4 30 US"])
    assert cdn.top_ips("1.1.1.1", 4) == ["1.1.1.1", "3.3.3.3", "2.2.2.2", "4.4.4.4"]


def test_top_ips_blacklist(tmp_path, monkeypatch):
    _patch_cdn_files(tmp_path, monkeypatch)
    _found(tmp_path, ["2.2.2.2 10 US", "3.3.3.3 20 US"])
    (tmp_path / "cdn_blacklist.txt").write_text("2.2.2.2\n", encoding="utf-8")
    assert cdn.top_ips("1.1.1.1", 3) == ["1.1.1.1", "3.3.3.3"]


def test_top_ips_shortage_ok(tmp_path, monkeypatch):
    _patch_cdn_files(tmp_path, monkeypatch)
    _found(tmp_path, ["2.2.2.2 10 US"])
    assert cdn.top_ips("1.1.1.1", 5) == ["1.1.1.1", "2.2.2.2"]


def test_top_ips_count_clamped_to_10(tmp_path, monkeypatch):
    _patch_cdn_files(tmp_path, monkeypatch)
    _found(tmp_path, [f"10.0.0.{i} {i} US" for i in range(1, 15)])
    assert len(cdn.top_ips("1.1.1.1", 99)) == 10
    assert cdn.top_ips("1.1.1.1", 99)[0] == "1.1.1.1"


def test_top_ips_current_in_blacklist_stays_first(tmp_path, monkeypatch):
    _patch_cdn_files(tmp_path, monkeypatch)
    _found(tmp_path, ["2.2.2.2 10 US"])
    (tmp_path / "cdn_blacklist.txt").write_text("1.1.1.1\n", encoding="utf-8")
    assert cdn.top_ips("1.1.1.1", 2) == ["1.1.1.1", "2.2.2.2"]


def test_top_ips_current_in_found_not_duplicated(tmp_path, monkeypatch):
    _patch_cdn_files(tmp_path, monkeypatch)
    _found(tmp_path, ["1.1.1.1 5 US", "2.2.2.2 10 US"])
    assert cdn.top_ips("1.1.1.1", 2) == ["1.1.1.1", "2.2.2.2"]


def test_top_ips_read_error_returns_current(tmp_path, monkeypatch):
    _patch_cdn_files(tmp_path, monkeypatch)
    _found(tmp_path, ["2.2.2.2 10 US"])

    def boom(path):
        raise OSError("denied")

    monkeypatch.setattr(cdn, "_read_lines", boom)
    assert cdn.top_ips("1.1.1.1", 3) == ["1.1.1.1"]


def test_top_ips_broken_utf8_returns_current(tmp_path, monkeypatch):
    _patch_cdn_files(tmp_path, monkeypatch)
    (tmp_path / "cdn_found.txt").write_bytes(bytes([0xFF, 0xFE]))
    assert cdn.top_ips("1.1.1.1", 3) == ["1.1.1.1"]


# ── Подписки: txt + YAML ───────────────────────────────────────────

def test_sub_multiple_cdn_hosts(conf, tmp_path):
    (tmp_path / "connect_host").write_text("1.1.1.1", encoding="utf-8")
    _found(tmp_path, ["2.2.2.2 10 US", "3.3.3.3 20 US", "4.4.4.4 30 US"])
    config.vwn_conf_set("CDN_TOP_COUNT", "3")
    sub.build_user_sub_file(
        "550e8400-e29b-41d4-a716-446655440000", "user1", "TOKEN1",
        "vpn.example.com", "1.2.3.4", output_dir=str(tmp_path),
    )
    decoded = base64.b64decode((tmp_path / "user1_TOKEN1.txt").read_text()).decode()
    xhttp_cdn = [l for l in decoded.splitlines()
                 if "type=xhttp" in l and "VL-XHTTP-CDN" in unquote(l)]
    ws = [l for l in decoded.splitlines() if "type=ws" in l]
    assert len(xhttp_cdn) == 3
    assert len(ws) == 3
    assert "1.1.1.1:443" in xhttp_cdn[0] and "2.2.2.2:443" in xhttp_cdn[1]
    assert "3.3.3.3:443" in xhttp_cdn[2]
    first_xhttp = unquote(xhttp_cdn[0])
    assert "VL-XHTTP-CDN | user1" in first_xhttp and " #2 " not in first_xhttp
    assert unquote(xhttp_cdn[1]).endswith("#2 2.2.2.2")
    assert unquote(xhttp_cdn[2]).endswith("#3 3.3.3.3")
    first_ws = unquote(ws[0])
    assert "VL-WS | user1" in first_ws and " #2 " not in first_ws
    assert unquote(ws[1]).endswith("#2 2.2.2.2")
    assert unquote(ws[2]).endswith("#3 3.3.3.3")
    assert len([l for l in decoded.splitlines() if "type=grpc" in l]) == 1
    assert len([l for l in decoded.splitlines() if "security=reality" in l]) == 1

    yaml_text = (tmp_path / "user1_TOKEN1.yaml").read_text(encoding="utf-8")
    assert ' #2 2.2.2.2"' in yaml_text
    assert ' #3 3.3.3.3"' in yaml_text
    assert yaml_text.count('server: "1.1.1.1"') == 3   # gRPC + XHTTP-CDN + WS
    assert yaml_text.count('server: "2.2.2.2"') == 2   # XHTTP-CDN + WS
    assert yaml_text.count('server: "3.3.3.3"') == 2
    names = [l.strip().removeprefix("- name: ")
             for l in yaml_text.splitlines() if l.strip().startswith("- name: ")]
    assert len(names) == 9 and len(set(names)) == len(names)

    html = (tmp_path / "user1_TOKEN1.html").read_text(encoding="utf-8")
    for ip in ("1.1.1.1", "2.2.2.2", "3.3.3.3"):
        assert f"CDN&nbsp;{ip}" in html
    assert html.count("CDN&nbsp;") == 7   # gRPC + 3 XHTTP-CDN + 3 WS


def test_sub_single_host_unchanged(conf, tmp_path):
    (tmp_path / "connect_host").write_text("1.1.1.1", encoding="utf-8")
    _found(tmp_path, ["2.2.2.2 10 US", "3.3.3.3 20 US"])
    config.vwn_conf_set("CDN_TOP_COUNT", "1")
    sub.build_user_sub_file(
        "550e8400-e29b-41d4-a716-446655440000", "user1", "TOKEN1",
        "vpn.example.com", "1.2.3.4", output_dir=str(tmp_path),
    )
    decoded = base64.b64decode((tmp_path / "user1_TOKEN1.txt").read_text()).decode()
    assert len([l for l in decoded.splitlines()
                if "type=xhttp" in l and "VL-XHTTP-CDN" in unquote(l)]) == 1
    assert len([l for l in decoded.splitlines() if "type=ws" in l]) == 1
    assert "%232" not in decoded
    assert "2.2.2.2" not in decoded


# ── HTML ───────────────────────────────────────────────────────────

def test_html_badges_each_cdn_ip_and_dedup_tags(conf, tmp_path):
    lines = [
        sub.generate_xhttp_url("u", ip, 443, "/x", "vpn.example.com", f"XHTTP {ip}")
        for ip in ("1.1.1.1", "2.2.2.2", "3.3.3.3")
    ]
    tpl = tmp_path / "user_page.html"
    tpl.write_text("<html>{{PROTO_TAGS}}{{CONFIGS_HTML}}</html>", encoding="utf-8")
    out = tmp_path / "out.html"
    sub.build_user_html_page(
        str(tpl), str(out), "u", "user1", "https://vpn.example.com/sub/x.txt",
        lines, cdn_ip="1.1.1.1", connect_host="1.1.1.1",
        domain="vpn.example.com", server_ip="1.2.3.4",
        cdn_hosts={"1.1.1.1", "2.2.2.2", "3.3.3.3"},
    )
    html = out.read_text(encoding="utf-8")
    assert html.count('class="cfg-card"') == 3
    for ip in ("1.1.1.1", "2.2.2.2", "3.3.3.3"):
        assert f"CDN&nbsp;{ip}" in html
    assert html.count('<span class="proto-tag">XHTTP</span>') == 1


# ── scan / rebuild ─────────────────────────────────────────────────

def _scan_env(conf, tmp_path, monkeypatch, connect_host="1.1.1.1", top="3"):
    if connect_host is None:
        (tmp_path / "connect_host").unlink(missing_ok=True)
    else:
        (tmp_path / "connect_host").write_text(connect_host, encoding="utf-8")
    config.vwn_conf_set("CDN_TOP_COUNT", top)
    monkeypatch.setattr(cdn, "_scan_and_save",
                        lambda *a, **k: [(1.0, "2.2.2.2", "US")])
    calls = []
    monkeypatch.setattr(sub, "rebuild_all_sub_files",
                        lambda *a, **k: calls.append(1) or 0)
    return calls


def test_scan_foreground_rebuilds_when_cdn_and_top_gt_1(conf, tmp_path, monkeypatch):
    calls = _scan_env(conf, tmp_path, monkeypatch)
    assert cdn.scan(foreground=True) == 0
    assert calls == [1]


def test_scan_foreground_no_rebuild_when_top_1(conf, tmp_path, monkeypatch):
    calls = _scan_env(conf, tmp_path, monkeypatch, top="1")
    assert cdn.scan(foreground=True) == 0
    assert calls == []


def test_scan_foreground_no_rebuild_when_no_connect_host(conf, tmp_path, monkeypatch):
    calls = _scan_env(conf, tmp_path, monkeypatch, connect_host=None)
    assert cdn.scan(foreground=True) == 0
    assert calls == []


def test_scan_foreground_no_rebuild_for_domain(conf, tmp_path, monkeypatch):
    calls = _scan_env(conf, tmp_path, monkeypatch, connect_host="vpn.example.com")
    assert cdn.scan(foreground=True) == 0
    assert calls == []


def test_scan_bg_releases_lock_on_rebuild_error(conf, tmp_path, monkeypatch):
    _scan_env(conf, tmp_path, monkeypatch)
    lock = tmp_path / ".vwn-cdn-scan.lock"
    monkeypatch.setattr(cdn, "SCAN_LOCK", str(lock))

    class _SyncThread:
        def __init__(self, target, daemon):
            self._target = target

        def start(self):
            self._target()

    monkeypatch.setattr(cdn.threading, "Thread", _SyncThread)
    monkeypatch.setattr(sub, "rebuild_all_sub_files",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        cdn._scan_bg(10, 4, 1)
    assert not lock.exists()


# ── Меню настроек ──────────────────────────────────────────────────

@pytest.mark.parametrize("value", ["0", "11"])
def test_menu_top_count_rejects_out_of_range(monkeypatch, value):
    from vwn.tui import cdn_menu
    saved = []
    monkeypatch.setattr(config, "vwn_conf_get", lambda key: None)
    monkeypatch.setattr(config, "vwn_conf_set", lambda k, v: saved.append((k, v)))
    it = iter(["4", value, "0"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))
    cdn_menu._cdn_menu_scanner_settings()
    assert saved == []


@pytest.mark.parametrize("value", ["1", "10"])
def test_menu_top_count_accepts_range(monkeypatch, value):
    from vwn.tui import cdn_menu
    saved = []
    monkeypatch.setattr(config, "vwn_conf_get", lambda key: None)
    monkeypatch.setattr(config, "vwn_conf_set", lambda k, v: saved.append((k, v)))
    it = iter(["4", value, "0"])
    monkeypatch.setattr(builtins, "input", lambda *a: next(it))
    cdn_menu._cdn_menu_scanner_settings()
    assert saved == [("CDN_TOP_COUNT", value)]


# ── P2-4: scan_status read-only, _try_lock error handling, scan workers ──

def test_scan_status_readonly_no_file(tmp_path, monkeypatch):
    from vwn.modules import cdn
    lock = tmp_path / ".vwn-cdn-scan.lock"
    monkeypatch.setattr(cdn, "SCAN_LOCK", str(lock))
    assert cdn.scan_status() == {"running": False}
    assert not lock.exists()


def test_scan_status_checks_pid(tmp_path, monkeypatch):
    import os
    from vwn.modules import cdn
    lock = tmp_path / ".vwn-cdn-scan.lock"
    monkeypatch.setattr(cdn, "SCAN_LOCK", str(lock))
    lock.write_text(str(os.getpid()))
    assert cdn.scan_status() == {"running": True}
    lock.write_text("999999")
    assert cdn.scan_status() == {"running": False}
    lock.write_text("garbage")
    assert cdn.scan_status() == {"running": False}


def test_try_lock_swallows_permission_error(tmp_path, monkeypatch):
    from vwn.modules import cdn
    def raise_perm(*a, **k):
        raise PermissionError("denied")
    monkeypatch.setattr(cdn.os, "open", raise_perm)
    assert cdn._try_lock(str(tmp_path / "lock")) is False


def test_scan_and_save_logs_worker_exception(monkeypatch, caplog):
    from vwn.modules import cdn
    monkeypatch.setattr(cdn, "_generate_sample", lambda count: ["1.1.1.1"])
    def boom(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(cdn, "ping_with_country", boom)
    with caplog.at_level("WARNING"):
        assert cdn._scan_and_save(1, workers=1) == []
    assert "CDN scan worker failed" in caplog.text


# ── P2-10: арифметическая выборка IP и один curl на IP ─────────────

def test_random_ip_from_cidr_in_range_without_hosts_enumeration(monkeypatch):
    import ipaddress
    from vwn.modules import cdn

    def no_hosts(self):
        raise AssertionError("list(net.hosts()) не должен вызываться")

    monkeypatch.setattr(ipaddress.IPv4Network, "hosts", no_hosts)
    net = ipaddress.IPv4Network("203.0.113.0/29")
    for _ in range(100):
        ip = ipaddress.IPv4Address(cdn._random_ip_from_cidr("203.0.113.0/29"))
        assert net.network_address < ip < net.broadcast_address


def test_random_ip_from_cidr_31_and_32(monkeypatch):
    from vwn.modules import cdn

    monkeypatch.setattr(cdn.secrets, "randbelow", lambda n: 0)
    assert cdn._random_ip_from_cidr("192.0.2.0/31") == "192.0.2.0"
    assert cdn._random_ip_from_cidr("192.0.2.1/32") == "192.0.2.1"
    monkeypatch.setattr(cdn.secrets, "randbelow", lambda n: 0 if n == 1 else 1)
    assert cdn._random_ip_from_cidr("192.0.2.0/31") == "192.0.2.1"
    assert cdn._random_ip_from_cidr("192.0.2.1/32") == "192.0.2.1"


def test_check_ip_uses_single_curl(monkeypatch):
    from vwn.modules import cdn
    calls = []

    class R:
        returncode = 0
        stdout = "fl=123\nh=cloudflare.com\nip=1.2.3.4\n\n200 0.025"
        stderr = ""

    monkeypatch.setattr(cdn.shell, "run",
                        lambda cmd, *a, **k: calls.append(list(cmd)) or R())
    hc, ms, ok = cdn.check_ip("1.2.3.4", timeout=3)
    assert len(calls) == 1
    assert calls[0][0] == "curl"
    assert hc == "200"
    assert ms == 25.0
    assert ok is True


def test_check_ip_handles_empty_and_wrong_body(monkeypatch):
    from vwn.modules import cdn

    class R:
        returncode = 28
        stdout = ""
        stderr = "timeout"

    monkeypatch.setattr(cdn.shell, "run", lambda *a, **k: R())
    assert cdn.check_ip("1.2.3.4") == ("000", 9999, False)

    class R2:
        returncode = 0
        stdout = "h=other.example\n\n200 0.010"
        stderr = ""

    monkeypatch.setattr(cdn.shell, "run", lambda *a, **k: R2())
    hc, ms, ok = cdn.check_ip("1.2.3.4")
    assert hc == "200" and ms == 10.0 and ok is False
