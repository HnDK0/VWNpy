"""CDN provider: Cloudflare/Gcore (ip-list, check_ip, found, set_provider)."""

import os

import pytest

from vwn.core import config
from vwn.modules import cdn, sub, xray


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cdn, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(cdn, "FOUND_FILE", str(tmp_path / "cdn_found.txt"))
    monkeypatch.setattr(cdn, "BLACKLIST_FILE", str(tmp_path / "cdn_blacklist.txt"))
    monkeypatch.setattr(cdn, "PING_CACHE", str(tmp_path / "cdn_ping_cache"))
    monkeypatch.setattr(cdn, "BETTER_COUNT_FILE", str(tmp_path / "cdn_better_count"))
    return tmp_path


def test_provider_default_and_invalid(env):
    assert cdn.provider() == "cloudflare"
    config.vwn_conf_set("CDN_PROVIDER", "bogus")
    assert cdn.provider() == "cloudflare"
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    assert cdn.provider() == "gcore"


def test_gcore_ips_fetch_cache_and_fallback(env, monkeypatch):
    calls = []

    def fake_fetch():
        calls.append(1)
        return ["5.5.5.5", "6.6.6.6"]

    monkeypatch.setattr(cdn, "_fetch_gcore_ips", fake_fetch)
    assert cdn.gcore_ips(refresh=True) == ["5.5.5.5", "6.6.6.6"]
    assert (env / "cdn_gcore_ips.txt").read_text().splitlines() == [
        "5.5.5.5", "6.6.6.6"]
    assert cdn.gcore_ips() == ["5.5.5.5", "6.6.6.6"]
    assert len(calls) == 1

    monkeypatch.setattr(cdn, "_fetch_gcore_ips",
                        lambda: (_ for _ in ()).throw(OSError("offline")))
    assert cdn.gcore_ips(refresh=True) == ["5.5.5.5", "6.6.6.6"]


def test_gcore_sample_uses_ip_list(env, monkeypatch):
    monkeypatch.setattr(cdn, "gcore_ips", lambda refresh=False: [
        f"10.0.0.{i}" for i in range(1, 6)])
    sample = cdn._generate_gcore_sample(3)
    assert len(sample) == 3
    assert set(sample) <= {f"10.0.0.{i}" for i in range(1, 6)}
    assert set(cdn._generate_gcore_sample(50)) == {
        f"10.0.0.{i}" for i in range(1, 6)}


def test_check_ip_gcore_uses_head_connect_to_and_x_id_fe(env, monkeypatch):
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    calls = []

    class R:
        returncode = 0
        stdout = ("HTTP/2 200 \nX-Id-Fe: 123\n\n200 0.030")
        stderr = ""

    def fake_run(cmd, *a, **k):
        calls.append(list(cmd))
        return R()

    monkeypatch.setattr(cdn.shell, "run", fake_run)
    hc, ms, ok = cdn.check_ip("5.5.5.5", timeout=3)
    assert hc == "200" and ms == 30.0 and ok is True
    cmd = calls[0]
    assert cmd[0] == "curl" and "-I" in cmd
    assert "--connect-to" in cmd
    assert "gcore.com:443:5.5.5.5:443" in cmd
    assert "https://gcore.com/" in cmd

    class RNoHeader:
        returncode = 0
        stdout = "HTTP/2 200\n\n200 0.030"
        stderr = ""

    monkeypatch.setattr(cdn.shell, "run", lambda *a, **k: RNoHeader())
    hc, _ms, ok = cdn.check_ip("5.5.5.5", timeout=3)
    assert hc == "200" and ok is False


def test_check_domain_ip_uses_resolve(env, monkeypatch):
    calls = []

    class R:
        returncode = 0
        stdout = "200"
        stderr = ""

    def fake_run(cmd, *a, **k):
        calls.append(list(cmd))
        return R()

    monkeypatch.setattr(cdn.shell, "run", fake_run)
    code, ok = cdn.check_domain_ip("5.5.5.5", "cdn.example.com")
    assert code == "200" and ok is True
    assert "--resolve" in calls[0]
    assert "cdn.example.com:443:5.5.5.5" in calls[0]


def test_per_provider_found_and_top_ips(env):
    (env / "cdn_found.txt").write_text("1.1.1.1 10 US\n", encoding="utf-8")
    (env / "cdn_found_gcore.txt").write_text(
        "2.2.2.2 5 US\n3.3.3.3 9 US\n", encoding="utf-8")
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    found, _bl = cdn.read_top_files()
    assert found == ["2.2.2.2 5 US", "3.3.3.3 9 US"]
    assert cdn.top_ips("4.4.4.4", 3) == ["4.4.4.4", "2.2.2.2", "3.3.3.3"]
    config.vwn_conf_set("CDN_PROVIDER", "cloudflare")
    assert cdn.top_ips("4.4.4.4", 3) == ["4.4.4.4", "1.1.1.1"]


def test_top_ips_gcore_validates_extra_candidates(env, monkeypatch):
    (env / "cdn_found_gcore.txt").write_text(
        "2.2.2.2 5 US\n3.3.3.3 9 US\n", encoding="utf-8")
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    monkeypatch.setattr(cdn, "_ip_ok_for_provider",
                        lambda ip, **kw: ip == "3.3.3.3")
    assert cdn.top_ips("4.4.4.4", 3) == ["4.4.4.4", "3.3.3.3"]


def test_scan_gcore_writes_gcore_found_file(env, monkeypatch):
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    monkeypatch.setattr(cdn, "_generate_gcore_sample", lambda n: ["5.5.5.5"])
    monkeypatch.setattr(cdn, "check_ip",
                        lambda ip, timeout=3, prov=None: ("200", 12.5, True))
    monkeypatch.setattr(cdn, "_get_country", lambda ip: "DE")

    assert cdn.scan(foreground=True, count=1) == 0
    text = (env / "cdn_found_gcore.txt").read_text()
    assert "5.5.5.5" in text
    assert not (env / "cdn_found.txt").exists()


def test_status_reports_provider(env):
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    st = cdn.status(watcher=False)
    assert st["provider"] == "gcore"
    assert st["found_count"] == 0


def test_find_best_for_domain_verifies_domain(env, monkeypatch):
    (env / "cdn_found_gcore.txt").write_text(
        "2.2.2.2 5 US\n3.3.3.3 9 US\n", encoding="utf-8")
    monkeypatch.setattr(cdn, "ping", lambda ip, timeout=3, prov=None: 5.0)
    checked = []

    def fake_check(ip, domain, **kw):
        checked.append((ip, domain))
        return ("200", ip == "3.3.3.3")

    monkeypatch.setattr(cdn, "check_domain_ip", fake_check)
    assert cdn.find_best_for_domain(
        "auto_scan", "cdn.example.com", prov="gcore") == "3.3.3.3"
    assert checked and checked[0][1] == "cdn.example.com"


def test_set_provider_gcore_rerenders_nginx_and_resets_cache(env, monkeypatch):
    config.vwn_conf_set("XHTTP_MODE", "stream-one")
    config.vwn_conf_set("XHTTP_CDN_MODE", "stream-up")
    (env / "connect_host").write_text("1.1.1.1", encoding="utf-8")
    (env / "cdn_ping_cache").write_text("10\n", encoding="utf-8")
    (env / "cdn_better_count").write_text("1\n", encoding="utf-8")
    calls = []
    monkeypatch.setattr(xray, "_re_render_nginx_checked",
                        lambda *a, **k: calls.append("render"))
    monkeypatch.setattr(cdn.shell, "run",
                        lambda cmd, *a, **k: calls.append(list(cmd)))
    monkeypatch.setattr(sub, "rebuild_all_sub_files",
                        lambda *a, **k: calls.append("subs") or 0)
    cdn.set_provider("gcore")
    assert config.vwn_conf_get("CDN_PROVIDER") == "gcore"
    assert not (env / "connect_host").exists()
    assert not (env / "cdn_ping_cache").exists()
    assert "render" in calls
    assert ["systemctl", "reload", "nginx"] in calls
    assert "subs" in calls
    from vwn.modules import gcore_cdn
    assert gcore_cdn.load_state()["prev_connect_host"] == "1.1.1.1"
    # сохранённые режимы не мутированы
    assert config.vwn_conf_get("XHTTP_MODE") == "stream-one"
    assert config.vwn_conf_get("XHTTP_CDN_MODE") == "stream-up"


def test_set_provider_rolls_back_on_nginx_failure(env, monkeypatch):
    builds = []
    monkeypatch.setattr(xray, "_re_render_nginx_checked",
                        lambda *a, **k: (_ for _ in ()).throw(
                            RuntimeError("nginx invalid")))
    monkeypatch.setattr(cdn.shell, "run", lambda *a, **k: None)
    monkeypatch.setattr(sub, "rebuild_all_sub_files",
                        lambda *a, **k: builds.append(1))
    with pytest.raises(RuntimeError):
        cdn.set_provider("gcore")
    assert config.vwn_conf_get("CDN_PROVIDER") == "cloudflare"
    assert builds == []


def test_set_provider_mihomo_refreshes_backend(env, monkeypatch):
    calls = []
    monkeypatch.setattr(config, "core_name", lambda: "mihomo")

    class Backend:
        def refresh(self, restart=True):
            calls.append(("refresh", restart))

    from vwn.cores import registry
    monkeypatch.setattr(registry, "get_core", lambda *a, **k: Backend())
    monkeypatch.setattr(cdn.shell, "run",
                        lambda cmd, *a, **k: calls.append(tuple(cmd)))
    monkeypatch.setattr(sub, "rebuild_all_sub_files",
                        lambda *a, **k: calls.append("subs") or 0)
    cdn.set_provider("gcore")
    assert ("refresh", False) in calls
    assert ("nginx", "-t") in calls
    assert ("systemctl", "reload", "nginx") in calls
    assert config.vwn_conf_get("CDN_PROVIDER") == "gcore"


def test_set_provider_invalid_and_same(env, monkeypatch):
    with pytest.raises(ValueError):
        cdn.set_provider("nope")
    calls = []
    monkeypatch.setattr(xray, "_re_render_nginx_checked",
                        lambda *a, **k: calls.append(1))
    cdn.set_provider("cloudflare")
    assert calls == []


def test_mihomo_render_nginx_provider_aware(env, monkeypatch):
    from vwn.cores import mihomo
    from vwn.cores.base import ProvisionParams

    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    captured = {}
    monkeypatch.setattr(
        xray, "write_nginx_loopback_config",
        lambda tpl, out, **kw: captured.update(kw))
    from vwn.modules import privacy
    monkeypatch.setattr(privacy, "_apply_privacy_to_configs", lambda: None)
    params = ProvisionParams(
        domain="vpn.example.com", stub="https://example.com/", uuid="u",
        grpc_service="svc", xhttp_path="/xh", ws_path="/ws",
        short_id="s", private_key="k")
    mihomo._render_nginx(params)
    loc = captured["XHTTP_LOCATION"]
    assert "proxy_pass http://127.0.0.1:50002;" in loc
    assert "grpc_pass" not in loc
    config.vwn_conf_set("CDN_PROVIDER", "cloudflare")
    captured.clear()
    mihomo._render_nginx(params)
    assert "grpc_pass grpc://127.0.0.1:50002;" in captured["XHTTP_LOCATION"]


# ── Gcore public-ip-list fetch / DoH fallback ─────────────────────

class _HttpResp:
    def __init__(self, data):
        import json
        self._data = json.dumps(data).encode("utf-8")

    def read(self):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _ShellR:
    def __init__(self, rc=0, out=""):
        self.returncode = rc
        self.stdout = out
        self.stderr = ""


def test_parse_gcore_ip_list_filters_garbage():
    assert cdn._parse_gcore_ip_list({"addresses": [
        "1.2.3.4/32", "5.6.7.8", "bad", "2001:db8::1/128", "", "1.2.3.4/32",
    ]}) == ["1.2.3.4", "5.6.7.8"]
    assert cdn._parse_gcore_ip_list({"addresses": []}) == []
    assert cdn._parse_gcore_ip_list({}) == []
    assert cdn._parse_gcore_ip_list("garbage") == []


def test_fetch_gcore_ips_direct_success(env, monkeypatch):
    import json
    import urllib.request
    urls = []

    def fake_urlopen(req, timeout=None):
        urls.append(req.full_url)
        return _HttpResp({"addresses": ["1.2.3.4/32", "5.6.7.8/32"]})

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    assert cdn._fetch_gcore_ips() == ["1.2.3.4", "5.6.7.8"]
    assert len(urls) == 1
    assert "api.gcore.com/cdn/public-ip-list" in urls[0]
    assert json is not None


def test_fetch_gcore_ips_direct_fail_doh_alt_ip(env, monkeypatch):
    import json
    import urllib.request
    calls = []

    def fake_urlopen(req, timeout=None):
        calls.append(req.full_url)
        if "cloudflare-dns.com" in req.full_url:
            return _HttpResp({"Answer": [
                {"type": 1, "data": "203.0.113.62"},
                {"type": 28, "data": "2001:db8::1"},
            ]})
        if "api.gcore.com" in req.full_url:
            raise OSError("slow origin")
        raise AssertionError(f"unexpected url: {req.full_url}")

    shell_calls = []

    def fake_run(cmd, *a, **k):
        shell_calls.append(list(cmd))
        return _ShellR(0, json.dumps({"addresses": ["9.9.9.9/32"]}))

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(cdn.shell, "run", fake_run)
    assert cdn._fetch_gcore_ips() == ["9.9.9.9"]
    assert any("cloudflare-dns.com" in u for u in calls)
    assert shell_calls and "--resolve" in shell_calls[0]
    assert "api.gcore.com:443:203.0.113.62" in shell_calls[0]
    assert any("api.gcore.com/cdn/public-ip-list" in c for c in shell_calls[0])


def test_fetch_gcore_ips_all_fail_falls_back_to_cache(env, monkeypatch):
    import urllib.request
    (env / "cdn_gcore_ips.txt").write_text("7.7.7.7\n8.8.8.8\n",
                                           encoding="utf-8")
    monkeypatch.setattr(urllib.request, "urlopen",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("net")))
    monkeypatch.setattr(cdn.shell, "run",
                        lambda *a, **k: _ShellR(1, ""))
    assert cdn.gcore_ips(refresh=True) == ["7.7.7.7", "8.8.8.8"]


def test_fetch_gcore_ips_google_doh_fallback(env, monkeypatch):
    import json
    import urllib.request
    urls = []

    def fake_urlopen(req, timeout=None):
        urls.append(req.full_url)
        if "cloudflare-dns.com" in req.full_url:
            raise OSError("cf doh down")
        if "dns.google" in req.full_url:
            return _HttpResp({"Answer": [{"type": 1, "data": "203.0.113.84"}]})
        if "api.gcore.com" in req.full_url:
            raise OSError("slow")
        raise AssertionError(req.full_url)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(
        cdn.shell, "run",
        lambda cmd, *a, **k: _ShellR(
            0, json.dumps({"addresses": ["6.6.6.6/32"]})))
    assert cdn._fetch_gcore_ips() == ["6.6.6.6"]
    assert any("dns.google" in u for u in urls)


# ── IP validation for gcore in set_mode/watch ─────────────────────

def test_set_mode_gcore_applies_only_validated_ip(env, monkeypatch):
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    monkeypatch.setattr(cdn, "install_watcher", lambda: None)
    monkeypatch.setattr(cdn, "remove_watcher", lambda: None)
    monkeypatch.setattr(cdn, "find_best",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("CF find_best не должен зваться")))
    applied = []
    monkeypatch.setattr(cdn, "apply_ip",
                        lambda ip: applied.append(ip) or True)
    monkeypatch.setattr(cdn, "find_best_for_domain",
                        lambda *a, **k: None)
    cdn.set_mode("auto_scan")
    assert applied == []
    monkeypatch.setattr(cdn, "find_best_for_domain",
                        lambda mode, dom, cur_ip="": "5.5.5.5"
                        if dom == "cdn.example.com" else None)
    cdn.set_mode("auto_scan")
    assert applied == ["5.5.5.5"]


def test_watch_gcore_invalid_current_searches_replacement(env, monkeypatch):
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    config.vwn_conf_set("CDN_MODE", "auto_scan")
    (env / "connect_host").write_text("1.1.1.1", encoding="utf-8")
    monkeypatch.setattr(cdn, "WATCH_LOCK", str(env / ".watch.lock"))
    monkeypatch.setattr(cdn, "ping", lambda ip, timeout=3, prov=None: 10.0)
    monkeypatch.setattr(cdn, "check_domain_ip",
                        lambda ip, domain, **k: ("000", False))
    seen = []

    def fake_find(mode, dom, cur_ip="", **k):
        seen.append((mode, dom, cur_ip))
        return "2.2.2.2"

    monkeypatch.setattr(cdn, "find_best_for_domain", fake_find)
    applied = []
    monkeypatch.setattr(cdn, "apply_ip",
                        lambda ip: applied.append(ip) or True)
    assert cdn.watch() == 0
    assert seen == [("auto_scan", "cdn.example.com", "1.1.1.1")]
    assert applied == ["2.2.2.2"]
    assert (env / "cdn_ping_cache").read_text().strip() == "9999"


def test_set_provider_rolls_back_on_rebuild_failure(env, monkeypatch):
    (env / "connect_host").write_text("1.1.1.1", encoding="utf-8")
    renders = []
    monkeypatch.setattr(xray, "_re_render_nginx_checked",
                        lambda *a, **k: renders.append(1))
    monkeypatch.setattr(cdn.shell, "run",
                        lambda cmd, *a, **k: None)
    monkeypatch.setattr(
        sub, "rebuild_all_sub_files",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("sub boom")))
    with pytest.raises(RuntimeError, match="sub boom"):
        cdn.set_provider("gcore")
    assert config.vwn_conf_get("CDN_PROVIDER") == "cloudflare"
    assert (env / "connect_host").read_text().strip() == "1.1.1.1"
    assert len(renders) == 2  # исходный рендер + откат


# ── Функциональная проверка XHTTP для Gcore IP ─────────────────────

class _FakeProc:
    instances = []

    def __init__(self, cmd, *a, **k):
        self.cmd = list(cmd)
        self.terminated = False
        self.killed = False
        self._poll = None
        self.config = None
        try:
            with open(cmd[3], encoding="utf-8") as fh:
                import json as _json
                self.config = _json.load(fh)
        except Exception:
            pass
        _FakeProc.instances.append(self)

    def poll(self):
        return self._poll

    def terminate(self):
        self.terminated = True
        self._poll = 0

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.killed = True


def _xhttp_probe_env(env, monkeypatch, *, users=True, xray=True,
                     code="200", rc=0):
    import os
    from vwn.modules import users as users_mod
    config.vwn_conf_set("XHTTP_PATH", "/xh")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    users_file = env / "users.conf"
    monkeypatch.setattr(users_mod, "USERS_FILE", str(users_file))
    if users:
        users_file.write_text(
            "550e8400-e29b-41d4-a716-446655440000|u1|tok1\n",
            encoding="utf-8")
    else:
        users_file.unlink(missing_ok=True)
    xbin = env / "xray-bin"
    if xray:
        xbin.write_text("#!/bin/sh\n", encoding="utf-8")
        os.chmod(xbin, 0o755)
    else:
        xbin.unlink(missing_ok=True)
    monkeypatch.setattr(config, "XRAY_BIN", str(xbin))
    monkeypatch.setattr(cdn.shutil, "which",
                        lambda name: "/usr/bin/curl" if name == "curl" else None)
    monkeypatch.setattr(cdn, "_free_loopback_port", lambda: 23456)
    monkeypatch.setattr(cdn, "_wait_local_port", lambda port, proc, timeout=1.5: True)
    _FakeProc.instances = []
    monkeypatch.setattr(cdn.subprocess, "Popen", _FakeProc)
    curl_calls = []

    class R:
        returncode = rc
        stdout = code
        stderr = ""

    def fake_run(cmd, *a, **k):
        curl_calls.append(list(cmd))
        return R()

    monkeypatch.setattr(cdn.shell, "run", fake_run)
    return curl_calls


def test_check_xhttp_ip_success_and_config_params(env, monkeypatch):
    curl_calls = _xhttp_probe_env(env, monkeypatch)
    assert cdn.check_xhttp_ip("45.82.100.4", timeout=5) is True
    assert len(_FakeProc.instances) == 1
    proc = _FakeProc.instances[0]
    cfg = proc.config
    assert cfg["outbounds"][0]["protocol"] == "vless"
    vless = cfg["outbounds"][0]["settings"]
    assert vless["address"] == "45.82.100.4" and vless["port"] == 443
    assert vless["id"] == "550e8400-e29b-41d4-a716-446655440000"
    assert vless["encryption"] == "none"
    ss = cfg["outbounds"][0]["streamSettings"]
    assert ss["network"] == "xhttp" and ss["security"] == "tls"
    assert ss["tlsSettings"]["serverName"] == "cdn.example.com"
    assert ss["tlsSettings"]["alpn"] == ["h2"]
    assert ss["tlsSettings"]["fingerprint"] == "chrome"
    assert ss["tlsSettings"]["allowInsecure"] is False
    xs = ss["xhttpSettings"]
    assert xs["path"] == "/xh"
    assert xs["host"] == "cdn.example.com"
    assert xs["mode"] == "packet-up"
    assert xs["extra"] == {"xPaddingBytes": "100-1000",
                          "noGRPCHeader": True}
    assert proc.terminated is True
    assert not os.path.exists(proc.cmd[3])

    assert curl_calls and curl_calls[0][0] == "curl"
    cmd = curl_calls[0]
    assert "--socks5-hostname" in cmd
    assert "127.0.0.1:23456" in cmd
    assert "https://example.com/" in cmd


def test_check_xhttp_ip_failure_cleanup(env, monkeypatch):
    import os
    _xhttp_probe_env(env, monkeypatch, code="000", rc=7)
    assert cdn.check_xhttp_ip("80.240.113.5") is False
    proc = _FakeProc.instances[0]
    assert proc.terminated is True
    assert not os.path.exists(proc.cmd[3])


def test_check_xhttp_ip_disabled_xhttp_returns_none(env, monkeypatch):
    _xhttp_probe_env(env, monkeypatch)
    config.vwn_conf_set("DISABLED_PROTOCOLS", "xhttp")
    assert cdn.check_xhttp_ip("45.82.100.4") is None
    assert _FakeProc.instances == []


def test_check_xhttp_ip_local_start_failure_returns_none(env, monkeypatch):
    _xhttp_probe_env(env, monkeypatch)
    monkeypatch.setattr(cdn, "_wait_local_port",
                        lambda port, proc, timeout=1.5: False)
    assert cdn.check_xhttp_ip("45.82.100.4") is None
    proc = _FakeProc.instances[0]
    assert proc.terminated is True
    assert not os.path.exists(proc.cmd[3])


def test_check_xhttp_ip_unavailable_returns_none(env, monkeypatch):
    _xhttp_probe_env(env, monkeypatch, xray=False)
    assert cdn.check_xhttp_ip("1.2.3.4") is None
    assert _FakeProc.instances == []
    _xhttp_probe_env(env, monkeypatch, users=False)
    assert cdn.check_xhttp_ip("1.2.3.4") is None
    assert _FakeProc.instances == []
    config.vwn_conf_set("XHTTP_PATH", "")
    assert cdn.check_xhttp_ip("1.2.3.4") is None


def test_find_best_for_domain_skips_failed_xhttp_probe(env, monkeypatch):
    (env / "cdn_found_gcore.txt").write_text(
        "4.4.4.4 5 US\n3.3.3.3 10 US\n", encoding="utf-8")
    monkeypatch.setattr(cdn, "ping",
                        lambda ip, timeout=3, prov=None:
                        5.0 if ip == "4.4.4.4" else 10.0)
    monkeypatch.setattr(cdn, "check_domain_ip",
                        lambda ip, domain, **kw: ("200", True))
    probed = []

    def fake_probe(ip, timeout=8):
        probed.append(ip)
        return ip == "3.3.3.3"

    monkeypatch.setattr(cdn, "check_xhttp_ip", fake_probe)
    assert cdn.find_best_for_domain(
        "auto_scan", "cdn.example.com", prov="gcore") == "3.3.3.3"
    assert probed == ["4.4.4.4", "3.3.3.3"]


def test_find_best_for_domain_probe_unavailable_uses_domain_only(
        env, monkeypatch):
    (env / "cdn_found_gcore.txt").write_text("4.4.4.4 5 US\n",
                                             encoding="utf-8")
    monkeypatch.setattr(cdn, "ping", lambda *a, **k: 5.0)
    monkeypatch.setattr(cdn, "check_domain_ip",
                        lambda ip, domain, **kw: ("200", True))
    monkeypatch.setattr(cdn, "check_xhttp_ip", lambda ip, timeout=8: None)
    assert cdn.find_best_for_domain(
        "auto_scan", "cdn.example.com", prov="gcore") == "4.4.4.4"


def test_set_mode_gcore_rejects_ip_with_failed_xhttp_probe(env, monkeypatch):
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    (env / "cdn_found_gcore.txt").write_text("4.4.4.4 5 US\n",
                                             encoding="utf-8")
    monkeypatch.setattr(cdn, "install_watcher", lambda: None)
    monkeypatch.setattr(cdn, "remove_watcher", lambda: None)
    monkeypatch.setattr(cdn, "ping", lambda *a, **k: 5.0)
    monkeypatch.setattr(cdn, "check_domain_ip",
                        lambda ip, domain, **kw: ("200", True))
    applied = []
    monkeypatch.setattr(cdn, "apply_ip",
                        lambda ip: applied.append(ip) or True)
    monkeypatch.setattr(cdn, "check_xhttp_ip", lambda ip, timeout=8: False)
    cdn.set_mode("auto_scan")
    assert applied == []
    monkeypatch.setattr(cdn, "check_xhttp_ip", lambda ip, timeout=8: True)
    cdn.set_mode("auto_scan")
    assert applied == ["4.4.4.4"]


def test_watch_gcore_rejects_current_ip_with_failed_xhttp_probe(
        env, monkeypatch):
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    config.vwn_conf_set("CDN_MODE", "auto_scan")
    (env / "connect_host").write_text("80.240.113.5", encoding="utf-8")
    (env / "cdn_found_gcore.txt").write_text("45.82.100.4 5 US\n",
                                             encoding="utf-8")
    monkeypatch.setattr(cdn, "WATCH_LOCK", str(env / ".watch.lock"))
    monkeypatch.setattr(cdn, "ping", lambda *a, **k: 10.0)
    monkeypatch.setattr(cdn, "check_domain_ip",
                        lambda ip, domain, **kw: ("200", True))
    monkeypatch.setattr(
        cdn, "check_xhttp_ip",
        lambda ip, timeout=8: ip != "80.240.113.5")
    monkeypatch.setattr(cdn, "install_watcher", lambda: None)
    applied = []
    monkeypatch.setattr(cdn, "apply_ip",
                        lambda ip: applied.append(ip) or True)
    assert cdn.watch() == 0
    assert applied == ["45.82.100.4"]


# ── Heavy payload probe / watcher DNS reconcile / timeout ──────────

def test_check_domain_payload_probe_uses_stdin_url_and_threshold(env, monkeypatch):
    sub_dir = env / "sub"
    sub_dir.mkdir()
    (sub_dir / "u1_tok1.html").write_bytes(b"x" * 20000)
    calls = []

    class R:
        returncode = 0
        stdout = "200 16384"
        stderr = ""

    def fake_run(cmd, *a, **k):
        calls.append((list(cmd), dict(k)))
        return R()

    monkeypatch.setattr(cdn.shell, "run", fake_run)
    code, ok = cdn.check_domain_payload("5.5.5.5", "cdn.example.com",
                                        timeout=7)
    assert code == "200" and ok is True
    cmd, kw = calls[0]
    assert cmd[0] == "curl" and "--resolve" in cmd
    assert "cdn.example.com:443:5.5.5.5" in cmd
    assert "--config" in cmd and cmd[-1] == "-"
    joined = " ".join(cmd)
    assert "u1_tok1.html" not in joined
    assert "https://cdn.example.com/sub/u1_tok1.html" in kw["input"]
    assert kw["timeout"] == 10
    assert "Accept-Encoding: identity" in joined

    # малый размер и ошибка/таймаут — False
    class Small:
        returncode = 0
        stdout = "200 100"
        stderr = ""

    monkeypatch.setattr(cdn.shell, "run", lambda *a, **k: Small())
    assert cdn.check_domain_payload("5.5.5.5", "cdn.example.com")[1] is False

    class Fail:
        returncode = 7
        stdout = "000 0"
        stderr = "timeout"

    monkeypatch.setattr(cdn.shell, "run", lambda *a, **k: Fail())
    assert cdn.check_domain_payload("5.5.5.5", "cdn.example.com")[1] is False

    def boom(*a, **k):
        raise TimeoutError("timeout")

    monkeypatch.setattr(cdn.shell, "run", boom)
    assert cdn.check_domain_payload("5.5.5.5", "cdn.example.com")[1] is False


def test_check_domain_payload_without_subscriptions_skips(env):
    assert cdn.check_domain_payload("5.5.5.5", "cdn.example.com") is None


def test_top_ips_does_not_run_heavy_probe(env, monkeypatch):
    (env / "cdn_found_gcore.txt").write_text("2.2.2.2 5 US\n",
                                             encoding="utf-8")
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    monkeypatch.setattr(cdn, "_ip_ok_for_provider",
                        lambda ip, **kw: True)
    monkeypatch.setattr(
        cdn, "check_domain_payload",
        lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("heavy probe не должен вызываться из top_ips")))
    assert cdn.top_ips("4.4.4.4", 3) == ["4.4.4.4", "2.2.2.2"]


def test_find_best_for_domain_heavy_probe_rejects_bad_edge(env, monkeypatch):
    (env / "cdn_found_gcore.txt").write_text(
        "4.4.4.4 5 US\n3.3.3.3 10 US\n", encoding="utf-8")
    monkeypatch.setattr(cdn, "ping",
                        lambda ip, timeout=3, prov=None:
                        5.0 if ip == "4.4.4.4" else 10.0)
    monkeypatch.setattr(cdn, "check_domain_ip",
                        lambda ip, domain, **kw: ("200", True))
    monkeypatch.setattr(cdn, "check_xhttp_ip", lambda ip, timeout=8: True)
    probed = []

    def fake_payload(ip, domain, timeout=15, **kw):
        probed.append((ip, domain, timeout))
        return ("200", ip == "3.3.3.3")

    monkeypatch.setattr(cdn, "check_domain_payload", fake_payload)
    assert cdn.find_best_for_domain(
        "auto_scan", "cdn.example.com", prov="gcore") == "3.3.3.3"
    assert [p[0] for p in probed] == ["4.4.4.4", "3.3.3.3", "3.3.3.3"]
    # успешный результат кэшируется
    assert cdn._heavy_cache_get("3.3.3.3") is True


def test_find_best_for_domain_heavy_probe_budget_and_limit(env, monkeypatch):
    (env / "cdn_found_gcore.txt").write_text(
        "".join(f"4.4.4.{i} 5 US\n" for i in range(1, 10)), encoding="utf-8")
    monkeypatch.setattr(cdn, "ping", lambda *a, **k: 5.0)
    monkeypatch.setattr(cdn, "check_domain_ip",
                        lambda ip, domain, **kw: ("200", True))
    monkeypatch.setattr(cdn, "check_xhttp_ip", lambda ip, timeout=8: True)
    calls = []
    monkeypatch.setattr(cdn, "check_domain_payload",
                        lambda ip, domain, timeout=15, **kw:
                        calls.append(ip) or ("200", False))
    assert cdn.find_best_for_domain(
        "auto_scan", "cdn.example.com", prov="gcore") is None
    assert len(calls) == cdn.HEAVY_PROBE_MAX_CANDIDATES


def test_watch_gcore_blacklisted_current_searches_replacement(env, monkeypatch):
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    config.vwn_conf_set("CDN_MODE", "auto_scan")
    (env / "connect_host").write_text("1.1.1.1", encoding="utf-8")
    (env / "cdn_blacklist.txt").write_text("1.1.1.1\n", encoding="utf-8")
    monkeypatch.setattr(cdn, "WATCH_LOCK", str(env / ".watch.lock"))
    monkeypatch.setattr(cdn, "ping", lambda ip, timeout=3, prov=None: 10.0)
    monkeypatch.setattr(
        cdn, "check_domain_payload",
        lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("heavy для заблокированного IP не нужен")))
    seen = []
    monkeypatch.setattr(
        cdn, "find_best_for_domain",
        lambda mode, dom, cur_ip="", **k: (
            seen.append((mode, dom, cur_ip)) or "2.2.2.2"))
    applied = []
    monkeypatch.setattr(cdn, "apply_ip",
                        lambda ip: applied.append(ip) or True)
    assert cdn.watch() == 0
    assert seen == [("auto_scan", "cdn.example.com", "1.1.1.1")]
    assert applied == ["2.2.2.2"]


def test_watch_reconciles_gcore_dns_even_with_same_ip(env, monkeypatch):
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    config.vwn_conf_set("CDN_MODE", "auto_scan")
    (env / "connect_host").write_text("1.1.1.1", encoding="utf-8")
    (env / "cdn_found_gcore.txt").write_text("", encoding="utf-8")
    monkeypatch.setattr(cdn, "WATCH_LOCK", str(env / ".watch.lock"))
    monkeypatch.setattr(cdn, "ping", lambda ip, timeout=3, prov=None: 10.0)
    monkeypatch.setattr(cdn, "check_domain_ip",
                        lambda ip, domain, **kw: ("200", True))
    monkeypatch.setattr(cdn, "check_xhttp_ip", lambda ip, timeout=8: None)
    monkeypatch.setattr(cdn, "check_domain_payload", lambda *a, **k: None)
    synced = []
    monkeypatch.setattr(cdn, "_sync_gcore_dns",
                        lambda ip: synced.append(ip) or True)
    assert cdn.watch() == 0
    assert synced == ["1.1.1.1"]


def test_watch_gcore_valid_current_does_not_switch_to_faster(
        env, monkeypatch):
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    config.vwn_conf_set("CDN_MODE", "auto_scan")
    (env / "connect_host").write_text("1.1.1.1", encoding="utf-8")
    (env / "cdn_found_gcore.txt").write_text(
        "2.2.2.2 5 US\n", encoding="utf-8")
    monkeypatch.setattr(cdn, "WATCH_LOCK", str(env / ".watch.lock"))
    monkeypatch.setattr(cdn, "ping", lambda ip, timeout=3, prov=None: 10.0)
    monkeypatch.setattr(cdn, "check_domain_ip",
                        lambda ip, domain, **kw: ("200", True))
    monkeypatch.setattr(cdn, "check_xhttp_ip", lambda ip, timeout=8: True)
    monkeypatch.setattr(cdn, "check_domain_payload",
                        lambda *a, **k: ("200", True))
    monkeypatch.setattr(cdn, "_sync_gcore_dns", lambda ip: True)
    applied = []
    monkeypatch.setattr(cdn, "apply_ip",
                        lambda ip: applied.append(ip) or True)
    assert cdn.watch() == 0
    assert applied == []


def test_heavy_probe_requires_two_consecutive_successes(env, monkeypatch):
    results = iter([("200", True), ("200", False)])
    monkeypatch.setattr(cdn, "check_domain_payload",
                        lambda *a, **k: next(results))
    assert cdn._heavy_probe_ok("1.1.1.1", "cdn.example.com") is False


def test_apply_ip_syncs_gcore_dns_even_when_ip_unchanged(env, monkeypatch):
    (env / "connect_host").write_text("1.1.1.1", encoding="utf-8")
    monkeypatch.setattr(cdn, "ACTIVE_IP_FILE", str(env / "cdn_active_ip"))
    synced = []
    monkeypatch.setattr(cdn, "_sync_gcore_dns",
                        lambda ip: synced.append(ip) or True)
    monkeypatch.setattr(sub, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(cdn.shell, "run", lambda *a, **k: None)
    assert cdn.apply_ip("1.1.1.1") is True
    assert synced == ["1.1.1.1"]
    assert cdn.apply_ip("2.2.2.2") is True
    assert synced == ["1.1.1.1", "2.2.2.2"]


def test_apply_ip_dns_sync_error_does_not_rollback(env, monkeypatch):
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    (env / "connect_host").write_text("1.1.1.1", encoding="utf-8")
    monkeypatch.setattr(cdn, "ACTIVE_IP_FILE", str(env / "cdn_active_ip"))
    from vwn.modules import gcore_cdn
    monkeypatch.setattr(
        gcore_cdn, "sync_dns_for_ip",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("DNS API down")))
    monkeypatch.setattr(sub, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(cdn.shell, "run", lambda *a, **k: None)
    assert cdn.apply_ip("2.2.2.2") is True
    assert (env / "connect_host").read_text().strip() == "2.2.2.2"


def test_install_watcher_timeout_120(env, monkeypatch):
    written = {}

    def fake_write(path, content):
        written[path] = content

    monkeypatch.setattr(cdn, "_write", fake_write)
    monkeypatch.setattr(cdn.shell, "run", lambda *a, **k: None)
    cdn.install_watcher()
    service = written["/etc/systemd/system/vwn-cdn-watch.service"]
    timer = written["/etc/systemd/system/vwn-cdn-watch.timer"]
    assert "TimeoutStartSec=120" in service
    assert "OnUnitActiveSec=300" in timer


# ── Аудит: лёгкий top_ips, heavy target, deadline, ECN, rollback rebuild ──

def test_top_ips_gcore_uses_light_domain_check(env, monkeypatch):
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    (env / "cdn_found_gcore.txt").write_text(
        "2.2.2.2 5 US\n3.3.3.3 9 US\n", encoding="utf-8")
    monkeypatch.setattr(
        cdn, "check_domain_ip",
        lambda ip, domain, **kw: ("200", ip == "3.3.3.3"))
    monkeypatch.setattr(
        cdn, "check_xhttp_ip",
        lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("xhttp probe не должен запускаться из top_ips")))
    assert cdn.top_ips("4.4.4.4", 3) == ["4.4.4.4", "3.3.3.3"]


def test_heavy_probe_target_skips_non_subscription_html(env, monkeypatch):
    sub_dir = env / "sub"
    sub_dir.mkdir()
    (sub_dir / "000bad.html").write_bytes(b"x" * 20000)
    (sub_dir / "u1_tok1.html").write_bytes(b"x" * 20000)
    calls = []

    class R:
        returncode = 0
        stdout = "200 16384"
        stderr = ""

    def fake_run(cmd, *a, **k):
        calls.append((list(cmd), dict(k)))
        return R()

    monkeypatch.setattr(cdn.shell, "run", fake_run)
    code, ok = cdn.check_domain_payload("5.5.5.5", "cdn.example.com")
    assert code == "200" and ok is True
    assert "u1_tok1.html" in calls[0][1]["input"]
    assert "000bad.html" not in calls[0][1]["input"]


def test_find_best_for_domain_global_deadline(env, monkeypatch):
    (env / "cdn_found_gcore.txt").write_text(
        "4.4.4.4 5 US\n3.3.3.3 9 US\n", encoding="utf-8")
    monkeypatch.setattr(cdn, "ping", lambda *a, **k: 5.0)
    checked = []
    monkeypatch.setattr(
        cdn, "check_domain_ip",
        lambda *a, **k: checked.append(a) or ("200", True))
    monkeypatch.setattr(cdn, "check_xhttp_ip", lambda *a, **k: True)
    now = {"n": 0}

    def fake_monotonic():
        now["n"] += 1
        return 0 if now["n"] == 1 else 10**6

    monkeypatch.setattr(cdn.time, "monotonic", fake_monotonic)
    assert cdn.find_best_for_domain(
        "auto_scan", "cdn.example.com", prov="gcore") is None
    assert checked == []


def test_ensure_cdn_ecn_disabled_applies_runtime_and_fixes_file(
        env, monkeypatch):
    conf = env / "99-vwn-cdn-ecn.conf"
    conf.write_text("net.ipv4.tcp_ecn = 1\n", encoding="utf-8")
    monkeypatch.setattr(cdn, "_ECN_SYSCTL_FILE", str(conf))
    calls = []

    class R:
        returncode = 0

    def fake_run(cmd, *a, **k):
        calls.append(list(cmd))
        return R()

    monkeypatch.setattr(cdn.shell, "run", fake_run)
    cdn.ensure_cdn_ecn_disabled()
    assert ["sysctl", "-w", "net.ipv4.tcp_ecn=0"] in calls
    assert conf.read_text(encoding="utf-8") == "net.ipv4.tcp_ecn = 0\n"


def test_set_provider_rolls_back_partial_subscriptions(env, monkeypatch):
    (env / "connect_host").write_text("1.1.1.1", encoding="utf-8")
    monkeypatch.setattr(xray, "_re_render_nginx_checked",
                        lambda *a, **k: None)
    monkeypatch.setattr(cdn.shell, "run", lambda *a, **k: None)
    attempts = []

    def rebuild(*a, **k):
        attempts.append(config.vwn_conf_get("CDN_PROVIDER"))
        if len(attempts) == 1:
            raise RuntimeError("sub boom")
        return 0

    monkeypatch.setattr(sub, "rebuild_all_sub_files", rebuild)
    with pytest.raises(RuntimeError, match="sub boom"):
        cdn.set_provider("gcore")
    assert attempts == ["gcore", "cloudflare"]
    assert config.vwn_conf_get("CDN_PROVIDER") == "cloudflare"
    assert (env / "connect_host").read_text().strip() == "1.1.1.1"


def test_check_xhttp_ip_unlinks_config_before_curl_and_cleans_stale(
        env, monkeypatch):
    import time
    stale = env / "vwn-xhttp-probe-old.json"
    stale.write_text("{}", encoding="utf-8")
    old = time.time() - 7200
    os.utime(stale, (old, old))
    monkeypatch.setattr(cdn.tempfile, "gettempdir", lambda: str(env))
    _xhttp_probe_env(env, monkeypatch)
    exists_at_curl = []
    # _xhttp_probe_env уже подменил shell.run; оборачиваем для проверки
    orig = cdn.shell.run

    def spy(cmd, *a, **k):
        exists_at_curl.append(os.path.exists(
            _FakeProc.instances[0].cmd[3]))
        return orig(cmd, *a, **k)

    monkeypatch.setattr(cdn.shell, "run", spy)
    assert cdn.check_xhttp_ip("45.82.100.4", timeout=5) is True
    assert exists_at_curl == [False]
    assert not stale.exists()
