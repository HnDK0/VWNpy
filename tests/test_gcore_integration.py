"""Регрессии Gcore + ядра/rebuild/туннели Split/Global."""

import base64
import json
from urllib.parse import unquote

import pytest

from vwn.core import config, shell
from vwn.modules import cdn, relay, sub, users, xray


class _R:
    def __init__(self, rc=0, out="", err=""):
        self.returncode = rc
        self.stdout = out
        self.stderr = err


UUID = "550e8400-e29b-41d4-a716-446655440000"
GCORE_IP = "45.82.100.4"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path / "xray"))
    monkeypatch.setattr(cdn, "XRAY_DIR", str(tmp_path / "xray"))
    monkeypatch.setattr(cdn, "FOUND_FILE", str(tmp_path / "xray" / "cdn_found.txt"))
    monkeypatch.setattr(cdn, "BLACKLIST_FILE",
                        str(tmp_path / "xray" / "cdn_blacklist.txt"))
    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF",
                        str(tmp_path / "xray_loopback.conf"))
    monkeypatch.setattr(config, "NGINX_MAIN_CONF", str(tmp_path / "nginx.conf"))
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(tmp_path / "systemd"))
    monkeypatch.setattr(config, "NGINX_CONF_DIR", str(tmp_path / "nginx_conf"))
    monkeypatch.setattr(config, "CERT_DIR", str(tmp_path / "cert"))
    monkeypatch.setattr(config, "REALITY_PUBLIC_PORT", 443)
    monkeypatch.setattr(config, "NGINX_LOOPBACK_PORT", 8443)
    monkeypatch.setattr(config, "XRAY_GRPC_PORT", 50001)
    monkeypatch.setattr(config, "XRAY_XHTTP_PORT", 50002)
    monkeypatch.setattr(config, "XRAY_WS_PORT", 50003)
    monkeypatch.setattr(users, "USERS_FILE", str(tmp_path / "xray" / "users.conf"))
    monkeypatch.setattr(users, "SUB_DIR", str(tmp_path / "xray" / "sub"))
    monkeypatch.setattr(users, "get_cached_flag", lambda *a, **k: "FL")
    monkeypatch.setattr(users, "get_country_flag", lambda ip: "")
    monkeypatch.setattr(xray, "derive_reality_public", lambda priv: "PUB")
    monkeypatch.setattr(shell, "run", lambda *a, **k: _R())
    config.vwn_conf_set("SERVER_IP", "203.0.113.10")
    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    orig_rebuild = sub.rebuild_all_sub_files
    sub_dir = str(tmp_path / "xray" / "sub")

    def _rebuild(output_dir=None, **kw):
        return orig_rebuild(
            output_dir=sub_dir if output_dir is None else output_dir, **kw)

    monkeypatch.setattr(sub, "rebuild_all_sub_files", _rebuild)
    return tmp_path


def _setup_xray_gcore(env, monkeypatch):
    xdir = env / "xray"
    xdir.mkdir(parents=True, exist_ok=True)
    (xdir / "users.conf").write_text(f"{UUID}|user1|TOKEN1\n", encoding="utf-8")
    xray.provision_configs(
        "vpn.example.com", "https://example.com/", "microsoft.com:443",
        private_key="PRIV")
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    (xdir / "connect_host").write_text(GCORE_IP + "\n", encoding="utf-8")
    return xdir


def _user_sub_text(env, suffix=".txt"):
    sub_dir = env / "xray" / "sub"
    files = sorted(sub_dir.glob(f"*{suffix}"))
    assert files, "нет файлов подписки"
    raw = files[0].read_text(encoding="utf-8")
    if suffix == ".txt":
        return base64.b64decode(raw).decode()
    return raw


def _relay_ready(env):
    (env / "relay.json").write_text(json.dumps({
        "protocol": "socks", "host": "192.0.2.10", "port": 1080,
    }), encoding="utf-8")
    (env / "xray" / "relay_domains.txt").write_text(
        "example.org\n", encoding="utf-8")


def test_rebuild_configs_gcore_nginx_subs_and_tunnel_rules(env):
    xdir = _setup_xray_gcore(env, None)
    _relay_ready(env)
    config.vwn_conf_set("RELAY_TUNNEL_MODE", "Split")
    xray.rebuild_configs()

    ng = (env / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "proxy_pass http://127.0.0.1:50002;" in ng
    assert 'proxy_set_header Connection "";' in ng
    assert "grpc_pass grpc://127.0.0.1:50002;" not in ng
    assert "grpc_pass grpc://127.0.0.1:50001;" in ng

    decoded = _user_sub_text(env, ".txt")
    assert "cdn.example.com" in decoded
    assert "mode=packet-up" in decoded
    assert "type=grpc" not in decoded
    assert "host=vpn.example.com" in decoded
    assert GCORE_IP in decoded
    yaml_text = _user_sub_text(env, ".yaml")
    assert 'servername: "cdn.example.com"' in yaml_text
    assert "mode: packet-up" in yaml_text

    cfg = json.loads((xdir / "grpc.json").read_text(encoding="utf-8"))
    rules = cfg["routing"]["rules"]
    relay_rules = [r for r in rules if r.get("outboundTag") == "relay"]
    assert relay_rules and relay_rules[0]["domain"] == ["domain:example.org"]
    assert any(o.get("tag") == "relay" for o in cfg["outbounds"])
    assert config.vwn_conf_get("CDN_PROVIDER") == "gcore"
    assert config.vwn_conf_get("GCORE_DOMAIN") == "cdn.example.com"
    assert (xdir / "connect_host").read_text(encoding="utf-8").strip() == GCORE_IP


def test_set_provider_back_to_cloudflare_keeps_tunnel_rules(env):
    xdir = _setup_xray_gcore(env, None)
    _relay_ready(env)
    config.vwn_conf_set("RELAY_TUNNEL_MODE", "Split")
    xray.rebuild_configs()

    cdn.set_provider("cloudflare")

    ng = (env / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "grpc_pass grpc://127.0.0.1:50002;" in ng
    assert "proxy_pass http://127.0.0.1:50002;" not in ng
    cfg = json.loads((xdir / "grpc.json").read_text(encoding="utf-8"))
    rules = cfg["routing"]["rules"]
    assert [r for r in rules if r.get("outboundTag") == "relay"
            and r.get("domain") == ["domain:example.org"]]
    assert config.vwn_conf_get("CDN_PROVIDER") == "cloudflare"
    assert config.vwn_conf_get("GCORE_DOMAIN") == "cdn.example.com"


def test_xray_tunnel_switch_split_global_preserves_gcore(env):
    from vwn.tui import tunnel_menu

    xdir = _setup_xray_gcore(env, None)
    _relay_ready(env)
    xray.rebuild_configs()

    tunnel_menu._switch_tunnel_mode("relay", "Split")
    assert config.vwn_conf_get("CDN_PROVIDER") == "gcore"
    assert config.vwn_conf_get("GCORE_DOMAIN") == "cdn.example.com"
    assert (xdir / "connect_host").read_text(encoding="utf-8").strip() == GCORE_IP
    assert config.vwn_conf_get("RELAY_TUNNEL_MODE") == "Split"
    cfg = json.loads((xdir / "grpc.json").read_text(encoding="utf-8"))
    assert [r for r in cfg["routing"]["rules"]
            if r.get("outboundTag") == "relay"
            and r.get("domain") == ["domain:example.org"]]
    decoded = _user_sub_text(env, ".txt")
    assert "cdn.example.com" in decoded and "type=grpc" not in decoded

    tunnel_menu._switch_tunnel_mode("relay", "Global")
    assert config.vwn_conf_get("CDN_PROVIDER") == "gcore"
    assert config.vwn_conf_get("GCORE_DOMAIN") == "cdn.example.com"
    assert (xdir / "connect_host").read_text(encoding="utf-8").strip() == GCORE_IP
    assert config.vwn_conf_get("RELAY_TUNNEL_MODE") == "Global"
    cfg = json.loads((xdir / "grpc.json").read_text(encoding="utf-8"))
    assert [r for r in cfg["routing"]["rules"]
            if r.get("outboundTag") == "relay"
            and r.get("port") == "0-65535"]
    decoded = _user_sub_text(env, ".txt")
    assert "cdn.example.com" in decoded
    assert "\U0001f310" in unquote(decoded)
    ng = (env / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "proxy_pass http://127.0.0.1:50002;" in ng
    assert "grpc_pass grpc://127.0.0.1:50002;" not in ng


def _setup_mihomo_gcore(env, monkeypatch):
    from vwn.cores import keystore, mihomo
    from vwn.cores.base import ProvisionParams
    from vwn.modules import users as users_mod

    xdir = env / "xray"
    xdir.mkdir(parents=True, exist_ok=True)
    users_file = xdir / "users.conf"
    users_file.write_text(f"{UUID}|user1|TOKEN1\n", encoding="utf-8")
    monkeypatch.setattr(users_mod, "USERS_FILE", str(users_file))
    config.vwn_conf_set("CORE", "mihomo")
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    config.vwn_conf_set("STUB_URL", "https://example.com/")
    config.vwn_conf_set("UUID", UUID)
    config.vwn_conf_set("GRPC_SERVICE", "svc123")
    config.vwn_conf_set("XHTTP_PATH", "/xhttp")
    config.vwn_conf_set("REALITY_XHTTP_PATH", "/rx")
    config.vwn_conf_set("WS_PATH", "/ws")
    config.vwn_conf_set("SHORT_ID", "abcd1234")
    config.vwn_conf_set("REALITY_PUBKEY", "PUB")
    config.vwn_conf_set("REALITY_PORT", "443")
    config.vwn_conf_set("REALITY_MODE", "tcp")
    config.vwn_conf_set("VLESS_DECRYPTION", "none")
    config.vwn_conf_set("CDN_PROVIDER", "gcore")
    config.vwn_conf_set("GCORE_DOMAIN", "cdn.example.com")
    (xdir / "connect_host").write_text(GCORE_IP + "\n", encoding="utf-8")
    keystore.set("REALITY_PRIVKEY", "PRIV", overwrite=True)
    params = ProvisionParams(
        domain="vpn.example.com", stub="https://example.com/",
        uuid=UUID, grpc_service="svc123", xhttp_path="/xhttp",
        reality_xhttp_path="/rx", ws_path="/ws", short_id="abcd1234",
        private_key="PRIV", decryption="none")
    backend = mihomo.MihomoBackend()
    monkeypatch.setattr(mihomo.MihomoBackend, "validate",
                        lambda self, path: None)
    backend.provision(params)
    return env, backend


def test_mihomo_gcore_nginx_and_tunnel_switch_global(env, monkeypatch):
    from vwn.tui import tunnel_menu

    env, backend = _setup_mihomo_gcore(env, monkeypatch)
    _relay_ready(env)
    ng = (env / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "proxy_pass http://127.0.0.1:50002;" in ng
    assert 'proxy_set_header Connection "";' in ng
    assert "grpc_pass grpc://127.0.0.1:50002;" not in ng

    tunnel_menu._switch_tunnel_mode("relay", "Global")
    assert config.vwn_conf_get("CDN_PROVIDER") == "gcore"
    assert config.vwn_conf_get("GCORE_DOMAIN") == "cdn.example.com"
    assert (env / "xray" / "connect_host").read_text(
        encoding="utf-8").strip() == GCORE_IP
    ng = (env / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "proxy_pass http://127.0.0.1:50002;" in ng
    assert "grpc_pass grpc://127.0.0.1:50002;" not in ng
    yaml_text = (env / "mihomo" / "reality" / "reality.yaml").read_text(
        encoding="utf-8")
    assert "relay" in yaml_text
    assert "MATCH,relay" in yaml_text
    decoded = _user_sub_text(env, ".txt")
    assert "cdn.example.com" in decoded
    assert "\U0001f310" in unquote(decoded)

    tunnel_menu._switch_tunnel_mode("relay", "Split")
    assert config.vwn_conf_get("RELAY_TUNNEL_MODE") == "Split"
    assert config.vwn_conf_get("CDN_PROVIDER") == "gcore"
    assert config.vwn_conf_get("GCORE_DOMAIN") == "cdn.example.com"
    ng = (env / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "proxy_pass http://127.0.0.1:50002;" in ng
    yaml_text = (env / "mihomo" / "reality" / "reality.yaml").read_text(
        encoding="utf-8")
    assert "DOMAIN-SUFFIX,example.org,relay" in yaml_text
    decoded = _user_sub_text(env, ".txt")
    assert "cdn.example.com" in decoded
    assert "type=grpc" not in decoded


def test_mihomo_refresh_gcore_keeps_tunnel_rules_and_subs(env, monkeypatch):
    env, backend = _setup_mihomo_gcore(env, monkeypatch)
    _relay_ready(env)
    backend.rebuild(refresh_ip=False)
    ng = (env / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "proxy_pass http://127.0.0.1:50002;" in ng
    assert "grpc_pass grpc://127.0.0.1:50002;" not in ng
    assert config.vwn_conf_get("CDN_PROVIDER") == "gcore"
    decoded = _user_sub_text(env, ".txt")
    assert "cdn.example.com" in decoded and "type=grpc" not in decoded
