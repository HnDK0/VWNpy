import json
import os

import pytest

from vwn.core import config
from vwn.modules import xray, relay


@pytest.fixture
def paths(tmp_path, monkeypatch):
    xray_dir = tmp_path / "xray"
    monkeypatch.setattr(config, "XRAY_DIR", str(xray_dir))
    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF", str(tmp_path / "xray_loopback.conf"))
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(tmp_path / "systemd"))
    monkeypatch.setattr(config, "REALITY_PUBLIC_PORT", 443)
    monkeypatch.setattr(config, "NGINX_LOOPBACK_PORT", 8443)
    monkeypatch.setattr(config, "XRAY_GRPC_PORT", 50001)
    monkeypatch.setattr(config, "XRAY_XHTTP_PORT", 50002)
    monkeypatch.setattr(xray, "derive_reality_public", lambda priv: "PUB")
    return tmp_path


def test_generate_uuid_format():
    import uuid as _uuid
    assert _uuid.UUID(xray.generate_uuid())


def test_nginx_omits_disabled_grpc_xhttp(paths):
    params = xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    config.vwn_conf_set("DISABLED_PROTOCOLS", "grpc,xhttp")
    xray._re_render_nginx()
    ng = (paths / "xray_loopback.conf").read_text(encoding="utf-8")
    assert f"location ^~ /{params['grpc_service']} {{" not in ng
    assert f"location ^~ {params['xhttp_path']} {{" not in ng
    assert "grpc_pass grpc://127.0.0.1:50001" not in ng
    assert "grpc_pass grpc://127.0.0.1:50002" not in ng
    assert "proxy_pass https://www.openstreetmap.org/" in ng


def test_reality_config_shape(monkeypatch):
    monkeypatch.setattr(xray, "_bbr_available", lambda: True)
    monkeypatch.setattr(xray, "_tfo_server_ok", lambda: True)
    c = xray.reality_config("uuid-1", "vpn.example.com",
                            "PRIV", "SHORT", port=443, fallback_port=8443)
    ib = c["inbounds"][0]
    assert ib["port"] == 443
    assert ib["streamSettings"]["security"] == "reality"
    assert ib["streamSettings"]["realitySettings"]["privateKey"] == "PRIV"
    # Fallback target → nginx loopback
    assert ib["streamSettings"]["realitySettings"]["target"] == "127.0.0.1:8443"
    assert ib["streamSettings"]["realitySettings"]["serverNames"] == ["vpn.example.com"]
    # min/max client ver и maxTimeDiff — в realitySettings, не в клиентах
    rs = ib["streamSettings"]["realitySettings"]
    assert rs["minClientVer"] == ""
    assert rs["maxClientVer"] == ""
    assert rs["maxTimeDiff"] == 0
    assert "minClientVer" not in ib["settings"]["clients"][0]
    assert c["outbounds"][-1]["protocol"] == "blackhole"   # общие outbounds
    tags = [o["tag"] for o in c["outbounds"]]
    assert "dns-out" in tags
    assert "free" in tags
    assert "block" in tags
    # ponytail: outbound'ы туннелей добавляются модулями, не в дефолте
    assert "warp-svc" not in tags
    assert ib["sniffing"]["routeOnly"] is True
    assert ib["streamSettings"]["sockopt"]["tcpCongestion"] == "bbr"
    assert ib["streamSettings"]["sockopt"]["tcpFastOpen"] is True


def test_generate_reality_keypair_parses_xray26_output(monkeypatch):
    class R:
        stdout = "PrivateKey: PRIV\nPassword: PUB\nHash32: HASH\n"
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: R())
    assert xray.generate_reality_keypair() == ("PRIV", "PUB")


def test_derive_reality_public(monkeypatch):
    class R:
        stdout = "PrivateKey: PRIV\nPassword: PUB\nHash32: HASH\n"
    monkeypatch.setattr(xray.os.path, "isfile", lambda p: True)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: R())
    assert xray.derive_reality_public("PRIV") == "PUB"


def test_grpc_config_shape():
    c = xray.grpc_config("uuid-1", 50001, "svcabc123")
    ib = c["inbounds"][0]
    assert ib["listen"] == "127.0.0.1"
    assert ib["port"] == 50001
    assert ib["tag"] == "grpc-inbound"
    assert ib["streamSettings"]["network"] == "grpc"
    assert ib["streamSettings"]["security"] == "none"      # TLS терминирует nginx
    assert ib["streamSettings"]["grpcSettings"]["serviceName"] == "svcabc123"
    assert "wsSettings" not in ib["streamSettings"]
    # loopback-inbound: только keepalive, без BBR/TFO (не зависит от ядра)
    assert "tcpCongestion" not in ib["streamSettings"]["sockopt"]
    assert "tcpFastOpen" not in ib["streamSettings"]["sockopt"]
    assert ib["streamSettings"]["sockopt"]["tcpKeepAliveIdle"] == 60
    assert ib["sniffing"]["routeOnly"] is True


def test_xhttp_config_shape():
    c = xray.xhttp_config("uuid-1", 50002, "/v2/api/xyz", "vpn.example.com", mode="stream")
    ib = c["inbounds"][0]
    assert ib["port"] == 50002
    assert ib["streamSettings"]["network"] == "xhttp"
    xs = ib["streamSettings"]["xhttpSettings"]
    # серверный режим всегда auto (принимает stream-one/stream-up/packet-up),
    # режим клиента задаётся в ссылке; версионно-зависимые поля не пишем
    assert xs["mode"] == "auto"
    assert xs["path"] == "/v2/api/xyz"
    assert "xmux" not in xs.get("extra", {})
    assert xs["extra"]["xPaddingBytes"] == "100-1000"
    assert set(xs) == {"path", "mode", "extra"}
    assert "scMaxConcurrentPosts" not in xs and "scMaxEachPostBytes" not in xs


def test_provision_writes_valid_configs(paths):
    params = xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    rc = json.loads((paths / "xray" / "xray-reality.json").read_text(encoding="utf-8"))
    assert rc["inbounds"][0]["port"] == 443
    # self-steal: serverNames = домен сервера, а не внешний камуфляж
    assert rc["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"] == ["vpn.example.com"]
    # Fallback target → nginx loopback (не-Reality трафик)
    assert rc["inbounds"][0]["streamSettings"]["realitySettings"]["target"] == "127.0.0.1:8443"

    gc = json.loads((paths / "xray" / "grpc.json").read_text(encoding="utf-8"))
    assert gc["inbounds"][0]["port"] == 50001
    svc = gc["inbounds"][0]["streamSettings"]["grpcSettings"]["serviceName"]
    assert svc == params["grpc_service"] == config.vwn_conf_get("GRPC_SERVICE")
    assert svc.startswith("svc") and "/" not in svc
    assert config.vwn_conf_get("WS_PATH") is not None

    xc = json.loads((paths / "xray" / "xhttp.json").read_text(encoding="utf-8"))
    assert xc["inbounds"][0]["port"] == 50002

    ng = (paths / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "__GRPC_LOCATION__" not in ng and "__XHTTP_LOCATION__" not in ng
    assert "127.0.0.1:8443" in ng                          # nginx loopback (через Reality fallback)
    assert "log_format main_safe" in ng                  # иначе nginx -t падает
    # gRPC: grpc_pass (h2c) на префикс serviceName БЕЗ хвостового "/" (иначе 301
    # на "/<service>" выдаёт путь), не-gRPC → 404, длинные таймауты для простоя
    assert f"location ^~ /{svc} {{" in ng
    assert "grpc_pass grpc://127.0.0.1:50001" in ng
    assert 'if ($content_type !~ "^application/grpc")' in ng
    assert "grpc_read_timeout 1w" in ng and "client_body_timeout 1w" in ng
    assert "grpc_socket_keepalive on" not in ng    # строка удалена из шаблона
    assert "proxy_pass http://127.0.0.1:50001" not in ng
    assert "Upgrade" in ng and "connection_upgrade" in ng
    # X-Forwarded-For в gRPC-location даёт warning в Xray на каждое соединение
    grpc_loc = ng[ng.index(f"location ^~ /{svc} {{"):]
    grpc_loc = grpc_loc[:grpc_loc.index("\n    }")]
    assert "X-Forwarded-For" not in grpc_loc
    assert "grpc_pass grpc://127.0.0.1:50002" in ng     # XHTTP только grpc_pass (h2c)
    assert "proxy_pass http://127.0.0.1:50002" not in ng  # HTTP/1.1 ломает stream-up/one
    assert "grpc_buffer_size 64k" in ng
    assert "grpc_read_timeout 1w" in ng
    assert "client_body_timeout 1w" in ng
    assert "keepalive_timeout 30m" in ng
    assert "root /usr/local/etc/xray" in ng              # подписки (root, файлы в sub/)
    # yaml-подписки для mihomo (regex должен совпадать с именем файла)
    assert "location ~ ^/sub/[A-Za-z0-9_-]*_[A-Za-z0-9]+\\.yaml$" in ng
    assert "proxy_pass https://www.openstreetmap.org/" in ng
    assert "Strict-Transport-Security" in ng
    # 3 независимых unit-файла (reality/grpc/xhttp)
    sd = paths / "systemd"
    for unit, cfg in (("xray-reality.service", "xray-reality.json"),
                      ("xray-grpc.service", "grpc.json"),
                      ("xray-xhttp.service", "xhttp.json")):
        u = (sd / unit).read_text(encoding="utf-8")
        assert f"run -config {paths / 'xray' / cfg}" in u
        assert "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE" in u
        assert "WantedBy=multi-user.target" in u

    assert config.vwn_conf_get("DOMAIN") == "vpn.example.com"
    assert config.vwn_conf_get("UUID") == params["uuid"]


def test_provision_rejects_bad_domain(paths):
    with pytest.raises(ValueError):
        xray.provision_configs("bad domain", "https://x.com/", "microsoft.com:443",
                               private_key="PRIV", server_name="x.com")


def test_reapply_warp_restores_outbound(paths):
    """reapply_warp() is a no-op when no WARP is active; provision leaves clean outbounds."""
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    rc = json.loads((paths / "xray" / "xray-reality.json").read_text(encoding="utf-8"))
    # ponytail: outbound'ы тунней не в дефолте — только базовые
    tags = [o["tag"] for o in rc["outbounds"]]
    assert "warp-svc" not in tags
    assert "block" in tags

    # Reapply with no active WARP → no-op
    from vwn.modules.warp import reapply_warp
    reapply_warp()
    rc2 = json.loads((paths / "xray" / "xray-reality.json").read_text(encoding="utf-8"))
    tags2 = [o["tag"] for o in rc2["outbounds"]]
    assert "warp-svc" not in tags2


def test_rebuild_preserves_psiphon_routing(paths):
    """rebuild_configs() восстанавливает psiphon routing после перезаписи."""
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    config.vwn_conf_set("PSIPHON_TUNNEL_MODE", "Global")

    xray.rebuild_configs()

    rc = json.loads((paths / "xray" / "xray-reality.json").read_text(encoding="utf-8"))
    port_rules = [r for r in rc["routing"]["rules"]
                  if r.get("outboundTag") == "psiphon" and r.get("port") == "0-65535"]
    assert len(port_rules) == 1, "psiphon Global rule must survive rebuild"


def test_rebuild_preserves_tor_routing(paths):
    """rebuild_configs() восстанавливает tor routing после перезаписи."""
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    config.vwn_conf_set("TOR_TUNNEL_MODE", "Global")

    xray.rebuild_configs()

    rc = json.loads((paths / "xray" / "xray-reality.json").read_text(encoding="utf-8"))
    port_rules = [r for r in rc["routing"]["rules"]
                  if r.get("outboundTag") == "tor" and r.get("port") == "0-65535"]
    assert len(port_rules) == 1, "tor Global rule must survive rebuild"


def test_rebuild_preserves_relay_routing(paths, monkeypatch):
    """rebuild_configs() восстанавливает relay outbound + routing после перезаписи."""
    monkeypatch.setattr(relay, "CONFIG", str(paths / "xray" / "relay.json"))
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    config.vwn_conf_set("RELAY_TUNNEL_MODE", "Global")
    relay_cfg = paths / "xray" / "relay.json"
    with open(relay_cfg, "w") as f:
        json.dump({"protocol": "socks", "host": "1.2.3.4", "port": 1080}, f)

    xray.rebuild_configs()

    rc = json.loads((paths / "xray" / "xray-reality.json").read_text(encoding="utf-8"))
    tags = [o["tag"] for o in rc["outbounds"]]
    assert "relay" in tags, "relay outbound must survive rebuild"
    port_rules = [r for r in rc["routing"]["rules"]
                  if r.get("outboundTag") == "relay" and r.get("port") == "0-65535"]
    assert len(port_rules) == 1, "relay Global rule must survive rebuild"


# ── sockopt: зависит от возможностей ядра сервера ───────────────────

def test_sockopt_public_without_kernel_support(monkeypatch):
    monkeypatch.setattr(xray, "_bbr_available", lambda: False)
    monkeypatch.setattr(xray, "_tfo_server_ok", lambda: False)
    so = xray._sockopt(public=True)
    assert "tcpCongestion" not in so and "tcpFastOpen" not in so


def test_sockopt_public_with_kernel_support(monkeypatch):
    monkeypatch.setattr(xray, "_bbr_available", lambda: True)
    monkeypatch.setattr(xray, "_tfo_server_ok", lambda: True)
    so = xray._sockopt(public=True)
    assert so["tcpCongestion"] == "bbr" and so["tcpFastOpen"] is True


def test_sockopt_loopback_never_has_bbr(monkeypatch):
    monkeypatch.setattr(xray, "_bbr_available", lambda: True)
    monkeypatch.setattr(xray, "_tfo_server_ok", lambda: True)
    assert "tcpCongestion" not in xray._sockopt(public=False)


@pytest.mark.parametrize("m", ["auto", "stream-one", "stream-up", "packet-up", "stream"])
def test_xhttp_server_mode_always_auto(m):
    c = xray.xhttp_config("u", 50002, "/x", "d.example.com", mode=m)
    assert c["inbounds"][0]["streamSettings"]["xhttpSettings"]["mode"] == "auto"


def test_reality_xhttp_path_never_legacy_r(paths, monkeypatch):
    """Reality-XHTTP не остаётся на легаси-пути /r; повторный вызов стабилен."""
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: None)
    config.vwn_conf_set("REALITY_XHTTP_PATH", "/r")          # легаси-значение
    xray.set_reality_mode("xhttp", restart=False)
    p = config.vwn_conf_get("REALITY_XHTTP_PATH")
    assert p and p != "/r" and p.startswith("/v2/api/")
    rc = json.loads((paths / "xray" / "xray-reality.json").read_text(encoding="utf-8"))
    assert rc["inbounds"][0]["streamSettings"]["xhttpSettings"]["path"] == p
    xray.set_reality_mode("xhttp", restart=False)            # уже случайный — не меняем
    assert config.vwn_conf_get("REALITY_XHTTP_PATH") == p


def test_dns_has_system_resolver_last(monkeypatch):
    monkeypatch.setattr(config, "vwn_conf_get", lambda k: None)
    assert xray._dns()["servers"][-1] == "localhost"


def test_set_xhttp_mode_does_not_pin_server(paths, monkeypatch):
    """Смена режима меняет только клиентские ссылки; серверный inbound остаётся auto."""
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    calls = []
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: calls.append(a))
    import vwn.modules.sub as _sub
    monkeypatch.setattr(_sub, "rebuild_all_sub_files", lambda: None)
    xray.set_xhttp_mode("stream-one")
    xc = json.loads((paths / "xray" / "xhttp.json").read_text(encoding="utf-8"))
    assert xc["inbounds"][0]["streamSettings"]["xhttpSettings"]["mode"] == "auto"
    assert config.vwn_conf_get("XHTTP_MODE") == "stream-one"
    assert calls == []          # перезапуск xray не нужен
    # строка статуса берёт клиентский режим из conf, а не auto из серверного JSON
    assert xray.read_grpc_xhttp_info()["xhttp_mode"] == "stream-one"


# ── gRPC: управление (serviceName / mode / отключение) ──────────────

def _provisioned(paths, monkeypatch):
    params = xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                                    "microsoft.com:443", private_key="PRIV")
    calls = []
    monkeypatch.setattr(xray.shell, "run", lambda cmd, *a, **k: calls.append(list(cmd)))
    import vwn.modules.sub as _sub
    rebuilt = []
    monkeypatch.setattr(_sub, "rebuild_all_sub_files", lambda *a, **k: rebuilt.append(1) or 0)
    return params, calls, rebuilt


def test_update_grpc_service(paths, monkeypatch):
    params, calls, rebuilt = _provisioned(paths, monkeypatch)
    xray.update_grpc_service("/My.Svc-2/")          # "/" по краям срезаются
    gc = json.loads((paths / "xray" / "grpc.json").read_text(encoding="utf-8"))
    assert gc["inbounds"][0]["streamSettings"]["grpcSettings"]["serviceName"] == "My.Svc-2"
    assert config.vwn_conf_get("GRPC_SERVICE") == "My.Svc-2"
    ng = (paths / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "location ^~ /My.Svc-2 {" in ng and params["grpc_service"] not in ng
    assert rebuilt                                   # подписки пересобраны
    assert ["systemctl", "restart", "xray-grpc"] in calls
    assert ["systemctl", "reload", "nginx"] in calls


@pytest.mark.parametrize("bad", ["", "a/b", "a b", "a;b"])
def test_update_grpc_service_rejects_bad_name(paths, monkeypatch, bad):
    params, calls, _ = _provisioned(paths, monkeypatch)
    with pytest.raises(ValueError):
        xray.update_grpc_service(bad)
    assert config.vwn_conf_get("GRPC_SERVICE") == params["grpc_service"]
    assert calls == []


def test_set_grpc_mode_only_client_side(paths, monkeypatch):
    _, calls, rebuilt = _provisioned(paths, monkeypatch)
    before = (paths / "xray" / "grpc.json").read_text(encoding="utf-8")
    xray.set_grpc_mode("multi")
    assert config.vwn_conf_get("GRPC_MODE") == "multi"
    assert (paths / "xray" / "grpc.json").read_text(encoding="utf-8") == before
    assert rebuilt and calls == []                   # сервер принимает оба режима
    with pytest.raises(ValueError):
        xray.set_grpc_mode("auto")


def test_disable_enable_grpc(paths, monkeypatch):
    _, calls, _ = _provisioned(paths, monkeypatch)
    xray.disable_grpc()
    assert not (paths / "xray" / "grpc.json").exists()
    assert (paths / "xray" / "grpc.json.disabled").exists()
    assert config.vwn_conf_get("DISABLED_PROTOCOLS") == "grpc"
    assert ["systemctl", "stop", "xray-grpc"] in calls
    xray.enable_grpc()
    assert (paths / "xray" / "grpc.json").exists()
    assert config.vwn_conf_get("DISABLED_PROTOCOLS") is None
    assert ["systemctl", "start", "xray-grpc"] in calls


def test_read_grpc_xhttp_info(paths, monkeypatch):
    params, _, _ = _provisioned(paths, monkeypatch)
    info = xray.read_grpc_xhttp_info()
    assert info["grpc_active"] is True
    assert info["grpc_service"] == params["grpc_service"]
    assert info["grpc_port"] == 50001 and info["grpc_mode"] == "gun"
    assert "ws_path" in info


# ── Миграция WebSocket → gRPC ───────────────────────────────────────

def _make_legacy(paths, monkeypatch, disabled_ws=False):
    """Состояние сервера ДО перехода: WS_PATH, xray-ws.service, config.json (ws)."""
    params, calls, rebuilt = _provisioned(paths, monkeypatch)
    xd, sd = paths / "xray", paths / "systemd"
    config.vwn_conf_del("GRPC_SERVICE")
    config.vwn_conf_set("WS_PATH", "/v2/api/oldws")
    (xd / "grpc.json").unlink()
    (sd / "xray-grpc.service").unlink()
    (xd / "config.json").write_text(json.dumps({"inbounds": [{
        "port": 50001, "streamSettings": {"network": "ws",
                                          "wsSettings": {"path": "/v2/api/oldws"}}}]}),
        encoding="utf-8")
    (sd / "xray-ws.service").write_text("[Unit]\n", encoding="utf-8")
    (sd / "xray-ws.service.d").mkdir()
    (sd / "xray-ws.service.d" / "cpuguard.conf").write_text("[Service]\n", encoding="utf-8")
    if disabled_ws:
        config.vwn_conf_set("DISABLED_PROTOCOLS", "ws")
    calls.clear()
    return calls


def test_legacy_detection(paths, monkeypatch):
    _provisioned(paths, monkeypatch)
    assert xray.legacy_ws_present() is False
    assert xray.migrate_ws_to_grpc() is False


def test_migrate_ws_to_grpc(paths, monkeypatch):
    calls = _make_legacy(paths, monkeypatch)
    assert xray.legacy_ws_present() is True
    assert xray.migrate_ws_to_grpc() is True

    xd, sd = paths / "xray", paths / "systemd"
    svc = config.vwn_conf_get("GRPC_SERVICE")
    assert svc and svc.startswith("svc")
    assert config.vwn_conf_get("WS_PATH") is None


def test_vless_encryption_reality_none_others_on(paths):
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV", vless_encryption=True,
    )
    dec = config.vwn_conf_get("VLESS_DECRYPTION")
    assert dec and dec != "none"
    for name in ("grpc.json", "xhttp.json", "ws.json"):
        cfg = json.loads((paths / "xray" / name).read_text(encoding="utf-8"))
        assert cfg["inbounds"][0]["settings"]["decryption"] == dec
    rc = json.loads((paths / "xray" / "xray-reality.json").read_text(encoding="utf-8"))
    assert rc["inbounds"][0]["settings"]["decryption"] == "none"


def test_enable_vless_encryption_from_off(paths, monkeypatch):
    import vwn.modules.sub as _sub
    monkeypatch.setattr(_sub, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(xray, "rebuild_configs", lambda *a, **k: None)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: None)
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV", vless_encryption=False,
    )
    assert xray.read_vless_encryption()["enabled"] is False
    xray.enable_vless_encryption()
    assert xray.read_vless_encryption()["enabled"] is True


def test_set_reality_mode_restores_security_and_fields(paths):
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    p = paths / "xray" / "xray-reality.json"
    cfg = json.loads(p.read_text(encoding="utf-8"))
    cfg["inbounds"][0]["streamSettings"].pop("security", None)
    p.write_text(json.dumps(cfg), encoding="utf-8")

    xray.set_reality_mode("xhttp", xhttp_mode="auto", restart=False)
    cfg = json.loads(p.read_text(encoding="utf-8"))
    ss = cfg["inbounds"][0]["streamSettings"]
    assert ss["security"] == "reality"
    assert ss["realitySettings"]["target"] == "127.0.0.1:8443"
    assert ss["realitySettings"]["privateKey"] == "PRIV"
    assert ss["network"] == "xhttp"
    assert cfg["inbounds"][0]["settings"]["decryption"] == "none"


def test_set_reality_mode_fails_without_private_key(paths):
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    p = paths / "xray" / "xray-reality.json"
    cfg = json.loads(p.read_text(encoding="utf-8"))
    cfg["inbounds"][0]["streamSettings"].pop("realitySettings", None)
    p.write_text(json.dumps(cfg), encoding="utf-8")
    with pytest.raises(RuntimeError):
        xray.set_reality_mode("tcp", restart=False)


def test_disable_enable_reality_moves_nginx(paths, monkeypatch):
    import vwn.modules.sub as _sub
    monkeypatch.setattr(_sub, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(xray, "_restart_nginx_checked", lambda: None)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: None)
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )

    xray.disable_reality()
    assert not (paths / "xray" / "xray-reality.json").exists()
    assert (paths / "xray" / "xray-reality.json.disabled").exists()
    ng = (paths / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "listen 0.0.0.0:443 ssl" in ng

    xray.enable_reality()
    assert (paths / "xray" / "xray-reality.json").exists()
    ng = (paths / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "listen 127.0.0.1:8443 ssl" in ng


def test_disable_reality_rolls_back_on_nginx_failure(paths, monkeypatch):
    import vwn.modules.sub as _sub
    from vwn.modules.sub import get_disabled_protocols
    monkeypatch.setattr(_sub, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: None)
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    monkeypatch.setattr(xray, "_restart_nginx_checked",
                        lambda: (_ for _ in ()).throw(RuntimeError("nginx")))
    with pytest.raises(RuntimeError):
        xray.disable_reality()
    assert (paths / "xray" / "xray-reality.json").exists()
    assert "reality" not in get_disabled_protocols()


def test_apply_users_skips_disabled_reality(paths, monkeypatch):
    import vwn.modules.users as users
    monkeypatch.setattr(users, "USERS_FILE", str(paths / "users.conf"))
    (paths / "users.conf").write_text("u1|one|t1\n", encoding="utf-8")
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    config.vwn_conf_set("DISABLED_PROTOCOLS", "reality")
    calls = []
    monkeypatch.setattr(users.shell, "run", lambda cmd, *a, **k: calls.append(list(cmd)))
    users.apply_users_to_configs()
    assert not any("xray-reality" in " ".join(c) for c in calls)


def test_rebuild_disabled_reality_keeps_users(paths, monkeypatch):
    import vwn.modules.users as users
    import vwn.modules.sub as _sub
    monkeypatch.setattr(users, "USERS_FILE", str(paths / "users.conf"))
    (paths / "users.conf").write_text("u1|one|t1\nu2|two|t2\n", encoding="utf-8")
    monkeypatch.setattr(_sub, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(xray, "_restart_nginx_checked", lambda: None)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: None)
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    xray.disable_reality()
    xray.rebuild_configs()

    cfg = json.loads((paths / "xray" / "xray-reality.json.disabled").read_text(encoding="utf-8"))
    ids = [c["id"] for c in cfg["inbounds"][0]["settings"]["clients"]]
    assert ids == ["u1", "u2"]


def test_rebuild_respects_disabled_reality(paths, monkeypatch):
    import vwn.modules.sub as _sub
    monkeypatch.setattr(_sub, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(xray, "_restart_nginx_checked", lambda: None)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: None)
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    xray.disable_reality()
    xray.rebuild_configs()

    assert not (paths / "xray" / "xray-reality.json").exists()
    assert (paths / "xray" / "xray-reality.json.disabled").exists()
    ng = (paths / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "listen 0.0.0.0:443 ssl" in ng
    assert not (xd / "config.json").exists()
    assert not (sd / "xray-ws.service").exists()
    assert not (sd / "xray-ws.service.d").exists()
    assert (sd / "xray-grpc.service").exists()
    assert f"run -config {xd / 'grpc.json'}" in (sd / "xray-grpc.service").read_text(encoding="utf-8")
    assert ["systemctl", "stop", "xray-ws"] in calls
    assert ["systemctl", "disable", "xray-ws"] in calls
    assert ["systemctl", "daemon-reload"] in calls
    assert ["systemctl", "enable", "xray-grpc"] in calls
    assert xray.legacy_ws_present() is False
    assert xray.migrate_ws_to_grpc() is False        # идемпотентно


def test_migrate_keeps_disabled_state(paths, monkeypatch):
    calls = _make_legacy(paths, monkeypatch, disabled_ws=True)
    xray.migrate_ws_to_grpc()
    assert config.vwn_conf_get("DISABLED_PROTOCOLS") == "grpc"
    assert ["systemctl", "enable", "xray-grpc"] not in calls   # отключённый не включаем


def test_migrate_keeps_existing_grpc_service(paths, monkeypatch):
    _make_legacy(paths, monkeypatch)
    config.vwn_conf_set("GRPC_SERVICE", "keepme")             # оборванная миграция
    xray.migrate_ws_to_grpc()
    assert config.vwn_conf_get("GRPC_SERVICE") == "keepme"


def test_rebuild_migrates_ws_install(paths, monkeypatch):
    """vwn rebuild на старой установке: gRPC-конфиг, nginx и подписки без WS."""
    _make_legacy(paths, monkeypatch)
    config.vwn_conf_set("SERVER_IP", "1.2.3.4")
    import vwn.modules.sub as _sub
    monkeypatch.setattr(_sub, "rebuild_all_sub_files", lambda *a, **k: 0)
    xray.rebuild_configs()

    svc = config.vwn_conf_get("GRPC_SERVICE")
    gc = json.loads((paths / "xray" / "grpc.json").read_text(encoding="utf-8"))
    assert gc["inbounds"][0]["streamSettings"]["grpcSettings"]["serviceName"] == svc
    assert gc["inbounds"][0]["streamSettings"]["network"] == "grpc"
    assert not (paths / "xray" / "config.json").exists()
    ng = (paths / "xray_loopback.conf").read_text(encoding="utf-8")
    assert f"location ^~ /{svc} {{" in ng
    assert "oldws" not in ng and "Upgrade" not in ng
    assert config.vwn_conf_get("WS_PATH") is None


def test_vless_encryption_reality_none_others_on(paths):
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV", vless_encryption=True,
    )
    dec = config.vwn_conf_get("VLESS_DECRYPTION")
    assert dec and dec != "none"
    for name in ("grpc.json", "xhttp.json", "ws.json"):
        cfg = json.loads((paths / "xray" / name).read_text(encoding="utf-8"))
        assert cfg["inbounds"][0]["settings"]["decryption"] == dec
    rc = json.loads((paths / "xray" / "xray-reality.json").read_text(encoding="utf-8"))
    assert rc["inbounds"][0]["settings"]["decryption"] == "none"


def test_enable_vless_encryption_from_off(paths, monkeypatch):
    import vwn.modules.sub as _sub
    monkeypatch.setattr(_sub, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(xray, "rebuild_configs", lambda *a, **k: None)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: None)
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV", vless_encryption=False,
    )
    assert xray.read_vless_encryption()["enabled"] is False
    xray.enable_vless_encryption()
    assert xray.read_vless_encryption()["enabled"] is True


def test_set_reality_mode_restores_security_and_fields(paths):
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    p = paths / "xray" / "xray-reality.json"
    cfg = json.loads(p.read_text(encoding="utf-8"))
    cfg["inbounds"][0]["streamSettings"].pop("security", None)
    p.write_text(json.dumps(cfg), encoding="utf-8")

    xray.set_reality_mode("xhttp", xhttp_mode="auto", restart=False)
    cfg = json.loads(p.read_text(encoding="utf-8"))
    ss = cfg["inbounds"][0]["streamSettings"]
    assert ss["security"] == "reality"
    assert ss["realitySettings"]["target"] == "127.0.0.1:8443"
    assert ss["realitySettings"]["privateKey"] == "PRIV"
    assert ss["network"] == "xhttp"
    assert cfg["inbounds"][0]["settings"]["decryption"] == "none"


def test_set_reality_mode_fails_without_private_key(paths):
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    p = paths / "xray" / "xray-reality.json"
    cfg = json.loads(p.read_text(encoding="utf-8"))
    cfg["inbounds"][0]["streamSettings"].pop("realitySettings", None)
    p.write_text(json.dumps(cfg), encoding="utf-8")
    with pytest.raises(RuntimeError):
        xray.set_reality_mode("tcp", restart=False)


def test_disable_enable_reality_moves_nginx(paths, monkeypatch):
    import vwn.modules.sub as _sub
    monkeypatch.setattr(_sub, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(xray, "_restart_nginx_checked", lambda: None)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: None)
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )

    xray.disable_reality()
    assert not (paths / "xray" / "xray-reality.json").exists()
    assert (paths / "xray" / "xray-reality.json.disabled").exists()
    ng = (paths / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "listen 0.0.0.0:443 ssl" in ng

    xray.enable_reality()
    assert (paths / "xray" / "xray-reality.json").exists()
    ng = (paths / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "listen 127.0.0.1:8443 ssl" in ng


def test_disable_reality_rolls_back_on_nginx_failure(paths, monkeypatch):
    import vwn.modules.sub as _sub
    from vwn.modules.sub import get_disabled_protocols
    monkeypatch.setattr(_sub, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: None)
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    monkeypatch.setattr(xray, "_restart_nginx_checked",
                        lambda: (_ for _ in ()).throw(RuntimeError("nginx")))
    with pytest.raises(RuntimeError):
        xray.disable_reality()
    assert (paths / "xray" / "xray-reality.json").exists()
    assert "reality" not in get_disabled_protocols()


def test_apply_users_skips_disabled_reality(paths, monkeypatch):
    import vwn.modules.users as users
    monkeypatch.setattr(users, "USERS_FILE", str(paths / "users.conf"))
    (paths / "users.conf").write_text("u1|one|t1\n", encoding="utf-8")
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    config.vwn_conf_set("DISABLED_PROTOCOLS", "reality")
    calls = []
    monkeypatch.setattr(users.shell, "run", lambda cmd, *a, **k: calls.append(list(cmd)))
    users.apply_users_to_configs()
    assert not any("xray-reality" in " ".join(c) for c in calls)


def test_rebuild_disabled_reality_keeps_users(paths, monkeypatch):
    import vwn.modules.users as users
    import vwn.modules.sub as _sub
    monkeypatch.setattr(users, "USERS_FILE", str(paths / "users.conf"))
    (paths / "users.conf").write_text("u1|one|t1\nu2|two|t2\n", encoding="utf-8")
    monkeypatch.setattr(_sub, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(xray, "_restart_nginx_checked", lambda: None)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: None)
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    xray.disable_reality()
    xray.rebuild_configs()

    cfg = json.loads((paths / "xray" / "xray-reality.json.disabled").read_text(encoding="utf-8"))
    ids = [c["id"] for c in cfg["inbounds"][0]["settings"]["clients"]]
    assert ids == ["u1", "u2"]


def test_rebuild_respects_disabled_reality(paths, monkeypatch):
    import vwn.modules.sub as _sub
    monkeypatch.setattr(_sub, "rebuild_all_sub_files", lambda *a, **k: 0)
    monkeypatch.setattr(xray, "_restart_nginx_checked", lambda: None)
    monkeypatch.setattr(xray.shell, "run", lambda *a, **k: None)
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    xray.disable_reality()
    xray.rebuild_configs()

    assert not (paths / "xray" / "xray-reality.json").exists()
    assert (paths / "xray" / "xray-reality.json.disabled").exists()
    ng = (paths / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "listen 0.0.0.0:443 ssl" in ng


def test_nginx_locations_do_not_set_zero_body_buffer():
    from vwn.modules.xray import nginx_grpc_location, nginx_xhttp_location
    for block in (nginx_grpc_location("GunService", 10085),
                  nginx_xhttp_location("/xhttp", 10086)):
        # nginx 1.31.9+ отвергает client_body_buffer_size 0
        assert "client_body_buffer_size" not in block
        assert "client_max_body_size 0;" in block
        assert "grpc_pass grpc://127.0.0.1:" in block


def test_write_json_xray_perms(paths):
    p = paths / "xray" / "grpc.json"
    xray._write_json(str(p), {"a": 1})
    if os.name == "posix":
        assert os.stat(p).st_mode & 0o777 == 0o640
    rp = paths / "xray" / "xray-reality.json"
    xray._write_json(str(rp), {"a": 1})
    if os.name == "posix":
        assert os.stat(rp).st_mode & 0o777 == 0o640


def test_read_json_broken_returns_none(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{not json", encoding="utf-8")
    assert xray._read_json(str(p)) is None


def test_rebuild_preserves_off_relay_outbound(paths, monkeypatch):
    from vwn.modules import relay
    monkeypatch.setattr(relay, "CONFIG", str(paths / "xray" / "relay.json"))
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    with open(relay.CONFIG, "w") as f:
        json.dump({"protocol": "socks", "host": "1.2.3.4", "port": 1080}, f)

    xray.rebuild_configs()

    rc = json.loads((paths / "xray" / "xray-reality.json").read_text(encoding="utf-8"))
    tags = [o["tag"] for o in rc["outbounds"]]
    assert "relay" in tags, "installed OFF relay outbound must survive rebuild"
    assert not [r for r in rc["routing"]["rules"] if r.get("outboundTag") == "relay"]


def test_rebuild_preserves_off_psiphon_outbound(paths, monkeypatch):
    from vwn.modules import psiphon
    bin_path = paths / "psiphon-tunnel-core"
    bin_path.write_text("x", encoding="utf-8")
    monkeypatch.setattr(psiphon, "BIN", str(bin_path))
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )

    xray.rebuild_configs()

    rc = json.loads((paths / "xray" / "xray-reality.json").read_text(encoding="utf-8"))
    tags = [o["tag"] for o in rc["outbounds"]]
    assert "psiphon" in tags, "installed OFF psiphon outbound must survive rebuild"
    assert not [r for r in rc["routing"]["rules"] if r.get("outboundTag") == "psiphon"]


def test_rebuild_preserves_off_tor_outbound(paths, monkeypatch):
    from vwn.modules import tor
    torrc = paths / "torrc"
    torrc.write_text("SocksPort 127.0.0.1:40003\n", encoding="utf-8")
    monkeypatch.setattr(tor, "CONFIG", str(torrc))
    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )

    xray.rebuild_configs()

    rc = json.loads((paths / "xray" / "xray-reality.json").read_text(encoding="utf-8"))
    tags = [o["tag"] for o in rc["outbounds"]]
    assert "tor" in tags, "installed OFF tor outbound must survive rebuild"
    assert not [r for r in rc["routing"]["rules"] if r.get("outboundTag") == "tor"]


def test_xray_backend_write_units_respects_ws_disabled(tmp_path, monkeypatch):
    from vwn.cores.xray_backend import XrayBackend

    xd = tmp_path / "xray"
    xd.mkdir()
    monkeypatch.setattr(config, "XRAY_DIR", str(xd))
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(tmp_path / "systemd"))
    backend = XrayBackend()
    backend.config_dir = str(xd)
    (xd / "ws.json").write_text("{}", encoding="utf-8")

    monkeypatch.setattr("vwn.modules.sub.get_disabled_protocols", lambda: {"ws"})
    names = {os.path.basename(u) for u in backend.write_units()}
    assert "xray-ws.service" not in names
    assert "xray-reality.service" in names

    monkeypatch.setattr("vwn.modules.sub.get_disabled_protocols", lambda: set())
    names = {os.path.basename(u) for u in backend.write_units()}
    assert "xray-ws.service" in names

    (xd / "ws.json").unlink()
    names = {os.path.basename(u) for u in backend.write_units()}
    assert "xray-ws.service" not in names


def test_rebuild_configs_applies_users_without_restart(paths, monkeypatch):
    from vwn.modules import users

    xray.provision_configs(
        "vpn.example.com", "https://www.openstreetmap.org/",
        "microsoft.com:443", private_key="PRIV",
    )
    calls = []
    monkeypatch.setattr(users, "apply_users_to_configs",
                        lambda *a, **k: calls.append((a, k)))

    xray.rebuild_configs()

    assert calls == [((), {"restart": False, "backend": "xray"})]


# ── P1-5: инъекции в nginx/JSON и валидация путей ──────────────────

@pytest.mark.parametrize("bad", ["a b", "a;b", "a\nb", "a/../b", "{x}", "/a b"])
def test_norm_path_rejects_bad(bad):
    with pytest.raises(ValueError):
        xray._norm_path(bad)


def test_norm_path_accepts_valid():
    assert xray._norm_path("v2/api/abc-1_x.y") == "/v2/api/abc-1_x.y"
    assert xray._norm_path("/v2/api/abc/") == "/v2/api/abc"
    assert xray._norm_path("") == "/"


@pytest.mark.parametrize("bad", [
    "https://a.com/x;\nlocation /evil { return 200; }\n",
    "https://a.com/x\n",
    "https://a.com/x y",
    "http://a.com/x",
    "https://a.com/x;",
])
def test_update_stub_url_rejects_injection(paths, bad):
    config.vwn_conf_set("STUB_URL", "https://good.example.com/")
    with pytest.raises(ValueError):
        xray.update_stub_url(bad)
    assert config.vwn_conf_get("STUB_URL") == "https://good.example.com/"


def test_update_xhttp_path_rejects_bad_input(paths):
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    old = config.vwn_conf_get("XHTTP_PATH")
    with pytest.raises(ValueError):
        xray.update_xhttp_path("a b{")
    assert config.vwn_conf_get("XHTTP_PATH") == old


def test_update_xhttp_path_checks_nginx_t(paths, monkeypatch):
    import subprocess
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    import vwn.modules.sub as sub_mod
    monkeypatch.setattr(sub_mod, "rebuild_all_sub_files", lambda *a, **k: 0)
    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append((list(cmd), kw))
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(xray.shell, "run", fake_run)

    xray.update_xhttp_path("/new/path")
    assert config.vwn_conf_get("XHTTP_PATH") == "/new/path"
    ng = (paths / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "location ^~ /new/path {" in ng
    t_calls = [kw for cmd, kw in calls if cmd == ["nginx", "-t"]]
    assert t_calls and t_calls[0].get("check") is True


def test_update_xhttp_path_rolls_back_nginx_on_bad_config(paths, monkeypatch):
    import subprocess
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    old_ng = (paths / "xray_loopback.conf").read_text(encoding="utf-8")
    import vwn.modules.sub as sub_mod
    monkeypatch.setattr(sub_mod, "rebuild_all_sub_files", lambda *a, **k: 0)

    def fake_run(cmd, *a, **kw):
        if list(cmd) == ["nginx", "-t"]:
            if kw.get("check"):
                raise subprocess.CalledProcessError(1, cmd, "", "bad nginx")
            return subprocess.CompletedProcess(cmd, 1, "", "bad nginx")
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(xray.shell, "run", fake_run)

    with pytest.raises(RuntimeError, match="nginx config invalid"):
        xray.update_xhttp_path("/new/path")
    assert (paths / "xray_loopback.conf").read_text(encoding="utf-8") == old_ng


def test_rebuild_regenerates_old_invalid_conf_values(paths, monkeypatch):
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    config.vwn_conf_set("XHTTP_PATH", "bad path;")
    config.vwn_conf_set("WS_PATH", "bad path")
    config.vwn_conf_set("STUB_URL", "https://a.com/x\n")
    config.vwn_conf_set("REALITY_PORT", "garbage")
    config.vwn_conf_set("GRPC_SERVICE", "/bad\n/")
    import vwn.modules.sub as sub_mod
    monkeypatch.setattr(sub_mod, "rebuild_all_sub_files", lambda *a, **k: 0)

    xray.rebuild_configs()

    assert config.vwn_conf_get("XHTTP_PATH").startswith("/v2/api/")
    assert config.vwn_conf_get("WS_PATH").startswith("/v2/api/")
    assert config.vwn_conf_get("STUB_URL") == "https://example.com/"
    assert config.vwn_conf_get("REALITY_PORT") == "443"
    assert config.vwn_conf_get("GRPC_SERVICE") == "grpc"
    ng = (paths / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "proxy_pass https://example.com/" in ng


def test_re_render_nginx_tolerates_old_invalid_conf(paths):
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    config.vwn_conf_set("STUB_URL", "https://a.com/x\n")
    config.vwn_conf_set("XHTTP_PATH", "bad path;")
    config.vwn_conf_set("WS_PATH", "bad ws")
    xray._re_render_nginx()
    ng = (paths / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "proxy_pass https://example.com/" in ng
    assert "location ^~ /xhttp {" in ng
    assert "connection_upgrade" not in ng


# ── P3-3: REALITY_PUBKEY / REALITY_PORT / update_reality_port ──────

def test_provision_with_private_key_derives_pubkey(paths, monkeypatch):
    monkeypatch.setattr(xray, "derive_reality_public", lambda priv: "DERIVED")
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    assert config.vwn_conf_get("REALITY_PUBKEY") == "DERIVED"


def test_provision_with_private_key_fails_without_pubkey(paths, monkeypatch):
    monkeypatch.setattr(xray, "derive_reality_public", lambda priv: None)
    with pytest.raises(RuntimeError, match="REALITY_PUBKEY"):
        xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                               "microsoft.com:443", private_key="PRIV")
    assert config.vwn_conf_get("REALITY_PUBKEY") != "unknown"


def _rp_fake_run(calls, test_rc=0, restart_rc=0):
    import subprocess

    class out:
        pass

    def fake(cmd, *a, **kw):
        calls.append(list(cmd))
        cmd = list(cmd)
        if cmd and cmd[0] == config.XRAY_BIN:
            return subprocess.CompletedProcess(cmd, test_rc, "bad key" if test_rc else "", "")
        if cmd[:2] == ["systemctl", "restart"]:
            return subprocess.CompletedProcess(cmd, restart_rc, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return fake


def _reality_env(paths):
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    bin_path = paths / "xray-bin"
    bin_path.write_text("bin")
    return bin_path


def test_update_reality_port_rejects_reserved_and_busy(paths, monkeypatch):
    bin_path = _reality_env(paths)
    monkeypatch.setattr(config, "XRAY_BIN", str(bin_path))
    with pytest.raises(ValueError):
        xray.update_reality_port(8443)
    monkeypatch.setattr(xray.shell, "port_listening",
                        lambda port, *a, **k: port == 8444)
    with pytest.raises(RuntimeError, match="already in use"):
        xray.update_reality_port(8444)


def test_update_reality_port_rolls_back_on_xray_test_failure(paths, monkeypatch):
    bin_path = _reality_env(paths)
    monkeypatch.setattr(config, "XRAY_BIN", str(bin_path))
    monkeypatch.setattr(xray.shell, "port_listening", lambda *a, **k: False)
    calls = []
    monkeypatch.setattr(xray.shell, "run", _rp_fake_run(calls, test_rc=1))
    monkeypatch.setattr(xray.shell, "service_active", lambda svc: True)

    with pytest.raises(RuntimeError, match="Xray config invalid"):
        xray.update_reality_port(8444)
    assert config.vwn_conf_get("REALITY_PORT") == "443"
    rc = json.loads((paths / "xray" / "xray-reality.json").read_text(encoding="utf-8"))
    assert rc["inbounds"][0]["port"] == 443
    assert ["ufw", "allow", "8444/tcp"] in calls
    assert ["ufw", "delete", "allow", "8444/tcp"] in calls


def test_update_reality_port_rolls_back_on_restart_failure(paths, monkeypatch):
    bin_path = _reality_env(paths)
    monkeypatch.setattr(config, "XRAY_BIN", str(bin_path))
    monkeypatch.setattr(xray.shell, "port_listening", lambda *a, **k: False)
    calls = []
    monkeypatch.setattr(xray.shell, "run", _rp_fake_run(calls, restart_rc=1))
    monkeypatch.setattr(xray.shell, "service_active", lambda svc: False)

    with pytest.raises(RuntimeError, match="не запустился"):
        xray.update_reality_port(8444)
    assert config.vwn_conf_get("REALITY_PORT") == "443"
    rc = json.loads((paths / "xray" / "xray-reality.json").read_text(encoding="utf-8"))
    assert rc["inbounds"][0]["port"] == 443
    assert ["ufw", "delete", "allow", "8444/tcp"] in calls


def test_update_reality_port_success(paths, monkeypatch):
    bin_path = _reality_env(paths)
    monkeypatch.setattr(config, "XRAY_BIN", str(bin_path))
    monkeypatch.setattr(xray.shell, "port_listening", lambda *a, **k: False)
    calls = []
    monkeypatch.setattr(xray.shell, "run", _rp_fake_run(calls))
    monkeypatch.setattr(xray.shell, "service_active", lambda svc: True)
    import vwn.modules.sub as sub_mod
    rebuilt = []
    monkeypatch.setattr(sub_mod, "rebuild_all_sub_files",
                        lambda *a, **k: rebuilt.append(1) or 0)

    xray.update_reality_port(8444)
    assert config.vwn_conf_get("REALITY_PORT") == "8444"
    rc = json.loads((paths / "xray" / "xray-reality.json").read_text(encoding="utf-8"))
    assert rc["inbounds"][0]["port"] == 8444
    assert ["ufw", "allow", "8444/tcp"] in calls
    assert ["ufw", "delete", "allow", "443/tcp"] in calls
    assert rebuilt


# ── P3-5: provision уважает DISABLED_PROTOCOLS для WS ──────────────

def test_provision_ws_disabled_omits_ws_location_and_unit(paths):
    config.vwn_conf_set("DISABLED_PROTOCOLS", "ws")
    xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                           "microsoft.com:443", private_key="PRIV")
    ng = (paths / "xray_loopback.conf").read_text(encoding="utf-8")
    assert "connection_upgrade" not in ng
    assert not (paths / "systemd" / "xray-ws.service").exists()
