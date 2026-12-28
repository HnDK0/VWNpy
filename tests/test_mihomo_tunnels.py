import json

from vwn.core import config
from vwn.cores import mihomo_tunnels
from vwn.modules import _outbound


def _write_xray(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path / "xray"))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(tmp_path / "mihomo"))
    (tmp_path / "xray").mkdir()
    cfg = {
        "inbounds": [
            {"protocol": "socks", "tag": "socks-warp", "listen": "127.0.0.1", "port": 10808},
        ],
        "outbounds": [
            {"tag": "dns-out", "protocol": "dns"},
            {"tag": "free", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
            {"tag": "warp-svc", "protocol": "socks",
             "settings": {"servers": [{"address": "127.0.0.1", "port": 40000}]}},
            {"tag": "warp-native", "protocol": "wireguard",
             "settings": {"secretKey": "priv", "address": ["172.16.0.2/32"],
                          "peers": [{"publicKey": "pub",
                                     "endpoint": "engage.cloudflareclient.com:2408"}]}},
            {"tag": "relay", "protocol": "vless",
             "settings": {"vnext": [{"address": "example.com", "port": 443,
                                     "users": [{"id": "uuid", "flow": "xtls-rprx-vision",
                                                "encryption": "none"}]}]},
             "streamSettings": {"network": "tcp", "security": "reality",
                                "realitySettings": {"serverName": "cdn.example.com",
                                                    "publicKey": "pbk", "shortId": "sid",
                                                    "fingerprint": "chrome"}}},
            {"tag": "warp-amnezia", "protocol": "freedom",
             "streamSettings": {"sockopt": {"interface": "awg0"}}},
        ],
        "routing": {"rules": [
            {"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block"},
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"},
            {"type": "field", "port": "25, 587", "network": "tcp", "outboundTag": "block"},
            {"type": "field", "inboundTag": ["socks-warp"], "outboundTag": "warp-native"},
            {"type": "field", "domain": ["domain:whoer.net"], "outboundTag": "warp-native"},
            {"type": "field", "domain": ["domain:only-warp.example"],
             "inboundTag": ["socks-warp"], "outboundTag": "warp-native"},
            {"type": "field", "port": "0-65535", "outboundTag": "free"},
        ]},
    }
    (tmp_path / "xray" / "xray-reality.json").write_text(json.dumps(cfg), encoding="utf-8")


def test_translate_proxies(tmp_path, monkeypatch):
    _write_xray(tmp_path, monkeypatch)
    proxies, rules, listeners = mihomo_tunnels.state()
    names = {p["name"] for p in proxies}
    assert names == {"warp-svc", "warp-native", "relay", "warp-amnezia"}
    by_name = {p["name"]: p for p in proxies}
    assert by_name["warp-svc"]["type"] == "socks5"
    assert by_name["warp-native"]["type"] == "wireguard"
    assert by_name["warp-native"]["server"] == "engage.cloudflareclient.com"
    assert by_name["warp-native"]["port"] == 2408
    assert by_name["relay"]["type"] == "vless"
    assert by_name["relay"]["flow"] == "xtls-rprx-vision"
    assert by_name["relay"]["reality-opts"]["public-key"] == "pbk"
    assert by_name["warp-amnezia"]["type"] == "direct"
    assert by_name["warp-amnezia"]["interface-name"] == "awg0"
    assert [l["name"] for l in listeners] == ["socks-warp"]


def test_freedom_before_socks_still_resolves_dialer(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path / "xray"))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(tmp_path / "mihomo"))
    (tmp_path / "xray").mkdir()
    cfg = {"outbounds": [
        {"tag": "warp-amnezia", "protocol": "freedom",
         "settings": {"sockopt": {"dialerProxy": "warp-svc"}}},
        {"tag": "warp-svc", "protocol": "socks",
         "settings": {"servers": [{"address": "127.0.0.1", "port": 40000}]}},
    ]}
    (tmp_path / "xray" / "xray-reality.json").write_text(
        json.dumps(cfg), encoding="utf-8")
    by_name = {p["name"]: p for p in mihomo_tunnels.proxies()}
    assert by_name["warp-amnezia"]["type"] == "socks5"
    assert by_name["warp-amnezia"]["port"] == 40000


def test_translate_rules(tmp_path, monkeypatch):
    _write_xray(tmp_path, monkeypatch)
    _, rules, _ = mihomo_tunnels.state()
    assert "GEOSITE,category-ads-all,REJECT" in rules
    assert "GEOIP,LAN,REJECT,no-resolve" in rules
    assert ("AND,((NETWORK,tcp),(OR,((DST-PORT,25),(DST-PORT,587)))),"
            "REJECT") in rules
    assert "IN-NAME,socks-warp,warp-native" in rules
    assert "DOMAIN-SUFFIX,whoer.net,warp-native" in rules
    assert ("AND,((DOMAIN-SUFFIX,only-warp.example),(IN-NAME,socks-warp)),"
            "warp-native") in rules
    assert rules[-1] == "MATCH,DIRECT"


def test_global_tunnel_rule_wins_over_catchall(tmp_path, monkeypatch):
    """Global-туннель должен остаться единственным MATCH, а не затереться DIRECT."""
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path / "xray"))
    (tmp_path / "xray").mkdir()
    cfg = {
        "outbounds": [
            {"tag": "free", "protocol": "freedom"},
            {"tag": "psiphon", "protocol": "socks",
             "settings": {"servers": [{"address": "127.0.0.1", "port": 40002}]}},
        ],
        "routing": {"rules": [
            {"type": "field", "domain": ["geosite:category-ads-all"],
             "outboundTag": "block"},
            {"type": "field", "port": "0-65535", "outboundTag": "psiphon"},
            {"type": "field", "port": "0-65535", "outboundTag": "free"},
        ]},
    }
    (tmp_path / "xray").mkdir(exist_ok=True)
    for name in config.XRAY_CONFIG_FILES:
        (tmp_path / "xray" / name).write_text(json.dumps(cfg), encoding="utf-8")

    _, rules, _ = mihomo_tunnels.state()

    assert [r for r in rules if r.startswith("MATCH,")] == ["MATCH,psiphon"]
    assert rules[-1] == "MATCH,psiphon"


def test_tunnel_state_syncs_from_xray_configs(tmp_path, monkeypatch):
    from vwn.core import tunnel_state

    _write_xray(tmp_path, monkeypatch)
    tunnel_state.sync()
    data = json.loads(config.vwn_conf_get("TUNNELS_STATE"))
    tags = {o.get("tag") for o in data["outbounds"]}
    assert "warp-native" in tags
    assert any(r.get("outboundTag") == "warp-native"
               for r in data["routing"]["rules"])


def test_state_file_created_for_mihomo(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path / "xray"))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(tmp_path / "mihomo"))
    monkeypatch.setattr(config, "core_name", lambda: "mihomo")
    paths = _outbound._paths()
    assert len(paths) == 1
    assert paths[0] == str(tmp_path / "xray" / "vwn-tunnels.json")


def test_mihomo_sync_keeps_state_and_new_process_reads_conf(tmp_path, monkeypatch):
    from vwn.core import tunnel_state

    monkeypatch.setattr(config, "core_name", lambda: "mihomo")
    data = {
        "outbounds": [{"tag": "tor", "protocol": "socks",
                       "settings": {"address": "127.0.0.1", "port": 40003}}],
        "routing": {"rules": []},
    }
    tunnel_state.save(data)
    tunnel_state.sync()
    assert [o["tag"] for o in tunnel_state.load()["outbounds"]] == ["tor"]

    # Новый процесс: runtime не должен перезаписывать TUNNELS_STATE.
    runtime = tunnel_state.runtime_file()
    with open(runtime, "w", encoding="utf-8") as fh:
        fh.write('{"outbounds": [], "routing": {"rules": []}}')
    monkeypatch.setattr(tunnel_state, "_runtime_file", None)
    monkeypatch.setattr(tunnel_state, "_runtime_sig", None)
    tunnel_state.sync()
    assert [o["tag"] for o in tunnel_state.load()["outbounds"]] == ["tor"]


def test_mihomo_add_outbound_and_apply_change_keep_state(tmp_path, monkeypatch):
    from vwn.core import tunnel_state
    from vwn.cores import refresh

    monkeypatch.setattr(config, "core_name", lambda: "mihomo")
    monkeypatch.setattr(refresh, "refresh_if_mihomo", lambda: True)
    _outbound.add_outbound("tor", "socks", 40003)
    refresh.apply_tunnel_change()
    tags = [o.get("tag") for o in tunnel_state.load()["outbounds"]]
    assert "tor" in tags
    with open(tunnel_state.runtime_file(), encoding="utf-8") as fh:
        rt = json.load(fh)
    assert "tor" in [o.get("tag") for o in rt["outbounds"]]


def test_xray_configs_take_priority_over_stale_state(tmp_path, monkeypatch):
    from vwn.core import tunnel_state

    monkeypatch.setattr(config, "core_name", lambda: "xray")
    tunnel_state.save({
        "outbounds": [{"tag": "tor", "protocol": "socks",
                       "settings": {"address": "127.0.0.1", "port": 40003}}],
        "routing": {"rules": []},
    })
    cfg = {"outbounds": [{"tag": "warp-svc", "protocol": "socks",
                          "settings": {"address": "127.0.0.1", "port": 40000}}]}
    (tmp_path / "xray").mkdir(exist_ok=True)
    (tmp_path / "xray" / "xray-reality.json").write_text(
        json.dumps(cfg), encoding="utf-8")
    assert {p["name"] for p in mihomo_tunnels.proxies()} == {"warp-svc"}


def test_mihomo_ignores_stale_xray_configs(tmp_path, monkeypatch):
    from vwn.core import tunnel_state

    monkeypatch.setattr(config, "core_name", lambda: "mihomo")
    tunnel_state.save({
        "outbounds": [{"tag": "tor", "protocol": "socks",
                       "settings": {"address": "127.0.0.1", "port": 40003}}],
        "routing": {"rules": []},
    })
    cfg = {"outbounds": [{"tag": "warp-svc", "protocol": "socks",
                          "settings": {"address": "127.0.0.1", "port": 40000}}]}
    (tmp_path / "xray").mkdir(exist_ok=True)
    (tmp_path / "xray" / "xray-reality.json").write_text(
        json.dumps(cfg), encoding="utf-8")
    assert {p["name"] for p in mihomo_tunnels.proxies()} == {"tor"}


def test_from_xray_configs_deduplicates_outbounds_and_rules(tmp_path, monkeypatch):
    from vwn.core import tunnel_state

    monkeypatch.setattr(config, "core_name", lambda: "xray")
    cfg = {
        "outbounds": [
            {"tag": "free", "protocol": "freedom"},
            {"tag": "warp-svc", "protocol": "socks",
             "settings": {"address": "127.0.0.1", "port": 40000}},
        ],
        "routing": {"rules": [
            {"type": "field", "port": "0-65535", "outboundTag": "free"},
        ]},
    }
    (tmp_path / "xray").mkdir(exist_ok=True)
    for name in config.XRAY_CONFIG_FILES:
        (tmp_path / "xray" / name).write_text(json.dumps(cfg), encoding="utf-8")
    tunnel_state.sync()
    data = tunnel_state.load()
    assert [o["tag"] for o in data["outbounds"]] == ["free", "warp-svc"]
    assert len(data["routing"]["rules"]) == 1


def test_broken_xray_json_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "core_name", lambda: "xray")
    (tmp_path / "xray").mkdir(exist_ok=True)
    (tmp_path / "xray" / "xray-reality.json").write_text("{bad", encoding="utf-8")
    msgs = []
    class Err:
        def print(self, *a, **k):
            msgs.append(" ".join(str(x) for x in a))
    monkeypatch.setattr(mihomo_tunnels, "_err", Err())
    assert mihomo_tunnels.proxies() == []
    assert any("битый" in m for m in msgs)


def test_socks_proxy_supports_flat_settings_and_no_udp(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "core_name", lambda: "xray")
    cfg = {"outbounds": [{"tag": "tor", "protocol": "socks",
                          "settings": {"address": "127.0.0.1", "port": 40003}}],
           "routing": {"rules": []}}
    (tmp_path / "xray").mkdir(exist_ok=True)
    (tmp_path / "xray" / "xray-reality.json").write_text(json.dumps(cfg), encoding="utf-8")
    proxies = mihomo_tunnels.proxies()
    assert proxies[0]["name"] == "tor"
    assert proxies[0]["server"] == "127.0.0.1"
    assert proxies[0]["port"] == 40003
    assert not proxies[0].get("udp")


def test_rules_warn_about_unknown_proxy(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "core_name", lambda: "xray")
    cfg = {"outbounds": [{"tag": "free", "protocol": "freedom"}],
           "routing": {"rules": [
               {"type": "field", "port": "0-65535", "outboundTag": "missing"},
               {"type": "field", "port": "0-65535", "outboundTag": "free"},
           ]}}
    (tmp_path / "xray").mkdir(exist_ok=True)
    (tmp_path / "xray" / "xray-reality.json").write_text(json.dumps(cfg), encoding="utf-8")
    msgs = []
    class Err:
        def print(self, *a, **k):
            msgs.append(" ".join(str(x) for x in a))
    monkeypatch.setattr(mihomo_tunnels, "_err", Err())
    rules = mihomo_tunnels.rules(set())
    assert "MATCH,DIRECT" in rules
    assert any("missing" in m for m in msgs)


def test_listeners_collect_from_all_configs_and_disabled(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "core_name", lambda: "xray")
    d = tmp_path / "xray"
    d.mkdir(exist_ok=True)
    (d / "grpc.json").write_text(json.dumps({"inbounds": []}), encoding="utf-8")
    (d / "xray-reality.json.disabled").write_text(json.dumps({
        "inbounds": [{"protocol": "socks", "tag": "socks-warp",
                      "listen": "127.0.0.1", "port": 10808}]
    }), encoding="utf-8")
    assert [l["name"] for l in mihomo_tunnels.listeners()] == ["socks-warp"]


def test_translate_flat_vless_vmess_and_trojan(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "core_name", lambda: "xray")
    cfg = {"outbounds": [
        {"tag": "relay", "protocol": "vless",
         "settings": {"address": "vless.example", "port": 443, "id": "u1",
                      "encryption": "none", "flow": "xtls-rprx-vision"},
         "streamSettings": {"network": "tcp", "security": "tls",
                            "tlsSettings": {"serverName": "vless.example"}}},
        {"tag": "vmess", "protocol": "vmess",
         "settings": {"address": "vmess.example", "port": 443, "id": "u2",
                      "security": "auto"},
         "streamSettings": {"network": "ws", "security": "tls",
                            "wsSettings": {"path": "/w",
                                           "headers": {"Host": "h"}}}},
        {"tag": "t-flat", "protocol": "trojan",
         "settings": {"address": "t.example", "port": 443, "password": "pw"},
         "streamSettings": {"network": "tcp", "security": "tls",
                            "tlsSettings": {"serverName": "t.example"}}},
        {"tag": "t-servers", "protocol": "trojan",
         "settings": {"servers": [{"address": "t2.example", "port": 8443,
                                   "password": "pw2"}]},
         "streamSettings": {"network": "tcp", "security": "tls",
                            "tlsSettings": {"serverName": "t2.example"}}},
    ], "routing": {"rules": []}}
    (tmp_path / "xray").mkdir(exist_ok=True)
    (tmp_path / "xray" / "xray-reality.json").write_text(
        json.dumps(cfg), encoding="utf-8")
    by_name = {p["name"]: p for p in mihomo_tunnels.proxies()}
    assert by_name["relay"]["type"] == "vless"
    assert by_name["relay"]["server"] == "vless.example"
    assert by_name["relay"]["uuid"] == "u1"
    assert by_name["relay"]["flow"] == "xtls-rprx-vision"
    assert by_name["vmess"]["type"] == "vmess"
    assert by_name["vmess"]["server"] == "vmess.example"
    assert by_name["vmess"]["network"] == "ws"
    assert by_name["t-flat"]["type"] == "trojan"
    assert by_name["t-flat"]["server"] == "t.example"
    assert by_name["t-flat"]["password"] == "pw"
    assert by_name["t-flat"]["servername"] == "t.example"
    assert by_name["t-servers"]["server"] == "t2.example"
    assert by_name["t-servers"]["port"] == 8443
    assert by_name["t-servers"]["password"] == "pw2"


def test_socks_proxy_keeps_credentials(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "core_name", lambda: "xray")
    cfg = {"outbounds": [
        {"tag": "s-flat", "protocol": "socks",
         "settings": {"address": "1.2.3.4", "port": 1080,
                      "user": "u", "pass": "p"}},
        {"tag": "s-legacy", "protocol": "socks",
         "settings": {"servers": [{"address": "1.2.3.5", "port": 1081,
                                   "users": [{"user": "u2", "pass": "p2"}]}]}},
    ], "routing": {"rules": []}}
    (tmp_path / "xray").mkdir(exist_ok=True)
    (tmp_path / "xray" / "xray-reality.json").write_text(
        json.dumps(cfg), encoding="utf-8")
    by_name = {p["name"]: p for p in mihomo_tunnels.proxies()}
    assert by_name["s-flat"]["username"] == "u"
    assert by_name["s-flat"]["password"] == "p"
    assert by_name["s-legacy"]["username"] == "u2"
    assert by_name["s-legacy"]["password"] == "p2"
