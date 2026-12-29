import json

import pytest

from vwn.modules import tunnels


def _cfg(rules):
    return {"routing": {"rules": rules}}


def test_mode_global():
    cfg = _cfg([{"outboundTag": "warp", "port": "0-65535"}])
    assert tunnels.get_tunnel_mode(cfg, "warp") == "Global"


def test_mode_split():
    cfg = _cfg([{"outboundTag": "warp", "domain": ["geosite:ru"]}])
    assert tunnels.get_tunnel_mode(cfg, "warp") == "Split"


def test_mode_off_no_rule():
    cfg = _cfg([{"outboundTag": "warp", "domain": []}])
    assert tunnels.get_tunnel_mode(cfg, "warp") == "OFF"


def test_mode_off_no_matching_tag():
    cfg = _cfg([{"outboundTag": "psiphon", "port": "0-65535"}])
    assert tunnels.get_tunnel_mode(cfg, "warp") == "OFF"


def test_inbound_tag_ignored():
    # правило с inboundTag не относится к глобальному режиму туннеля
    cfg = _cfg([{"outboundTag": "warp", "port": "0-65535", "inboundTag": ["x"]}])
    assert tunnels.get_tunnel_mode(cfg, "warp") == "OFF"


def test_from_file(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps(_cfg([{"outboundTag": "tor", "domain": ["a"]}])), encoding="utf-8")
    assert tunnels.get_tunnel_mode_from_file(str(p), "tor") == "Split"
    assert tunnels.get_tunnel_mode_from_file(str(tmp_path / "missing.json"), "tor") == "OFF"


# ── Warp method-specific tags ──────────────────────────────

@pytest.mark.parametrize("method_tag", ["warp-native", "warp-amnezia", "warp-svc"])
def test_warp_method_tags_global(method_tag):
    cfg = _cfg([{"outboundTag": method_tag, "port": "0-65535"}])
    assert tunnels.get_tunnel_mode(cfg, "warp") == "Global"


@pytest.mark.parametrize("method_tag", ["warp-native", "warp-amnezia", "warp-svc"])
def test_warp_method_tags_split(method_tag):
    cfg = _cfg([{"outboundTag": method_tag, "domain": ["geosite:ru"]}])
    assert tunnels.get_tunnel_mode(cfg, "warp") == "Split"


def test_warp_method_tags_ignore_inbound():
    cfg = _cfg([{"outboundTag": "warp-native", "port": "0-65535", "inboundTag": ["x"]}])
    assert tunnels.get_tunnel_mode(cfg, "warp") == "OFF"


def test_render_status():
    out = tunnels.render_tunnel_status("WARP", "Global", True)
    assert "Global" in out
    assert "WARP" in out


# ── Guard: only one tunnel Global ─────────────────────────────────

def test_global_guard_removes_other_global(monkeypatch, tmp_path):
    from vwn.tui import tunnel_menu
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    cfg = {"routing": {"rules": [
        {"type": "field", "port": "0-65535", "outboundTag": "warp"},
        {"type": "field", "domain": ["geosite:netflix"], "outboundTag": "psiphon"},
    ]}, "outbounds": [{"tag": "psiphon", "protocol": "socks"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)
    with open(tmp_path / "xhttp.json", "w") as f:
        json.dump({"routing": {"rules": []}, "outbounds": []}, f)

    tunnel_menu._switch_tunnel_mode("psiphon", "Global")

    with open(p) as f:
        result = json.load(f)
    rules = result["routing"]["rules"]
    warp_global = [r for r in rules
                   if r.get("outboundTag") == "warp"
                   and r.get("port") == "0-65535"]
    psiphon_global = [r for r in rules
                      if r.get("outboundTag") == "psiphon"
                      and r.get("port") == "0-65535"]
    assert len(psiphon_global) == 1, "psiphon should be Global"
    assert len(warp_global) == 0, "warp Global should be removed"


def test_global_guard_allows_split(monkeypatch, tmp_path):
    """Split mode should not be affected by guard."""
    from vwn.tui import tunnel_menu
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    cfg = {"routing": {"rules": [
        {"type": "field", "port": "0-65535", "outboundTag": "warp"},
    ]}, "outbounds": [{"tag": "psiphon", "protocol": "socks"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)
    with open(tmp_path / "xhttp.json", "w") as f:
        json.dump({"routing": {"rules": []}, "outbounds": []}, f)

    tunnel_menu._switch_tunnel_mode("psiphon", "Split")

    with open(p) as f:
        result = json.load(f)
    rules = result["routing"]["rules"]
    warp_global = [r for r in rules
                   if r.get("outboundTag") == "warp"
                   and r.get("port") == "0-65535"]
    assert len(warp_global) == 1, "warp Global should survive Split switch"


# ── Split fallback: whoer.net when no domains configured ────

def test_switch_split_uses_whoer_net_when_no_domains(monkeypatch, tmp_path):
    from vwn.tui import tunnel_menu
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    cfg = {"routing": {"rules": []},
           "outbounds": [{"tag": "psiphon", "protocol": "socks"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)
    with open(tmp_path / "xhttp.json", "w") as f:
        json.dump({"routing": {"rules": []},
                   "outbounds": [{"tag": "psiphon", "protocol": "socks"}]}, f)

    tunnel_menu._switch_tunnel_mode("psiphon", "Split")

    with open(p) as f:
        result = json.load(f)
    rules = result["routing"]["rules"]
    split_rules = [r for r in rules
                   if r.get("outboundTag") == "psiphon"
                   and r.get("domain")]
    assert len(split_rules) == 1, "should have psiphon Split rule"
    assert split_rules[0]["domain"] == ["domain:whoer.net"]


def test_switch_split_uses_saved_domains(monkeypatch, tmp_path):
    from vwn.tui import tunnel_menu
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    cfg = {"routing": {"rules": []},
           "outbounds": [{"tag": "psiphon", "protocol": "socks"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)
    with open(tmp_path / "xhttp.json", "w") as f:
        json.dump({"routing": {"rules": []},
                   "outbounds": [{"tag": "psiphon", "protocol": "socks"}]}, f)

    from vwn.modules import _domains
    domains_file = tmp_path / "psiphon_domains.txt"
    domains_file.write_text("google.com\nyoutube.com\n", encoding="utf-8")

    tunnel_menu._switch_tunnel_mode("psiphon", "Split")

    with open(p) as f:
        result = json.load(f)
    rules = result["routing"]["rules"]
    split_rules = [r for r in rules
                   if r.get("outboundTag") == "psiphon"
                   and r.get("domain")]
    assert len(split_rules) == 1
    assert split_rules[0]["domain"] == ["domain:google.com", "domain:youtube.com"]


def test_switch_mode_refreshes_active_core(monkeypatch, tmp_path):
    """Смена режима должна доехать до mihomo (refresh), а не только в Xray-JSON."""
    from vwn.tui import tunnel_menu
    from vwn.core import config as vc
    import vwn.cores.refresh as refresh

    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    cfg = {"routing": {"rules": []},
           "outbounds": [{"tag": "psiphon", "protocol": "socks"}]}
    with open(tmp_path / "grpc.json", "w") as f:
        json.dump(cfg, f)

    calls = []
    monkeypatch.setattr(refresh, "after_xray_config_change",
                        lambda: calls.append(True) or True)

    tunnel_menu._switch_tunnel_mode("psiphon", "Global")

    assert calls == [True]


# ── Bug 1: insert_before_catchall не ломает routing порядок ────────

def test_insert_before_catchall_preserves_order():
    """WARP Global rule должен быть ПЕРЕД catch-all, НО ПОСЛЕ dns/block."""
    from vwn.modules.tunnels import insert_before_catchall
    rules = [
        {"type": "field", "ip": ["127.0.0.53"], "outboundTag": "dns-out"},
        {"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block"},
        {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"},
        {"type": "field", "port": "0-65535", "outboundTag": "free"},
    ]
    insert_before_catchall(rules, {"type": "field", "port": "0-65535", "outboundTag": "warp-native"})
    assert rules[0]["outboundTag"] == "dns-out"
    assert rules[1]["outboundTag"] == "block"
    assert rules[2]["outboundTag"] == "block"
    assert rules[3]["outboundTag"] == "warp-native"
    assert rules[4]["outboundTag"] == "free"


def test_insert_before_catchall_no_catchall_appends():
    """Нет catch-all правила — rule добавляется в конец."""
    from vwn.modules.tunnels import insert_before_catchall
    rules = [
        {"type": "field", "ip": ["127.0.0.53"], "outboundTag": "dns-out"},
    ]
    insert_before_catchall(rules, {"type": "field", "port": "0-65535", "outboundTag": "warp-native"})
    assert rules[-1]["outboundTag"] == "warp-native"
    assert len(rules) == 2


def test_insert_before_catchall_skips_tunnel_rules():
    """Tunnel rules (port 0-65535, outboundTag=warp/psiphon) не являются catch-all."""
    from vwn.modules.tunnels import insert_before_catchall
    rules = [
        {"type": "field", "port": "0-65535", "outboundTag": "psiphon"},
        {"type": "field", "port": "0-65535", "outboundTag": "free"},
    ]
    insert_before_catchall(rules, {"type": "field", "port": "0-65535", "outboundTag": "warp-native"})
    assert rules[0]["outboundTag"] == "psiphon"
    assert rules[1]["outboundTag"] == "warp-native"
    assert rules[2]["outboundTag"] == "free"


# ── Bug 4: _domains._apply не удаляет outbound при пустых доменах ──

def test_domains_apply_empty_preserves_outbound(monkeypatch, tmp_path):
    """Удаление всех доменов НЕ должно удалять outbound из конфига."""
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))

    cfg = {"routing": {"rules": [
        {"type": "field", "domain": ["domain:example.com"], "outboundTag": "warp-native"},
    ]}, "outbounds": [{"tag": "warp-native", "protocol": "wireguard"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)

    domains_file = tmp_path / "warp_domains.txt"
    domains_file.write_text("example.com\n", encoding="utf-8")
    _domains.remove_domain("warp", 0, routing_tag="warp-native")

    with open(p) as f:
        result = json.load(f)
    tags = [o["tag"] for o in result["outbounds"]]
    assert "warp-native" in tags, "outbound must survive empty domain list"
    warp_rules = [r for r in result["routing"]["rules"]
                  if r.get("outboundTag") == "warp-native"
                  and "domain" in r]
    assert len(warp_rules) == 0, "Split routing rule should be removed"


def test_add_domain_blocked_in_global(monkeypatch, tmp_path):
    """add_domain() возвращает False и не пишет файл если режим Global."""
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))

    cfg = {"routing": {"rules": [
        {"type": "field", "port": "0-65535", "outboundTag": "warp-native"},
    ]}, "outbounds": [{"tag": "warp-native", "protocol": "wireguard"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)

    ok = _domains.add_domain("warp", "example.com", routing_tag="warp-native")
    assert ok is False, "should reject domain in Global mode"
    assert not (tmp_path / "warp_domains.txt").exists(), "no domain file created"


def test_add_domain_allowed_in_split(monkeypatch, tmp_path):
    """add_domain() работает если нет Global rule (Split или нет правила)."""
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))

    cfg = {"routing": {"rules": [
        {"type": "field", "domain": ["domain:existing.com"], "outboundTag": "warp-native"},
    ]}, "outbounds": [{"tag": "warp-native", "protocol": "wireguard"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)

    ok = _domains.add_domain("warp", "example.com", routing_tag="warp-native")
    assert ok is True, "should allow domain in Split mode"
    assert (tmp_path / "warp_domains.txt").exists()
    assert vc.vwn_conf_get("WARP_TUNNEL_MODE") == "Split"


def test_add_domain_blocked_in_global_psiphon(monkeypatch, tmp_path):
    """Global guard работает для psiphon тега."""
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))

    cfg = {"routing": {"rules": [
        {"type": "field", "port": "0-65535", "outboundTag": "psiphon"},
    ]}, "outbounds": [{"tag": "psiphon", "protocol": "socks"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)

    ok = _domains.add_domain("psiphon", "example.com")
    assert ok is False


def test_add_domain_blocked_in_global_relay(monkeypatch, tmp_path):
    """Global guard работает для relay тега."""
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))

    cfg = {"routing": {"rules": [
        {"type": "field", "port": "0-65535", "outboundTag": "relay"},
    ]}, "outbounds": [{"tag": "relay", "protocol": "socks"}]}
    p = tmp_path / "grpc.json"
    with open(p, "w") as f:
        json.dump(cfg, f)

    ok = _domains.add_domain("relay", "example.com")
    assert ok is False


def test_insert_before_catchall_psiphon_global():
    """Psiphon Global rule вставляется перед catch-all."""
    rules = [
        {"type": "field", "outboundTag": "dns-out", "inboundTag": ["dns-in"]},
        {"type": "field", "port": "0-65535", "outboundTag": "free"},
    ]
    tunnels.insert_before_catchall(rules, {"type": "field", "port": "0-65535", "outboundTag": "psiphon"})
    tags = [r.get("outboundTag") for r in rules]
    assert tags == ["dns-out", "psiphon", "free"]


def test_insert_before_catchall_relay_split():
    """Relay Split rule вставляется перед catch-all."""
    rules = [
        {"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block"},
        {"type": "field", "port": "0-65535", "outboundTag": "free"},
    ]
    tunnels.insert_before_catchall(rules, {"type": "field", "domain": ["domain:example.com"], "outboundTag": "relay"})
    tags = [r.get("outboundTag") for r in rules]
    assert tags == ["block", "relay", "free"]


def test_insert_before_catchall_tor_global():
    """Tor Global rule вставляется перед catch-all."""
    rules = [
        {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"},
        {"type": "field", "port": "0-65535", "outboundTag": "free"},
    ]
    tunnels.insert_before_catchall(rules, {"type": "field", "port": "0-65535", "outboundTag": "tor"})
    tags = [r.get("outboundTag") for r in rules]
    assert tags == ["block", "tor", "free"]


# ── C2/M1/C19: outbound независимо от режима, домены WARP, статус ──

def test_switch_global_without_installed_tunnel_raises(monkeypatch, tmp_path):
    from vwn.tui import tunnel_menu
    from vwn.core import config as vc
    from vwn.modules import psiphon
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(psiphon, "BIN", str(tmp_path / "no-psiphon"))
    cfg = {"routing": {"rules": []}, "outbounds": [{"tag": "free", "protocol": "freedom"}]}
    p = tmp_path / "grpc.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    with pytest.raises(RuntimeError):
        tunnel_menu._switch_tunnel_mode("psiphon", "Global")
    assert json.loads(p.read_text(encoding="utf-8"))["routing"]["rules"] == []


def test_switch_split_warp_uses_warp_domains(monkeypatch, tmp_path):
    from vwn.tui import tunnel_menu
    from vwn.core import config as vc
    from vwn.modules import _domains
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    vc.vwn_conf_set("WARP_METHOD", "native")
    cfg = {"routing": {"rules": [
        {"type": "field", "port": "0-65535", "outboundTag": "free"},
    ]}, "outbounds": [{"tag": "warp-native", "protocol": "wireguard"}]}
    p = tmp_path / "grpc.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    (tmp_path / "warp_domains.txt").write_text("example.com\n", encoding="utf-8")

    tunnel_menu._switch_tunnel_mode("warp", "Split")

    rules = json.loads(p.read_text(encoding="utf-8"))["routing"]["rules"]
    split_rules = [r for r in rules if r.get("outboundTag") == "warp-native" and r.get("domain")]
    assert len(split_rules) == 1
    assert split_rules[0]["domain"] == ["domain:example.com"]


def test_tunnel_mode_current_from_state_for_mihomo(monkeypatch, tmp_path):
    from vwn.core import config as vc, tunnel_state
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(vc, "core_name", lambda: "mihomo")
    tunnel_state.save({
        "outbounds": [{"tag": "tor", "protocol": "socks",
                       "settings": {"address": "127.0.0.1", "port": 40003}}],
        "routing": {"rules": [
            {"type": "field", "port": "0-65535", "outboundTag": "tor"},
        ]},
    })
    assert tunnels.get_tunnel_mode_current("tor") == "Global"


def test_tunnel_mode_current_from_first_existing_config(monkeypatch, tmp_path):
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    cfg = {"routing": {"rules": [
        {"type": "field", "port": "0-65535", "outboundTag": "tor"},
    ]}, "outbounds": []}
    (tmp_path / "xray-reality.json").write_text(json.dumps(cfg), encoding="utf-8")
    assert tunnels.get_tunnel_mode_current("tor") == "Global"


def test_domains_apply_inserts_missing_split_rule(monkeypatch, tmp_path):
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    cfg = {"routing": {"rules": [
        {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"},
        {"type": "field", "port": "0-65535", "outboundTag": "free"},
    ]}, "outbounds": [{"tag": "psiphon", "protocol": "socks",
                       "settings": {"address": "127.0.0.1", "port": 40002}}]}
    p = tmp_path / "grpc.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    assert vc.vwn_conf_get("PSIPHON_TUNNEL_MODE") is None

    assert _domains.add_domain("psiphon", "example.com") is True
    assert vc.vwn_conf_get("PSIPHON_TUNNEL_MODE") == "Split"

    rules = json.loads(p.read_text(encoding="utf-8"))["routing"]["rules"]
    assert rules[-1]["outboundTag"] == "free"
    split = [r for r in rules if r.get("outboundTag") == "psiphon"]
    assert len(split) == 1 and split[0]["domain"] == ["domain:example.com"]


def test_domains_apply_without_outbound_returns_false(monkeypatch, tmp_path):
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    cfg = {"routing": {"rules": [
        {"type": "field", "port": "0-65535", "outboundTag": "free"},
    ]}, "outbounds": []}
    p = tmp_path / "grpc.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")

    assert _domains.add_domain("psiphon", "example.com") is False
    assert not (tmp_path / "psiphon_domains.txt").exists()


def test_remove_domain_without_tunnel_mode_removes_rule_keeps_outbound(
        monkeypatch, tmp_path):
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    cfg = {"routing": {"rules": [
        {"type": "field", "domain": ["domain:example.com"], "outboundTag": "relay"},
        {"type": "field", "port": "0-65535", "outboundTag": "free"},
    ]}, "outbounds": [
        {"tag": "relay", "protocol": "socks"},
        {"tag": "free", "protocol": "freedom"},
    ]}
    p = tmp_path / "grpc.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    (tmp_path / "relay_domains.txt").write_text("example.com\n", encoding="utf-8")
    assert vc.vwn_conf_get("RELAY_TUNNEL_MODE") is None

    _domains.remove_domain("relay", 0)

    result = json.loads(p.read_text(encoding="utf-8"))
    assert any(o["tag"] == "relay" for o in result["outbounds"])
    assert not [r for r in result["routing"]["rules"]
                if r.get("outboundTag") == "relay" and r.get("domain")]
    assert any(r.get("port") == "0-65535" and r.get("outboundTag") == "free"
               for r in result["routing"]["rules"])


def test_add_domain_syncs_active_and_disabled_without_duplicates(
        monkeypatch, tmp_path):
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    cfg = {"routing": {"rules": [
        {"type": "field", "port": "0-65535", "outboundTag": "free"},
    ]}, "outbounds": [
        {"tag": "psiphon", "protocol": "socks"},
        {"tag": "free", "protocol": "freedom"},
    ]}
    (tmp_path / "grpc.json").write_text(json.dumps(cfg), encoding="utf-8")
    (tmp_path / "grpc.json.disabled").write_text(json.dumps(cfg), encoding="utf-8")

    assert _domains.add_domain("psiphon", "example.com") is True
    assert vc.vwn_conf_get("PSIPHON_TUNNEL_MODE") == "Split"
    for name in ("grpc.json", "grpc.json.disabled"):
        rules = json.loads((tmp_path / name).read_text(encoding="utf-8"))["routing"]["rules"]
        split = [r for r in rules if r.get("outboundTag") == "psiphon"]
        assert len(split) == 1
        assert split[0]["domain"] == ["domain:example.com"]


def test_switch_global_restores_installed_relay_outbound(monkeypatch, tmp_path):
    from vwn.tui import tunnel_menu
    from vwn.core import config as vc
    from vwn.modules import relay, sub
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(relay, "CONFIG", str(tmp_path / "relay.json"))
    (tmp_path / "relay.json").write_text(
        json.dumps({"protocol": "socks", "host": "1.2.3.4", "port": 1080}),
        encoding="utf-8")
    cfg = {"routing": {"rules": [
        {"type": "field", "port": "0-65535", "outboundTag": "free"},
    ]}, "outbounds": [{"tag": "free", "protocol": "freedom"}]}
    p = tmp_path / "grpc.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    monkeypatch.setattr(sub, "rebuild_all_sub_files", lambda *a, **k: None)

    tunnel_menu._switch_tunnel_mode("relay", "Global")

    res = json.loads(p.read_text(encoding="utf-8"))
    relay_out = [o for o in res["outbounds"] if o.get("tag") == "relay"]
    assert len(relay_out) == 1
    assert relay_out[0]["settings"] == {"address": "1.2.3.4", "port": 1080}
    assert [r for r in res["routing"]["rules"]
            if r.get("outboundTag") == "relay" and r.get("port") == "0-65535"]


# ── Task 1.6d: конфликты Global/Split ─────────────────────────────

def test_switch_global_clears_other_tunnel_keys_and_rules(monkeypatch, tmp_path):
    from vwn.core import config as vc
    from vwn.cores import refresh
    from vwn.tui import tunnel_menu
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(refresh, "after_xray_config_change", lambda: True)
    monkeypatch.setattr("vwn.modules.sub.rebuild_all_sub_files", lambda *a, **k: 0)
    vc.vwn_conf_set("WARP_METHOD", "native")
    vc.vwn_conf_set("PSIPHON_TUNNEL_MODE", "Split")
    vc.vwn_conf_set("TOR_TUNNEL_MODE", "Global")
    vc.vwn_conf_set("RELAY_TUNNEL_MODE", "Split")
    cfg = {"outbounds": [{"tag": "warp-native"}, {"tag": "psiphon"},
                         {"tag": "tor"}, {"tag": "relay"}, {"tag": "free"}],
           "routing": {"rules": [
               {"type": "field", "domain": ["domain:a.com"], "outboundTag": "psiphon"},
               {"type": "field", "port": "0-65535", "outboundTag": "tor"},
               {"type": "field", "domain": ["domain:b.com"], "outboundTag": "relay"},
               {"type": "field", "port": "0-65535", "outboundTag": "free"},
           ]}}
    p = tmp_path / "grpc.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")

    tunnel_menu._switch_tunnel_mode("warp", "Global")

    assert vc.vwn_conf_get("WARP_TUNNEL_MODE") == "Global"
    assert vc.vwn_conf_get("PSIPHON_TUNNEL_MODE") is None
    assert vc.vwn_conf_get("TOR_TUNNEL_MODE") is None
    assert vc.vwn_conf_get("RELAY_TUNNEL_MODE") is None
    res = json.loads(p.read_text(encoding="utf-8"))
    rules = res["routing"]["rules"]
    assert not any(r.get("outboundTag") in ("psiphon", "tor", "relay")
                   for r in rules)
    assert rules[-1].get("outboundTag") == "free"
    assert rules[-2].get("outboundTag") == "warp-native"


def test_split_inserted_before_foreign_global(monkeypatch, tmp_path):
    from vwn.core import config as vc
    from vwn.cores import refresh
    from vwn.tui import tunnel_menu
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(refresh, "after_xray_config_change", lambda: True)
    monkeypatch.setattr("vwn.modules.sub.rebuild_all_sub_files", lambda *a, **k: 0)
    cfg = {"outbounds": [{"tag": "psiphon"}, {"tag": "free"}],
           "routing": {"rules": [
               {"type": "field", "port": "0-65535", "outboundTag": "warp-native"},
               {"type": "field", "port": "0-65535", "outboundTag": "free"},
           ]}}
    p = tmp_path / "grpc.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    (tmp_path / "psiphon_domains.txt").write_text("example.com\n", encoding="utf-8")

    tunnel_menu._switch_tunnel_mode("psiphon", "Split")

    rules = json.loads(p.read_text(encoding="utf-8"))["routing"]["rules"]
    tags = [r.get("outboundTag") for r in rules]
    split_idx = next(i for i, r in enumerate(rules)
                     if r.get("outboundTag") == "psiphon" and r.get("domain"))
    warp_idx = next(i for i, r in enumerate(rules)
                    if r.get("outboundTag") == "warp-native"
                    and r.get("port") == "0-65535")
    assert split_idx < warp_idx
    # первое совпавшее правило для своего домена ведёт в psiphon
    dom_rule = next(r for r in rules if r.get("outboundTag") == "psiphon")
    assert dom_rule["domain"] == ["domain:example.com"] or dom_rule["domain"] == ["domain:whoer.net"]


def test_reapply_normalizes_multiple_global_priority(monkeypatch, tmp_path):
    from vwn.core import config as vc
    from vwn.cores import refresh
    from vwn.modules import psiphon, relay, tor, warp
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    monkeypatch.setattr(refresh, "after_xray_config_change", lambda: None)
    vc.vwn_conf_set("WARP_TUNNEL_MODE", "Global")
    vc.vwn_conf_set("PSIPHON_TUNNEL_MODE", "Global")
    vc.vwn_conf_set("TOR_TUNNEL_MODE", "Split")
    vc.vwn_conf_set("RELAY_TUNNEL_MODE", "Global")
    cfg = {"outbounds": [{"tag": "warp-native"}, {"tag": "psiphon"},
                         {"tag": "tor"}, {"tag": "relay"}, {"tag": "free"}],
           "routing": {"rules": [
               {"type": "field", "port": "0-65535", "outboundTag": "psiphon"},
               {"type": "field", "port": "0-65535", "outboundTag": "warp-native"},
               {"type": "field", "domain": ["domain:old.com"], "outboundTag": "tor"},
               {"type": "field", "port": "0-65535", "outboundTag": "relay"},
               {"type": "field", "port": "0-65535", "outboundTag": "free"},
           ]}}
    p = tmp_path / "grpc.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    tor_domains = tmp_path / "tor_domains.txt"
    tor_domains.write_text("example.com\n", encoding="utf-8")
    monkeypatch.setattr(tor, "DOMAINS_FILE", str(tor_domains))
    # warp не установлен, но его Global-ключ и правило остаются победителем
    vc.vwn_conf_del("WARP_METHOD")

    warp.reapply_warp()
    psiphon.reapply_routing()
    tor.reapply_routing()
    relay.reapply_routing()

    assert vc.vwn_conf_get("WARP_TUNNEL_MODE") == "Global"
    assert vc.vwn_conf_get("PSIPHON_TUNNEL_MODE") is None
    assert vc.vwn_conf_get("RELAY_TUNNEL_MODE") is None
    assert vc.vwn_conf_get("TOR_TUNNEL_MODE") == "Split"
    rules = json.loads(p.read_text(encoding="utf-8"))["routing"]["rules"]
    globals_ = [(i, r) for i, r in enumerate(rules)
                if r.get("port") == "0-65535"
                and r.get("outboundTag") in ("warp-native", "psiphon",
                                             "tor", "relay")]
    assert [r.get("outboundTag") for _, r in globals_] == ["warp-native"]
    assert not any(r.get("outboundTag") in ("psiphon", "relay") for r in rules)
    tor_split = [(i, r) for i, r in enumerate(rules)
                 if r.get("outboundTag") == "tor" and r.get("domain")]
    assert len(tor_split) == 1
    assert tor_split[0][1]["domain"] == ["domain:example.com"]
    warp_global_idx = globals_[0][0]
    assert tor_split[0][0] < warp_global_idx
    assert rules[-1].get("outboundTag") == "free"


@pytest.mark.parametrize("bad", ["", "bad domain", "a/b", "example.com\n"])
def test_add_domain_validates_domain(monkeypatch, tmp_path, bad):
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    with pytest.raises(ValueError):
        _domains.add_domain("relay", bad)
    assert not (tmp_path / "relay_domains.txt").exists()


def test_remove_last_domain_clears_auto_split_mode(monkeypatch, tmp_path):
    from vwn.modules import _domains
    from vwn.core import config as vc
    monkeypatch.setattr(vc, "XRAY_DIR", str(tmp_path))
    cfg = {"routing": {"rules": [
        {"type": "field", "port": "0-65535", "outboundTag": "free"},
    ]}, "outbounds": [
        {"tag": "psiphon", "protocol": "socks",
         "settings": {"address": "127.0.0.1", "port": 40002}},
        {"tag": "free", "protocol": "freedom"},
    ]}
    p = tmp_path / "grpc.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")

    assert _domains.add_domain("psiphon", "example.com") is True
    assert vc.vwn_conf_get("PSIPHON_TUNNEL_MODE") == "Split"
    _domains.remove_domain("psiphon", 0)
    assert vc.vwn_conf_get("PSIPHON_TUNNEL_MODE") is None
    rules = json.loads(p.read_text(encoding="utf-8"))["routing"]["rules"]
    assert not any(r.get("outboundTag") == "psiphon" for r in rules)
    assert any(r.get("outboundTag") == "free" for r in rules)
