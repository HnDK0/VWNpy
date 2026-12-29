import logging
import subprocess

import pytest

from vwn.core import config
from vwn.cores import switch


class FakeBackend:
    def __init__(self, name, services, rebuild_error=None):
        self.name = name
        self.services = tuple(services)
        self.rebuilt = []
        self.rebuild_error = rebuild_error

    def available(self):
        return True

    def rebuild(self, refresh_ip=False):
        if self.rebuild_error is not None:
            raise self.rebuild_error
        self.rebuilt.append(refresh_ip)

    def write_units(self, include_ws=None):
        return []

    def install(self, version=None):
        pass


def _setup(monkeypatch, old, new, *, service_active=None, port_listening=None):
    values = {"CORE": old.name}
    events = []
    calls = []
    backends = {old.name: old, new.name: new}
    clock = {"t": 0.0}

    def monotonic():
        return clock["t"]

    def sleep(d):
        clock["t"] += d

    def get_core(name=None):
        return backends[name or values["CORE"]]

    def conf_get(key):
        return values.get(key)

    def conf_set(key, value):
        values[key] = value
        events.append(("conf", key, value))

    def conf_del(key):
        values.pop(key, None)
        events.append(("conf_del", key))

    def run(cmd, *a, **k):
        events.append(tuple(cmd))
        calls.append((list(cmd), dict(k)))
        return None

    if service_active is None:
        service_active = lambda svc: True
    if port_listening is None:
        port_listening = lambda port, *a, **k: any(
            e[:2] == ("systemctl", "start") for e in events)

    monkeypatch.setattr(switch.registry, "get_core", get_core)
    monkeypatch.setattr(switch.config, "core_name", lambda: values["CORE"])
    monkeypatch.setattr(switch.config, "vwn_conf_get", conf_get)
    monkeypatch.setattr(switch.config, "vwn_conf_set", conf_set)
    monkeypatch.setattr(switch.config, "vwn_conf_del", conf_del)
    monkeypatch.setattr(switch.keystore, "migrate_from_xray_configs", lambda: None)
    monkeypatch.setattr(switch.keystore, "repair_reality_pubkey", lambda: None)
    monkeypatch.setattr(switch, "_backup_core", lambda old: None)
    monkeypatch.setattr(switch, "ensure_guard_unit", lambda: None)
    monkeypatch.setattr(switch.time, "monotonic", monotonic)
    monkeypatch.setattr(switch.time, "sleep", sleep)
    monkeypatch.setattr(switch.shell, "run", run)
    monkeypatch.setattr(switch.shell, "service_active", service_active)
    monkeypatch.setattr(switch.shell, "port_listening", port_listening)
    return {"values": values, "events": events, "calls": calls, "clock": clock}


def test_switch_commits_after_health_gate_and_batches(monkeypatch):
    old = FakeBackend("xray", ("xray-reality", "xray-grpc"))
    new = FakeBackend("mihomo", ("mihomo-reality",))
    env = _setup(monkeypatch, old, new)
    seen = {}

    def rebuild(refresh_ip=False):
        seen["core_during_rebuild"] = env["values"]["CORE"]
        new.rebuilt.append(refresh_ip)

    monkeypatch.setattr(new, "rebuild", rebuild)

    switch.switch_to("mihomo")

    events = env["events"]
    calls = env["calls"]
    assert seen["core_during_rebuild"] == "mihomo"
    assert env["values"]["CORE"] == "mihomo"
    assert "CORE_SWITCH_PENDING" not in env["values"]
    assert "CORE_SWITCH_FROM" not in env["values"]
    assert "CORE_SWITCH_STAGE" not in env["values"]
    assert new.rebuilt == [False]
    assert ("systemctl", "daemon-reload") in events
    assert ("systemctl", "stop", "xray-reality", "xray-grpc",
            "mihomo-reality") in events
    assert ("systemctl", "restart", "nginx") in events
    assert ("systemctl", "start", "mihomo-reality") in events
    assert ("systemctl", "enable", "mihomo-reality") in events
    assert ("systemctl", "disable", "xray-reality", "xray-grpc") in events
    nginx_t = [i for i, (cmd, _) in enumerate(calls) if cmd == ["nginx", "-t"]]
    assert nginx_t
    assert calls[nginx_t[0]][1]["check"] is True
    # порядок: старт target → enable target → stage → disable old → CORE=target
    i_nginx_t = events.index(("nginx", "-t"))
    i_nginx_restart = events.index(("systemctl", "restart", "nginx"))
    i_start = events.index(("systemctl", "start", "mihomo-reality"))
    i_enable = events.index(("systemctl", "enable", "mihomo-reality"))
    i_stage = events.index(("conf", "CORE_SWITCH_STAGE", "started"))
    i_disable = events.index(("systemctl", "disable", "xray-reality", "xray-grpc"))
    i_core = events.index(("conf", "CORE", "mihomo"), i_disable)
    i_clear = events.index(("conf_del", "CORE_SWITCH_PENDING"))
    assert i_nginx_t < i_nginx_restart < i_start
    assert i_start < i_enable < i_stage < i_disable < i_core < i_clear
    # старый core в успешном пути не перезапускается
    assert ("systemctl", "start", "xray-reality") not in events


def test_switch_rolls_back_when_target_service_fails(monkeypatch):
    old = FakeBackend("xray", ("xray-reality",))
    new = FakeBackend("mihomo", ("mihomo-reality",))
    env = _setup(monkeypatch, old, new, service_active=lambda svc: False)

    with pytest.raises(RuntimeError, match="откат"):
        switch.switch_to("mihomo")

    events = env["events"]
    assert env["values"]["CORE"] == "xray"
    assert old.rebuilt == [False]
    assert ("systemctl", "start", "xray-reality") in events
    assert ("systemctl", "disable", "mihomo-reality") in events
    assert ("systemctl", "enable", "mihomo-reality") not in events
    assert "CORE_SWITCH_PENDING" not in env["values"]
    assert "CORE_SWITCH_STAGE" not in env["values"]


def test_switch_stops_stale_target_services_and_waits_for_ports(monkeypatch):
    old = FakeBackend("xray", ("xray-reality", "xray-grpc"))
    new = FakeBackend("mihomo", ("mihomo-reality", "mihomo-grpc"))
    probes = []
    events = []

    def port_listening(port, *a, **k):
        probes.append(port)
        if any(e[:2] == ("systemctl", "start") for e in events):
            return True
        return len(probes) == 1

    env = _setup(monkeypatch, old, new, port_listening=port_listening)
    events = env["events"]

    switch.switch_to("mihomo")

    assert ("systemctl", "stop", "xray-reality", "xray-grpc",
            "mihomo-reality", "mihomo-grpc") in events
    assert probes
    assert env["events"].index(("systemctl", "start", "mihomo-reality")) > \
        env["events"].index(("systemctl", "restart", "nginx"))


def test_switch_restores_old_when_ports_stay_busy(monkeypatch):
    old = FakeBackend("xray", ("xray-reality",))
    new = FakeBackend("mihomo", ("mihomo-reality",))
    env = _setup(monkeypatch, old, new)
    monkeypatch.setattr(switch, "_wait_ports_free", lambda services: [443])

    with pytest.raises(RuntimeError, match="Порты не освободились"):
        switch.switch_to("mihomo")

    events = env["events"]
    assert env["values"]["CORE"] == "xray"
    assert ("systemctl", "start", "mihomo-reality") not in events
    assert ("systemctl", "disable", "mihomo-reality") in events
    assert ("systemctl", "start", "xray-reality") in events
    assert "CORE_SWITCH_PENDING" not in env["values"]


def test_switch_restores_old_when_units_fail(monkeypatch):
    old = FakeBackend("xray", ("xray-reality",))
    new = FakeBackend("mihomo", ("mihomo-reality",))

    def fail_units(include_ws=None):
        raise OSError("read-only /etc/systemd/system")

    env = _setup(monkeypatch, old, new)
    monkeypatch.setattr(new, "write_units", fail_units)

    with pytest.raises(OSError):
        switch.switch_to("mihomo")

    events = env["events"]
    assert env["values"]["CORE"] == "xray"
    assert old.rebuilt == [False]
    assert ("systemctl", "disable", "mihomo-reality") in events
    assert not any(e[:2] == ("systemctl", "start") and e[2] == "mihomo-reality"
                   for e in events)
    assert "CORE_SWITCH_PENDING" not in env["values"]


def test_switch_exception_mid_phase_rolls_back_with_disable(monkeypatch):
    old = FakeBackend("xray", ("xray-reality",))
    new = FakeBackend("mihomo", ("mihomo-reality", "mihomo-grpc"))
    env = _setup(monkeypatch, old, new)

    def boom(services):
        raise RuntimeError("boom mid phase")

    monkeypatch.setattr(switch, "_wait_ports_free", boom)

    with pytest.raises(RuntimeError, match="boom mid phase"):
        switch.switch_to("mihomo")

    events = env["events"]
    assert env["values"]["CORE"] == "xray"
    assert old.rebuilt == [False]
    assert ("systemctl", "stop", "mihomo-reality", "mihomo-grpc") in events
    assert ("systemctl", "disable", "mihomo-reality", "mihomo-grpc") in events
    assert ("systemctl", "start", "xray-reality") in events
    assert "CORE_SWITCH_PENDING" not in env["values"]


def test_switch_nginx_t_failure_rolls_back_and_restores_conf(tmp_path, monkeypatch):
    old = FakeBackend("xray", ("xray-reality",))
    new = FakeBackend("mihomo", ("mihomo-reality",))
    conf = tmp_path / "xray.conf"
    conf.write_text("old-nginx-conf", encoding="utf-8")
    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF", str(conf))

    def write_units(include_ws=None):
        conf.write_text("broken-nginx-conf", encoding="utf-8")
        return []

    new.write_units = write_units
    env = _setup(monkeypatch, old, new)
    base_run = switch.shell.run
    remaining = {"fail": 1}

    def run(cmd, *a, **k):
        result = base_run(cmd, *a, **k)
        if list(cmd) == ["nginx", "-t"] and remaining["fail"]:
            remaining["fail"] -= 1
            raise subprocess.CalledProcessError(1, cmd, stderr="bad nginx")
        return result

    monkeypatch.setattr(switch.shell, "run", run)

    with pytest.raises(RuntimeError, match="nginx -t"):
        switch.switch_to("mihomo")

    assert conf.read_text(encoding="utf-8") == "old-nginx-conf"
    assert env["values"]["CORE"] == "xray"
    assert old.rebuilt == [False]
    assert ("systemctl", "disable", "mihomo-reality") in env["events"]
    assert "CORE_SWITCH_PENDING" not in env["values"]


def test_switch_propagates_old_rebuild_error(monkeypatch):
    old = FakeBackend("xray", ("xray-reality",),
                      rebuild_error=RuntimeError("old rebuild boom"))
    new = FakeBackend("mihomo", ("mihomo-reality",))
    env = _setup(monkeypatch, old, new)
    monkeypatch.setattr(switch, "_wait_ports_free", lambda services: [443])

    with pytest.raises(RuntimeError, match="old rebuild boom"):
        switch.switch_to("mihomo")

    assert ("systemctl", "disable", "mihomo-reality") in env["events"]
    # откат не удался — PENDING сохраняется, чтобы recover повторил его позже
    assert env["values"].get("CORE_SWITCH_PENDING") == "mihomo"


def test_recover_pending_stage_started_target_active_completes(monkeypatch):
    old = FakeBackend("xray", ("xray-reality", "xray-grpc"))
    new = FakeBackend("mihomo", ("mihomo-reality", "mihomo-grpc"))
    env = _setup(monkeypatch, old, new,
                 service_active=lambda svc: svc.startswith("mihomo-"))
    env["values"].update({
        "CORE_SWITCH_PENDING": "mihomo",
        "CORE_SWITCH_FROM": "xray",
        "CORE_SWITCH_STAGE": "started",
    })

    switch.recover_pending()

    events = env["events"]
    assert env["values"]["CORE"] == "mihomo"
    assert old.rebuilt == []
    assert ("systemctl", "stop", "xray-reality", "xray-grpc") in events
    assert ("systemctl", "disable", "xray-reality", "xray-grpc") in events
    assert not any(e[:2] == ("systemctl", "start") for e in events)
    assert "CORE_SWITCH_PENDING" not in env["values"]
    assert "CORE_SWITCH_FROM" not in env["values"]
    assert "CORE_SWITCH_STAGE" not in env["values"]


def test_recover_pending_stage_started_inactive_rolls_back(monkeypatch):
    old = FakeBackend("xray", ("xray-reality",))
    new = FakeBackend("mihomo", ("mihomo-reality",))
    env = _setup(monkeypatch, old, new, service_active=lambda svc: False)
    env["values"].update({
        "CORE_SWITCH_PENDING": "mihomo",
        "CORE_SWITCH_FROM": "xray",
        "CORE_SWITCH_STAGE": "started",
    })

    switch.recover_pending()

    events = env["events"]
    assert env["values"]["CORE"] == "xray"
    assert old.rebuilt == [False]
    assert ("systemctl", "disable", "mihomo-reality") in events
    assert ("systemctl", "start", "xray-reality") in events
    assert "CORE_SWITCH_PENDING" not in env["values"]
    assert "CORE_SWITCH_STAGE" not in env["values"]


def test_recover_pending_without_stage_rolls_back_even_if_active(monkeypatch):
    old = FakeBackend("xray", ("xray-reality",))
    new = FakeBackend("mihomo", ("mihomo-reality", "mihomo-grpc"))
    env = _setup(monkeypatch, old, new,
                 service_active=lambda svc: svc == "mihomo-reality")
    env["values"].update({
        "CORE": "mihomo",
        "CORE_SWITCH_PENDING": "mihomo",
        "CORE_SWITCH_FROM": "xray",
    })

    switch.recover_pending()

    assert env["values"]["CORE"] == "xray"
    assert old.rebuilt == [False]
    assert ("systemctl", "disable", "mihomo-reality", "mihomo-grpc") in env["events"]
    assert "CORE_SWITCH_PENDING" not in env["values"]


def test_recover_pending_stage_started_partial_active_rolls_back(monkeypatch):
    old = FakeBackend("xray", ("xray-reality",))
    new = FakeBackend("mihomo", ("mihomo-reality", "mihomo-grpc"))
    env = _setup(monkeypatch, old, new,
                 service_active=lambda svc: svc == "mihomo-reality")
    env["values"].update({
        "CORE_SWITCH_PENDING": "mihomo",
        "CORE_SWITCH_FROM": "xray",
        "CORE_SWITCH_STAGE": "started",
    })

    switch.recover_pending()

    assert env["values"]["CORE"] == "xray"
    assert old.rebuilt == [False]
    assert "CORE_SWITCH_PENDING" not in env["values"]


def test_recover_pending_noop_without_marker(monkeypatch):
    old = FakeBackend("xray", ("xray-reality",))
    new = FakeBackend("mihomo", ("mihomo-reality",))
    env = _setup(monkeypatch, old, new)

    switch.recover_pending()

    assert env["events"] == []
    assert old.rebuilt == []
    assert env["values"]["CORE"] == "xray"


def test_same_core_switch_rebuilds_reloads_nginx_and_restarts(monkeypatch):
    old = FakeBackend("xray", ("xray-reality",))
    new = FakeBackend("mihomo", ("mihomo-reality",))
    env = _setup(monkeypatch, old, new)
    restarts = []
    monkeypatch.setattr("vwn.cores.refresh.restart_active_services",
                        lambda: restarts.append(1))

    switch.switch_to("xray")

    events = env["events"]
    assert old.rebuilt == [True]
    assert restarts == [1]
    assert ("nginx", "-t") in events
    assert ("systemctl", "reload", "nginx") in events
    nginx_t = env["calls"][[c for c, _ in env["calls"]].index(["nginx", "-t"])]
    assert nginx_t[1]["check"] is True
    assert events.index(("nginx", "-t")) < events.index(
        ("systemctl", "reload", "nginx"))
    assert "CORE_SWITCH_PENDING" not in env["values"]


def test_wait_services_ready_polls_until_active(monkeypatch):
    clock = {"t": 0.0}
    sleeps = []
    state = {"calls": 0}
    ports = []

    def service_active(svc):
        state["calls"] += 1
        return state["calls"] >= 3

    monkeypatch.setattr(switch.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(switch.time, "sleep",
                        lambda d: (sleeps.append(d), clock.__setitem__("t", clock["t"] + d)))
    monkeypatch.setattr(switch.config, "vwn_conf_get", lambda key: None)
    monkeypatch.setattr(switch.shell, "service_active", service_active)
    monkeypatch.setattr(switch.shell, "port_listening",
                        lambda port, *a, **k: ports.append(port) or True)

    switch._wait_services_ready(("xray-reality",), timeout=5)

    assert state["calls"] == 3
    assert len(sleeps) == 2
    assert ports == [443]


def test_wait_services_ready_times_out_when_never_active(monkeypatch):
    clock = {"t": 0.0}
    ports = []

    monkeypatch.setattr(switch.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(switch.time, "sleep",
                        lambda d: clock.__setitem__("t", clock["t"] + d))
    monkeypatch.setattr(switch.config, "vwn_conf_get", lambda key: None)
    monkeypatch.setattr(switch.shell, "service_active", lambda svc: False)
    monkeypatch.setattr(switch.shell, "port_listening",
                        lambda port, *a, **k: ports.append(port) or True)

    switch._wait_services_ready(("xray-reality",), timeout=1)

    assert clock["t"] >= 1
    assert ports == []


def test_ensure_guard_unit_skips_when_unchanged(tmp_path, monkeypatch):
    sd = tmp_path / "systemd"
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(sd))
    monkeypatch.setattr(switch.os, "geteuid", lambda: 0)
    calls = []
    monkeypatch.setattr(switch.shell, "run",
                        lambda cmd, *a, **k: calls.append(list(cmd)))
    monkeypatch.setattr(switch, "_units_reload",
                        lambda: calls.append(["systemctl", "daemon-reload"]))

    switch.ensure_guard_unit()
    unit = sd / "vwn-core-guard.service"
    assert unit.is_file()
    assert ["systemctl", "daemon-reload"] in calls
    assert ["systemctl", "enable", "vwn-core-guard.service"] in calls

    calls.clear()
    switch.ensure_guard_unit()
    assert calls == []

    unit.write_text("stale", encoding="utf-8")
    calls.clear()
    switch.ensure_guard_unit()
    assert ["systemctl", "daemon-reload"] in calls
    assert ["systemctl", "enable", "vwn-core-guard.service"] in calls
    assert "core recover" in unit.read_text(encoding="utf-8")


def test_reality_tls_probe_closes_stdin(monkeypatch):
    calls = []

    class R:
        returncode = 0

    def fake_run(cmd, **kw):
        calls.append((cmd, kw))
        return R()

    monkeypatch.setattr(switch.config, "vwn_conf_get",
                        lambda key: "vpn.example.com" if key == "DOMAIN" else None)
    monkeypatch.setattr(switch.shell, "run", fake_run)
    assert switch._reality_tls_ok() is True
    assert calls[0][1]["stdin"] is subprocess.DEVNULL


def test_port_listening_uses_socket(monkeypatch):
    calls = []
    monkeypatch.setattr(
        switch.shell, "port_listening",
        lambda port, *a, **k: calls.append(port) or False,
    )
    assert switch._port_listening(50001) is False
    assert calls == [50001]


class _Res:
    def __init__(self, rc=0, out=""):
        self.returncode = rc
        self.stdout = out
        self.stderr = ""


def _conf_values(values):
    return lambda key: values.get(key)


def test_transport_ok_skips_with_vless_encryption(monkeypatch, caplog):
    calls = []
    monkeypatch.setattr(switch.config, "vwn_conf_get", _conf_values({
        "VLESS_DECRYPTION": "mlkem768x25519plus.native.600s.abc",
        "DOMAIN": "vpn.example.com",
    }))
    monkeypatch.setattr(switch.shell, "run",
                        lambda *a, **k: calls.append(a) or _Res(0, "200"))
    with caplog.at_level(logging.INFO):
        assert switch._transport_ok() is None
    assert calls == []
    assert any("skipped" in r.message for r in caplog.records)


def test_transport_ok_skips_when_curl_missing(monkeypatch, caplog):
    monkeypatch.setattr(switch.config, "vwn_conf_get", _conf_values({
        "VLESS_DECRYPTION": "none",
        "DOMAIN": "vpn.example.com",
        "GRPC_SERVICE": "svc",
    }))
    monkeypatch.setattr(switch, "_disabled_protocols", lambda: set())
    monkeypatch.setattr(switch.shell, "run", lambda *a, **k: _Res(127, ""))
    with caplog.at_level(logging.WARNING):
        assert switch._transport_ok() is None
    assert any("curl" in r.message for r in caplog.records)

    def missing(*a, **k):
        raise FileNotFoundError("curl")

    monkeypatch.setattr(switch.shell, "run", missing)
    assert switch._transport_ok() is None


def test_transport_ok_xhttp_timeout_retried_once_then_fails(monkeypatch):
    calls = []

    def timeout(cmd, *a, **k):
        calls.append(list(cmd))
        return _Res(28, "000")

    monkeypatch.setattr(switch.config, "vwn_conf_get", _conf_values({
        "VLESS_DECRYPTION": "none",
        "DOMAIN": "vpn.example.com",
        "XHTTP_PATH": "/xhttp",
    }))
    monkeypatch.setattr(switch, "_disabled_protocols", lambda: set())
    monkeypatch.setattr(switch.shell, "run", timeout)
    assert switch._transport_ok() is False
    assert len(calls) == 2

    calls.clear()
    responses = [_Res(28, "000"), _Res(0, "200")]
    monkeypatch.setattr(switch.shell, "run",
                        lambda *a, **k: calls.append(1) or responses.pop(0))
    assert switch._transport_ok() is True
    assert len(calls) == 2


@pytest.mark.parametrize("code", ["502", "503", "504"])
def test_transport_ok_bad_gateway_fails_without_retry(monkeypatch, code):
    calls = []
    monkeypatch.setattr(switch.config, "vwn_conf_get", _conf_values({
        "VLESS_DECRYPTION": "none",
        "DOMAIN": "vpn.example.com",
        "XHTTP_PATH": "/xhttp",
    }))
    monkeypatch.setattr(switch, "_disabled_protocols", lambda: set())
    monkeypatch.setattr(switch.shell, "run",
                        lambda *a, **k: calls.append(1) or _Res(0, code))
    assert switch._transport_ok() is False
    assert len(calls) == 1


def test_transport_ok_grpc_not_200_fails(monkeypatch):
    monkeypatch.setattr(switch.config, "vwn_conf_get", _conf_values({
        "VLESS_DECRYPTION": "none",
        "DOMAIN": "vpn.example.com",
        "GRPC_SERVICE": "svc",
    }))
    monkeypatch.setattr(switch, "_disabled_protocols", lambda: set())
    monkeypatch.setattr(switch.shell, "run", lambda *a, **k: _Res(0, "404"))
    assert switch._transport_ok() is False


def test_transport_ok_success(monkeypatch):
    monkeypatch.setattr(switch.config, "vwn_conf_get", _conf_values({
        "VLESS_DECRYPTION": "none",
        "DOMAIN": "vpn.example.com",
        "GRPC_SERVICE": "svc",
        "XHTTP_PATH": "/xhttp",
    }))
    monkeypatch.setattr(switch, "_disabled_protocols", lambda: set())
    monkeypatch.setattr(switch.shell, "run", lambda *a, **k: _Res(0, "200"))
    assert switch._transport_ok() is True


def test_transport_ok_nothing_to_check_is_skipped(monkeypatch):
    monkeypatch.setattr(switch.config, "vwn_conf_get", _conf_values({
        "VLESS_DECRYPTION": "none",
        "DOMAIN": "vpn.example.com",
    }))
    monkeypatch.setattr(switch, "_disabled_protocols", lambda: {"grpc", "xhttp"})
    monkeypatch.setattr(switch.shell, "run",
                        lambda *a, **k: pytest.fail("curl не должен вызываться"))
    assert switch._transport_ok() is None


def test_reality_tls_ok_returns_none_when_openssl_unavailable(monkeypatch):
    monkeypatch.setattr(switch.config, "vwn_conf_get", _conf_values({
        "DOMAIN": "vpn.example.com",
    }))
    monkeypatch.setattr(switch.shell, "run", lambda *a, **k: _Res(127, ""))
    assert switch._reality_tls_ok() is None

    def missing(*a, **k):
        raise FileNotFoundError("openssl")

    monkeypatch.setattr(switch.shell, "run", missing)
    assert switch._reality_tls_ok() is None

    monkeypatch.setattr(switch.shell, "run", lambda *a, **k: _Res(1, ""))
    assert switch._reality_tls_ok() is False


def test_healthy_logs_and_skips_none_probes(monkeypatch, caplog):
    monkeypatch.setattr(switch.shell, "service_active", lambda svc: True)
    monkeypatch.setattr(switch.shell, "port_listening", lambda *a, **k: True)
    monkeypatch.setattr(switch, "_disabled_protocols", lambda: set())
    monkeypatch.setattr(switch, "_reality_tls_ok", lambda: None)
    monkeypatch.setattr(switch, "_transport_ok", lambda: None)
    with caplog.at_level(logging.INFO):
        assert switch._healthy(("xray-reality",)) == []
    assert any("skipped" in r.message for r in caplog.records)

    monkeypatch.setattr(switch, "_transport_ok", lambda: False)
    assert switch._healthy(("xray-reality",)) == ["transport"]

    monkeypatch.setattr(switch, "_transport_ok", lambda: True)
    monkeypatch.setattr(switch, "_reality_tls_ok", lambda: False)
    assert switch._healthy(("xray-reality",)) == ["xray-reality"]


def test_backup_core_mihomo_copies_nested_yaml_and_conf(tmp_path, monkeypatch):
    from vwn.cores.mihomo import MihomoBackend

    mdir = tmp_path / "mihomo"
    nested = []
    for key in ("reality", "grpc", "xhttp", "ws"):
        path = mdir / key / f"{key}.yaml"
        path.parent.mkdir(parents=True)
        path.write_text(f"key: {key}\n", encoding="utf-8")
        nested.append(str(path))
    config.vwn_conf_set("DOMAIN", "vpn.example.com")
    copies = []
    monkeypatch.setattr(switch.os, "geteuid", lambda: 0)
    monkeypatch.setattr(switch.os, "makedirs", lambda *a, **k: None)
    monkeypatch.setattr(switch.shutil, "copy2",
                        lambda src, dst: copies.append((str(src), str(dst))))

    switch._backup_core(MihomoBackend())

    sources = {src for src, _ in copies}
    assert set(nested) <= sources
    assert config.vwn_conf_path() in sources
    dests = {dst for _, dst in copies}
    assert len(dests) == 1
    assert next(iter(dests)).endswith("-mihomo")


def test_systemctl_units_falls_back_when_batch_fails(monkeypatch):
    calls = []

    def run(cmd, *a, **k):
        calls.append(list(cmd))

        class R:
            returncode = 1 if len(cmd) > 3 else 0

        return R()

    monkeypatch.setattr(switch.shell, "run", run)

    switch._disable_services(("xray-reality", "xray-ws"))

    assert calls == [
        ["systemctl", "disable", "xray-reality", "xray-ws"],
        ["systemctl", "disable", "xray-reality"],
        ["systemctl", "disable", "xray-ws"],
    ]


def test_switch_preserves_gcore_cdn_keys(monkeypatch):
    old = FakeBackend("xray", ("xray-reality", "xray-grpc"))
    new = FakeBackend("mihomo", ("mihomo-reality",))
    env = _setup(monkeypatch, old, new)
    env["values"]["CDN_PROVIDER"] = "gcore"
    env["values"]["GCORE_DOMAIN"] = "cdn.example.com"
    switch.switch_to("mihomo")
    assert env["values"]["CDN_PROVIDER"] == "gcore"
    assert env["values"]["GCORE_DOMAIN"] == "cdn.example.com"
    assert env["values"]["CORE"] == "mihomo"
