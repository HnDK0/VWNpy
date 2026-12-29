"""Tests for privacy mode (xray and mihomo active cores)."""

import json
import os
import stat

import pytest

from vwn.core import config
from vwn.modules import privacy


@pytest.fixture
def env(tmp_path, monkeypatch):
    import pwd

    xray_dir = tmp_path / "xray"
    xray_dir.mkdir()
    monkeypatch.setattr(config, "XRAY_DIR", str(xray_dir))
    monkeypatch.setattr(config, "MIHOMO_DIR", str(tmp_path / "mihomo"))
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(tmp_path / "systemd"))
    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF", str(tmp_path / "xray.conf"))
    monkeypatch.setattr(config, "NGINX_MAIN_CONF", str(tmp_path / "nginx.conf"))
    monkeypatch.setattr(privacy, "_XRAY_LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setattr(privacy, "_XRAY_LOGS", [str(tmp_path / "logs" / "error.log")])
    (tmp_path / "xray.conf").write_text(
        "server {\n"
        "    location / {\n"
        "        access_log off;\n"
        "    }\n"
        "    access_log /var/log/nginx/access.log main_safe;\n"
        "    error_log  /var/log/nginx/error.log;\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "nginx.conf").write_text("http {\n}\n", encoding="utf-8")

    def no_xray_user(name):
        raise KeyError(name)

    monkeypatch.setattr(pwd, "getpwnam", no_xray_user)

    calls = []
    mount = {"on": False}

    class R:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(cmd, *a, **k):
        calls.append(list(cmd))
        if cmd[:3] == ["systemctl", "enable", "--now"] and \
                cmd[3] == "var-log-xray.mount":
            mount["on"] = True
        if cmd[:3] == ["systemctl", "disable", "--now"] and \
                cmd[3] == "var-log-xray.mount":
            mount["on"] = False
        return R()

    monkeypatch.setattr(privacy.shell, "run", fake_run)
    monkeypatch.setattr(
        privacy.shell, "service_active",
        lambda svc: svc == "var-log-xray.mount" and mount["on"],
    )
    return {"calls": calls, "tmp": tmp_path, "mount": mount}


def test_enable_disable_xray(env):
    tmp = env["tmp"]
    xray_dir = tmp / "xray"
    cfg_path = xray_dir / "grpc.json"
    cfg_path.write_text(json.dumps(
        {"log": {"loglevel": "warning", "error": "/var/log/xray/error.log"}}),
        encoding="utf-8")
    config.vwn_conf_set("CORE", "xray")

    privacy.enable()

    assert config.vwn_conf_get("PRIVACY_MODE") == "1"
    st = privacy.status()
    assert st == {"enabled": True, "score": 4}
    # статус не сбрасывает флаг
    assert privacy.status()["enabled"] is True
    assert config.vwn_conf_get("PRIVACY_MODE") == "1"

    grpc = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert grpc["log"]["loglevel"] == "none"
    assert grpc["log"]["access"] == "none"
    ng = (tmp / "xray.conf").read_text(encoding="utf-8")
    assert "access_log /var/log/nginx/access.log main_safe" not in ng
    # location access_log off остался, server-level тоже off
    assert ng.count("access_log off;") == 2
    assert (tmp / "systemd" / "var-log-xray.mount").is_file()
    for svc in config.XRAY_SERVICES:
        assert (tmp / "systemd" / f"{svc}.service.d" / "no-journal.conf").is_file()
    assert not any(c and c[0] == "chown" for c in env["calls"])

    privacy.disable()

    assert config.vwn_conf_get("PRIVACY_MODE") == "0"
    assert privacy.status() == {"enabled": False, "score": 0}
    grpc = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert grpc["log"]["loglevel"] == "warning"
    assert "access" not in grpc["log"]
    ng = (tmp / "xray.conf").read_text(encoding="utf-8")
    assert "access_log /var/log/nginx/access.log main_safe;" in ng
    assert ng.count("access_log off;") == 1
    assert not (tmp / "systemd" / "var-log-xray.mount").exists()
    for svc in config.XRAY_SERVICES:
        assert not (tmp / "systemd" / f"{svc}.service.d" / "no-journal.conf").exists()


def test_enable_disable_mihomo(env, monkeypatch):
    from vwn.cores.mihomo import MihomoBackend

    tmp = env["tmp"]
    config.vwn_conf_set("CORE", "mihomo")
    refreshes = []
    monkeypatch.setattr(
        MihomoBackend, "refresh",
        lambda self, restart=True: refreshes.append(restart),
    )

    privacy.enable()

    assert config.vwn_conf_get("MIHOMO_LOG_LEVEL") == "silent"
    assert refreshes == [False]
    # один рестарт сервисов на enable (без двойного рестарта из _mihomo_set_log)
    restarts = [c for c in env["calls"]
                if c == ["systemctl", "restart", "mihomo-reality"]]
    assert len(restarts) == 1
    assert privacy.status() == {"enabled": True, "score": 4}
    assert config.vwn_conf_get("PRIVACY_MODE") == "1"
    for svc in config.MIHOMO_SERVICES:
        assert (tmp / "systemd" / f"{svc}.service.d" / "no-journal.conf").is_file()
    ng = (tmp / "xray.conf").read_text(encoding="utf-8")
    assert "access_log /var/log/nginx/access.log main_safe" not in ng

    privacy.disable()

    assert config.vwn_conf_get("MIHOMO_LOG_LEVEL") == "warning"
    assert config.vwn_conf_get("PRIVACY_MODE") == "0"
    assert privacy.status() == {"enabled": False, "score": 0}
    assert refreshes == [False, False]
    ng = (tmp / "xray.conf").read_text(encoding="utf-8")
    assert "access_log /var/log/nginx/access.log main_safe;" in ng
    assert ng.count("access_log off;") == 1
    assert not (tmp / "systemd" / "var-log-xray.mount").exists()
    for svc in config.MIHOMO_SERVICES:
        assert not (tmp / "systemd" / f"{svc}.service.d" / "no-journal.conf").exists()


def test_nginx_main_access_log_is_handled(env):
    tmp = env["tmp"]
    main = tmp / "nginx.conf"
    main.write_text("http {\n    access_log /var/log/nginx/access.log;\n}\n",
                    encoding="utf-8")
    privacy._nginx_set_access_log("off")
    assert "access_log off;" in main.read_text(encoding="utf-8")
    assert "access_log off;" in (tmp / "xray.conf").read_text(encoding="utf-8")
    privacy._nginx_set_access_log("on")
    text = main.read_text(encoding="utf-8")
    assert "access_log /var/log/nginx/access.log;" in text
    ng = (tmp / "xray.conf").read_text(encoding="utf-8")
    assert "access_log /var/log/nginx/access.log main_safe;" in ng
    assert ng.count("access_log off;") == 1


def test_enable_repairs_partial_state(env, monkeypatch):
    from vwn.cores.mihomo import MihomoBackend

    tmp = env["tmp"]
    config.vwn_conf_set("CORE", "mihomo")
    config.vwn_conf_set("MIHOMO_LOG_LEVEL", "silent")
    monkeypatch.setattr(MihomoBackend, "refresh",
                        lambda self, restart=True: None)
    for svc in config.MIHOMO_SERVICES:
        d = tmp / "systemd" / f"{svc}.service.d"
        d.mkdir(parents=True, exist_ok=True)
        (d / "no-journal.conf").write_text("[Service]\n", encoding="utf-8")
    mount = tmp / "systemd" / "var-log-xray.mount"
    mount.parent.mkdir(parents=True, exist_ok=True)
    mount.write_text("[Mount]\n", encoding="utf-8")
    env["mount"]["on"] = True
    assert privacy.status() == {"enabled": True, "score": 3}

    privacy.enable()

    assert privacy.status() == {"enabled": True, "score": 4}
    ng = (tmp / "xray.conf").read_text(encoding="utf-8")
    assert "access_log /var/log/nginx/access.log main_safe" not in ng


def test_disable_rolls_back_partial_state(env, monkeypatch):
    from vwn.cores.mihomo import MihomoBackend

    config.vwn_conf_set("CORE", "mihomo")
    config.vwn_conf_set("MIHOMO_LOG_LEVEL", "silent")
    monkeypatch.setattr(MihomoBackend, "refresh",
                        lambda self, restart=True: None)
    assert privacy.status() == {"enabled": False, "score": 1}

    privacy.disable()

    assert config.vwn_conf_get("MIHOMO_LOG_LEVEL") == "warning"
    assert privacy.status() == {"enabled": False, "score": 0}


def test_status_is_read_only(env, monkeypatch):
    config.vwn_conf_set("PRIVACY_MODE", "1")

    def boom(*a, **k):
        raise AssertionError("status() не должен писать vwn.conf")

    with monkeypatch.context() as m:
        m.setattr(privacy.config, "vwn_conf_set", boom)
        st = privacy.status()
    assert set(st) == {"enabled", "score"}
    assert config.vwn_conf_get("PRIVACY_MODE") == "1"
    assert privacy.flag_enabled() is True
    config.vwn_conf_set("PRIVACY_MODE", "0")
    assert privacy.flag_enabled() is False


def test_xray_log_level_covers_disabled_and_permissions(env):
    tmp = env["tmp"]
    xray_dir = tmp / "xray"
    paths = [xray_dir / "grpc.json", xray_dir / "grpc.json.disabled"]
    for p in paths:
        p.write_text(json.dumps(
            {"log": {"loglevel": "warning", "error": "/var/log/xray/error.log"}}),
            encoding="utf-8")
        os.chmod(p, 0o644)

    privacy._xray_disable_log()

    for p in paths:
        cfg = json.loads(p.read_text(encoding="utf-8"))
        assert cfg["log"]["loglevel"] == "none"
        assert cfg["log"]["access"] == "none"
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o640

    privacy._xray_restore_log()
    for p in paths:
        cfg = json.loads(p.read_text(encoding="utf-8"))
        assert cfg["log"]["loglevel"] == "warning"
        assert "access" not in cfg["log"]
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o640


def test_apply_privacy_to_configs_is_idempotent_without_shell(env):
    tmp = env["tmp"]
    xray_dir = tmp / "xray"
    for name in ("grpc.json", "grpc.json.disabled"):
        (xray_dir / name).write_text(json.dumps(
            {"log": {"loglevel": "warning", "access": "/var/log/xray/access.log"}}),
            encoding="utf-8")
    config.vwn_conf_set("PRIVACY_MODE", "1")
    config.vwn_conf_set("MIHOMO_LOG_LEVEL", "warning")
    env["calls"].clear()

    privacy._apply_privacy_to_configs()
    privacy._apply_privacy_to_configs()

    assert env["calls"] == []
    assert config.vwn_conf_get("MIHOMO_LOG_LEVEL") == "silent"
    for name in ("grpc.json", "grpc.json.disabled"):
        cfg = json.loads((xray_dir / name).read_text(encoding="utf-8"))
        assert cfg["log"]["loglevel"] == "none"
        assert cfg["log"]["access"] == "none"
    ng = (tmp / "xray.conf").read_text(encoding="utf-8")
    assert "access_log /var/log/nginx/access.log" not in ng
    assert ng.count("access_log off;") == 2


def test_mihomo_core_log_off_checks_yaml(env):
    tmp = env["tmp"]
    config.vwn_conf_set("CORE", "mihomo")
    config.vwn_conf_set("MIHOMO_LOG_LEVEL", "silent")
    p = tmp / "mihomo" / "reality" / "reality.yaml"
    p.parent.mkdir(parents=True)
    p.write_text('log-level: "warning"\n', encoding="utf-8")
    assert privacy._core_log_off() is False
    p.write_text('log-level: "silent"\n', encoding="utf-8")
    assert privacy._core_log_off() is True


def test_mihomo_set_log_propagates_refresh_error(env, monkeypatch):
    from vwn.cores.mihomo import MihomoBackend

    config.vwn_conf_set("CORE", "mihomo")

    def boom(self, restart=True):
        raise RuntimeError("refresh boom")

    monkeypatch.setattr(MihomoBackend, "refresh", boom)
    with pytest.raises(RuntimeError, match="refresh boom"):
        privacy._mihomo_set_log("silent")


def test_enable_mihomo_refresh_failure_does_not_enable(env, monkeypatch):
    from vwn.cores.mihomo import MihomoBackend

    tmp = env["tmp"]
    config.vwn_conf_set("CORE", "mihomo")
    p = tmp / "mihomo" / "reality" / "reality.yaml"
    p.parent.mkdir(parents=True)
    p.write_text('log-level: "warning"\n', encoding="utf-8")

    def boom(self, restart=True):
        raise RuntimeError("refresh boom")

    monkeypatch.setattr(MihomoBackend, "refresh", boom)
    with pytest.raises(RuntimeError, match="refresh boom"):
        privacy.enable()
    assert config.vwn_conf_get("PRIVACY_MODE") != "1"
    assert privacy.status()["enabled"] is False


def test_enable_shreds_before_tmpfs_and_restarts_after(env):
    tmp = env["tmp"]
    log = tmp / "logs" / "error.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("old-secret", encoding="utf-8")
    xray_dir = tmp / "xray"
    (xray_dir / "grpc.json").write_text(json.dumps(
        {"log": {"loglevel": "warning"}}), encoding="utf-8")
    config.vwn_conf_set("CORE", "xray")
    config.vwn_conf_set("PRIVACY_MODE", "0")

    privacy.enable()

    assert log.read_text(encoding="utf-8") == ""
    calls = env["calls"]
    i_shred = next(i for i, c in enumerate(calls)
                   if c[:2] == ["shred", "-u"] and c[2] == str(log))
    i_mount = next(i for i, c in enumerate(calls)
                   if c[:4] == ["systemctl", "enable", "--now",
                                "var-log-xray.mount"])
    i_restart = next(i for i, c in enumerate(calls)
                     if c[:2] == ["systemctl", "restart"]
                     and len(c) > 2 and c[2].startswith("xray-"))
    assert i_shred < i_mount < i_restart


def test_disable_order_removes_dropins_and_clears_lower_layer(env, monkeypatch):
    tmp = env["tmp"]
    log = tmp / "logs" / "error.log"
    xray_dir = tmp / "xray"
    (xray_dir / "grpc.json").write_text(json.dumps(
        {"log": {"loglevel": "warning"}}), encoding="utf-8")
    config.vwn_conf_set("CORE", "xray")
    config.vwn_conf_set("PRIVACY_MODE", "0")
    privacy.enable()
    log.write_text("old-secret", encoding="utf-8")
    env["calls"].clear()
    monkeypatch.setattr(
        privacy.shell, "service_active",
        lambda svc: (svc == "var-log-xray.mount" and env["mount"]["on"])
        or svc in config.XRAY_SERVICES)

    privacy.disable()

    assert config.vwn_conf_get("PRIVACY_MODE") == "0"
    assert privacy.status() == {"enabled": False, "score": 0}
    assert log.read_text(encoding="utf-8") == ""
    calls = env["calls"]
    i_stop = next(i for i, c in enumerate(calls)
                  if c[:2] == ["systemctl", "stop"])
    i_unmount = next(i for i, c in enumerate(calls)
                     if c[:4] == ["systemctl", "disable", "--now",
                                  "var-log-xray.mount"])
    i_shred = next(i for i, c in enumerate(calls)
                   if c[:2] == ["shred", "-u"] and c[2] == str(log))
    i_start = next(i for i, c in enumerate(calls)
                   if c[:2] == ["systemctl", "start"])
    assert i_stop < i_unmount < i_shred < i_start
    for svc in config.XRAY_SERVICES:
        assert not (tmp / "systemd" / f"{svc}.service.d" /
                    "no-journal.conf").exists()


def test_disable_restore_error_starts_services_and_keeps_flag_zero(env, monkeypatch):
    tmp = env["tmp"]
    xray_dir = tmp / "xray"
    (xray_dir / "grpc.json").write_text(json.dumps(
        {"log": {"loglevel": "warning"}}), encoding="utf-8")
    config.vwn_conf_set("CORE", "xray")
    config.vwn_conf_set("PRIVACY_MODE", "0")
    privacy.enable()
    env["calls"].clear()
    monkeypatch.setattr(
        privacy.shell, "service_active",
        lambda svc: (svc == "var-log-xray.mount" and env["mount"]["on"])
        or svc in config.XRAY_SERVICES)

    def boom():
        raise RuntimeError("restore boom")

    monkeypatch.setattr(privacy, "_xray_restore_log", boom)
    with pytest.raises(RuntimeError, match="restore boom"):
        privacy.disable()

    assert config.vwn_conf_get("PRIVACY_MODE") == "0"
    starts = [c for c in env["calls"]
              if c[:2] == ["systemctl", "start"]]
    assert starts
    for svc in config.XRAY_SERVICES:
        assert not (tmp / "systemd" / f"{svc}.service.d" /
                    "no-journal.conf").exists()


def test_privacy_written_files_have_explicit_modes(env):
    tmp = env["tmp"]
    (tmp / "xray" / "grpc.json").write_text(json.dumps(
        {"log": {"loglevel": "warning"}}), encoding="utf-8")
    config.vwn_conf_set("CORE", "xray")
    config.vwn_conf_set("PRIVACY_MODE", "0")

    privacy.enable()

    paths = [
        tmp / "xray.conf",
        tmp / "systemd" / "var-log-xray.mount",
    ] + [tmp / "systemd" / f"{svc}.service.d" / "no-journal.conf"
         for svc in config.XRAY_SERVICES]
    for p in paths:
        assert stat.S_IMODE(p.stat().st_mode) == 0o644, p
    assert stat.S_IMODE((tmp / "xray" / "grpc.json").stat().st_mode) == 0o640


def test_rewrite_nginx_conf_enospc_keeps_target(env, monkeypatch):
    p = env["tmp"] / "xray.conf"
    before = p.read_text(encoding="utf-8")

    def fail_replace(src, dst):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(privacy.os, "replace", fail_replace)
    with pytest.raises(OSError):
        privacy._rewrite_nginx_conf(str(p), "off")
    assert p.read_text(encoding="utf-8") == before
    assert not list(env["tmp"].glob(".xray.conf.*.tmp"))


def test_systemd_output_dropin_mode_and_atomic_failure(env, monkeypatch):
    tmp = env["tmp"]
    dropin = tmp / "systemd" / "xray-grpc.service.d" / "no-journal.conf"
    dropin.parent.mkdir(parents=True)
    dropin.write_text("old-dropin\n", encoding="utf-8")

    def fail_replace(src, dst):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as m:
        m.setattr(privacy.os, "replace", fail_replace)
        with pytest.raises(OSError):
            privacy._systemd_output("xray-grpc", "disable")
    assert dropin.read_text(encoding="utf-8") == "old-dropin\n"
    assert not list(dropin.parent.glob(".no-journal.conf.*.tmp"))

    privacy._systemd_output("xray-grpc", "disable")
    assert stat.S_IMODE(dropin.stat().st_mode) == 0o644


def test_disable_does_not_start_inactive_services(env):
    tmp = env["tmp"]
    (tmp / "xray" / "grpc.json").write_text(json.dumps(
        {"log": {"loglevel": "warning"}}), encoding="utf-8")
    config.vwn_conf_set("CORE", "xray")
    config.vwn_conf_set("PRIVACY_MODE", "0")
    privacy.enable()
    env["calls"].clear()

    privacy.disable()

    starts = [c for c in env["calls"]
              if c[:2] == ["systemctl", "start"]]
    assert starts == []
