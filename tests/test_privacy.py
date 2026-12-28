"""Tests for privacy mode (xray and mihomo active cores)."""

import json
import os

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
