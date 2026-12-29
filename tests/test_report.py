"""vwn report: сбор диагностики и маскирование секретов."""
import importlib.util
import json
import os
import re
import subprocess
import sys

import pytest

from vwn.core import config
from vwn.modules import relay, xray

SCRIPT = os.path.join(os.path.dirname(xray.__file__), "..", "data", "collect_report.sh")
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


@pytest.fixture
def stack(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "XRAY_DIR", str(tmp_path / "xray"))
    monkeypatch.setattr(config, "NGINX_LOOPBACK_CONF", str(tmp_path / "xray.conf"))
    monkeypatch.setattr(config, "SYSTEMD_DIR", str(tmp_path / "systemd"))
    monkeypatch.setattr(xray, "_bbr_available", lambda: True)
    monkeypatch.setattr(xray, "derive_reality_public", lambda priv: "PUB")
    for mod in ("warp", "psiphon", "tor", "relay"):
        m = __import__(f"vwn.modules.{mod}", fromlist=["x"])
        for fn in ("reapply_warp", "reapply_routing"):
            if hasattr(m, fn):
                monkeypatch.setattr(m, fn, lambda *a, **k: None)
    params = xray.provision_configs("vpn.example.com", "https://www.openstreetmap.org/",
                                    "microsoft.com:443", private_key="TOPSECRETPRIVKEY")
    return tmp_path, params


def _run(tmp_path, extra_env=None):
    out = tmp_path / "report.txt"
    env = dict(os.environ, VWN_XRAY_DIR=str(tmp_path / "xray"),
               VWN_NGX_CONF=str(tmp_path / "xray.conf"), VWN_REPORT_SKIP_NET="1")
    if extra_env:
        env.update(extra_env)
    r = subprocess.run(["bash", SCRIPT, str(out)], env=env, capture_output=True,
                       text=True, timeout=180)
    assert r.returncode == 0, r.stderr
    return out.read_text(encoding="utf-8")


def test_report_mihomo_masks_yaml_and_nginx_paths(tmp_path):
    md = tmp_path / "mihomo"
    for n in ("reality", "grpc", "xhttp", "ws"):
        (md / n).mkdir(parents=True)
    xd = tmp_path / "xray"
    xd.mkdir()
    (xd / "vwn.conf").write_text(
        "DOMAIN=vpn.example.com\nCORE=mihomo\n", encoding="utf-8")
    (md / "reality" / "reality.yaml").write_text(
        'listeners:\n'
        '  -\n'
        '    name: "reality-in"\n'
        '    servername: "SNI_SECRET"\n'
        '    private-key: "PRIVATEKEY_SECRET"\n'
        '    short-id:\n'
        '      - "SHORTID_SECRET"\n'
        '    server-names:\n'
        '      - "REALITY_SNI_SECRET"\n'
        '    pass: "PASS_FIELD_SECRET"\n'
        '    password: "PASSWORD_FIELD_SECRET"\n',
        encoding="utf-8")
    (md / "grpc" / "grpc.yaml").write_text(
        'listeners:\n'
        '  -\n'
        '    name: "grpc-in"\n'
        '    grpc-service-name: "GRPC_SERVICE_SECRET"\n'
        '    serviceName: "SERVICE_CAMEL_SECRET"\n'
        '    users:\n'
        '      -\n'
        '        username: "SOCKS_USER_SECRET"\n'
        '        uuid: "11111111-1111-1111-1111-111111111111"\n',
        encoding="utf-8")
    (md / "xhttp" / "xhttp.yaml").write_text(
        'listeners:\n'
        '  -\n'
        '    name: "xhttp-in"\n'
        '    xhttp-config:\n'
        '      path: "/XHTTP_PATH_SECRET"\n'
        '      mode: "auto"\n',
        encoding="utf-8")
    (md / "ws" / "ws.yaml").write_text(
        'listeners:\n'
        '  -\n'
        '    name: "ws-in"\n'
        '    ws-path: "/WS_PATH_SECRET"\n',
        encoding="utf-8")
    (tmp_path / "xray.conf").write_text(
        "server {\n"
        "    location ^~ /GRPC_SERVICE_SECRET {\n"
        "        grpc_pass grpc://127.0.0.1:50001;\n"
        "    }\n"
        "    location ^~ /XHTTP_PATH_SECRET {\n"
        "        proxy_pass http://127.0.0.1:50002;\n"
        "    }\n"
        "    location ^~ /WS_PATH_SECRET {\n"
        "        proxy_pass http://127.0.0.1:50003;\n"
        "    }\n"
        "}\n",
        encoding="utf-8")

    txt = _run(tmp_path, {"VWN_MIHOMO_DIR": str(md)})
    secrets = (
        "SNI_SECRET", "PRIVATEKEY_SECRET", "SHORTID_SECRET",
        "REALITY_SNI_SECRET", "PASS_FIELD_SECRET", "PASSWORD_FIELD_SECRET",
        "GRPC_SERVICE_SECRET", "SERVICE_CAMEL_SECRET", "SOCKS_USER_SECRET",
        "/XHTTP_PATH_SECRET", "/WS_PATH_SECRET",
        "11111111-1111-1111-1111-111111111111",
    )
    for secret in secrets:
        assert secret not in txt, secret
    assert "<path len=" in txt
    assert "<hidden>" in txt
    assert "serviceName gRPC из xray есть в nginx location: yes" in txt
    assert "путь XHTTP из xray есть в nginx location: yes" in txt


def test_report_masks_secrets(stack):
    tmp_path, p = stack
    txt = _run(tmp_path)
    assert "TOPSECRETPRIVKEY" not in txt
    assert p["uuid"] not in txt and not UUID_RE.search(txt)
    assert p["short_id"] not in txt
    assert p["grpc_service"] not in txt and p["xhttp_path"] not in txt
    assert "<path len=" in txt                     # пути заменены хэшем


def test_report_masks_relay_socks_user(tmp_path, monkeypatch):
    ob = relay._build_outbound({
        "protocol": "socks", "host": "203.0.113.10", "port": 1080,
        "user": "RELAY_USER_SECRET", "pass": "RELAY_PASS_SECRET",
    })
    cfg = {
        "inbounds": [],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, ob],
    }
    xd = tmp_path / "xray"
    xd.mkdir()
    (xd / "vwn.conf").write_text(
        "DOMAIN=vpn.example.com\nCORE=xray\n", encoding="utf-8")
    (xd / "xray-reality.json").write_text(
        json.dumps(cfg), encoding="utf-8")
    (tmp_path / "xray.conf").write_text("server {}\n", encoding="utf-8")

    txt = _run(tmp_path)
    assert "RELAY_USER_SECRET" not in txt
    assert "RELAY_PASS_SECRET" not in txt

    src = open(SCRIPT, encoding="utf-8").read()
    start = src.index("<<'PYEOF'\n") + len("<<'PYEOF'\n")
    end = src.index("\nPYEOF\n", start)
    helper_path = tmp_path / "h.py"
    helper_path.write_text(src[start:end], encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["h.py", "noop"])
    spec = importlib.util.spec_from_file_location("collect_report_h", helper_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    masked = mod.mask(cfg)
    assert masked["outbounds"][1]["settings"]["user"] == "<hidden>"
    assert masked["outbounds"][1]["settings"]["pass"] == "<hidden>"


def test_report_paths_match_and_sections(stack):
    tmp_path, _ = stack
    txt = _run(tmp_path)
    assert "serviceName gRPC из xray есть в nginx location: yes" in txt
    assert "путь XHTTP из xray есть в nginx location: yes" in txt
    for sec in ("Проверки цепочки gRPC", "Проверки цепочки XHTTP", "Ядро / TCP",
                "Исходящая сеть и DNS", "Автовыводы"):
        assert sec in txt
    assert "grpc_pass" in txt


def test_report_flags_bbr_without_kernel_support(stack):
    """BBR в конфиге, а в ядре его нет → автовывод должен это показать."""
    tmp_path, _ = stack
    if not os.path.exists("/proc/sys/net/ipv4/tcp_available_congestion_control"):
        pytest.skip("нет /proc/sys/net/ipv4")
    avail = open("/proc/sys/net/ipv4/tcp_available_congestion_control").read().split()
    txt = _run(tmp_path)
    flagged = "tcpCongestion=bbr, а BBR в ядре недоступен" in txt
    assert flagged == ("bbr" not in avail)


def test_report_path_mismatch_detected(stack):
    tmp_path, p = stack
    conf = tmp_path / "xray.conf"
    # ломаем именно location gRPC: в nginx другой префикс, чем serviceName в xray
    old = f"location ^~ /{p['grpc_service']} {{"
    text = conf.read_text(encoding="utf-8")
    assert old in text
    conf.write_text(text.replace(old, "location ^~ /zz {"), encoding="utf-8")
    txt = _run(tmp_path)
    assert "serviceName gRPC из xray есть в nginx location: no" in txt
    assert "serviceName gRPC из xray не найден среди location nginx" in txt


def test_report_flags_legacy_ws_leftovers(stack):
    tmp_path, _ = stack
    (tmp_path / "xray" / "config.json").write_text("{}", encoding="utf-8")
    txt = _run(tmp_path)
    assert "Остались следы WebSocket" in txt


def test_cli_report_command(monkeypatch):
    from click.testing import CliRunner
    from vwn import cli as vcli
    calls = []
    monkeypatch.setattr(subprocess, "call", lambda a: calls.append(a) or 0)
    r = CliRunner().invoke(vcli.cli, ["report", "/tmp/x.txt"])
    assert r.exit_code == 0
    assert calls[0][0] == "bash" and calls[0][1].endswith("collect_report.sh")
    assert calls[0][2] == "/tmp/x.txt"


def test_report_masks_foreign_nginx_location(stack):
    tmp_path, p = stack
    conf = tmp_path / "xray.conf"
    text = conf.read_text(encoding="utf-8")
    conf.write_text(text.replace(f"location ^~ /{p['grpc_service']} {{",
                                 "location ^~ /zzmismatchsecret {"),
                   encoding="utf-8")
    txt = _run(tmp_path)
    assert "zzmismatchsecret" not in txt
    assert "serviceName gRPC из xray есть в nginx location: no" in txt


def test_report_masks_paths_in_logs(stack):
    tmp_path, p = stack
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    ws_path = json.loads(
        (tmp_path / "xray" / "ws.json").read_text(encoding="utf-8")
    )["inbounds"][0]["streamSettings"]["wsSettings"]["path"]
    script = ("#!/bin/sh\n"
              f"echo 'request: \"POST /{p['xhttp_path']}/ HTTP/2.0\" "
              f"ws {ws_path} service {p['grpc_service']}'\n")
    for name in ("tail", "journalctl"):
        f = fake_bin / name
        f.write_text(script, encoding="utf-8")
        f.chmod(0o755)
    txt = _run(tmp_path, {"PATH": f"{fake_bin}:{os.environ['PATH']}"})
    assert p["xhttp_path"] not in txt
    assert p["grpc_service"] not in txt
    assert ws_path not in txt


def test_report_conf_shows_provider_and_masks_gcore_token(tmp_path):
    xd = tmp_path / "xray"
    xd.mkdir()
    (xd / "vwn.conf").write_text(
        "DOMAIN=vpn.example.com\nCDN_PROVIDER=gcore\n"
        "GCORE_DOMAIN=cdn.example.com\n"
        "GCORE_API_KEY=SECRET_GCORE_TOKEN\n",
        encoding="utf-8")
    (tmp_path / "xray.conf").write_text("server {}\n", encoding="utf-8")
    txt = _run(tmp_path)
    assert "CDN_PROVIDER=gcore" in txt
    assert "GCORE_DOMAIN=cdn.example.com" in txt
    assert "SECRET_GCORE_TOKEN" not in txt
    assert "GCORE_API_KEY=<set>" in txt
