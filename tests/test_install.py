import pytest

from vwn.core import system
from vwn.install import InstallOptions, parse_auto_args, validate_auto_options


def test_nginx_has_grpc_module(monkeypatch):
    # nginx 1.30+: grpc включён по умолчанию и не имеет --with- формы,
    # поэтому в -V его нет — модуль считаем присутствующим.
    class R:  # stdout пуст, nginx -V пишет в stderr
        stdout = ""
        stderr = "configure arguments: --with-http_v2_module --with-http_ssl_module"

    monkeypatch.setattr(system.shell, "run", lambda *a, **k: R())
    assert system.nginx_has_grpc_module() is True

    # явно отключённый grpc
    class R2:
        stdout = ""
        stderr = "configure arguments: --with-http_v2_module --without-http_grpc_module"

    monkeypatch.setattr(system.shell, "run", lambda *a, **k: R2())
    assert system.nginx_has_grpc_module() is False


def test_parse_basic():
    opts = parse_auto_args(["--domain", "vpn.example.com", "--bbr", "--no-warp"])
    assert opts.domain == "vpn.example.com"
    assert opts.bbr is True
    assert opts.no_warp is True
    assert opts.reality_port == 443  # умолчание новой архитектуры


def test_parse_int_flags():
    opts = parse_auto_args(["--domain", "x.com", "--reality-port", "8443",
                            "--ssh-port", "2222"])
    assert opts.reality_port == 8443
    assert opts.ssh_port == 2222


def test_parse_unknown_collected():
    opts = parse_auto_args(["--domain", "x.com", "--foo", "bar"])
    assert "--foo" in opts.unknown


def test_validate_ok_minimal():
    validate_auto_options(parse_auto_args(["--domain", "vpn.example.com"]))


def test_validate_domain_required():
    with pytest.raises(ValueError):
        validate_auto_options(InstallOptions())


def test_validate_cf_requires_email_and_key():
    with pytest.raises(ValueError):
        validate_auto_options(parse_auto_args(
            ["--domain", "x.com", "--cert-method", "cf"]))


def test_validate_cf_ok():
    validate_auto_options(parse_auto_args(
        ["--domain", "x.com", "--cert-method", "cf",
         "--cf-email", "a@b.com", "--cf-key", "KEY"]))


def test_validate_psiphon_warp_conflict():
    with pytest.raises(ValueError):
        validate_auto_options(parse_auto_args(
            ["--domain", "x.com", "--psiphon-warp", "--no-warp"]))


def test_validate_psiphon_warp_implies_psiphon():
    opts = parse_auto_args(["--domain", "x.com", "--psiphon-warp"])
    validate_auto_options(opts)
    assert opts.psiphon_warp is True
    assert opts.psiphon is True


def test_validate_psiphon_country_uppercased():
    opts = parse_auto_args(["--domain", "x.com", "--psiphon", "--psiphon-country", "de"])
    validate_auto_options(opts)
    assert opts.psiphon_country == "DE"


def test_validate_psiphon_country_bad():
    with pytest.raises(ValueError):
        validate_auto_options(parse_auto_args(
            ["--domain", "x.com", "--psiphon-country", "XYZ"]))


def test_validate_reality_port_range():
    with pytest.raises(ValueError):
        validate_auto_options(parse_auto_args(
            ["--domain", "x.com", "--reality-port", "80"]))


def test_run_install_fails_on_failed_step(monkeypatch, capsys):
    from vwn import install as install_mod
    from vwn.core import shell, system, config
    from vwn.modules import users, sub, security

    monkeypatch.setattr(shell, "is_root", lambda: True)
    monkeypatch.setattr(system, "preflight", lambda: True)
    monkeypatch.setattr(system, "setup_system_dns", lambda: None)
    monkeypatch.setattr(system, "setup_swap", lambda: None)
    monkeypatch.setattr(system, "install_packages", lambda pkgs: True)
    monkeypatch.setattr(system, "install_package", lambda pkg: True)
    monkeypatch.setattr(system, "install_nginx", lambda *a, **k: None)
    monkeypatch.setattr(system, "install_xray", lambda *a, **k: None)
    monkeypatch.setattr(system, "nginx_has_grpc_module", lambda: True)
    monkeypatch.setattr(system, "get_server_ip", lambda: "1.2.3.4")
    monkeypatch.setattr(security, "_parse_ssh_port", lambda: 22)
    monkeypatch.setattr(security, "ipv6_disable", lambda: None)
    monkeypatch.setattr(install_mod, "_setup_ufw", lambda *a: None)
    monkeypatch.setattr(install_mod, "_enable_start", lambda svc: None)
    monkeypatch.setattr(install_mod.cert, "provision_cert", lambda *a, **k: None)
    monkeypatch.setattr(
        install_mod, "_provision_core",
        lambda opts: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    monkeypatch.setattr(install_mod.sub, "rebuild_all_sub_files",
                        lambda *a, **k: None)
    monkeypatch.setattr(shell, "nginx_reload", lambda: None)
    monkeypatch.setattr(config, "vwn_conf_set", lambda k, v: None)
    monkeypatch.setattr(users, "init_users_file", lambda: None)
    monkeypatch.setattr(users, "list_users",
                        lambda: [{"uuid": "u", "label": "default", "token": "t"}])
    monkeypatch.setattr(users, "add_user", lambda *a, **k: {})

    with pytest.raises(SystemExit) as exc:
        install_mod.run_install(["--domain", "vpn.test"])

    assert exc.value.code != 0
    out = capsys.readouterr()
    assert "Установка завершена" not in out.out + out.err
    assert "Генерация конфигов" in out.out + out.err


def test_install_package_retries_on_failure(monkeypatch):
    import subprocess
    from vwn.core import system

    calls = []

    def fake_run(cmd, *a, **k):
        calls.append(list(cmd))
        if len(calls) == 1:
            raise subprocess.CalledProcessError(100, cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(system, "identify_os", lambda: "apt")
    monkeypatch.setattr(system, "_apt_installed", lambda pkg: False)
    monkeypatch.setattr(system.shell, "run", fake_run)

    assert system.install_package("jq") is True
    assert calls[0][0] == "apt-get" and "install" in calls[0]
    assert calls[1][:2] == ["apt-get", "update"]
    assert calls[2][0] == "apt-get" and calls[2][-1] == "jq"


def test_install_package_raises_when_retry_fails(monkeypatch):
    import subprocess
    from vwn.core import system

    def fake_run(cmd, *a, **k):
        raise subprocess.CalledProcessError(100, cmd)

    monkeypatch.setattr(system, "identify_os", lambda: "apt")
    monkeypatch.setattr(system, "_apt_installed", lambda pkg: False)
    monkeypatch.setattr(system.shell, "run", fake_run)

    with pytest.raises(subprocess.CalledProcessError):
        system.install_package("jq")


def test_run_install_tunnels_after_core_and_restart(monkeypatch):
    from vwn import install as install_mod
    from vwn.core import shell, system, config
    from vwn.modules import users, sub, security, psiphon
    from vwn.cores import refresh

    events = []
    monkeypatch.setattr(shell, "is_root", lambda: True)
    monkeypatch.setattr(system, "preflight", lambda: True)
    monkeypatch.setattr(system, "setup_system_dns", lambda: None)
    monkeypatch.setattr(system, "setup_swap", lambda: None)
    monkeypatch.setattr(system, "install_packages", lambda pkgs: True)
    monkeypatch.setattr(system, "install_package", lambda pkg: True)
    monkeypatch.setattr(system, "install_nginx", lambda *a, **k: None)
    monkeypatch.setattr(system, "install_xray", lambda *a, **k: None)
    monkeypatch.setattr(system, "nginx_has_grpc_module", lambda: True)
    monkeypatch.setattr(system, "get_server_ip", lambda: "1.2.3.4")
    monkeypatch.setattr(security, "_parse_ssh_port", lambda: 22)
    monkeypatch.setattr(security, "ipv6_disable", lambda: None)
    monkeypatch.setattr(install_mod, "_setup_ufw", lambda *a: None)
    monkeypatch.setattr(install_mod, "_provision_core",
                        lambda opts: events.append("provision"))
    monkeypatch.setattr(install_mod.cert, "provision_cert",
                        lambda *a, **k: events.append("cert"))
    monkeypatch.setattr(install_mod, "_enable_start",
                        lambda svc: events.append(f"start:{svc}"))
    monkeypatch.setattr(sub, "rebuild_all_sub_files", lambda *a, **k: None)
    monkeypatch.setattr(shell, "nginx_reload",
                        lambda: events.append("nginx_reload"))
    monkeypatch.setattr(config, "vwn_conf_set", lambda k, v: None)
    monkeypatch.setattr(users, "init_users_file", lambda: None)
    monkeypatch.setattr(users, "list_users",
                        lambda: [{"uuid": "u", "label": "default", "token": "t"}])
    monkeypatch.setattr(users, "add_user", lambda *a, **k: {})
    monkeypatch.setattr(psiphon, "install",
                        lambda *a, **k: events.append("psiphon"))
    monkeypatch.setattr(refresh, "restart_active_services",
                        lambda: events.append("restart_active"))

    install_mod.run_install(["--domain", "vpn.test", "--psiphon"])

    assert events.index("provision") < events.index("cert")
    assert events.index("cert") < events.index("nginx_reload")
    assert events.index("nginx_reload") < events.index("start:xray-reality")
    assert events.index("start:xray-reality") < events.index("psiphon")
    assert events.index("psiphon") < events.index("restart_active")


def test_install_psiphon_warp_installs_native_and_checks_10808(monkeypatch):
    from vwn import install as install_mod
    from vwn.core import shell
    from vwn.modules import psiphon, warp

    conf = {}
    monkeypatch.setattr(install_mod.config, "vwn_conf_get",
                        lambda k: conf.get(k))
    calls = []

    def fake_warp_install(method):
        calls.append(("warp", method))
        conf["WARP_METHOD"] = method

    monkeypatch.setattr(warp, "install", fake_warp_install)
    ports = []
    monkeypatch.setattr(shell, "port_listening",
                        lambda p, *a, **k: ports.append(p) or True)
    monkeypatch.setattr(
        psiphon, "install",
        lambda country, tunnel_mode="plain": calls.append(
            ("psiphon", country, tunnel_mode)) or True)

    install_mod._install_psiphon_warp("DE")
    assert calls == [("warp", "native"), ("psiphon", "DE", "warp")]
    assert ports == [10808]


def test_install_psiphon_warp_uses_existing_method_port(monkeypatch):
    from vwn import install as install_mod
    from vwn.core import shell
    from vwn.modules import psiphon, warp

    conf = {"WARP_METHOD": "amnezia"}
    monkeypatch.setattr(install_mod.config, "vwn_conf_get",
                        lambda k: conf.get(k))
    monkeypatch.setattr(warp, "install",
                        lambda m: (_ for _ in ()).throw(AssertionError("warp")))
    ports = []
    monkeypatch.setattr(shell, "port_listening",
                        lambda p, *a, **k: ports.append(p) or True)
    called = []
    monkeypatch.setattr(psiphon, "install",
                        lambda c, tunnel_mode="plain": called.append(
                            (c, tunnel_mode)) or True)

    install_mod._install_psiphon_warp("NL")
    assert ports == [10809]
    assert called == [("NL", "warp")]


def test_install_psiphon_warp_fails_on_warp_failure(monkeypatch):
    from vwn import install as install_mod
    from vwn.modules import psiphon, warp

    conf = {}
    monkeypatch.setattr(install_mod.config, "vwn_conf_get",
                        lambda k: conf.get(k))
    # установка WARP не выставила WARP_METHOD — шаг должен упасть
    monkeypatch.setattr(warp, "install", lambda m: None)
    called = []
    monkeypatch.setattr(psiphon, "install",
                        lambda *a, **k: called.append(a) or True)
    with pytest.raises(RuntimeError):
        install_mod._install_psiphon_warp("DE")
    assert called == []


def test_install_psiphon_warp_fails_when_port_not_listening(monkeypatch):
    from vwn import install as install_mod
    from vwn.core import shell
    from vwn.modules import psiphon

    conf = {"WARP_METHOD": "native"}
    monkeypatch.setattr(install_mod.config, "vwn_conf_get",
                        lambda k: conf.get(k))
    monkeypatch.setattr(shell, "port_listening", lambda *a, **k: False)
    called = []
    monkeypatch.setattr(psiphon, "install",
                        lambda *a, **k: called.append(a) or True)
    with pytest.raises(RuntimeError):
        install_mod._install_psiphon_warp("DE")
    assert called == []


def _patch_run_install(monkeypatch, events):
    from vwn import install as install_mod
    from vwn.core import shell, system, config
    from vwn.modules import users, sub, security
    from vwn.cores import refresh

    monkeypatch.setattr(shell, "is_root", lambda: True)
    monkeypatch.setattr(system, "preflight", lambda: True)
    monkeypatch.setattr(system, "setup_system_dns", lambda: None)
    monkeypatch.setattr(system, "setup_swap", lambda: None)
    monkeypatch.setattr(system, "install_packages", lambda pkgs: True)
    monkeypatch.setattr(system, "install_package", lambda pkg: True)
    monkeypatch.setattr(system, "install_nginx", lambda *a, **k: None)
    monkeypatch.setattr(system, "install_xray", lambda *a, **k: None)
    monkeypatch.setattr(system, "nginx_has_grpc_module", lambda: True)
    monkeypatch.setattr(system, "get_server_ip", lambda: "1.2.3.4")
    monkeypatch.setattr(security, "_parse_ssh_port", lambda: 22)
    monkeypatch.setattr(security, "ipv6_disable", lambda: None)
    monkeypatch.setattr(install_mod, "_setup_ufw", lambda *a: None)
    monkeypatch.setattr(install_mod, "_provision_core",
                        lambda opts: events.append("provision"))
    monkeypatch.setattr(install_mod.cert, "provision_cert",
                        lambda *a, **k: events.append("cert"))
    monkeypatch.setattr(install_mod, "_enable_start",
                        lambda svc: events.append(f"start:{svc}"))
    monkeypatch.setattr(sub, "rebuild_all_sub_files", lambda *a, **k: None)
    monkeypatch.setattr(shell, "nginx_reload",
                        lambda: events.append("nginx_reload"))
    monkeypatch.setattr(config, "vwn_conf_set", lambda k, v: None)
    monkeypatch.setattr(users, "init_users_file", lambda: None)
    monkeypatch.setattr(users, "list_users",
                        lambda: [{"uuid": "u", "label": "default", "token": "t"}])
    monkeypatch.setattr(users, "add_user", lambda *a, **k: {})
    monkeypatch.setattr(refresh, "restart_active_services",
                        lambda: events.append("restart_active"))
    monkeypatch.setattr(shell, "run",
                        lambda cmd, *a, **k: events.append(("cmd", tuple(cmd))))
    return install_mod


def test_run_install_jail_after_nginx_start(monkeypatch):
    from vwn.modules import security
    events = []
    install_mod = _patch_run_install(monkeypatch, events)
    monkeypatch.setattr(security, "webjail_enable",
                        lambda: events.append("webjail"))

    install_mod.run_install(["--domain", "vpn.test", "--jail"])

    assert "webjail" in events
    assert events.index("start:nginx") < events.index("webjail")
    assert events.index("provision") < events.index("webjail")


def test_install_packages_include_ping_and_dnsutils(monkeypatch):
    from vwn.core import system

    events: list = []
    install_mod = _patch_run_install(monkeypatch, events)
    captured: list[list[str]] = []
    monkeypatch.setattr(system, "install_packages",
                        lambda pkgs: captured.append(list(pkgs)) or True)

    install_mod.run_install(["--domain", "vpn.test"])

    assert captured
    assert "iputils-ping" in captured[0]
    assert "dnsutils" in captured[0]


def test_run_install_psiphon_warp_without_psiphon_flag(monkeypatch):
    events: list = []
    install_mod = _patch_run_install(monkeypatch, events)
    monkeypatch.setattr(
        install_mod, "_install_psiphon_warp",
        lambda country: events.append(("psiphon_warp", country)))

    install_mod.run_install(
        ["--domain", "vpn.test", "--psiphon-warp"])

    assert ("psiphon_warp", "") in events


def test_webjail_enable_fresh_mock_passes(monkeypatch, tmp_path):
    import glob
    from vwn.modules import security, privacy

    jail = tmp_path / "jail.local"
    filt = tmp_path / "filter.d" / "nginx-probe.conf"
    monkeypatch.setattr(privacy, "status", lambda: {"enabled": False})
    monkeypatch.setattr(security, "_F2B_JAIL_LOCAL", str(jail))
    monkeypatch.setattr(security, "_WEBJAIL_FILTER", str(filt))
    monkeypatch.setattr(security.shell, "service_active", lambda s: True)
    monkeypatch.setattr(glob, "glob", lambda p: ["/var/log/nginx/access.log"])
    monkeypatch.setattr(security.shell, "run", lambda *a, **k: type(
        "R", (), {"returncode": 0, "stdout": ""})())

    security.webjail_enable()

    assert filt.is_file()
    assert "[nginx-probe]" in jail.read_text(encoding="utf-8")


def test_run_install_stops_old_core_before_provision_and_starts_new_after(
        monkeypatch):
    from vwn import install as install_mod
    from vwn.core import shell, system, config
    from vwn.modules import users, sub, security
    from vwn.cores import refresh

    events = []
    monkeypatch.setattr(shell, "is_root", lambda: True)
    monkeypatch.setattr(system, "preflight", lambda: True)
    monkeypatch.setattr(system, "setup_system_dns", lambda: None)
    monkeypatch.setattr(system, "setup_swap", lambda: None)
    monkeypatch.setattr(system, "install_packages", lambda pkgs: True)
    monkeypatch.setattr(system, "install_package", lambda pkg: True)
    monkeypatch.setattr(system, "install_nginx", lambda *a, **k: None)
    monkeypatch.setattr(system, "install_xray", lambda *a, **k: None)
    monkeypatch.setattr(system, "nginx_has_grpc_module", lambda: True)
    monkeypatch.setattr(system, "get_server_ip", lambda: "1.2.3.4")
    monkeypatch.setattr(security, "_parse_ssh_port", lambda: 22)
    monkeypatch.setattr(security, "ipv6_disable", lambda: None)
    monkeypatch.setattr(install_mod, "_setup_ufw", lambda *a: None)
    monkeypatch.setattr(install_mod, "_provision_core",
                        lambda opts: events.append(("provision",)))
    monkeypatch.setattr(install_mod.cert, "provision_cert", lambda *a, **k: None)
    monkeypatch.setattr(install_mod, "_enable_start",
                        lambda svc: events.append(("start", svc)))
    monkeypatch.setattr(sub, "rebuild_all_sub_files", lambda *a, **k: None)
    monkeypatch.setattr(shell, "nginx_reload", lambda: None)
    monkeypatch.setattr(shell, "run",
                        lambda cmd, *a, **k: events.append(tuple(cmd)))
    monkeypatch.setattr(config, "vwn_conf_set", lambda k, v: None)
    monkeypatch.setattr(users, "init_users_file", lambda: None)
    monkeypatch.setattr(users, "list_users",
                        lambda: [{"uuid": "u", "label": "default", "token": "t"}])
    monkeypatch.setattr(users, "add_user", lambda *a, **k: {})
    monkeypatch.setattr(refresh, "restart_active_services", lambda: None)

    install_mod.run_install(["--domain", "vpn.test"])

    i_stop = events.index(("systemctl", "stop", "xray-reality"))
    i_disable = events.index(("systemctl", "disable", "xray-reality"))
    i_provision = events.index(("provision",))
    i_start = events.index(("start", "xray-reality"))
    assert i_stop < i_provision
    assert i_disable < i_provision
    assert i_provision < i_start


def test_parse_int_flag_bad_value_message():
    with pytest.raises(ValueError, match="ожидается целое число"):
        parse_auto_args(["--domain", "x.com", "--ssh-port", "abc"])


def test_install_packages_batches_missing_into_one_command(monkeypatch):
    from vwn.core import system

    calls = []
    os_calls = []

    class R:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(system, "identify_os",
                        lambda: os_calls.append(1) or "apt")
    monkeypatch.setattr(system, "_apt_installed",
                        lambda pkg: pkg == "curl")
    monkeypatch.setattr(system.shell, "run",
                        lambda cmd, *a, **k: calls.append(list(cmd)) or R())

    assert system.install_packages(["curl", "jq", "socat"]) is True
    assert len(os_calls) == 1
    assert len(calls) == 1
    assert calls[0][0] == "apt-get"
    assert calls[0][-2:] == ["jq", "socat"]
    assert "curl" not in calls[0]


def test_install_packages_all_installed_runs_nothing(monkeypatch):
    from vwn.core import system

    calls = []
    monkeypatch.setattr(system, "identify_os", lambda: "apt")
    monkeypatch.setattr(system, "_apt_installed", lambda pkg: True)
    monkeypatch.setattr(system.shell, "run",
                        lambda cmd, *a, **k: calls.append(cmd))
    assert system.install_packages(["curl", "jq"]) is True
    assert calls == []


def test_install_packages_dnf_batch(monkeypatch):
    from vwn.core import system

    calls = []

    class R:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(system, "identify_os", lambda: "dnf")
    monkeypatch.setattr(system.shell, "run",
                        lambda cmd, *a, **k: calls.append(list(cmd)) or R())
    assert system.install_packages(["jq", "curl"]) is True
    assert len(calls) == 1
    assert calls[0][-2:] == ["jq", "curl"]


def test_pick_best_dns_parallel_and_selection(monkeypatch):
    import threading
    import time
    from vwn.core import system

    lock = threading.Lock()
    state = {"active": 0, "max": 0}
    calls = []

    def fake_latency(dns, timeout=3):
        with lock:
            state["active"] += 1
            state["max"] = max(state["max"], state["active"])
            calls.append(dns)
        time.sleep(0.03)
        with lock:
            state["active"] -= 1
        return {
            "1.1.1.1": 5.0, "8.8.8.8": 1.0, "9.9.9.9": 3.0,
            "2606:4700:4700::1111": 2.0,
            "2001:4860:4860::8888": 1.5,
        }.get(dns, 9999)

    monkeypatch.setattr(system, "_test_dns_latency", fake_latency)
    v4, v6 = system._pick_best_dns()
    assert state["max"] > 1
    assert len(calls) == 20
    assert v4 == ["8.8.8.8", "9.9.9.9"]
    assert v6 == ["2001:4860:4860::8888", "2606:4700:4700::1111"]


def test_pick_best_dns_fallback_when_all_v4_fail(monkeypatch):
    from vwn.core import system
    monkeypatch.setattr(system, "_test_dns_latency", lambda dns, timeout=3: 9999)
    v4, v6 = system._pick_best_dns()
    assert v4 == ["1.1.1.1", "9.9.9.9"]
    assert v6 == []


def test_get_server_ip_returns_first_fast_url_without_waiting_slow(monkeypatch):
    import threading
    import time
    import urllib.request
    from vwn.core import system

    class Resp:
        def __init__(self, data):
            self.data = data

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return self.data

    def fake_urlopen(url, timeout=0):
        if "api.ipify.org" in url or "checkip.amazonaws.com" in url:
            time.sleep(0.6)
            return Resp(b"9.9.9.9")
        return Resp(b"5.6.7.8")

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    start = time.monotonic()
    ip = system.get_server_ip()
    elapsed = time.monotonic() - start
    assert ip == "5.6.7.8"
    assert elapsed < 0.35


def test_install_geo_databases_skips_current_files_and_logs_errors(
        tmp_path, monkeypatch, capsys):
    from vwn.core import system

    geo_dir = tmp_path / "xray"
    geo_dir.mkdir()
    (geo_dir / "geoip.dat").write_bytes(b"x")
    (geo_dir / "geosite.dat").write_bytes(b"y")
    calls = []

    class R:
        def __init__(self, rc=0, err=""):
            self.returncode = rc
            self.stdout = ""
            self.stderr = err

    def fake_run(cmd, *a, **k):
        calls.append(list(cmd))
        if cmd[-1].endswith("GeoLite2-Country.mmdb"):
            return R(1, "denied")
        return R(0)

    monkeypatch.setattr(system, "XRAY_GEO_DIR", str(geo_dir))
    monkeypatch.setattr(system, "MMDB_FILE", str(tmp_path / "GeoLite2-Country.mmdb"))
    monkeypatch.setattr(system.shell, "run", fake_run)

    system._install_geo_databases()

    geo_cmds = [c for c in calls if c[-1].endswith(("geoip.dat", "geosite.dat"))]
    assert len(geo_cmds) == 2
    assert all("-z" in c for c in geo_cmds)
    out = capsys.readouterr()
    assert "warn: не удалось скачать GeoLite2-Country.mmdb" in out.out


def test_run_install_dies_on_unknown_flags(monkeypatch, capsys):
    from vwn import install as install_mod
    from vwn.core import shell
    monkeypatch.setattr(shell, "is_root", lambda: True)
    with pytest.raises(SystemExit) as exc:
        install_mod.run_install(["--domain", "vpn.test", "--nope"])
    assert exc.value.code != 0
    out = capsys.readouterr()
    assert "Неизвестные флаги" in out.out + out.err
    assert "--nope" in out.out + out.err


def test_run_install_dies_on_bad_ssh_port(monkeypatch, capsys):
    from vwn import install as install_mod
    from vwn.core import shell
    monkeypatch.setattr(shell, "is_root", lambda: True)
    with pytest.raises(SystemExit) as exc:
        install_mod.run_install(["--domain", "vpn.test", "--ssh-port", "abc"])
    assert exc.value.code != 0
    out = capsys.readouterr()
    assert "ожидается целое число" in out.out + out.err
    assert "Traceback" not in out.out + out.err


def test_run_install_subscriptions_strict_failure_exits_nonzero(
        monkeypatch, capsys):
    from vwn.modules import sub

    events: list = []
    install_mod = _patch_run_install(monkeypatch, events)
    strict_calls = []

    def fail_sub(*a, **kw):
        strict_calls.append(kw.get("strict"))
        raise RuntimeError("Подписки не пересобраны: нет SERVER_IP")

    monkeypatch.setattr(sub, "rebuild_all_sub_files", fail_sub)

    with pytest.raises(SystemExit) as exc:
        install_mod.run_install(["--domain", "vpn.test"])

    assert exc.value.code != 0
    assert strict_calls == [True]
    out = capsys.readouterr()
    assert "FAIL" in out.out + out.err
    assert "Traceback" not in out.out + out.err


def test_cli_provision_restarts_services_on_post_error(monkeypatch):
    from click.testing import CliRunner
    from vwn import cli as vcli, install as install_mod
    from vwn.modules import sub as sub_mod
    from vwn.cores import refresh

    calls = []
    monkeypatch.setattr(install_mod, "_provision_core", lambda opts: None)

    def boom(*a, **k):
        raise RuntimeError("subs boom")

    monkeypatch.setattr(sub_mod, "rebuild_all_sub_files", boom)
    monkeypatch.setattr(refresh, "restart_active_services",
                        lambda: calls.append(1))
    r = CliRunner().invoke(vcli.cli, ["provision", "--domain", "vpn.example.com"])
    assert r.exit_code != 0
    assert "subs boom" in r.output
    assert calls == [1]


def test_apt_installed_captures_dpkg_output(monkeypatch, capsys):
    from vwn.core import system

    seen = {}

    class R:
        returncode = 0
        stdout = "Package: curl\nStatus: install ok installed\n"
        stderr = ""

    def fake_run(cmd, *a, **k):
        seen["capture"] = k.get("capture")
        return R()

    monkeypatch.setattr(system.shell, "run", fake_run)
    assert system._apt_installed("curl") is True
    assert seen["capture"] is True
