"""Логика установщика VWNpy.

Чистая логика (парсинг/валидация опций) отделена от ОС-зависимого
исполнения, чтобы её можно было тестировать без сервера.
"""

from dataclasses import dataclass, field
from typing import List

from vwn.core import cert, config, shell, system
from vwn.core.color import C, console
from vwn.modules import sub, xray
from vwn.core.validate import validate_domain, validate_port, validate_url


@dataclass
class InstallOptions:
    """Опции автоустановки. Reality+gRPC+XHTTP ставятся всегда."""

    domain: str = ""
    stub: str = "https://httpbin.org/"
    lang: str = "ru"
    reality_dest: str = "microsoft.com:443"
    reality_port: int = 443
    cert_method: str = "standalone"
    cf_email: str = ""
    cf_key: str = ""
    ssh_port: int = 22
    bbr: bool = False
    fail2ban: bool = False
    no_warp: bool = False
    no_vless_enc: bool = False
    jail: bool = False
    ipv6: bool = False
    cpu_guard: bool = False
    psiphon: bool = False
    psiphon_country: str = ""
    psiphon_warp: bool = False
    core: str = "xray"
    xhttp_mode: str = "auto"
    reality_mode: str | None = None
    vless_encryption: bool | None = None
    preserve_existing: bool = False

    unknown: List[str] = field(default_factory=list)


_VALUE_FLAGS = {
    "--domain": "domain", "--stub": "stub", "--lang": "lang",
    "--reality-port": "reality_port",
    "--cert-method": "cert_method", "--cf-email": "cf_email", "--cf-key": "cf_key",
    "--ssh-port": "ssh_port", "--psiphon-country": "psiphon_country",
    "--core": "core",
}

_BOOL_FLAGS = {
    "--bbr": "bbr", "--fail2ban": "fail2ban", "--no-warp": "no_warp",
    "--jail": "jail", "--ipv6": "ipv6", "--cpu-guard": "cpu_guard",
    "--psiphon": "psiphon", "--psiphon-warp": "psiphon_warp",
    "--no-vless-enc": "no_vless_enc",
}


def parse_auto_args(argv: List[str]) -> InstallOptions:
    opts = InstallOptions()
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--") and "=" in a:
            flag, eq_val = a.split("=", 1)
            if flag in _VALUE_FLAGS:
                if not eq_val:
                    raise ValueError(f"{flag} требует значение")
                key = _VALUE_FLAGS[flag]
                if key in ("reality_port", "ssh_port"):
                    try:
                        setattr(opts, key, int(eq_val))
                    except ValueError:
                        raise ValueError(
                            f"{flag}: ожидается целое число, получено {eq_val!r}") from None
                else:
                    setattr(opts, key, eq_val)
                i += 1
                continue
        if a in _VALUE_FLAGS:
            key = _VALUE_FLAGS[a]
            if i + 1 >= len(argv):
                raise ValueError(f"{a} требует значение")
            val = argv[i + 1]
            i += 2
            if key in ("reality_port", "ssh_port"):
                try:
                    setattr(opts, key, int(val))
                except ValueError:
                    raise ValueError(f"{a}: ожидается целое число, получено {val!r}") from None
            else:
                setattr(opts, key, val)
        elif a in _BOOL_FLAGS:
            setattr(opts, _BOOL_FLAGS[a], True)
            i += 1
        else:
            opts.unknown.append(a)
            i += 1
    return opts


def validate_auto_options(opts: InstallOptions) -> None:
    validate_domain(opts.domain)
    validate_url(opts.stub)

    if opts.cert_method not in ("cf", "standalone", "self"):
        raise ValueError("--cert-method: допустимо 'cf', 'standalone' или 'self'")
    if opts.cert_method == "cf":
        if not opts.cf_email:
            raise ValueError("--cf-email обязателен при --cert-method cf")
        if not opts.cf_key:
            raise ValueError("--cf-key обязателен при --cert-method cf")

    validate_port(opts.reality_port, 443, 65535)
    _internal_ports = (8443, 50001, 50002, 50003, 40002, 40003, 40004,
                       10808, 10809)
    if opts.reality_port in _internal_ports:
        raise ValueError(
            f"--reality-port {opts.reality_port}: внутренний порт занят сервисами VWN")
    if opts.ssh_port:
        validate_port(opts.ssh_port, 1, 65535)
        if opts.ssh_port in (opts.reality_port, *_internal_ports):
            raise ValueError(
                f"--ssh-port {opts.ssh_port}: конфликт с портом ядра/сервисов VWN")

    if opts.psiphon_country:
        if not (len(opts.psiphon_country) == 2 and opts.psiphon_country.isalpha()):
            raise ValueError("--psiphon-country: 2-буквенный код (DE, NL, US...)")
        opts.psiphon_country = opts.psiphon_country.upper()

    if opts.psiphon_warp and opts.no_warp:
        raise ValueError("--psiphon-warp несовместим с --no-warp")
    if opts.core not in ("xray", "mihomo"):
        raise ValueError("--core: допустимо 'xray' или 'mihomo'")


def _setup_ufw(ufw_allow) -> None:
    from vwn.modules.security import _parse_ssh_port
    ufw_allow(_parse_ssh_port(), "tcp", "SSH")
    ufw_allow(443, "tcp", "HTTPS/Reality")
    shell.run(["ufw", "--force", "enable"], check=True, timeout=30)


def _enable_start(service: str) -> None:
    shell.run(["systemctl", "enable", service], check=True)
    shell.run(["systemctl", "restart", service], check=True)



def _vless_arg(opts: "InstallOptions") -> "bool | None":
    if opts.preserve_existing and opts.vless_encryption is None:
        return None
    if opts.vless_encryption is not None:
        return opts.vless_encryption
    return not opts.no_vless_enc


def _provision_core(opts: "InstallOptions") -> None:
    """Сгенерировать конфиги выбранного ядра."""
    if opts.core == "xray":
        xray.provision_configs(
            opts.domain, opts.stub,
            reality_port=opts.reality_port,
            xhttp_mode=opts.xhttp_mode,
            vless_encryption=_vless_arg(opts),
            reality_mode=opts.reality_mode,
        )
        config.vwn_conf_set("CORE", "xray")
        shell.run(["systemctl", "daemon-reload"], check=False)
        return

    from vwn.cores import keystore, registry
    from vwn.cores.base import ProvisionParams

    backend = registry.get_core("mihomo")
    private_key, public_key = backend.generate_reality_keypair()
    if opts.preserve_existing:
        decryption = keystore.vless_decryption()
        encryption = keystore.vless_encryption()
        if decryption == "none":
            encryption = ""
    elif opts.no_vless_enc:
        decryption, encryption = "none", ""
    else:
        decryption, encryption = backend.generate_vless_keypair()

    reality_mode = opts.reality_mode or config.vwn_conf_get("REALITY_MODE") or "xhttp"
    uuid_ = xray.generate_uuid()
    grpc_service = system.generate_grpc_service()
    xhttp_path = "/" + system.generate_random_path().strip("/")
    ws_path = "/" + system.generate_random_path().strip("/")
    short_id = xray.generate_short_id()

    config.vwn_conf_set("DOMAIN", opts.domain)
    config.vwn_conf_set("STUB_URL", opts.stub)
    config.vwn_conf_set("UUID", uuid_)
    config.vwn_conf_set("GRPC_SERVICE", grpc_service)
    config.vwn_conf_set("XHTTP_PATH", xhttp_path)
    config.vwn_conf_set("WS_PATH", ws_path)
    config.vwn_conf_set("REALITY_DEST", f"{opts.domain}:443")
    config.vwn_conf_set("REALITY_PORT", str(opts.reality_port))
    config.vwn_conf_set("REALITY_MODE", reality_mode)
    config.vwn_conf_set("REALITY_XHTTP_PATH", xhttp_path)
    config.vwn_conf_set("REALITY_XHTTP_MODE", "auto")
    config.vwn_conf_set("XHTTP_MODE", opts.xhttp_mode)
    config.vwn_conf_set("REALITY_PUBKEY", public_key)
    config.vwn_conf_set("SHORT_ID", short_id)
    config.vwn_conf_set("VLESS_DECRYPTION", decryption)
    if encryption:
        config.vwn_conf_set("VLESS_ENCRYPTION", encryption)
    else:
        config.vwn_conf_del("VLESS_ENCRYPTION")
    keystore.set("REALITY_PRIVKEY", private_key, overwrite=True)
    keystore.set("REALITY_PUBKEY", public_key, overwrite=True)
    keystore.set("SHORT_ID", short_id, overwrite=True)
    keystore.set("VLESS_DECRYPTION", decryption, overwrite=True)
    keystore.set("VLESS_ENCRYPTION", encryption, overwrite=True)

    params = ProvisionParams(
        domain=opts.domain,
        stub=opts.stub,
        uuid=uuid_,
        grpc_service=grpc_service,
        xhttp_path=xhttp_path,
        reality_xhttp_path=xhttp_path,
        ws_path=ws_path,
        short_id=short_id,
        private_key=private_key,
        reality_mode=reality_mode,
        reality_port=opts.reality_port,
        fallback_port=config.NGINX_LOOPBACK_PORT,
        decryption=decryption,
        vless_encryption=_vless_arg(opts),
    )
    backend.provision(params)
    config.vwn_conf_set("CORE", "mihomo")
    shell.run(["systemctl", "daemon-reload"], check=False)


def run_install(argv: "list | None" = None) -> None:
    console.print(f"{C['cyan']}=== VWNpy: установка ==={C['reset']}")
    if not shell.is_root():
        shell.die("Запустите от имени root (sudo bash install.sh)")

    try:
        opts = parse_auto_args(argv or [])
        validate_auto_options(opts)
    except ValueError as exc:
        shell.die(str(exc))
    if opts.unknown:
        shell.die("Неизвестные флаги: " + " ".join(opts.unknown))

    if not system.preflight():
        shell.die("Проверки окружения провалены.")

    failed: list[str] = []

    def task(desc: str, func, *args, **kw) -> bool:
        ok = shell.run_task(desc, func, *args, **kw)
        if not ok:
            failed.append(desc)
        return ok

    task("Системный DNS", system.setup_system_dns)
    task("Swap при нехватке RAM", system.setup_swap)

    packages = ("curl", "jq", "socat", "qrencode", "python3", "unzip",
                "openssl", "e2fsprogs", "netcat-openbsd", "cron",
                "gnupg2", "lsb-release", "software-properties-common",
                "mmdb-bin", "iproute2")
    task("Установка пакетов", lambda: system.install_packages(packages))

    # install_nginx() возвращает False при успешном no-op (уже установлен);
    # для run_task это не провал — оборачиваем в None.
    task(f"Установка nginx {system.NGINX_TARGET_VER} (из исходников)",
         lambda: (system.install_nginx(), None)[1])

    if opts.core == "mihomo":
        from vwn.cores import registry
        task("Установка mihomo", lambda: registry.get_core("mihomo").install())
    else:
        task("Установка Xray-core", system.install_xray)

    from vwn.modules.security import ufw_allow
    from vwn.modules.security import _parse_ssh_port, change_ssh_port
    if opts.ssh_port and opts.ssh_port != _parse_ssh_port():
        task("Смена SSH порта",
             lambda: change_ssh_port(opts.ssh_port))

    task("UFW (брандмауэр): правила + включение",
         lambda: _setup_ufw(ufw_allow))

    if not system.nginx_has_grpc_module():
        shell.die("nginx собран без http_grpc_module. "
                  "gRPC и XHTTP не заработают.")

    # ── Безопасность ──────────────────────────────────────────────────
    if opts.bbr:
        from vwn.modules.security import bbr_enable
        task("BBR", bbr_enable)
    if opts.fail2ban:
        from vwn.modules.security import fail2ban_install
        task("Fail2Ban", fail2ban_install)
    if opts.jail:
        from vwn.modules.security import webjail_enable
        task("WebJail (nginx)", webjail_enable)
    if not opts.ipv6:
        from vwn.modules.security import ipv6_disable
        task("Отключение IPv6", ipv6_disable)
    if opts.cpu_guard:
        from vwn.modules.security import cpu_guard_enable
        task("CPU Guard", cpu_guard_enable)

    # ── Конфиги + сертификат + юниты + старт ──────────────────────────
    task(
        "Генерация конфигов (Reality/gRPC/XHTTP + loopback-nginx + unit-файлы)",
        lambda: _provision_core(opts),
    )

    task(
        f"SSL-сертификат ({opts.cert_method})",
        lambda: cert.provision_cert(opts.domain, opts.cert_method,
                                    opts.cf_email, opts.cf_key),
    )

    # ── Подписки ──────────────────────────────────────────────────────
    server_ip = system.get_server_ip()
    config.vwn_conf_set("SERVER_IP", server_ip)

    from vwn.modules import users
    users.init_users_file()
    user_list = users.list_users()
    if not user_list:
        users.add_user("default")

    task("Генерация подписок (sub_map + .txt + .html + .yaml)",
         sub.rebuild_all_sub_files)

    task("Проверка и перезагрузка nginx", shell.nginx_reload)

    from vwn.cores import registry
    core_services = list(registry.active_services(registry.get_core(opts.core)))
    for svc in core_services + [config.NGINX_SERVICE]:
        task(f"Включение и старт {svc}",
             lambda s=svc: _enable_start(s))

    # ── Туннели (после ядра/сертификата/старта — их outbound'ы попадают
    #    в конфиги активного ядра и маршрутизацию) ─────────────────────
    if opts.psiphon_warp:
        from vwn.modules.psiphon import install as install_psiphon
        task("Psiphon + WARP", lambda: install_psiphon(opts.psiphon_country, tunnel_mode="warp"))
    elif opts.psiphon:
        from vwn.modules.psiphon import install as install_psiphon
        task("Psiphon tunnel", lambda: install_psiphon(opts.psiphon_country))
    if opts.no_warp:
        from vwn.modules.warp import remove as remove_warp
        task("Удаление WARP", remove_warp)

    from vwn.cores import refresh
    task("Применение туннелей (рестарт активного ядра)",
         refresh.restart_active_services)

    if failed:
        shell.die("Провалены шаги установки: " + "; ".join(failed))

    # ── Пост-инсталл ──────────────────────────────────────────────
    user_list = users.list_users()
    if user_list:
        u = user_list[0]
        safe = users.safe_label(u["label"])
        sub_url = f"https://{opts.domain}/sub/{safe}_{u['token']}.txt"
        html_url = f"https://{opts.domain}/sub/{safe}_{u['token']}.html"
        console.print(f"\n{C['green']}=== Установка завершена ==={C['reset']}")
        console.print(f"\n  Подписка: {C['cyan']}{sub_url}{C['reset']}")
        console.print(f"\n  {C['yellow']}Полезные команды:{C['reset']}")
        console.print(f"    vwn menu          TUI-меню (управление, QR-коды)")
        console.print(f"    vwn qr            QR-код первого конфига в терминале")
        console.print(f"    vwn status        Диагностика сервера")
        console.print(f"\n  Откройте в браузере для сканирования QR:")
        console.print(f"    {C['cyan']}{html_url}{C['reset']}\n")
