"""Логика установщика VWNpy.

Чистая логика (парсинг/валидация опций) отделена от ОС-зависимого
исполнения, чтобы её можно было тестировать без сервера.
"""

import json
import os
from dataclasses import dataclass, field
from typing import List

from vwn.core import cert, config, shell, system
from vwn.core.atomic import write_atomic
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
    cdn_provider: str = ""
    gcore_domain: str = ""
    gcore_dns_mode: str = "gcore"
    gcore_token: str = ""
    gcore_token_file: str = ""
    gcore_cert: str = ""
    gcore_key: str = ""
    gcore_flags_used: bool = False

    unknown: List[str] = field(default_factory=list)


_VALUE_FLAGS = {
    "--domain": "domain", "--stub": "stub", "--lang": "lang",
    "--reality-port": "reality_port",
    "--cert-method": "cert_method", "--cf-email": "cf_email", "--cf-key": "cf_key",
    "--ssh-port": "ssh_port", "--psiphon-country": "psiphon_country",
    "--core": "core", "--xhttp-mode": "xhttp_mode",
    "--reality-mode": "reality_mode",
    "--cdn-provider": "cdn_provider",
    "--gcore-domain": "gcore_domain",
    "--gcore-dns-mode": "gcore_dns_mode",
    "--gcore-token": "gcore_token",
    "--gcore-token-file": "gcore_token_file",
    "--gcore-cert": "gcore_cert",
    "--gcore-key": "gcore_key",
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
        if a.startswith("--gcore-"):
            opts.gcore_flags_used = True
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


def _validate_gcore_token_format(token: str, source: str) -> str:
    tok = (token or "").strip()
    if not tok or any(ch.isspace() for ch in tok):
        raise ValueError(
            f"{source}: Gcore API-токен не должен быть пустым или содержать пробелы")
    return tok


def _read_gcore_token_file(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise ValueError(
            f"--gcore-token-file: не удалось прочитать {path}: "
            f"{exc.strerror or exc}") from None
    return _validate_gcore_token_format(text, "--gcore-token-file")


def _gcore_requested(opts: InstallOptions) -> bool:
    return bool(
        opts.cdn_provider == "gcore" or opts.gcore_flags_used
        or opts.gcore_domain or opts.gcore_token or opts.gcore_token_file
        or opts.gcore_cert or opts.gcore_key)


def _resolve_gcore_token(opts: InstallOptions) -> str:
    """Приоритет: --gcore-token → --gcore-token-file → env → vwn.conf."""
    if opts.gcore_token:
        return _validate_gcore_token_format(opts.gcore_token, "--gcore-token")
    if opts.gcore_token_file:
        return _read_gcore_token_file(opts.gcore_token_file)
    env_tok = os.environ.get("GCORE_API_KEY")
    if env_tok is not None and env_tok.strip():
        return _validate_gcore_token_format(env_tok, "GCORE_API_KEY")
    existing = (config.vwn_conf_get("GCORE_API_KEY") or "").strip()
    if existing:
        return _validate_gcore_token_format(existing, "GCORE_API_KEY (vwn.conf)")
    raise ValueError(
        "Gcore API-токен не задан (--gcore-token, --gcore-token-file, "
        "GCORE_API_KEY или vwn.conf)")


def validate_auto_options(opts: InstallOptions) -> None:
    validate_domain(opts.domain)
    validate_url(opts.stub)

    if opts.xhttp_mode not in ("auto", "stream-one", "stream-up",
                               "packet-up", "none"):
        raise ValueError(
            "--xhttp-mode: допустимо auto, stream-one, stream-up, packet-up или none")
    if opts.reality_mode is not None and opts.reality_mode not in ("tcp", "xhttp"):
        raise ValueError("--reality-mode: допустимо 'tcp' или 'xhttp'")
    if opts.cdn_provider not in ("", "cloudflare", "gcore"):
        raise ValueError("--cdn-provider: допустимо 'cloudflare' или 'gcore'")
    if opts.gcore_dns_mode not in ("gcore", "manual"):
        raise ValueError("--gcore-dns-mode: допустимо 'gcore' или 'manual'")
    gcore_flags = bool(
        opts.gcore_flags_used or opts.gcore_domain or opts.gcore_token
        or opts.gcore_token_file or opts.gcore_cert or opts.gcore_key)
    if opts.cdn_provider == "cloudflare" and gcore_flags:
        raise ValueError(
            "--cdn-provider cloudflare несовместим с --gcore-* флагами")
    if _gcore_requested(opts):
        if not opts.gcore_domain:
            raise ValueError(
                "--cdn-provider gcore / --gcore-* требует --gcore-domain")
        validate_domain(opts.gcore_domain)
        if bool(opts.gcore_cert) != bool(opts.gcore_key):
            raise ValueError(
                "--gcore-cert и --gcore-key должны быть указаны вместе")
        if opts.gcore_token:
            _validate_gcore_token_format(opts.gcore_token, "--gcore-token")
        elif opts.gcore_token_file:
            _read_gcore_token_file(opts.gcore_token_file)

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
    if opts.psiphon_warp:
        # --psiphon-warp подразумевает установку Psiphon поверх WARP.
        opts.psiphon = True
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


def _snapshot_file(path: str):
    try:
        with open(path, "rb") as fh:
            content = fh.read()
        mode = os.stat(path).st_mode & 0o7777
        return content, mode
    except OSError:
        return None


def _snapshot_core_state() -> dict:
    paths = {config.vwn_conf_path(), config.NGINX_LOOPBACK_CONF,
             config.NGINX_MAIN_CONF}
    for name in config.XRAY_CONFIG_FILES:
        base = os.path.join(config.XRAY_DIR, name)
        paths.add(base)
        paths.add(base + ".disabled")
    for key in ("reality", "grpc", "xhttp", "ws"):
        paths.add(os.path.join(config.MIHOMO_DIR, key, f"{key}.yaml"))
    return {path: _snapshot_file(path) for path in paths}


def _restore_core_state(snap: dict) -> None:
    for path, entry in snap.items():
        try:
            if entry is None:
                if os.path.exists(path):
                    os.remove(path)
                continue
            if _snapshot_file(path) == entry:
                continue
            write_atomic(path, entry[0], mode=entry[1])
        except OSError as exc:
            print(f"warn: не удалось восстановить {path}: {exc}")


def _old_core_services() -> tuple[list[str], str]:
    from vwn.cores import registry

    old_name = config.core_name()
    backend = registry.get_core(old_name)
    return list(registry.active_services(backend)), old_name


def _stop_old_core_services(services: list[str]) -> None:
    for svc in services:
        shell.run(["systemctl", "stop", svc], check=False)
        shell.run(["systemctl", "disable", svc], check=False)


def _provision_core(opts: "InstallOptions") -> None:
    """Сгенерировать конфиги выбранного ядра."""
    from vwn.cores import registry

    old_services, old_name = _old_core_services()
    snap = _snapshot_core_state()
    try:
        if not getattr(opts, "_old_services_stopped", False):
            _stop_old_core_services(old_services)
        config.vwn_conf_set("CORE", opts.core)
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
        else:
            _provision_mihomo(opts, registry)
        for svc in registry.active_services(registry.get_core(opts.core)):
            shell.run(["systemctl", "enable", svc], check=False)
    except BaseException:
        _restore_core_state(snap)
        config.vwn_conf_set("CORE", old_name)
        for svc in old_services:
            shell.run(["systemctl", "enable", svc], check=False)
            shell.run(["systemctl", "start", svc], check=False)
        raise


def _provision_mihomo(opts: "InstallOptions", registry) -> None:
    from vwn.cores import keystore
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
        decryption, encryption = backend.generate_vless_keypair(strict=True)
        if not decryption or decryption == "none" or not encryption:
            raise RuntimeError(
                "mihomo: не удалось сгенерировать ключи VLESS Encryption "
                "(используйте --no-vless-enc для отключения)")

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
    if reality_mode == "xhttp":
        config.vwn_conf_set("REALITY_XHTTP_MODE", opts.xhttp_mode)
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


def _install_psiphon_warp(country: str) -> None:
    """Установить WARP (если нет), проверить порт и запустить Psiphon поверх WARP."""
    from vwn.modules import psiphon, warp

    if not (config.vwn_conf_get("WARP_METHOD") or ""):
        warp.install("native")
        if not (config.vwn_conf_get("WARP_METHOD") or ""):
            raise RuntimeError("WARP не установлен — Psiphon поверх WARP не запущен")
    port = psiphon._warp_port()
    if not shell.port_listening(port):
        raise RuntimeError(
            f"WARP не готов: 127.0.0.1:{port} не слушает — Psiphon не запущен")
    if not psiphon.install(country, tunnel_mode="warp"):
        raise RuntimeError("Psiphon не запустился")


def run_install(argv: "list | None" = None) -> None:
    console.print(f"{C['cyan']}=== VWNpy: установка ==={C['reset']}")
    if not shell.is_root():
        shell.die("Запустите от имени root (sudo bash install.sh)")

    try:
        opts = parse_auto_args(argv or [])
    except ValueError as exc:
        shell.die(str(exc))
    if opts.unknown:
        shell.die("Неизвестные флаги: " + " ".join(opts.unknown))
    try:
        validate_auto_options(opts)
    except ValueError as exc:
        shell.die(str(exc))

    gcore_token = ""
    if _gcore_requested(opts):
        try:
            gcore_token = _resolve_gcore_token(opts)
        except ValueError as exc:
            shell.die(str(exc))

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
                "mmdb-bin", "iproute2", "iputils-ping", "dnsutils")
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
    if not opts.ipv6:
        from vwn.modules.security import ipv6_disable
        task("Отключение IPv6", ipv6_disable)
    if opts.cpu_guard:
        from vwn.modules.security import cpu_guard_enable
        task("CPU Guard", cpu_guard_enable)

    # ── Конфиги + сертификат + юниты + старт ──────────────────────────
    old_services, _ = _old_core_services()
    _stop_old_core_services(old_services)
    opts._old_services_stopped = True
    provision_ok = task(
        "Генерация конфигов (Reality/gRPC/XHTTP + loopback-nginx + unit-файлы)",
        lambda: _provision_core(opts),
    )
    opts._old_services_stopped = False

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
         lambda: sub.rebuild_all_sub_files(strict=True))

    task("Проверка и перезагрузка nginx", shell.nginx_reload)

    from vwn.cores import registry
    core_services = []
    if provision_ok:
        core_services = list(
            registry.active_services(registry.get_core(opts.core)))
    for svc in core_services + [config.NGINX_SERVICE]:
        task(f"Включение и старт {svc}",
             lambda s=svc: _enable_start(s))

    # WebJail — после старта nginx (создан access.log)
    if opts.jail:
        from vwn.modules.security import webjail_enable
        task("WebJail (nginx)", webjail_enable)

    # ── Туннели (после ядра/сертификата/старта — их outbound'ы попадают
    #    в конфиги активного ядра и маршрутизацию) ─────────────────────
    if opts.psiphon_warp:
        task("Psiphon + WARP",
             lambda: _install_psiphon_warp(opts.psiphon_country))
    elif opts.psiphon:
        from vwn.modules.psiphon import install as install_psiphon
        task("Psiphon tunnel", lambda: install_psiphon(opts.psiphon_country))
    if opts.no_warp:
        from vwn.modules.warp import remove as remove_warp
        task("Удаление WARP", remove_warp)

    from vwn.cores import refresh

    def _apply_tunnels() -> None:
        # Под mihomo мутаторы туннелей уже синхронизировали state и
        # перезапустили активные сервисы через refresh_if_mihomo().
        if config.core_name() == "mihomo":
            return
        refresh.restart_active_services()

    task("Применение туннелей (рестарт активного ядра)", _apply_tunnels)

    def _gcore_progress(msg: str) -> None:
        console.print(f"  gcore: {msg}", markup=False)

    gcore_dns_paused = False
    if _gcore_requested(opts):
        def _gcore_confirm(payload: dict) -> bool:
            # Быстрый инсталл не подтверждает молча деструктивные изменения:
            # удаление apex A/AAAA/CNAME и перезапись чужих source/options.
            console.print(
                "  gcore: требуется подтверждение изменения: "
                + json.dumps(payload, ensure_ascii=False), markup=False)
            console.print(
                "  Подтвердите его в мастере: vwn menu → CDN → "
                "Gcore: мастер настройки", markup=False)
            return False

        def _setup_gcore() -> str:
            from vwn.modules import gcore_cdn
            gcore_cdn.set_token(gcore_token)
            custom = ((opts.gcore_cert, opts.gcore_key)
                      if opts.gcore_cert and opts.gcore_key else None)
            res = gcore_cdn.setup(
                opts.gcore_domain, dns_mode=opts.gcore_dns_mode,
                custom_cert=custom, confirm=_gcore_confirm,
                progress=_gcore_progress)
            if isinstance(res, dict) and res.get("paused"):
                stage = res.get("stage", "")
                message = res.get("message", "")
                console.print(
                    f"Gcore setup paused ({stage}): {message}",
                    markup=False)
                manual_dns_pause = (
                    opts.gcore_dns_mode == "manual"
                    and stage in ("dns_manual", "dns_verify"))
                console.print(
                    "Продолжите: vwn menu → CDN → "
                    "Gcore: статус / продолжить", markup=False)
                return "paused" if manual_dns_pause else "failed"
            return "done"

        console.print(f"\n{C['yellow']}>>> Gcore CDN{C['reset']}")
        try:
            gcore_res = _setup_gcore()
        except Exception as exc:
            failed.append("Gcore CDN")
            console.print(
                f"[{C['red']} FAIL {C['reset']}] Gcore CDN: {exc}",
                markup=False)
        else:
            if gcore_res == "paused":
                gcore_dns_paused = True
                console.print(
                    f"[{C['yellow']} PAUSED {C['reset']}] Gcore CDN",
                    markup=False)
            elif gcore_res == "failed":
                failed.append("Gcore CDN")
                console.print(
                    f"[{C['red']} FAIL {C['reset']}] Gcore CDN",
                    markup=False)
            else:
                console.print(
                    f"[{C['green']} DONE {C['reset']}] Gcore CDN",
                    markup=False)
    elif opts.cdn_provider == "cloudflare":
        def _return_cloudflare() -> bool:
            from vwn.modules import cdn as cdn_mod
            from vwn.modules import gcore_cdn
            if cdn_mod.provider() == "gcore":
                res = gcore_cdn.return_to_cloudflare()
                if isinstance(res, dict) and not res.get("connect_host"):
                    console.print(
                        "  Внимание: рабочий CF connect_host не найден — "
                        "CDN-ссылки Cloudflare не опубликованы", markup=False)
            return True

        task("Возврат CDN на Cloudflare", _return_cloudflare)

    if failed:
        shell.die("Провалены шаги установки: " + "; ".join(failed))

    # ── Пост-инсталл ──────────────────────────────────────────────
    user_list = users.list_users()
    if user_list:
        u = user_list[0]
        safe = users.safe_label(u["label"])
        sub_url = f"https://{opts.domain}/sub/{safe}_{u['token']}.txt"
        html_url = f"https://{opts.domain}/sub/{safe}_{u['token']}.html"
        if gcore_dns_paused:
            console.print(
                f"\n{C['yellow']}=== Установка завершена, "
                f"но Gcore CDN ждёт завершения DNS ==={C['reset']}")
        else:
            console.print(f"\n{C['green']}=== Установка завершена ==={C['reset']}")
        console.print(f"\n  Подписка: {C['cyan']}{sub_url}{C['reset']}")
        console.print(f"\n  {C['yellow']}Полезные команды:{C['reset']}")
        console.print(f"    vwn menu          TUI-меню (управление, QR-коды)")
        console.print(f"    vwn qr            QR-код первого конфига в терминале")
        console.print(f"    vwn status        Диагностика сервера")
        console.print(f"\n  Откройте в браузере для сканирования QR:")
        console.print(f"    {C['cyan']}{html_url}{C['reset']}\n")
