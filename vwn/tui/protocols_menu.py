"""Подменю Reality и gRPC/XHTTP."""

from collections.abc import Callable

from vwn.core import config, shell
from vwn.core.color import console
from vwn.tui.helpers import (ask_index, ask_list, confirm, core_unit, menu_loop,
                             restart_xray_services, run_cmd, run_task, wait_key)


def _show_qr(kind: str) -> None:
    from vwn.modules.sub import build_qr_url, render_qr
    try:
        text = render_qr(build_qr_url(kind))
    except (ValueError, RuntimeError) as exc:
        console.print(f"Ошибка: {exc}", style="red", markup=False)
    else:
        console.print(text, markup=False)
    wait_key()


def _rekey_flow() -> None:
    """Смена UUID пользователя с подтверждением (общая для Reality и gRPC)."""
    from vwn.modules import users as usr
    usr.init_users_file()
    user_list = usr.list_users()
    if not user_list:
        console.print("  [yellow]Нет пользователей[/]")
        wait_key()
        return
    n = 1 if len(user_list) == 1 else ask_index("Номер пользователя", len(user_list))
    if n is None:
        return
    label = user_list[n - 1]["label"]
    if not confirm(f"Сменить UUID для '{label}'? Старый UUID перестанет работать"):
        return
    new_uuid = usr.rekey_user(n)
    if new_uuid:
        console.print(f"  [bright_green]Новый UUID для {label}: {new_uuid}[/]")
    else:
        console.print("  [red]Не удалось сменить UUID[/]")
    wait_key()


def _restart_unit(suffix: str) -> None:
    run_cmd(["systemctl", "restart", core_unit(suffix)])
    wait_key()


def _unit_logs(suffix: str) -> None:
    run_cmd(["journalctl", "-u", core_unit(suffix), "-n", "50", "--no-pager"])
    wait_key()


def _renew_ssl_flow(domain: str) -> None:
    from vwn.modules.xray import renew_ssl
    console.print("  Метод SSL:")
    console.print("    1. Самоподписанный (self-signed)")
    console.print("    2. ACME standalone (порт 80)")
    console.print("    3. ACME Cloudflare DNS")
    m = input("> ").strip()
    if m == "0":
        return
    if m == "1":
        run_task("SSL самоподписанный", lambda: renew_ssl(domain, "self"))
    elif m == "2":
        run_task("SSL ACME standalone", lambda: renew_ssl(domain, "standalone"))
    elif m == "3":
        ce = input("  CF Email: ").strip()
        ck = input("  CF Key: ").strip()
        if ce and ck:
            run_task("SSL ACME CF", lambda: renew_ssl(domain, "cf", ce, ck))
        else:
            console.print("  [yellow]CF Email и Key обязательны[/]")
    else:
        console.print("  [red]Неверный пункт[/]")


def manage_reality() -> None:
    from vwn.modules.xray import (read_reality_info, set_reality_mode,
                                  update_domain, disable_reality, enable_reality)
    from vwn.modules.sub import get_disabled_protocols, rebuild_all_sub_files

    def state() -> tuple[dict | None, bool]:
        return read_reality_info(), "reality" in get_disabled_protocols()

    def render() -> None:
        info, disabled = state()
        console.print("\n[bold]Reality[/]")
        if info and not disabled:
            m = info["mode"].upper()
            xh = (f", path={info.get('xhttp_path', '')}, mode={info.get('xhttp_mode', '')}"
                  if info["mode"] == "xhttp" else "")
            console.print(f"  Порт: {info['port']}, SNI (домен): {info['sni']}")
            console.print(f"  Режим: {m}{xh}")
            console.print(f"  UUID: {info['uuid'][:8]}... PubKey: {info['pub_key'][:16]}...")
        elif disabled:
            console.print("  [yellow]ОТКЛЮЧЁН[/]")
        else:
            console.print("  [red]НЕ УСТАНОВЛЕН[/]")

    def show_info() -> None:
        info, disabled = state()
        if info and not disabled:
            console.print(f"UUID:       {info['uuid']}")
            console.print(f"Порт:       {info['port']}")
            console.print(f"SNI:        {info['sni']}")
            console.print(f"Пуб.ключ:   {info['pub_key']}")
            console.print(f"Коротк.ID:  {info['short_id']}")
            console.print(f"Режим:      {info['mode'].upper()}")
            if info["mode"] == "xhttp":
                console.print(f"XHTTP путь: {info.get('xhttp_path', '')}")
                console.print(f"XHTTP режим: {info.get('xhttp_mode', '')}")
        else:
            console.print("[yellow]Reality не доступен[/]")
        wait_key()

    def show_qr() -> None:
        _show_qr("reality")

    def change_domain() -> None:
        info, disabled = state()
        if not info or disabled:
            console.print("[red]Reality не установлен[/]")
            wait_key()
            return
        domain = input(f"  Новый домен (SNI) [{info['sni']}]: ").strip()
        if not domain:
            return
        if confirm(f"Перевыпустить SSL для нового домена {domain}? "
                   "(рекомендуется до смены домена)"):
            _renew_ssl_flow(domain)
        run_task("Смена домена", lambda: update_domain(domain))
        wait_key()

    def change_transport() -> None:
        info, disabled = state()
        if not info or disabled:
            console.print("[red]Reality не установлен[/]")
            wait_key()
            return
        mode = ask_list("Режим транспорта", ["TCP (vision)", "XHTTP"])
        if mode is None:
            return
        if mode == "TCP (vision)":
            try:
                set_reality_mode("tcp")
            except Exception as exc:  # показать ошибку и остаться в меню
                console.print(f"Ошибка: {exc}", style="red", markup=False)
                wait_key()
                return
            rebuild_all_sub_files()
            console.print("[bright_green]→ TCP (xtls-rprx-vision)[/]")
        else:
            xm = ask_list("XHTTP mode", ["auto", "stream-one", "stream-up",
                                         "packet-up", "none"])
            if xm is None:
                return
            try:
                set_reality_mode("xhttp", xhttp_mode=xm)
            except Exception as exc:
                console.print(f"Ошибка: {exc}", style="red", markup=False)
                wait_key()
                return
            rebuild_all_sub_files()
            console.print(f"[bright_green]→ XHTTP (mode={xm})[/]")
        wait_key()

    def toggle() -> None:
        _, disabled = state()
        if disabled:
            run_task("Включение Reality", enable_reality)
            wait_key()
            return
        msg = ("Отключить Reality? nginx переедет на 443, XHTTP/gRPC/WS останутся "
               "доступны, Reality-ссылка исчезнет")
        if confirm(msg):
            run_task("Отключение Reality", disable_reality)
            wait_key()

    def build() -> list[tuple[str, Callable[[], object]]]:
        _, disabled = state()
        return [
            ("Показать информацию", show_info),
            ("Показать QR", show_qr),
            ("Сменить домен (SNI=домен)", change_domain),
            ("Сменить транспорт (TCP/XHTTP)", change_transport),
            ("Сменить UUID", _rekey_flow),
            ("Перезапустить", lambda: _restart_unit("reality")),
            ("Показать логи", lambda: _unit_logs("reality")),
            ("Включить" if disabled else "Отключить", toggle),
        ]

    menu_loop(build, render)


def manage_grpc_xhttp() -> None:
    from vwn.modules.xray import (read_grpc_xhttp_info, update_grpc_service,
                                  update_xhttp_path, update_domain, update_stub_url,
                                  set_xhttp_mode, set_xhttp_cdn_mode, set_grpc_mode,
                                  disable_grpc, enable_grpc, disable_xhttp,
                                  enable_xhttp, disable_ws, enable_ws, update_ws_path,
                                  read_vless_encryption, enable_vless_encryption,
                                  disable_vless_encryption, check_cert)
    from vwn.modules.sub import get_disabled_protocols

    def _provider() -> str:
        from vwn.modules import cdn as _cdn
        return _cdn.provider()

    def render() -> None:
        disabled = get_disabled_protocols()
        provider = _provider()
        units = {
            "grpc": core_unit("grpc"),
            "xhttp": core_unit("xhttp"),
            "ws": core_unit("ws"),
        }
        states = shell.services_active(list(units.values()))
        grpc = "grpc" not in disabled and states.get(units["grpc"], False)
        xh = "xhttp" not in disabled and states.get(units["xhttp"], False)
        ws = "ws" not in disabled and states.get(units["ws"], False)
        info = read_grpc_xhttp_info()
        ve = read_vless_encryption()
        from vwn.modules import sub as _sub_state
        console.print("\n[bold]gRPC / XHTTP / WS[/]")
        for name, proto, active in (("gRPC:  ", "grpc", grpc),
                                    ("XHTTP: ", "xhttp", xh),
                                    ("WS:    ", "ws", ws)):
            if proto in disabled:
                console.print(f"  {name} [yellow]ОТКЛЮЧЁН[/]")
            else:
                state = "[bright_green]РАБОТАЕТ[/]" if active else "[red]ОСТАНОВЛЕН[/]"
                console.print(f"  {name} {state}")
        console.print(f"  Домен:    {info['domain']}")
        console.print(f"  URL загл.: {info['stub_url']}")
        console.print(f"  gRPC:     {info['grpc_service']} (mode: {info['grpc_mode']})")
        if provider == "gcore":
            console.print(
                f"  XHTTP:    {info['xhttp_path']} (mode: packet-up — Gcore;"
                f" сохранено: {info['xhttp_mode']})")
            console.print(
                "  XHTTP CDN: packet-up (Gcore; сохранено:"
                f" {info.get('xhttp_cdn_mode', 'auto')})")
            console.print("  CDN:      gcore (gRPC-CDN недоступен)")
        else:
            console.print(f"  XHTTP:    {info['xhttp_path']} (mode: {info['xhttp_mode']})")
            console.print(f"  XHTTP CDN: {info.get('xhttp_cdn_mode', 'auto')}")
        console.print(f"  XHTTP direct: {'публикуется' if _sub_state.xhttp_direct_enabled() else 'скрыт'}")
        console.print(f"  WS:       {info.get('ws_path', '')}")
        console.print(f"  VE:       {'on' if ve['enabled'] else 'off'} (Reality: none)")
        console.print(f"  UUID:     {info['uuid'][:12]}...")

    def show_full() -> None:
        from vwn.modules.diag import run_full_diag
        run_full_diag()
        wait_key()

    def qr(kind: str):
        return lambda: _show_qr(kind)

    def change_grpc_service() -> None:
        cur = read_grpc_xhttp_info()["grpc_service"]
        p = input(f"  Новый serviceName gRPC [{cur}]: ").strip()
        if p:
            run_task("Смена serviceName gRPC", lambda: update_grpc_service(p))
            wait_key()

    def change_xhttp_path() -> None:
        cur = read_grpc_xhttp_info()["xhttp_path"]
        p = input(f"  Новый XHTTP path [{cur}]: ").strip()
        if p:
            run_task("Смена XHTTP path", lambda: update_xhttp_path(p))
            wait_key()

    def _gcore_mode_note(what: str, saved: str) -> None:
        console.print(
            f"  [yellow]Активен Gcore: эффективный режим {what} = packet-up "
            f"(сохранено: {saved}); сохранённое значение не меняется[/]")

    def change_xhttp_mode() -> None:
        if _provider() == "gcore":
            _gcore_mode_note("XHTTP", config.vwn_conf_get("XHTTP_MODE") or "auto")
            wait_key()
            return
        mode = ask_list("XHTTP mode", ["auto", "stream-one", "stream-up",
                                       "packet-up", "none"])
        if mode is None:
            return
        run_task("Смена XHTTP mode", lambda: set_xhttp_mode(mode))
        wait_key()

    def change_xhttp_cdn_mode() -> None:
        if _provider() == "gcore":
            _gcore_mode_note(
                "XHTTP CDN", config.vwn_conf_get("XHTTP_CDN_MODE") or "auto")
            wait_key()
            return
        mode = ask_list("XHTTP CDN mode", ["auto", "stream-one", "stream-up",
                                           "packet-up", "none"])
        if mode is None:
            return
        run_task("Смена XHTTP CDN mode", lambda: set_xhttp_cdn_mode(mode))
        wait_key()

    def change_ws_path() -> None:
        cur = read_grpc_xhttp_info().get("ws_path", "")
        p = input(f"  Новый WS path [{cur}]: ").strip()
        if p:
            run_task("Смена WS path", lambda: update_ws_path(p))
            wait_key()

    def change_domain() -> None:
        cur = read_grpc_xhttp_info()["domain"]
        d = input(f"  Новый домен [{cur}]: ").strip()
        if not d:
            return
        run_task("Смена домена", lambda: update_domain(d))
        if confirm("Перевыпустить SSL для нового домена?"):
            _renew_ssl_flow(d)
        wait_key()

    def change_stub() -> None:
        cur = read_grpc_xhttp_info()["stub_url"]
        u = input(f"  Новый stub URL [{cur}]: ").strip()
        if u:
            run_task("Смена stub URL", lambda: update_stub_url(u))
            wait_key()

    def update_ssl() -> None:
        info = read_grpc_xhttp_info()
        domain = info["domain"] or config.vwn_conf_get("DOMAIN") or ""
        if not domain:
            console.print("[red]Домен не задан[/]")
            wait_key()
            return
        cert_info = check_cert(domain)
        if cert_info["valid"]:
            cd = cert_info["domain"]
            dl = cert_info["days_left"]
            exp = cert_info["expires"]
            console.print(f"  Текущий сертификат: {cd}, истекает: {exp}")
            domain_ok = cert_info.get("domain_match", cd == domain)
            if dl > 15 and domain_ok:
                console.print(f"  [bright_green]Дней осталось: {dl}, всё ок[/]")
                if not confirm("Перевыпустить?"):
                    wait_key()
                    return
            else:
                console.print(f"  [yellow]Дней: {dl}, требуется перевыпуск[/]")
        else:
            console.print(f"  [yellow]Сертификат: {cert_info.get('reason', '')}[/]")
        _renew_ssl_flow(domain)
        wait_key()

    def restart_services() -> None:
        restart_xray_services()
        console.print("  [bright_green]Сервисы перезапущены[/]")
        wait_key()

    def toggle_proto(proto: str, name: str, enable_fn, disable_fn) -> None:
        if proto in get_disabled_protocols():
            run_task(f"Включение {name}", enable_fn)
            wait_key()
            return
        if confirm(f"Отключить {name}?"):
            run_task(f"Отключение {name}", disable_fn)
            wait_key()

    def change_grpc_mode() -> None:
        mode = ask_list("gRPC mode", ["gun", "multi"])
        if mode is None:
            return
        run_task("Смена gRPC mode", lambda: set_grpc_mode(mode))
        wait_key()

    def toggle_vless() -> None:
        if read_vless_encryption()["enabled"]:
            if not confirm("Отключить VLESS Encryption?"):
                return
            run_task("Отключение VLESS Encryption", disable_vless_encryption)
        else:
            run_task("Включение VLESS Encryption",
                     lambda: enable_vless_encryption(force_new_keys=True))
        wait_key()

    def toggle_xhttp_direct() -> None:
        from vwn.modules import sub as _sub
        action = "off" if _sub.xhttp_direct_enabled() else "on"
        if action == "off":
            domain = config.vwn_conf_get("DOMAIN") or ""
            connect_host = config.connect_host()
            if not connect_host or connect_host == domain:
                console.print("  CDN не включён: выключение direct-XHTTP оставит подписку без XHTTP",
                              style="red", markup=False)
                wait_key()
                return
        config.vwn_conf_set("XHTTP_DIRECT", action)
        _sub.rebuild_all_sub_files()
        console.print(f"  [bright_green]XHTTP direct: {action}[/]")
        wait_key()

    def build() -> list[tuple[str, Callable[[], object]]]:
        disabled = get_disabled_protocols()
        ve = read_vless_encryption()
        return [
            ("Показать информацию (полная)", show_full),
            ("Показать QR (gRPC)", qr("grpc")),
            ("Показать QR (XHTTP)", qr("xhttp")),
            ("Показать QR (XHTTP CDN)", qr("xhttp-cdn")),
            ("Показать QR (WS)", qr("ws")),
            ("Сменить serviceName gRPC", change_grpc_service),
            ("Сменить путь XHTTP", change_xhttp_path),
            ("Сменить режим XHTTP (mode)", change_xhttp_mode),
            ("Сменить режим XHTTP CDN (mode)", change_xhttp_cdn_mode),
            ("Сменить путь WS", change_ws_path),
            ("Сменить домен", change_domain),
            ("Сменить URL заглушки (stub)", change_stub),
            ("Сменить UUID (все протоколы)", _rekey_flow),
            ("Обновить SSL сертификат", update_ssl),
            ("Перезапустить сервисы", restart_services),
            ("Логи gRPC", lambda: _unit_logs("grpc")),
            ("Логи XHTTP", lambda: _unit_logs("xhttp")),
            ("Логи WS", lambda: _unit_logs("ws")),
            ("Включить gRPC" if "grpc" in disabled else "Отключить gRPC",
             lambda: toggle_proto("grpc", "gRPC", enable_grpc, disable_grpc)),
            ("Включить XHTTP" if "xhttp" in disabled else "Отключить XHTTP",
             lambda: toggle_proto("xhttp", "XHTTP", enable_xhttp, disable_xhttp)),
            ("Включить WS" if "ws" in disabled else "Отключить WS",
             lambda: toggle_proto("ws", "WS", enable_ws, disable_ws)),
            ("Сменить режим gRPC (gun / multi)", change_grpc_mode),
            ("Отключить VLESS Encryption" if ve["enabled"] else "Включить VLESS Encryption",
             toggle_vless),
            ("XHTTP direct: вкл/выкл", toggle_xhttp_direct),
        ]

    menu_loop(build, render)
